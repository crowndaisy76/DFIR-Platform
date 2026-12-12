"""Unit tests for lab/orchestrator/capture_lab_ir.py (isolated in tmp_path, zero real VM boots)."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import types
import zipfile

from jsonschema import Draft202012Validator, FormatChecker
import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from lab.orchestrator import acquire, capture_lab_ir as cap
from lab.orchestrator.config_loader import Config, PlatformError, read_yaml
from lab.orchestrator.core import fingerprint
from lab.orchestrator.vm_manager import vm_settings
from scripts import storage_sync


def write_yaml(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(yaml.safe_dump(data, sort_keys=False, allow_unicode=True), encoding="utf-8")


def assert_manifest_schema_valid(manifest: dict) -> None:
    schema = read_yaml(ROOT / "schemas" / "case_manifest.schema.yaml")
    Draft202012Validator.check_schema(schema)
    validator = Draft202012Validator(schema, format_checker=FormatChecker())
    errors = [f"{e.json_path}: {e.message}" for e in validator.iter_errors(manifest)]
    assert not errors, "Schema validation errors:\n" + "\n".join(errors)


def make_zip_bytes(name: str = "Prefetch/CMD.EXE.pf", content: bytes = b"PF-DATA") -> bytes:
    import io

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(name, content)
    return buf.getvalue()


@pytest.fixture
def lab_cfg(tmp_path: Path) -> Config:
    config_dir = tmp_path / "config"
    config_dir.mkdir()
    hot = {"root": str(tmp_path / "hot"), "soft_quota_gb": 1}
    warm = {"root": str(tmp_path / "warm")}
    for tier, keys in [
        (hot, ["active_vms", "active_analysis", "staging", "splunk_data"]),
        (warm, ["evidence_vault", "golden_images", "base_templates", "splunk_exports"]),
    ]:
        for key in keys:
            p = Path(tier["root"]) / key
            p.mkdir(parents=True)
            tier[key] = str(p)

    # Fake host tools inside tmp_path
    tools_dir = tmp_path / "tools"
    kape_dir = tools_dir / "KAPE"
    (kape_dir / "Targets" / "Windows").mkdir(parents=True)
    kape_exe = kape_dir / "kape.exe"
    kape_exe.write_bytes(b"FAKE-KAPE-EXE")
    (kape_dir / "Targets" / "Windows" / "!SANS_Triage.tkape").write_text("Description: test\n", encoding="utf-8")

    tshark_exe = tools_dir / "tshark.exe"
    tshark_exe.write_bytes(b"FAKE-TSHARK")

    storage_file = config_dir / "storage.yaml"
    write_yaml(
        storage_file,
        {
            "storage": {"hot": hot, "warm": warm},
            "tooling": {
                "forensics": {
                    "kape_exe": str(kape_exe),
                    "tshark_exe": str(tshark_exe),
                }
            },
        },
    )

    # Seed existing images_catalog.yaml to ensure existing entries are preserved
    write_yaml(
        config_dir / "images_catalog.yaml",
        {
            "schema_version": 1,
            "roots": [str(tmp_path / "warm" / "base-templates")],
            "windows": [
                {
                    "id": "win10-22h2-base",
                    "os_family": "windows",
                    "os_version": "Windows 10 22H2",
                    "kind": "vmware_vm",
                    "path": str(tmp_path / "warm" / "base-templates" / "win10.vmx"),
                    "base_snapshot": "clean-monitored",
                    "linked_clone_ready": True,
                }
            ],
            "linux": [
                {
                    "id": "linux-ubuntu2404-server",
                    "os_family": "linux",
                    "os_version": "Ubuntu 24.04.5 LTS",
                    "kind": "vmware_vm",
                    "path": str(tmp_path / "warm" / "base-templates" / "ubuntu.vmx"),
                    "base_snapshot": "clean-base",
                    "linked_clone_ready": True,
                }
            ],
            "mobile": [
                {
                    "id": "mobile-android14-avd",
                    "os_family": "android",
                    "kind": "android_avd",
                    "path": str(tmp_path / "android14.avd"),
                    "linked_clone_ready": False,
                }
            ],
        },
    )
    return Config(storage_file)


@pytest.fixture
def sample_vmx(lab_cfg: Config) -> Path:
    vm_dir = lab_cfg.location("hot", "active_vms") / "victim01"
    vm_dir.mkdir(parents=True)
    vmx = vm_dir / "victim01.vmx"
    vmx.write_text(
        '.encoding = "UTF-8"\n'
        'guestOS = "windows9-64"\n'
        'memsize = "4096"\n'
        'numvcpus = "2"\n'
        'ide1:0.fileName = "missing-installer.iso"\n'
        'ide1:0.present = "TRUE"\n'
        'isolation.tools.paste.disable = "TRUE"\n',
        encoding="utf-8",
    )
    return vmx


def test_pre_acquired_windows_end_to_end(lab_cfg: Config, sample_vmx: Path, tmp_path: Path, monkeypatch):
    """pre_acquired mode collects Windows KAPE triage + RAM + PCAP + E01 + Splunk export, archives & validates manifest."""
    pcap_src = tmp_path / "gateway.pcap"
    pcap_bytes = b"\xd4\xc3\xb2\xa1" + b"\x00" * 60 + b"HTTP_EXFIL"
    pcap_src.write_bytes(pcap_bytes)

    disk_src = tmp_path / "finance.E01"
    disk_bytes = b"EVF\x09\x0d\x0a\xff\x00" + b"DISK-PAYLOAD" * 10
    disk_src.write_bytes(disk_bytes)

    kape_payload = make_zip_bytes("C/Windows/Prefetch/CMD.EXE.pf", b"WIN-KAPE-ARTIFACT")
    vmrun_calls: list[tuple[tuple, dict]] = []

    def fake_vmrun(cfg, *args, **kwargs):
        vmrun_calls.append((args, kwargs))
        # Every guest credential call MUST pass sensitive=True
        if "-gp" in args:
            assert kwargs.get("sensitive") is True
        if "copyFileFromHostToGuest" in args:
            idx = args.index("copyFileFromHostToGuest")
            host_src = Path(args[idx + 2])
            assert host_src.is_file()
        elif "copyFileFromGuestToHost" in args:
            idx = args.index("copyFileFromGuestToHost")
            host_dst = Path(args[idx + 3])
            host_dst.write_bytes(kape_payload)
        return ""

    def fake_memory(cfg, vmx, case_id, os_family="windows", verify_vol3=False, linux_offsets=None):
        assert os_family == "windows" and verify_vol3 is True
        out = acquire.staging(cfg, case_id) / f"{Path(vmx).stem}.dmp"
        out.write_bytes(b"PAGEDUMP64" * 32)
        return {"filename": str(out), "volatility_verified": True, **fingerprint(out)}

    def fake_export(cfg, args):
        assert args.index == "case_ir_02"
        out = acquire.staging(cfg, args.case) / f"{args.index}_events.jsonl.gz"
        out.write_bytes(b"\x1f\x8bFAKEGZIP-SPLUNK-EXPORT")
        return {"filename": str(out), "events": 42, **fingerprint(out)}

    archive_calls = []
    real_archive = storage_sync.archive

    def spy_archive(cfg, case_id, clean=False, cold=False):
        archive_calls.append((case_id, clean, cold))
        return real_archive(cfg, case_id, clean=clean, cold=cold)

    monkeypatch.setattr(cap, "vmrun", fake_vmrun)
    monkeypatch.setattr(acquire, "memory", fake_memory)
    monkeypatch.setattr(acquire, "export", fake_export)
    monkeypatch.setattr(storage_sync, "archive", spy_archive)

    opts = cap.CaptureOptions(
        case_id="IR-02",
        mode="pre_acquired",
        title="CVE-2021-42013 Enterprise Breach",
        track="enterprise-ir",
        difficulty="intermediate",
        vmx=str(sample_vmx),
        os_family="windows",
        vm_name="wkstn01",
        user="dfiradmin",
        password="SuperSecretPassword!",
        triage_method="kape",
        capture_memory=True,
        verify_vol3=True,
        pcap=str(pcap_src),
        disk_image=str(disk_src),
        splunk_index="case_ir_02",
        export_splunk=True,
        archive=True,
        write_manifest=True,
        public_cves=("CVE-2021-42013",),
    )

    res = cap.run_capture(lab_cfg, opts)

    assert res["dry_run"] is False
    assert res["archived"] is True
    assert archive_calls == [("IR-02", False, False)]
    assert res["golden_vms"] == []

    # Verify guest cleanup ran inside C:\Windows\Temp\dfir_acq
    cleanup_called = any(
        "Remove-Item" in " ".join(str(a) for a in call_args) and cap.GUEST_WIN_DIR in " ".join(str(a) for a in call_args)
        for call_args, _ in vmrun_calls
    )
    assert cleanup_called, "Windows guest temporary staging directory was not cleaned up"

    # Verify all 5 artifacts exist in Warm vault and hashes match
    vault_dir = lab_cfg.location("warm", "evidence_vault") / "IR-02"
    assert (vault_dir / "hashes.json").is_file()
    manifest_path = Path(res["manifest_path"])
    assert manifest_path.is_file()

    manifest = read_yaml(manifest_path)
    assert_manifest_schema_valid(manifest)
    assert manifest["acquisition_mode"] == "pre_acquired"
    assert manifest["based_on_real_world"] is True
    assert manifest["public_cves"] == ["CVE-2021-42013"]
    assert manifest["delivery_modes"] == {
        "offline_evidence": True,
        "live_vm_instance": False,
        "live_splunk": True,
    }
    assert "live_acquisition_guide" not in manifest
    assert "splunk" in manifest["live_environment"]
    assert "vm_instances" not in manifest["live_environment"]

    by_type = {item["type"]: item for item in manifest["evidence_artifacts"]}
    assert set(by_type.keys()) == {"kape_triage", "memory_dump", "pcap", "disk_image", "splunk_export"}
    assert by_type["kape_triage"]["filename"] == "IR-02_wkstn01_kape.zip"
    assert by_type["kape_triage"]["sha256"] == hashlib.sha256(kape_payload).hexdigest()
    assert by_type["pcap"]["sha256"] == hashlib.sha256(pcap_bytes).hexdigest()
    assert by_type["disk_image"]["sha256"] == hashlib.sha256(disk_bytes).hexdigest()
    for item in manifest["evidence_artifacts"]:
        assert Path(item["storage"]["warm_path"]).is_file()


def test_pre_acquired_windows_native_and_linux_triage(lab_cfg: Config, sample_vmx: Path, monkeypatch):
    """Verify native Windows collector (EVTX/Prefetch/LNK/Tasks/reg save) and Linux triage collector + cleanup."""
    native_payload = make_zip_bytes("Registry/SYSTEM", b"REGF-HIVE")
    captured_win_script: list[str] = []

    def fake_win_vmrun(cfg, *args, **kwargs):
        assert kwargs.get("sensitive") is True
        if "copyFileFromHostToGuest" in args:
            idx = args.index("copyFileFromHostToGuest")
            src = Path(args[idx + 2])
            if src.suffix == ".ps1":
                captured_win_script.append(src.read_text(encoding="utf-8"))
        elif "copyFileFromGuestToHost" in args:
            idx = args.index("copyFileFromGuestToHost")
            Path(args[idx + 3]).write_bytes(native_payload)
        return ""

    monkeypatch.setattr(cap, "vmrun", fake_win_vmrun)
    win_art = cap.collect_windows_triage(
        lab_cfg, sample_vmx, "IR-NAT", "dfiradmin", "pass123", method="native", host_label="fin01"
    )
    assert win_art["type"] == "kape_triage"
    assert win_art["filename"] == "IR-NAT_fin01_kape.zip"
    assert win_art["sha256"] == hashlib.sha256(native_payload).hexdigest()
    assert captured_win_script
    for token in ("Prefetch", "winevt", "Tasks", "reg.exe save", "HKLM\\SYSTEM", "HKLM\\SOFTWARE", "HKLM\\SAM", "HKU\\.DEFAULT"):
        assert token in captured_win_script[0]

    # Now test Linux collector with extra_paths and verify guest deleteFileInGuest cleanup
    linux_payload = b"\x1f\x8bFAKE-LINUX-TAR-GZ-CONTENT"
    captured_linux_script: list[str] = []
    deleted_guest_files: list[str] = []

    def fake_linux_vmrun(cfg, *args, **kwargs):
        assert kwargs.get("sensitive") is True
        if "copyFileFromHostToGuest" in args:
            idx = args.index("copyFileFromHostToGuest")
            captured_linux_script.append(Path(args[idx + 2]).read_text(encoding="utf-8"))
        elif "copyFileFromGuestToHost" in args:
            idx = args.index("copyFileFromGuestToHost")
            Path(args[idx + 3]).write_bytes(linux_payload)
        elif "deleteFileInGuest" in args:
            idx = args.index("deleteFileInGuest")
            deleted_guest_files.append(str(args[idx + 2]))
        return ""

    monkeypatch.setattr(cap, "vmrun", fake_linux_vmrun)
    linux_art = cap.collect_linux_triage(
        lab_cfg,
        sample_vmx,
        "IR-LNX",
        "dfiruser",
        "linuxpass",
        extra_paths=("/opt/webapp/logs", "/etc/nginx"),
        host_label="web01",
    )
    assert linux_art["type"] == "linux_uac"
    assert linux_art["filename"] == "IR-LNX_web01_triage.tar.gz"
    assert linux_art["size_bytes"] == len(linux_payload)
    assert linux_art["sha256"] == hashlib.sha256(linux_payload).hexdigest()
    assert cap.GUEST_LINUX_TAR in deleted_guest_files
    assert cap.GUEST_LINUX_SCRIPT in deleted_guest_files
    for token in ("/var/log", "/etc/crontab", "/etc/cron.d", "/etc/systemd/system", "/etc/passwd", "/etc/group", "ps auxww", "ss -tunap", "ip addr", "/opt/webapp/logs", "/etc/nginx"):
        assert token in captured_linux_script[0]


def test_live_acquisition_skips_host_triage_and_freezes_golden_vm(lab_cfg: Config, sample_vmx: Path, monkeypatch):
    """live_acquisition skips KAPE/Linux triage/RAM, freezes Golden VM, registers catalog & writes live_acquisition_guide."""
    active_vms = {sample_vmx.resolve()}
    vmrun_actions: list[tuple] = []

    def fake_vmrun(cfg, *args, **kwargs):
        vmrun_actions.append(args)
        cmd = args[0]
        if cmd == "stop":
            active_vms.discard(Path(args[1]).resolve())
        elif cmd == "clone":
            src, dst, clone_type = Path(args[1]), Path(args[2]), args[3]
            assert clone_type == "full"
            shutil.copy2(src, dst)
        elif cmd == "snapshot":
            assert args[2] == "post-incident"
        return ""

    monkeypatch.setattr(cap, "vmrun", fake_vmrun)
    monkeypatch.setattr(cap, "running", lambda cfg: set(active_vms))
    monkeypatch.setattr(
        cap,
        "collect_windows_triage",
        lambda *a, **kw: pytest.fail("live_acquisition must NOT run collect_windows_triage"),
    )
    monkeypatch.setattr(
        cap,
        "collect_linux_triage",
        lambda *a, **kw: pytest.fail("live_acquisition must NOT run collect_linux_triage"),
    )
    monkeypatch.setattr(
        acquire,
        "memory",
        lambda *a, **kw: pytest.fail("live_acquisition must NOT run acquire.memory"),
    )

    opts = cap.CaptureOptions(
        case_id="IR-LIVE-01",
        mode="live_acquisition",
        title="Live Host Acquisition Exercise",
        vmx=str(sample_vmx),
        os_family="windows",
        vm_name="ir-live01-wkstn01",
        user="dfiradmin",
        password="ignored",
        triage_method="kape",  # Must be skipped in live_acquisition!
        capture_memory=True,   # Must be skipped in live_acquisition!
        splunk_index="case_ir_live_01",
        archive=True,          # Gracefully skipped since no offline artifacts
        write_manifest=True,
    )

    res = cap.run_capture(lab_cfg, opts)

    assert res["artifacts"] == []
    assert res["archived"] is False
    assert len(res["golden_vms"]) == 1
    golden_vmx = Path(res["golden_vms"][0]["vmware_vmx"])
    assert golden_vmx.is_file()
    assert golden_vmx == lab_cfg.location("warm", "golden_images") / "IR-LIVE-01" / "ir-live01-wkstn01" / "ir-live01-wkstn01.vmx"

    # Verify optical media detached & clipboard enabled on Golden VMX
    cloned_cfg = vm_settings(golden_vmx)
    assert cloned_cfg["ide1:0.present"] == "FALSE"
    assert cloned_cfg["vmci0.present"] == "TRUE"
    assert cloned_cfg["isolation.tools.paste.disable"] == "FALSE"

    # Verify source VMX also got clipboard ensured
    src_cfg = vm_settings(sample_vmx)
    assert src_cfg["isolation.tools.paste.disable"] == "FALSE"

    # Verify catalog updated while preserving existing Windows, Linux, and Mobile entries
    catalog = lab_cfg.catalog()
    assert "ir-live01-wkstn01" in catalog
    assert catalog["ir-live01-wkstn01"]["base_snapshot"] == "post-incident"
    assert catalog["ir-live01-wkstn01"]["linked_clone_ready"] is True
    assert "win10-22h2-base" in catalog
    assert "linux-ubuntu2404-server" in catalog
    assert "mobile-android14-avd" in catalog

    # Verify manifest schema and live_acquisition fields
    manifest = read_yaml(Path(res["manifest_path"]))
    assert_manifest_schema_valid(manifest)
    assert manifest["acquisition_mode"] == "live_acquisition"
    assert manifest["evidence_artifacts"] == []
    assert manifest["delivery_modes"] == {
        "offline_evidence": False,
        "live_vm_instance": True,
        "live_splunk": True,
    }
    guide = manifest["live_acquisition_guide"]
    assert guide["working_dir"] == str(lab_cfg.location("hot", "active_analysis") / "IR-LIVE-01")
    assert len(guide["collection_tools"]) >= 3
    assert len(guide["recommended_steps"]) >= 4
    assert "case_ir_live_01" in guide["splunk_ingest_hint"]
    assert manifest["live_environment"]["vm_instances"][0]["golden_image"]["snapshot_name"] == "post-incident"


def test_live_acquisition_accepts_optional_gateway_pcap(lab_cfg: Config, sample_vmx: Path, tmp_path: Path, monkeypatch):
    """live_acquisition allows an explicit gateway --pcap and sets offline_evidence=True."""
    pcap_src = tmp_path / "gw.pcap"
    pcap_src.write_bytes(b"PCAP-BYTES-12345")

    def fake_vmrun(cfg, *args, **kwargs):
        if args[0] == "clone":
            shutil.copy2(Path(args[1]), Path(args[2]))
        return ""

    monkeypatch.setattr(cap, "vmrun", fake_vmrun)
    monkeypatch.setattr(cap, "running", lambda cfg: set())

    opts = cap.CaptureOptions(
        case_id="IR-LIVE-02",
        mode="live_acquisition",
        vmx=str(sample_vmx),
        os_family="linux",
        vm_name="ir-live02-web01",
        pcap=str(pcap_src),
        archive=True,
        write_manifest=True,
    )
    res = cap.run_capture(lab_cfg, opts)
    assert res["archived"] is True
    manifest = read_yaml(Path(res["manifest_path"]))
    assert_manifest_schema_valid(manifest)
    assert manifest["acquisition_mode"] == "live_acquisition"
    assert manifest["delivery_modes"] == {
        "offline_evidence": True,
        "live_vm_instance": True,
        "live_splunk": False,
    }
    assert len(manifest["evidence_artifacts"]) == 1
    assert manifest["evidence_artifacts"][0]["type"] == "pcap"
    assert "live_acquisition_guide" in manifest
    assert "UAC / tar" in manifest["live_acquisition_guide"]["collection_tools"][0]


def test_hybrid_mode_produces_both_offline_and_golden_vm(lab_cfg: Config, sample_vmx: Path, tmp_path: Path, monkeypatch):
    """hybrid mode performs both offline acquisition + archive AND Golden VM freeze + catalog registration."""
    pcap_src = tmp_path / "net.pcap"
    pcap_src.write_bytes(b"HYBRID-PCAP-DATA")
    triage_bytes = make_zip_bytes("EVTX/Security.evtx", b"ELF-FILE")

    def fake_vmrun(cfg, *args, **kwargs):
        if "-gp" in args:
            assert kwargs.get("sensitive") is True
        if "copyFileFromGuestToHost" in args:
            idx = args.index("copyFileFromGuestToHost")
            Path(args[idx + 3]).write_bytes(triage_bytes)
        elif args[0] == "clone":
            shutil.copy2(Path(args[1]), Path(args[2]))
        return ""

    def fake_memory(cfg, vmx, case_id, os_family="windows", verify_vol3=False, linux_offsets=None):
        out = acquire.staging(cfg, case_id) / "victim01.dmp"
        out.write_bytes(b"HYBRID-RAM-DUMP")
        return {"filename": str(out), "volatility_verified": False, **fingerprint(out)}

    monkeypatch.setattr(cap, "vmrun", fake_vmrun)
    monkeypatch.setattr(cap, "running", lambda cfg: set())
    monkeypatch.setattr(acquire, "memory", fake_memory)

    opts = cap.CaptureOptions(
        case_id="IR-HYB-01",
        mode="hybrid",
        title="Hybrid Full-Stack Case",
        vmx=str(sample_vmx),
        os_family="windows",
        vm_name="irhyb01-srv01",
        user="dfiradmin",
        password="HybridPassword!",
        triage_method="kape",
        capture_memory=True,
        pcap=str(pcap_src),
        splunk_index="case_ir_hyb_01",
        archive=True,
        write_manifest=True,
    )
    res = cap.run_capture(lab_cfg, opts)

    assert res["archived"] is True
    assert len(res["golden_vms"]) == 1
    assert "irhyb01-srv01" in lab_cfg.catalog()

    manifest = read_yaml(Path(res["manifest_path"]))
    assert_manifest_schema_valid(manifest)
    assert manifest["acquisition_mode"] == "hybrid"
    assert manifest["delivery_modes"] == {
        "offline_evidence": True,
        "live_vm_instance": True,
        "live_splunk": True,
    }
    assert {a["type"] for a in manifest["evidence_artifacts"]} == {"kape_triage", "memory_dump", "pcap"}
    assert len(manifest["live_environment"]["vm_instances"]) == 1
    assert manifest["live_environment"]["splunk"]["index"] == "case_ir_hyb_01"


def test_freeze_golden_vm_soft_to_hard_fallback_and_idempotent_catalog(lab_cfg: Config, sample_vmx: Path, monkeypatch):
    """freeze_golden_vm falls back from soft to hard stop and updates images_catalog.yaml idempotently without duplicates."""
    active = {sample_vmx.resolve()}
    stop_modes: list[str] = []

    def fake_vmrun(cfg, *args, **kwargs):
        cmd = args[0]
        if cmd == "stop":
            mode = args[2]
            stop_modes.append(mode)
            if mode == "soft":
                # Simulate guest ignoring soft shutdown (still running)
                return ""
            if mode == "hard":
                active.discard(Path(args[1]).resolve())
                return ""
        elif cmd == "clone":
            shutil.copy2(Path(args[1]), Path(args[2]))
        return ""

    monkeypatch.setattr(cap, "vmrun", fake_vmrun)
    monkeypatch.setattr(cap, "running", lambda cfg: set(active))

    first = cap.freeze_golden_vm(lab_cfg, sample_vmx, "IR-IDEM", "idem-wkstn01", os_family="windows")
    assert stop_modes == ["soft", "hard"]
    assert first["catalog_registered"] is True

    # Re-run freeze_golden_vm with updated snapshot_name -> must replace in place with zero duplicates
    second = cap.freeze_golden_vm(
        lab_cfg, sample_vmx, "IR-IDEM", "idem-wkstn01", os_family="windows", snapshot_name="post-incident-v2"
    )
    assert second["snapshot_name"] == "post-incident-v2"

    raw_catalog = read_yaml(lab_cfg.file.with_name("images_catalog.yaml"))
    matching = [entry for entry in raw_catalog["windows"] if entry["id"] == "idem-wkstn01"]
    assert len(matching) == 1
    assert matching[0]["base_snapshot"] == "post-incident-v2"
    # Existing entries in windows, linux, mobile, and roots must remain intact
    assert any(entry["id"] == "win10-22h2-base" for entry in raw_catalog["windows"])
    assert any(entry["id"] == "linux-ubuntu2404-server" for entry in raw_catalog["linux"])
    assert any(entry["id"] == "mobile-android14-avd" for entry in raw_catalog["mobile"])
    assert raw_catalog["schema_version"] == 1


def test_dry_run_cli_returns_valid_json_and_touches_zero_files(lab_cfg: Config, tmp_path: Path, monkeypatch, capsys):
    """CLI --dry-run validates rules, prints clean JSON plan, and creates ZERO files/locks/dirs."""
    monkeypatch.setattr(cap, "Config", lambda: lab_cfg)

    def snapshot_tree(root: Path) -> set[Path]:
        return set(root.rglob("*"))

    before = snapshot_tree(tmp_path)

    rc = cap.main(
        [
            "capture",
            "--case",
            "IR-DRY-01",
            "--mode",
            "hybrid",
            "--vmx",
            "nonexistent-dry-run.vmx",
            "--os",
            "windows",
            "--vm-name",
            "dry-wkstn01",
            "--capture-memory",
            "--splunk-index",
            "case_dry_01",
            "--export-splunk",
            "--archive",
            "--write-manifest",
            "--public-cve",
            "CVE-2024-12345",
            "--dry-run",
        ]
    )
    assert rc == 0
    out = capsys.readouterr().out
    plan = json.loads(out)
    assert plan["dry_run"] is True
    assert plan["case_id"] == "IR-DRY-01"
    assert plan["mode"] == "hybrid"
    assert plan["delivery_modes"] == {
        "offline_evidence": True,
        "live_vm_instance": True,
        "live_splunk": True,
    }
    step_names = [s["step"] for s in plan["steps"]]
    assert "collect_windows_triage" in step_names
    assert "acquire_memory" in step_names
    assert "export_splunk" in step_names
    assert "freeze_golden_vm" in step_names
    assert "archive_evidence" in step_names
    assert "write_case_manifest" in step_names

    after = snapshot_tree(tmp_path)
    assert after == before, f"--dry-run mutated filesystem: {after - before}"


def test_dry_run_and_validation_reject_invalid_mode_combinations(lab_cfg: Config, monkeypatch):
    """Reject pre_acquired with zero artifact sources, live_acquisition without --vmx, bad CVEs, missing splunk index."""
    monkeypatch.setattr(cap, "Config", lambda: lab_cfg)

    # pre_acquired with --triage-method none and no other artifact sources
    with pytest.raises(PlatformError, match="at least one artifact source"):
        cap.main(["capture", "--case", "IR-BAD-1", "--mode", "pre_acquired", "--triage-method", "none", "--dry-run"])

    # pre_acquired with no --vmx and no external artifacts (even with default triage-method=kape)
    with pytest.raises(PlatformError, match="at least one artifact source"):
        cap.main(["capture", "--case", "IR-BAD-2", "--mode", "pre_acquired", "--dry-run"])

    # live_acquisition without --vmx
    with pytest.raises(PlatformError, match="requires --vmx"):
        cap.main(["capture", "--case", "IR-BAD-3", "--mode", "live_acquisition", "--dry-run"])

    # --export-splunk without --splunk-index
    with pytest.raises(PlatformError, match="--splunk-index"):
        cap.main(["capture", "--case", "IR-BAD-4", "--mode", "pre_acquired", "--export-splunk", "--dry-run"])

    # invalid CVE identifier
    with pytest.raises(PlatformError, match="Invalid CVE"):
        cap.main(
            [
                "capture",
                "--case",
                "IR-BAD-5",
                "--mode",
                "pre_acquired",
                "--pcap",
                "sample.pcap",
                "--public-cve",
                "NOT-A-CVE",
                "--dry-run",
            ]
        )


def test_stage_external_file_verifies_sha256_and_detects_corruption(lab_cfg: Config, tmp_path: Path, monkeypatch):
    src = tmp_path / "capture.pcap"
    src.write_bytes(b"ORIGINAL-PCAP-BYTES")
    art = cap.stage_external_file(lab_cfg, src, "IR-STAGE", "pcap")
    assert art["sha256"] == hashlib.sha256(b"ORIGINAL-PCAP-BYTES").hexdigest()
    assert Path(art["staged_path"]).is_file()

    src2 = tmp_path / "corrupt.E01"
    src2.write_bytes(b"GOOD-DISK-DATA")
    monkeypatch.setattr(shutil, "copy2", lambda s, d: Path(d).write_bytes(b"TAMPERED-DATA"))
    with pytest.raises(PlatformError, match="SHA-256 verification failed"):
        cap.stage_external_file(lab_cfg, src2, "IR-STAGE", "disk_image")


def test_env_password_fallback_and_lazy_splunk_ingest(lab_cfg: Config, sample_vmx: Path, tmp_path: Path, monkeypatch):
    """DFIR_GUEST_PASSWORD env fallback works and --ingest-splunk lazily calls ingest_logs.ingest_to_splunk."""
    monkeypatch.setenv("DFIR_GUEST_PASSWORD", "EnvSecretPass!")
    seen_passwords: list[str] = []

    def fake_vmrun(cfg, *args, **kwargs):
        if "-gp" in args:
            seen_passwords.append(args[args.index("-gp") + 1])
            assert kwargs.get("sensitive") is True
        if "copyFileFromGuestToHost" in args:
            idx = args.index("copyFileFromGuestToHost")
            Path(args[idx + 3]).write_bytes(make_zip_bytes())
        return ""

    pcap_src = tmp_path / "net.pcap"
    pcap_src.write_bytes(b"PCAP-SHOULD-NOT-BE-LOG-INGESTED")

    ingest_calls = []
    fake_ingest_mod = types.ModuleType("lab.orchestrator.ingest_logs")

    def ingest_to_splunk(cfg, source, *, index, source_type="auto", sourcetype_prefix="dfir", host=None, create_index=False):
        ingest_calls.append((Path(source).name, index, source_type, sourcetype_prefix, host, create_index))
        return {"index": index, "total_events": 17, "events_sent": 17}

    fake_ingest_mod.ingest_to_splunk = ingest_to_splunk
    monkeypatch.setitem(sys.modules, "lab.orchestrator.ingest_logs", fake_ingest_mod)
    monkeypatch.setattr(cap, "vmrun", fake_vmrun)

    opts = cap.CaptureOptions(
        case_id="IR-ING",
        mode="pre_acquired",
        vmx=str(sample_vmx),
        os_family="windows",
        user="dfiradmin",
        password=None,  # Resolved from DFIR_GUEST_PASSWORD
        triage_method="native",
        pcap=str(pcap_src),
        splunk_index="case_ir_ing",
        ingest_splunk=True,
    )
    res = cap.run_capture(lab_cfg, opts)
    assert seen_passwords and all(p == "EnvSecretPass!" for p in seen_passwords)
    assert res["ingest_result"]["sources_ingested"] == 1
    assert res["ingest_result"]["total_events"] == 17
    assert ingest_calls == [("IR-ING_victim01_kape.zip", "case_ir_ing", "kape_zip", "iring", "victim01", True)]


def test_pcap_helper_subcommand(lab_cfg: Config, monkeypatch, capsys):
    monkeypatch.setattr(cap, "Config", lambda: lab_cfg)
    monkeypatch.setattr(
        cap,
        "run",
        lambda argv, **kw: "1. \\Device\\NPF_{AAA} (Ethernet)\n2. \\Device\\NPF_{BBB} (VMnet8)\n",
    )

    rc = cap.main(
        [
            "pcap-helper",
            "--list-interfaces",
            "--interface",
            "VMnet8",
            "--case",
            "IR-09",
            "--filter",
            "tcp port 8443",
            "--duration",
            "120",
        ]
    )
    assert rc == 0
    data = json.loads(capsys.readouterr().out)
    assert len(data["interfaces"]) == 2
    assert data["interfaces"][1]["label"] == "VMnet8"
    assert "-i" in data["command"] and "VMnet8" in data["command"]
    assert "-f" in data["command"] and "tcp port 8443" in data["command"]
    assert "-a" in data["command"] and "duration:120" in data["command"]
    assert data["output"].endswith("IR-09_capture.pcap")
    assert data["npcap_missing"] is False

    # Graceful fallback when Npcap (wpcap.dll) is not installed on Windows host
    def fake_missing_npcap(argv, **kw):
        raise PlatformError(
            "tshark.exe exited 13: tshark: Unable to load Npcap (wpcap.dll)\n1. ciscodump (Cisco remote capture)\n"
        )

    monkeypatch.setattr(cap, "run", fake_missing_npcap)
    rc2 = cap.main(["pcap-helper", "--list-interfaces", "--case", "IR-10"])
    assert rc2 == 0
    data2 = json.loads(capsys.readouterr().out)
    assert data2["npcap_missing"] is True
    assert "tcpdump" in data2["warning"]
    assert data2["output"].endswith("IR-10_capture.pcap")


def test_cli_help_subprocess():
    proc = subprocess.run(
        [sys.executable, str(ROOT / "lab/orchestrator/capture_lab_ir.py"), "--help"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    assert proc.returncode == 0
    assert "capture" in proc.stdout and "pcap-helper" in proc.stdout


def test_hybrid_order_of_volatility_and_pre_triage_snapshot_isolation(lab_cfg: Config, sample_vmx: Path, monkeypatch):
    """In hybrid mode, volatile RAM capture runs BEFORE triage, and _dfir_pre_triage isolates Golden VM from collector artifacts."""
    timeline: list[str] = []
    triage_bytes = make_zip_bytes("EVTX/Security.evtx", b"ELF-FILE")

    def fake_memory(cfg, vmx, case_id, os_family="windows", verify_vol3=False, linux_offsets=None):
        timeline.append("memory")
        out = acquire.staging(cfg, case_id) / "victim01.dmp"
        out.write_bytes(b"RAM-DUMP")
        return {"filename": str(out), "volatility_verified": False, **fingerprint(out)}

    def fake_vmrun(cfg, *args, **kwargs):
        cmd = args[0] if args[0] != "-gu" else args[4]
        if cmd == "start":
            timeline.append("resume_after_memory")
        elif cmd == "snapshot":
            timeline.append(f"snapshot:{args[2]}")
        elif cmd == "revertToSnapshot":
            timeline.append(f"revert:{args[2]}")
        elif cmd == "deleteSnapshot":
            timeline.append(f"delete:{args[2]}")
        elif cmd == "runProgramInGuest" and "collect_native.ps1" in " ".join(str(a) for a in args):
            timeline.append("triage")
        elif cmd == "copyFileFromGuestToHost":
            idx = args.index("copyFileFromGuestToHost")
            Path(args[idx + 3]).write_bytes(triage_bytes)
        elif cmd == "clone":
            timeline.append("freeze_clone")
            shutil.copy2(Path(args[1]), Path(args[2]))
        return ""

    monkeypatch.setattr(acquire, "memory", fake_memory)
    monkeypatch.setattr(cap, "vmrun", fake_vmrun)
    monkeypatch.setattr(cap, "running", lambda cfg: set())

    opts = cap.CaptureOptions(
        case_id="IR-OOV",
        mode="hybrid",
        vmx=str(sample_vmx),
        os_family="windows",
        vm_name="iroov-srv01",
        user="dfiradmin",
        password="Password123!",
        triage_method="native",
        capture_memory=True,
    )
    cap.run_capture(lab_cfg, opts)

    assert timeline.index("memory") < timeline.index("resume_after_memory")
    assert timeline.index("resume_after_memory") < timeline.index("snapshot:_dfir_pre_triage")
    assert timeline.index("snapshot:_dfir_pre_triage") < timeline.index("triage")
    assert timeline.index("triage") < timeline.index("revert:_dfir_pre_triage")
    assert timeline.index("revert:_dfir_pre_triage") < timeline.index("delete:_dfir_pre_triage")
    assert timeline.index("delete:_dfir_pre_triage") < timeline.index("freeze_clone")
    assert timeline.index("freeze_clone") < timeline.index("snapshot:post-incident")


def test_cross_module_capture_to_real_ingest_logs(lab_cfg: Config, tmp_path: Path, monkeypatch):
    """Verify capture_lab_ir._run_splunk_ingest calls real ingest_logs.ingest_to_splunk end-to-end without contract drift."""
    import io
    import tarfile
    from contextlib import nullcontext
    from types import SimpleNamespace
    from lab.orchestrator import ingest_logs

    # Prepare fake EvtxECmd.exe in lab_cfg
    fake_evtxecmd = tmp_path / "tools" / "EvtxECmd.exe"
    fake_evtxecmd.write_bytes(b"")
    lab_cfg.tooling.setdefault("forensics", {})["evtxecmd_exe"] = str(fake_evtxecmd)

    def fake_evtx_run(argv, **kwargs):
        out_dir = Path(argv[argv.index("--json") + 1])
        out_name = argv[argv.index("--jsonf") + 1]
        (out_dir / out_name).write_text(
            json.dumps(
                {
                    "TimeCreated": "2026-04-10T14:25:01Z",
                    "Computer": "SRV-FS01",
                    "EventId": 1,
                    "Channel": "Microsoft-Windows-Sysmon/Operational",
                }
            )
            + "\n",
            encoding="utf-8",
        )
        return ""

    # Prepare real KAPE zip and Linux triage tarball (including a benign systemd symlink)
    stage_dir = acquire.staging(lab_cfg, "IR-XMOD")
    kape_zip = stage_dir / "IR-XMOD_srv01_kape.zip"
    kape_zip.write_bytes(make_zip_bytes("C/Windows/System32/winevt/Logs/Sysmon.evtx", b"ElfFile\x00"))

    linux_tar = stage_dir / "IR-XMOD_web01_triage.tar.gz"
    with tarfile.open(linux_tar, "w:gz") as tf:
        sym = tarfile.TarInfo("fs/etc/systemd/system/multi-user.target.wants/ssh.service")
        sym.type = tarfile.SYMTYPE
        sym.linkname = "/lib/systemd/system/ssh.service"
        tf.addfile(sym)
        log_bytes = b'10.10.10.5 - - [10/Apr/2026:14:22:05 +0000] "GET /healthz HTTP/1.1" 200 12 "-" "curl/8.5"\n'
        info = tarfile.TarInfo("fs/var/log/apache2/access.log")
        info.size = len(log_bytes)
        tf.addfile(info, io.BytesIO(log_bytes))

    sent_events: list[dict] = []

    class FakeSplunk:
        def __init__(self, c):
            self.env = {"SPLUNK_HEC_TOKEN": "tok", "SPLUNK_PASSWORD": "pw"}
            self.hec = "https://localhost:8088"

        def management(self, method, path, *, params=None, data=None):
            if method == "GET":
                return nullcontext(
                    SimpleNamespace(
                        json=lambda: {"entry": [{"content": {"index": "dfir_smoke", "indexes": "dfir_smoke"}}]}
                    )
                )
            return nullcontext(SimpleNamespace(json=lambda: {}))

        def request(self, method, url, *, headers, data):
            for line in data.decode("utf-8").splitlines():
                sent_events.append(json.loads(line))
            return nullcontext(SimpleNamespace(content=b'{"code":0}', json=lambda: {"code": 0}))

    monkeypatch.setattr(ingest_logs, "run", fake_evtx_run)
    monkeypatch.setattr(ingest_logs, "Splunk", FakeSplunk)

    artifacts = [
        {"type": "kape_triage", "staged_path": str(kape_zip), "host": "srv01"},
        {"type": "linux_uac", "staged_path": str(linux_tar), "host": "web01"},
        {"type": "pcap", "staged_path": str(stage_dir / "ignored.pcap")},
    ]
    summary = cap._run_splunk_ingest(lab_cfg, "IR-XMOD", "case_ir_xmod", artifacts)
    assert summary["index"] == "case_ir_xmod"
    assert summary["sources_ingested"] == 2
    assert summary["total_events"] == 2
    assert {e["sourcetype"] for e in sent_events} == {"irxmod:sysmon", "irxmod:apache_access"}
    assert all(e["index"] == "case_ir_xmod" for e in sent_events)
