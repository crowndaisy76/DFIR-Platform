"""Unit & integration tests for credentials.py, zero-Npcap guest PCAP, and multi-VM topology_pipeline.py."""
from __future__ import annotations

import io
import json
from pathlib import Path
import shutil
import subprocess
import sys
import zipfile

from jsonschema import Draft202012Validator, FormatChecker
import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from lab.orchestrator import acquire
from lab.orchestrator import capture_lab_ir as cap
from lab.orchestrator import credentials as creds
from lab.orchestrator import ingest_logs
from lab.orchestrator import lab_pipeline as lp
from lab.orchestrator import noise_generator as ng
from lab.orchestrator import stage2_runners as s2
from lab.orchestrator import topology_pipeline as tp
from lab.orchestrator import vm_manager as vm
from lab.orchestrator.config_loader import Config, PlatformError, read_yaml
from lab.orchestrator.core import fingerprint
from scripts import storage_sync


def write_yaml(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(yaml.safe_dump(data, sort_keys=False, allow_unicode=True), encoding="utf-8")


@pytest.fixture
def topo_cfg(tmp_path: Path) -> Config:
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

    # Fake host tools
    tools = tmp_path / "tools"
    kape_dir = tools / "KAPE"
    (kape_dir / "Targets" / "Windows").mkdir(parents=True)
    kape_exe = kape_dir / "kape.exe"
    kape_exe.write_bytes(b"FAKE-KAPE")
    (kape_dir / "Targets" / "Windows" / "!SANS_Triage.tkape").write_text("Description: test\n", encoding="utf-8")
    editcap_exe = tools / "editcap.exe"
    editcap_exe.write_bytes(b"FAKE-EDITCAP")

    # Synthetic purple-team atomic archives
    pt = tmp_path / "warm" / "purple-team"
    pt.mkdir(parents=True)
    inv_zip = pt / "invoke-atomicredteam.zip"
    with zipfile.ZipFile(inv_zip, "w") as zf:
        zf.writestr("invoke-atomicredteam-master/Invoke-AtomicRedTeam.psd1", "@{}")
    pyaml_zip = pt / "powershell-yaml.zip"
    with zipfile.ZipFile(pyaml_zip, "w") as zf:
        zf.writestr("powershell-yaml.psd1", "@{}")
    art_zip = pt / "atomic-red-team.zip"
    with zipfile.ZipFile(art_zip, "w") as zf:
        zf.writestr(
            "atomic-red-team-master/atomics/T1082/T1082.yaml",
            yaml.safe_dump(
                {
                    "attack_technique": "T1082",
                    "display_name": "System Information Discovery",
                    "atomic_tests": [
                        {
                            "name": "System Information Discovery",
                            "supported_platforms": ["windows"],
                            "executor": {"name": "command_prompt", "command": "systeminfo"},
                        }
                    ],
                }
            ),
        )

    storage_file = config_dir / "storage.yaml"
    write_yaml(
        storage_file,
        {
            "storage": {"hot": hot, "warm": warm},
            "tooling": {
                "forensics": {"kape_exe": str(kape_exe), "editcap_exe": str(editcap_exe)},
                "purple_team": {
                    "atomic_red_team_zip": str(art_zip),
                    "invoke_atomic_zip": str(inv_zip),
                    "powershell_yaml_zip": str(pyaml_zip),
                },
            },
        },
    )
    write_yaml(
        config_dir / "images_catalog.yaml",
        {
            "schema_version": 1,
            "windows": [
                {
                    "id": "win10-22h2-base",
                    "os_family": "windows",
                    "kind": "vmware_vm",
                    "path": str(tmp_path / "warm" / "base-templates" / "win10.vmx"),
                    "base_snapshot": "clean-monitored",
                    "snapshot_names": ["clean-unmonitored", "clean-monitored"],
                    "linked_clone_ready": True,
                },
                {
                    "id": "winserver2022-base",
                    "os_family": "windows",
                    "kind": "vmware_vm",
                    "path": str(tmp_path / "warm" / "base-templates" / "winserver2022.vmx"),
                    "base_snapshot": "clean-monitored",
                    "snapshot_names": ["clean-unmonitored", "clean-monitored"],
                    "linked_clone_ready": True,
                },
            ],
            "linux": [
                {
                    "id": "linux-ubuntu2404-server",
                    "os_family": "linux",
                    "kind": "vmware_vm",
                    "path": str(tmp_path / "warm" / "base-templates" / "ubuntu2404.vmx"),
                    "base_snapshot": "clean-base",
                    "snapshot_names": ["clean-base"],
                    "linked_clone_ready": True,
                }
            ],
            "mobile": [],
        },
    )
    return Config(storage_file)


def test_credentials_registry_multi_os_and_redaction(topo_cfg: Config, monkeypatch):
    monkeypatch.delenv("DFIR_GUEST_PASSWORD", raising=False)
    # Unregistered template fails with actionable registration hint
    with pytest.raises(PlatformError, match="credentials.py register"):
        creds.resolve_credentials(topo_cfg, "linux-ubuntu2404-server")

    r1 = creds.register_credential(topo_cfg, "win10-22h2-base", "dfiradmin", "WinPass2026!")
    r2 = creds.register_credential(topo_cfg, "linux-ubuntu2404-server", "ubuntu", "LinuxPass2026!")
    assert "WinPass2026!" not in json.dumps(r1)
    assert "LinuxPass2026!" not in json.dumps(r2)

    assert creds.resolve_credentials(topo_cfg, "win10-22h2-base") == ("dfiradmin", "WinPass2026!")
    assert creds.resolve_credentials(topo_cfg, "linux-ubuntu2404-server") == ("ubuntu", "LinuxPass2026!")

    # Upsert updates in place without duplicates
    r3 = creds.register_credential(topo_cfg, "linux-ubuntu2404-server", "dfirlinux", "UpdatedLinuxPw!")
    assert r3["updated_existing"] is True
    assert creds.resolve_credentials(topo_cfg, "linux-ubuntu2404-server") == ("dfirlinux", "UpdatedLinuxPw!")

    listing = creds.list_registered(topo_cfg)
    assert listing["registered_count"] == 2
    assert listing["total_ready_templates"] == 3
    assert "UpdatedLinuxPw!" not in json.dumps(listing)


def test_zero_npcap_guest_pcap_windows_pktmon_and_linux_tcpdump(topo_cfg: Config, tmp_path: Path, monkeypatch):
    vmx = tmp_path / "srv.vmx"
    vmx.write_text('displayName = "srv"\n', encoding="utf-8")
    vmrun_calls: list[tuple] = []

    def fake_vmrun(cfg, *args, **kwargs):
        assert kwargs.get("sensitive") is True
        vmrun_calls.append(args)
        if "copyFileFromGuestToHost" in args:
            idx = args.index("copyFileFromGuestToHost")
            Path(args[idx + 3]).write_bytes(b"\x0a\x0d\x0d\x0aFAKE-PCAPNG-DATA")
        return ""

    def fake_run(argv, **kwargs):
        # Simulate editcap.exe -F pcap <in.pcapng> <out.pcap>
        assert Path(argv[0]).name == "editcap.exe"
        assert "-F" in argv and "pcap" in argv
        Path(argv[-1]).write_bytes(b"\xd4\xc3\xb2\xa1" + b"\x00" * 40 + b"HTTP-VMNET8")
        return ""

    monkeypatch.setattr(cap, "vmrun", fake_vmrun)
    monkeypatch.setattr(cap, "run", fake_run)

    st = cap.start_guest_pcap(topo_cfg, vmx, "windows", "dfiradmin", "Secret!")
    assert st["engine"] == "windows_pktmon"
    assert st["subnets"] == ["10.10.10.0/24", "192.168.213.0/24"]
    art = cap.stop_and_retrieve_guest_pcap(topo_cfg, vmx, "IR-PCAP", "windows", "dfiradmin", "Secret!", dest_name="IR_net.pcap")
    assert art["type"] == "pcap"
    assert art["engine"] == "windows_pktmon"
    assert art["filename"] == "IR_net.pcap"
    assert Path(art["staged_path"]).is_file()
    assert any("pktmon.exe filter add LabNet0 -i 10.10.10.0/24 10.10.10.0/24" in " ".join(str(a) for a in c) for c in vmrun_calls)
    assert any("pktmon.exe start" in " ".join(str(a) for a in c) for c in vmrun_calls)
    assert any("etl2pcap" in " ".join(str(a) for a in c) for c in vmrun_calls)
    assert any("Remove-Item" in " ".join(str(a) for a in c) for c in vmrun_calls)

    with pytest.raises(PlatformError, match="Unsafe or invalid IPv4 CIDR"):
        cap.start_guest_pcap(topo_cfg, vmx, "windows", "dfiradmin", "Secret!", subnets=("10.10.10.0/24; calc.exe",))

    # Linux tcpdump path
    vmrun_calls.clear()
    st_l = cap.start_guest_pcap(topo_cfg, vmx, "linux", "ubuntu", "Secret!")
    assert st_l["engine"] == "linux_tcpdump"
    art_l = cap.stop_and_retrieve_guest_pcap(topo_cfg, vmx, "IR-PCAP-L", "linux", "ubuntu", "Secret!")
    assert art_l["engine"] == "linux_tcpdump"
    assert any("src net 10.10.10.0/24 and dst net 10.10.10.0/24" in " ".join(str(a) for a in c) for c in vmrun_calls)
    assert any("/bin/rm" in " ".join(str(a) for a in c) for c in vmrun_calls)


def test_multi_vm_topology_build_end_to_end(topo_cfg: Config, tmp_path: Path, monkeypatch):
    """Build a 2-VM lateral-movement topology (Win10 + WinServer2022) with guest PCAP, RAM, KAPE, Golden VMs, and Splunk ingest."""
    creds.register_credential(topo_cfg, "win10-22h2-base", "dfiradmin", "WinPw2026!")
    creds.register_credential(topo_cfg, "winserver2022-base", "dfiradmin", "WinPw2026!")

    setup_srv = tmp_path / "setup_srv.ps1"
    setup_srv.write_text("Write-Output 'HTTP_READY'\n", encoding="utf-8")
    lateral_hook = tmp_path / "lateral_client.ps1"
    lateral_hook.write_text("Write-Output $env:DFIR_NODE_SRV_IP\n", encoding="utf-8")

    topo_yaml = tmp_path / "ir01_topology.yaml"
    write_yaml(
        topo_yaml,
        {
            "case_id": "IR-MULTI",
            "title": "Two-Host Enterprise Lateral Movement Verification",
            "acquisition_mode": "hybrid",
            "splunk_index": "case_ir_multi",
            "pcap_capture": {"node": "srv", "filename": "IRMULTI_vmnet8.pcap"},
            "nodes": [
                {
                    "alias": "wkstn",
                    "template": "win10-22h2-base",
                    "golden_vm_name": "irmulti-wkstn01",
                    "role": "Finance Analyst Workstation",
                    "noise_profile": "office-worker",
                    "triage_method": "kape",
                    "kape_target": "EventLogs,Prefetch",
                    "capture_memory": True,
                    "verify_vol3": True,
                    "freeze_golden": True,
                },
                {
                    "alias": "srv",
                    "template": "winserver2022-base",
                    "golden_vm_name": "irmulti-srv01",
                    "role": "Internal Finance Portal & File Server",
                    "setup_script": str(setup_srv),
                    "noise_profile": "file-server-ops",
                    "triage_method": "kape",
                    "kape_target": "EventLogs",
                    "extra_guest_files": [
                        {
                            "guest_path": r"C:\CorpWebApp\logs\access.log",
                            "dest_filename": "IRMULTI_srv01_access.log",
                            "artifact_type": "misc",
                            "ingest_source_type": "apache",
                        }
                    ],
                    "capture_memory": False,
                    "freeze_golden": True,
                },
            ],
            "stage2_steps": [
                {
                    "name": "Workstation Discovery",
                    "node": "wkstn",
                    "adapter": "atomic",
                    "atomic_tests": [{"technique_id": "T1082", "test_number": 1}],
                },
                {
                    "name": "Cross-Host VMnet8 HTTP Pull",
                    "node": "wkstn",
                    "adapter": "hook",
                    "hook": {"script_path": str(lateral_hook), "target": "guest"},
                },
            ],
        },
    )

    # Validate topology schema explicitly
    schema = read_yaml(ROOT / "schemas" / "topology.schema.yaml")
    Draft202012Validator.check_schema(schema)
    assert not list(Draft202012Validator(schema, format_checker=FormatChecker()).iter_errors(read_yaml(topo_yaml)))

    # Dry-run check first
    dry = tp.build_topology(topo_cfg, topo_yaml, dry_run=True)
    assert dry["dry_run"] is True
    assert len(dry["nodes"]) == 2
    assert all(n["has_credentials"] for n in dry["nodes"])

    # Full mocked 2-VM unattended build
    ip_map = {"wkstn": "10.10.10.21", "srv": "10.10.10.22"}
    running_vms: set[Path] = set()
    captured_wrappers: list[str] = []
    ingested_sources: list[tuple[str, str, str | None]] = []

    def fake_clone(cfg, template_id, name, snapshot=None):
        vm_dir = cfg.location("hot", "active_vms") / name
        vm_dir.mkdir(parents=True)
        v = vm_dir / f"{name}.vmx"
        v.write_text('guestOS = "windows9-64"\nmemsize = "4096"\nnumvcpus = "2"\n', encoding="utf-8")
        return v

    def fake_vmrun(cfg, *args, **kwargs):
        cmd = args[0] if args[0] != "-gu" else args[4]
        if cmd == "list":
            return f"Total running VMs: {len(running_vms)}\n" + "\n".join(str(p) for p in running_vms)
        if cmd == "start":
            running_vms.add(Path(args[1]).resolve())
        elif cmd == "stop":
            running_vms.discard(Path(args[1]).resolve())
        elif cmd == "checkToolsState":
            return "running"
        elif cmd == "listProcessesInGuest":
            return "Process list:\n100 System\n"
        elif cmd == "getGuestIPAddress":
            vmx_str = str(args[1])
            return ip_map["wkstn"] if "wkstn" in vmx_str else ip_map["srv"]
        elif cmd == "copyFileFromHostToGuest":
            idx = args.index("copyFileFromHostToGuest")
            src = Path(args[idx + 2])
            if src.name == "run_wrapper.ps1":
                captured_wrappers.append(src.read_text(encoding="utf-8"))
        elif cmd == "copyFileFromGuestToHost":
            idx = args.index("copyFileFromGuestToHost")
            src_guest = str(args[idx + 2])
            dst_host = Path(args[idx + 3])
            if src_guest.endswith("access.log"):
                dst_host.write_text('10.10.10.21 - - [12/Dec/2026:09:00:00 +0000] "GET /api/v1/export HTTP/1.1" 200 128 "-" "curl/8.5"\n', encoding="utf-8")
            elif src_guest.endswith(".pcapng"):
                dst_host.write_bytes(b"\x0a\x0d\x0d\x0aPCAPNG")
            elif src_guest.endswith(".zip"):
                buf = io.BytesIO()
                with zipfile.ZipFile(buf, "w") as zf:
                    zf.writestr("EVTX/Security.evtx", b"ElfFile\x00")
                dst_host.write_bytes(buf.getvalue())
        elif cmd == "clone":
            shutil.copy2(Path(args[1]), Path(args[2]))
        return ""

    def fake_destroy(cfg, name):
        d = cfg.location("hot", "active_vms") / name
        for p in list(running_vms):
            if p.is_relative_to(d.resolve()):
                running_vms.discard(p)
        if d.exists():
            shutil.rmtree(d)

    def fake_memory(cfg, vmx, case_id, os_family="windows", verify_vol3=False, linux_offsets=None):
        running_vms.discard(Path(vmx).resolve())
        out = acquire.staging(cfg, case_id) / f"{Path(vmx).stem}.dmp"
        out.write_bytes(b"PAGEDUMP64" * 16)
        return {"filename": str(out), "volatility_verified": True, **fingerprint(out)}

    def fake_ingest(cfg, source, *, index, source_type="auto", sourcetype_prefix="dfir", host=None, create_index=False, **kw):
        ingested_sources.append((Path(source).name, source_type, host))
        return {"index": index, "total_events": 100, "by_sourcetype": {f"{sourcetype_prefix}:{source_type}": 100}}

    monkeypatch.setattr(vm, "clone", fake_clone)
    monkeypatch.setattr(vm, "vmrun", fake_vmrun)
    monkeypatch.setattr(vm, "running", lambda cfg: set(running_vms))
    monkeypatch.setattr(vm, "destroy", fake_destroy)
    monkeypatch.setattr(cap, "vmrun", fake_vmrun)
    monkeypatch.setattr(cap, "running", lambda cfg: set(running_vms))
    monkeypatch.setattr(cap, "run", lambda argv, **kw: Path(argv[-1]).write_bytes(b"\xd4\xc3\xb2\xa1" + b"\x00" * 32) and "")
    monkeypatch.setattr(ng, "run_noise", lambda cfg, plan, **kw: {"manifest": {"steps": plan["steps"], "executed": True}})
    monkeypatch.setattr(s2, "run_atomic_adapter", lambda cfg, **kw: {"adapter": "atomic", "status": "completed", "steps": [{"technique_id": "T1082", "status": "ok"}]})
    monkeypatch.setattr(acquire, "memory", fake_memory)
    monkeypatch.setattr(ingest_logs, "ingest_to_splunk", fake_ingest)

    out_case_dir = tmp_path / "cases" / "IR-MULTI"
    res = tp.build_topology(
        topo_cfg,
        topo_yaml,
        ingest_splunk=True,
        archive=True,
        clean_hot=True,
        write_manifest=True,
        manifest_dir=str(out_case_dir),
        destroy_work_vms=True,
        settle_seconds=0,
    )

    assert res["architecture"] == "multi-vm-topology-automated-v1"
    assert res["node_ips"] == ip_map
    assert res["work_vms_destroyed"] is True
    assert len(res["golden_vms"]) == 2
    assert res["archived"] is True
    assert res["splunk_ingest"]["total_events"] == 300
    assert len(ingested_sources) == 3  # wkstn KAPE + srv KAPE + srv access.log

    # Verify cross-host IPs were injected into guest script wrappers
    assert any("DFIR_NODE_SRV_IP" in w and "10.10.10.22" in w for w in captured_wrappers)

    # Verify schema-valid multi-VM manifest + build_provenance.json + zero secret leaks
    manifest = read_yaml(Path(res["manifest_path"]))
    cap.validate_manifest_dict(topo_cfg, manifest)
    assert manifest["acquisition_mode"] == "hybrid"
    assert len(manifest["live_environment"]["vm_instances"]) == 2
    assert {a["type"] for a in manifest["evidence_artifacts"]} == {"pcap", "memory_dump", "kape_triage", "misc"}

    prov_text = Path(res["provenance_path"]).read_text(encoding="utf-8")
    assert "WinPw2026!" not in prov_text
    prov = json.loads(prov_text)
    assert prov["architecture"] == "multi-vm-topology-automated-v1"
    assert len(prov["nodes"]) == 2


@pytest.mark.parametrize("script", ["lab/orchestrator/credentials.py", "lab/orchestrator/topology_pipeline.py"])
def test_new_orchestrator_cli_help(script):
    proc = subprocess.run(
        [sys.executable, str(ROOT / script), "--help"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    assert proc.returncode == 0


def test_hec_payload_omits_negative_filetime_zero_epoch():
    rec = {
        "time": -11644473600.0,  # 1601-01-01T00:00:00Z (Windows FILETIME 0)
        "host": "ir01-wkstn01",
        "source": "Security.evtx",
        "sourcetype": "ir01:evtx",
        "event": {"TimeCreated": "1601-01-01T00:00:00Z", "EventCode": 0},
    }
    payload = ingest_logs._hec_payload(rec, "case_ir_01")
    assert "time" not in payload
    assert payload["event"]["TimeCreated"] == "1601-01-01T00:00:00Z"

    valid = {**rec, "time": 1797069600.0}
    payload_ok = ingest_logs._hec_payload(valid, "case_ir_01")
    assert payload_ok["time"] == 1797069600.0


def test_caldera_env_key_resolution_and_status_redaction(tmp_path: Path, monkeypatch):
    monkeypatch.delenv("CALDERA_API_KEY", raising=False)
    monkeypatch.delenv("CALDERA_URL", raising=False)
    cal_dir = tmp_path / "lab" / "caldera"
    cal_dir.mkdir(parents=True)
    (cal_dir / ".env").write_text("CALDERA_URL=http://127.0.0.1:8888\nCALDERA_API_KEY=SUPER_SECRET_KEY_123\n", encoding="utf-8")

    class DummyCfg:
        root = tmp_path

    assert s2._resolve_caldera_api_key(DummyCfg()) == "SUPER_SECRET_KEY_123"

    class FakeResp:
        def __init__(self, data, status=200):
            self._data = data
            self.status_code = status

        def json(self):
            return self._data

    class FakeSession:
        def __init__(self):
            self.headers = {}

        def get(self, url, timeout=15):
            assert self.headers.get("KEY") == "SUPER_SECRET_KEY_123"
            if url.endswith("/health"):
                return FakeResp({"version": "5.2.0", "application": "CALDERA", "plugins": [{"name": "sandcat", "enabled": True}]})
            if url.endswith("/adversaries"):
                return FakeResp([{"adversary_id": "a1"}, {"adversary_id": "a2"}])
            if url.endswith("/abilities"):
                return FakeResp([{"ability_id": "ab1"}])
            return FakeResp([])

    monkeypatch.setattr(s2.requests, "Session", FakeSession)
    st = s2.check_caldera_status(DummyCfg())
    assert st["reachable"] is True
    assert st["version"] == "5.2.0"
    assert st["adversaries_count"] == 2
    assert st["abilities_count"] == 1
    assert "SUPER_SECRET_KEY_123" not in json.dumps(st)
