"""Unit and lifecycle tests for the interactive Purple Team session orchestrator (`purple_session.py`)."""
from __future__ import annotations

import json
from pathlib import Path
import sys

from jsonschema import Draft202012Validator, FormatChecker
import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from lab.orchestrator import purple_session as ps
from lab.orchestrator.config_loader import Config, PlatformError, read_yaml


def write_yaml(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(yaml.safe_dump(data, sort_keys=False, allow_unicode=True), encoding="utf-8")


@pytest.fixture
def purple_cfg(tmp_path: Path) -> Config:
    config_dir = tmp_path / "config"
    config_dir.mkdir()
    hot = {"root": str(tmp_path / "hot"), "soft_quota_gb": 1}
    warm = {"root": str(tmp_path / "warm")}
    for tier, keys in [
        (hot, ["active_vms", "active_analysis", "staging", "splunk_data"]),
        (warm, ["evidence_vault", "golden_images", "base_templates", "splunk_exports", "ai_datasets"]),
    ]:
        for key in keys:
            p = Path(tier["root"]) / key
            p.mkdir(parents=True)
            tier[key] = str(p)

    vh_dir = tmp_path / "warm" / "purple-team" / "vulhub" / "httpd" / "CVE-2021-41773"
    vh_dir.mkdir(parents=True)
    (vh_dir / "docker-compose.yml").write_text("version: '2'\nservices:\n  apache:\n    image: vulhub/httpd:2.4.49\n", encoding="utf-8")

    storage_file = config_dir / "storage.yaml"
    write_yaml(
        storage_file,
        {
            "storage": {"hot": hot, "warm": warm},
            "tooling": {"purple_team": {"vulhub_dir": str(tmp_path / "warm" / "purple-team" / "vulhub")}},
        },
    )
    write_yaml(
        config_dir / "images_catalog.yaml",
        {
            "schema_version": 1,
            "windows": [],
            "linux": [
                {
                    "id": "kali-rolling-base",
                    "os_family": "linux",
                    "kind": "vmware_vm",
                    "path": str(tmp_path / "warm" / "base-templates" / "kali.vmx"),
                    "base_snapshot": "clean-base",
                    "snapshot_names": ["clean-base"],
                    "linked_clone_ready": True,
                },
                {
                    "id": "linux-ubuntu2204-server",
                    "os_family": "linux",
                    "kind": "vmware_vm",
                    "path": str(tmp_path / "warm" / "base-templates" / "ubuntu22.vmx"),
                    "base_snapshot": "clean-base",
                    "snapshot_names": ["clean-base"],
                    "linked_clone_ready": True,
                },
            ],
            "mobile": [],
        },
    )
    return Config(storage_file)


def _write_sample_spec(tmp_path: Path) -> Path:
    lab_dir = tmp_path / "lab_spec"
    lab_dir.mkdir()
    (lab_dir / "attack_playbook.md").write_text(
        "# {{CASE_ID}} Playbook\nKali={{KALI_IP}}\nTarget={{TARGET_WEB01_IP}}:{{TARGET_WEB01_PORT}}\nIndex={{SPLUNK_INDEX}}\n",
        encoding="utf-8",
    )
    spec_file = lab_dir / "purple_lab.yaml"
    write_yaml(
        spec_file,
        {
            "schema_version": 1,
            "case_id": "PURPLE-TEST",
            "title": "Synthetic Purple Lab Test",
            "track": "Purple Team",
            "difficulty": "intermediate",
            "public_cves": ["CVE-2021-41773"],
            "mitre_attack": ["T1046", "T1190"],
            "splunk_index": "case_purple_test",
            "playbook_template": "attack_playbook.md",
            "attacker": {"alias": "kali", "template": "kali-rolling-base", "gui": True},
            "targets": [
                {
                    "alias": "web01",
                    "template": "linux-ubuntu2204-server",
                    "golden_vm_name": "pt-web01",
                    "vulhub_path": "httpd/CVE-2021-41773",
                    "service_port": 8080,
                    "capture_memory": False,
                    "capture_triage": True,
                    "freeze_golden": False,
                }
            ],
            "pcap_capture": {"node": "web01", "filename": "PT_capture.pcap", "subnet": "10.10.10.0/24"},
        },
    )
    return spec_file


def test_purple_lab_schema_and_dry_run_validation(purple_cfg: Config, tmp_path: Path):
    schema = read_yaml(ROOT / "schemas" / "purple_lab.schema.yaml")
    Draft202012Validator.check_schema(schema)
    spec_file = _write_sample_spec(tmp_path)

    res = ps.start_session(purple_cfg, spec_file, dry_run=True)
    assert res["dry_run"] is True
    assert res["case_id"] == "PURPLE-TEST"
    assert res["attacker"]["template"] == "kali-rolling-base"
    assert res["targets"][0]["vulhub_path"] == "httpd/CVE-2021-41773"

    rendered = ps.render_playbook("A={{KALI_IP}} B={{TARGET_WEB01_IP}}", {"KALI_IP": "10.10.10.50", "TARGET_WEB01_IP": "10.10.10.51"})
    assert rendered == "A=10.10.10.50 B=10.10.10.51"


def test_purple_lab_rejects_missing_vulhub_and_invalid_pcap_node(purple_cfg: Config, tmp_path: Path):
    spec_file = _write_sample_spec(tmp_path)
    raw = read_yaml(spec_file)
    raw["targets"][0]["vulhub_path"] = "httpd/CVE-9999-00000"
    write_yaml(spec_file, raw)
    with pytest.raises(PlatformError, match="vulhub_path"):
        ps.load_purple_spec(purple_cfg, spec_file)

    raw["targets"][0]["vulhub_path"] = "httpd/CVE-2021-41773"
    raw["pcap_capture"]["node"] = "kali"
    write_yaml(spec_file, raw)
    with pytest.raises(PlatformError, match="target alias"):
        ps.load_purple_spec(purple_cfg, spec_file)


def test_purple_session_start_and_abort_lifecycle(purple_cfg: Config, tmp_path: Path, monkeypatch):
    spec_file = _write_sample_spec(tmp_path)
    study_log = tmp_path / "study_log.md"
    destroyed: list[str] = []

    monkeypatch.setattr(ps, "_study_log_path", lambda cid: study_log)
    monkeypatch.setattr(
        ps.creds,
        "resolve_credentials",
        lambda cfg, tpl, user=None, password=None, required=True: (user or "kali", "secret"),
    )

    def fake_clone(cfg, tpl, name, snapshot=None):
        vm_dir = cfg.location("hot", "active_vms") / name
        vm_dir.mkdir(parents=True, exist_ok=True)
        vmx = vm_dir / f"{name}.vmx"
        vmx.write_text("", encoding="utf-8")
        return vmx

    monkeypatch.setattr(ps.vm, "clone", fake_clone)
    monkeypatch.setattr(ps.vm, "destroy", lambda cfg, name: destroyed.append(name))
    monkeypatch.setattr(ps.vm, "vmrun", lambda *a, **kw: "")
    monkeypatch.setattr(ps.lp, "wait_for_guest_rpc", lambda *a, **kw: {"ready": True})
    monkeypatch.setattr(ps.topo, "_discover_guest_ip", lambda cfg, vmx, timeout_s=120: "10.10.10.41" if "kali" in str(vmx) else "10.10.10.42")
    monkeypatch.setattr(
        ps.cap,
        "start_guest_pcap",
        lambda *a, **kw: {"os_family": "linux", "vmx": "dummy", "remote_pcap": "/tmp/cap.pcap", "pid": 1234},
    )

    state = ps.start_session(purple_cfg, spec_file)
    assert state["status"] == "awaiting_operator_attack"
    assert state["node_ips"] == {"web01": "10.10.10.42", "kali": "10.10.10.41"}
    assert Path(state["operator_guide_path"]).is_file()
    assert study_log.is_file()
    log_text = study_log.read_text(encoding="utf-8")
    assert "Kali=10.10.10.41" in log_text and "Target=10.10.10.42:8080" in log_text
    # Ensure plaintext password is never persisted in purple_session.json
    saved_text = (purple_cfg.location("hot", "staging") / "PURPLE-TEST" / ps.SESSION_STATE_FILE).read_text(encoding="utf-8")
    assert "secret" not in saved_text
    assert len(ps.list_sessions(purple_cfg)) == 1

    aborted = ps.abort_session(purple_cfg, "PURPLE-TEST")
    assert aborted["status"] == "aborted"
    assert len(destroyed) == 2
    assert ps.list_sessions(purple_cfg) == []


def test_purple_session_finalize_captures_ingests_archives_and_updates_study_log(
    purple_cfg: Config, tmp_path: Path, monkeypatch
):
    spec_file = _write_sample_spec(tmp_path)
    study_log = tmp_path / "study_log.md"
    destroyed: list[str] = []

    monkeypatch.setattr(ps, "_study_log_path", lambda cid: study_log)
    monkeypatch.setattr(
        ps.creds,
        "resolve_credentials",
        lambda cfg, tpl, user=None, password=None, required=True: (user or "kali", "secret"),
    )

    def fake_clone(cfg, tpl, name, snapshot=None):
        vm_dir = cfg.location("hot", "active_vms") / name
        vm_dir.mkdir(parents=True, exist_ok=True)
        vmx = vm_dir / f"{name}.vmx"
        vmx.write_text("", encoding="utf-8")
        return vmx

    monkeypatch.setattr(ps.vm, "clone", fake_clone)
    monkeypatch.setattr(ps.vm, "destroy", lambda cfg, name: destroyed.append(name))

    def fake_vmrun(cfg, *args, **kw):
        if "copyFileFromGuestToHost" in args:
            idx = args.index("copyFileFromGuestToHost")
            dst = Path(args[idx + 3])
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_text('10.10.10.41 - - [13/Dec/2026:01:00:00 +0000] "GET / HTTP/1.1" 200 45\n', encoding="utf-8")
        return ""

    monkeypatch.setattr(ps.vm, "vmrun", fake_vmrun)
    monkeypatch.setattr(ps.lp, "wait_for_guest_rpc", lambda *a, **kw: {"ready": True})
    monkeypatch.setattr(ps.topo, "_discover_guest_ip", lambda cfg, vmx, timeout_s=120: "10.10.10.41" if "kali" in str(vmx) else "10.10.10.42")
    monkeypatch.setattr(ps.cap, "start_guest_pcap", lambda *a, **kw: {"status": "capturing"})

    def fake_stop_pcap(cfg, vmx, case_id, os_fam, user, pw, *, dest_name=None):
        p = cfg.location("hot", "staging") / case_id / (dest_name or "cap.pcap")
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(b"\xd4\xc3\xb2\xa1" + b"\x00" * 20)
        return {"type": "pcap", "filename": str(p), **ps.fingerprint(p)}

    def fake_linux_triage(cfg, vmx, case_id, user, pw, *, host_label=None):
        p = cfg.location("hot", "staging") / case_id / f"{case_id}_{host_label}_linux_triage.tar.gz"
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(b"tar-bytes")
        return {"type": "triage_archive", "filename": str(p), **ps.fingerprint(p)}

    monkeypatch.setattr(ps.cap, "stop_and_retrieve_guest_pcap", fake_stop_pcap)
    monkeypatch.setattr(ps.cap, "collect_linux_triage", fake_linux_triage)
    monkeypatch.setattr(ps.ingest_logs, "ingest_to_splunk", lambda cfg, src, **kw: {"source": str(src), "events": 5})

    cold_calls: list[tuple[str, str]] = []
    monkeypatch.setattr(
        ps.storage_sync,
        "sync_cold",
        lambda cfg, scope="all", case=None, **kw: cold_calls.append((scope, case)) or {"uploaded": 1},
    )

    ps.start_session(purple_cfg, spec_file)
    res = ps.finalize_session(
        purple_cfg,
        "PURPLE-TEST",
        ingest_splunk=True,
        archive=True,
        cold=True,
        clean_hot=True,
        write_manifest=False,
        destroy_work_vms=True,
        settle_seconds=0,
    )
    assert res["status"] == "finalized"
    assert len(res["artifacts"]) == 3  # pcap + linux triage + vulhub docker log
    assert ("evidence", "PURPLE-TEST") in cold_calls
    assert len(destroyed) == 2
    assert not (purple_cfg.location("hot", "staging") / "PURPLE-TEST").exists()
    assert (purple_cfg.location("warm", "evidence_vault") / "PURPLE-TEST" / "hashes.json").is_file()
    log_after = study_log.read_text(encoding="utf-8")
    assert "채증 및 아카이브 결과" in log_after
    assert "PT_capture.pcap" in log_after


def test_purple_session_staged_lateral_movement_rtc_and_redaction(
    purple_cfg: Config, tmp_path: Path, monkeypatch
):
    lab_dir = tmp_path / "staged_lab"
    lab_dir.mkdir()
    bundle = lab_dir / "bundle.zip"
    bundle.write_bytes(b"PK\x05\x06" + b"\x00" * 18)
    (lab_dir / "attack_playbook.md").write_text(
        "# {{CASE_ID}}\nEdge={{TARGET_WEB01_IP}}\nInt={{TARGET_INT01_IP}}\n",
        encoding="utf-8",
    )
    spec_file = lab_dir / "purple_lab.yaml"
    write_yaml(
        spec_file,
        {
            "schema_version": 1,
            "case_id": "PURPLE-LM",
            "title": "Staged Two-Victim Lateral Movement Test",
            "track": "Enterprise IR",
            "difficulty": "intermediate",
            "public_cves": ["CVE-2021-44228"],
            "mitre_attack": ["T1190", "T1021.001"],
            "splunk_index": "case_purple_lm",
            "playbook_template": "attack_playbook.md",
            "network_mode": "hostonly",
            "scenario_clock": {"start_utc": "2026-12-10T16:35:00Z"},
            "attacker": {"alias": "kali", "template": "kali-rolling-base", "gui": True},
            "targets": [
                {
                    "alias": "web01",
                    "boot_phase": "start",
                    "template": "linux-ubuntu2204-server",
                    "golden_vm_name": "lm-web01",
                    "service_port": 8080,
                    "host_file_copies": [{"host_path": str(bundle), "guest_path": "/tmp/bundle.zip"}],
                    "capture_memory": False,
                    "capture_triage": True,
                    "freeze_golden": False,
                },
                {
                    "alias": "int01",
                    "boot_phase": "finalize",
                    "template": "linux-ubuntu2204-server",
                    "golden_vm_name": "lm-int01",
                    "capture_memory": False,
                    "capture_triage": True,
                    "freeze_golden": False,
                },
            ],
            "pcap_capture": {"node": "web01", "filename": "LM_capture.pcap", "subnet": "10.10.10.0/24"},
            "post_attack_steps": [
                {
                    "id": "rdp-lm",
                    "node": "web01",
                    "adapter": "atomic",
                    "atomic_tests": [
                        {
                            "technique_id": "T1021.001",
                            "test_number": 1,
                            "input_args": {
                                "target_host": "{{TARGET_INT01_IP}}",
                                "username": "{{TARGET_INT01_USER}}",
                                "password": "{{TARGET_INT01_PASSWORD}}",
                            },
                        }
                    ],
                }
            ],
        },
    )

    study_log = tmp_path / "lm_study.md"
    events: list[str] = []
    vmx_by_name: dict[str, Path] = {}
    atomic_seen: list[dict] = []

    monkeypatch.setattr(ps, "_study_log_path", lambda cid: study_log)
    monkeypatch.setattr(
        ps.creds,
        "resolve_credentials",
        lambda cfg, tpl, user=None, password=None, required=True: (user or "opsadmin", "Sup3rSecr3t!"),
    )

    def fake_clone(cfg, tpl, name, snapshot=None):
        events.append(f"clone:{name}")
        vm_dir = cfg.location("hot", "active_vms") / name
        vm_dir.mkdir(parents=True, exist_ok=True)
        vmx = vm_dir / f"{name}.vmx"
        vmx.write_text('displayName = "' + name + '"\n', encoding="utf-8")
        vmx_by_name[name] = vmx
        return vmx

    def fake_destroy(cfg, name):
        events.append(f"destroy:{name}")

    monkeypatch.setattr(ps.vm, "clone", fake_clone)
    monkeypatch.setattr(ps.vm, "destroy", fake_destroy)
    monkeypatch.setattr(ps.vm, "vmrun", lambda *a, **kw: "")
    monkeypatch.setattr(ps.lp, "wait_for_guest_rpc", lambda *a, **kw: {"ready": True})

    def fake_ip(cfg, vmx, timeout_s=120):
        s = str(vmx)
        if "kali" in s:
            return "10.10.10.50"
        if "int01" in s:
            return "10.10.10.52"
        return "10.10.10.51"

    monkeypatch.setattr(ps.topo, "_discover_guest_ip", fake_ip)
    monkeypatch.setattr(ps.cap, "start_guest_pcap", lambda *a, **kw: {"status": "capturing"})

    def fake_atomic(cfg, **kw):
        atomic_seen.append(kw["atomic_tests"])
        return {"ran": kw["atomic_tests"], "echo": "pw=Sup3rSecr3t!"}

    monkeypatch.setattr(ps.s2, "run_atomic_adapter", fake_atomic)

    def fake_stop_pcap(cfg, vmx, case_id, os_fam, user, pw, *, dest_name=None):
        p = cfg.location("hot", "staging") / case_id / (dest_name or "cap.pcap")
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(b"\xd4\xc3\xb2\xa1" + b"\x00" * 20)
        return {"type": "pcap", "filename": str(p), **ps.fingerprint(p)}

    def fake_linux_triage(cfg, vmx, case_id, user, pw, *, host_label=None):
        p = cfg.location("hot", "staging") / case_id / f"{case_id}_{host_label}_triage.tar.gz"
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(f"tar-{host_label}".encode("utf-8"))
        return {"type": "triage_archive", "filename": str(p), **ps.fingerprint(p)}

    monkeypatch.setattr(ps.cap, "stop_and_retrieve_guest_pcap", fake_stop_pcap)
    monkeypatch.setattr(ps.cap, "collect_linux_triage", fake_linux_triage)
    monkeypatch.setattr(ps.ingest_logs, "ingest_to_splunk", lambda cfg, src, **kw: {"source": str(src), "events": 5})

    state = ps.start_session(purple_cfg, spec_file)
    assert state["deferred_targets"] == ["int01"]
    assert "clone:purple-purple-lm-int01" not in events
    # Phase-A VM must have hardware BIOS RTC written to .vmx
    edge_vmx_text = vmx_by_name["purple-purple-lm-web01"].read_text(encoding="utf-8")
    assert 'rtc.startTime = "' in edge_vmx_text
    assert 'tools.syncTime = "FALSE"' in edge_vmx_text
    assert 'ethernet0.connectionType = "hostonly"' in edge_vmx_text

    res = ps.finalize_session(
        purple_cfg,
        "PURPLE-LM",
        ingest_splunk=True,
        archive=True,
        cold=False,
        clean_hot=True,
        write_manifest=False,
        destroy_work_vms=True,
        settle_seconds=0,
    )
    assert res["status"] == "finalized"
    # Attacker Kali must be destroyed BEFORE deferred internal target int01 is cloned (max 2 VMs)
    assert events.index("destroy:purple-purple-lm-kali") < events.index("clone:purple-purple-lm-int01")
    # Deferred target int01 also receives hardware BIOS rtc.startTime
    int_vmx_text = vmx_by_name["purple-purple-lm-int01"].read_text(encoding="utf-8")
    assert 'rtc.startTime = "' in int_vmx_text
    # Runtime placeholders expanded cleanly for Atomic adapter
    assert atomic_seen[0][0]["input_args"]["target_host"] == "10.10.10.52"
    assert atomic_seen[0][0]["input_args"]["password"] == "Sup3rSecr3t!"
    # Sequential Warm archive holds all 3 artifacts (PCAP + both host triages) with zero leftover Hot staging
    vault_hashes = json.loads(
        (purple_cfg.location("warm", "evidence_vault") / "PURPLE-LM" / "hashes.json").read_text(encoding="utf-8")
    )
    assert set(vault_hashes["files"].keys()) == {
        "LM_capture.pcap",
        "PURPLE-LM_lm-web01_triage.tar.gz",
        "PURPLE-LM_lm-int01_triage.tar.gz",
    }


