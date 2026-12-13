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

