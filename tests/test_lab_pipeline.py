"""Unit & schema tests for lab/orchestrator/lab_pipeline.py and scenario noise specs."""
from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys

from jsonschema import Draft202012Validator, FormatChecker
import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from lab.orchestrator import capture_lab_ir as cap
from lab.orchestrator import lab_pipeline as lp
from lab.orchestrator import noise_generator as ng
from lab.orchestrator import vm_manager as vm
from lab.orchestrator.config_loader import Config, PlatformError, read_yaml


def write_yaml(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(yaml.safe_dump(data, sort_keys=False, allow_unicode=True), encoding="utf-8")


@pytest.fixture
def pipeline_cfg(tmp_path: Path) -> Config:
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

    storage_file = config_dir / "storage.yaml"
    write_yaml(storage_file, {"storage": {"hot": hot, "warm": warm}, "tooling": {"forensics": {}}})
    write_yaml(
        config_dir / "images_catalog.yaml",
        {
            "schema_version": 1,
            "windows": [
                {
                    "id": "winserver2022-base",
                    "os_family": "windows",
                    "os_version": "Windows Server 2022",
                    "kind": "vmware_vm",
                    "path": str(tmp_path / "warm" / "base-templates" / "winserver2022-base.vmx"),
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
                    "path": str(tmp_path / "warm" / "base-templates" / "ubuntu2404.vmx"),
                    "base_snapshot": "clean-base",
                    "linked_clone_ready": True,
                }
            ],
            "mobile": [],
        },
    )
    return Config(storage_file)


@pytest.mark.parametrize(
    "spec_rel",
    [
        "examples/noise_specs/enterprise_fileserver_q4.yaml",
        "examples/noise_specs/dmz_linux_webapp.yaml",
    ],
)
def test_example_noise_specs_validate_against_schema_and_runtime(spec_rel: str):
    schema = read_yaml(ROOT / "schemas" / "noise_spec.schema.yaml")
    Draft202012Validator.check_schema(schema)
    validator = Draft202012Validator(schema, format_checker=FormatChecker())

    spec_path = ROOT / spec_rel
    raw = read_yaml(spec_path)
    errors = [f"{e.json_path}: {e.message}" for e in validator.iter_errors(raw)]
    assert not errors, "Schema errors:\n" + "\n".join(errors)

    validated = ng.load_noise_spec(spec_path)
    plan = ng.build_noise_plan(validated, seed=7, rounds=1)
    script = ng.render_guest_script(plan)
    assert len(plan["steps"]) >= 3
    assert script.strip()


def test_init_dry_run_validates_template_and_noise_spec(pipeline_cfg: Config):
    spec_file = ROOT / "examples" / "noise_specs" / "enterprise_fileserver_q4.yaml"
    res = lp.init_session(
        pipeline_cfg,
        case_id="IR-20",
        template_id="winserver2022-base",
        mode="hybrid",
        noise_spec_path=str(spec_file),
        public_cves=("CVE-2021-42013",),
        dry_run=True,
    )
    assert res["dry_run"] is True
    assert res["architecture"] == "separation-of-concerns-hitl-v1"
    assert res["template"]["base_snapshot"] == "clean-monitored"
    assert res["noise"]["scenario_id"] == "enterprise-fileserver-q4-ops"
    assert len(res["noise"]["spec_sha256"]) == 64
    assert res["planned_transitions"][-1] == "AWAITING_HUMAN_SIMULATION"
    assert not lp.ledger_path(pipeline_cfg, "IR-20").exists()


def test_init_rejects_os_mismatch_between_template_and_noise_spec(pipeline_cfg: Config):
    linux_spec = ROOT / "examples" / "noise_specs" / "dmz_linux_webapp.yaml"
    with pytest.raises(PlatformError, match="os_family"):
        lp.init_session(
            pipeline_cfg,
            case_id="IR-MISMATCH",
            template_id="winserver2022-base",
            noise_spec_path=str(linux_spec),
            dry_run=True,
        )


def test_wait_for_guest_rpc_checks_tools_state_before_auth(pipeline_cfg: Config, tmp_path: Path, monkeypatch):
    vmx = tmp_path / "test.vmx"
    vmx.write_text("", encoding="utf-8")
    calls: list[tuple[str, bool | None]] = []
    tools_states = iter(["not running", "running"])

    def fake_vmrun(cfg, *args, **kwargs):
        if args[0] == "checkToolsState":
            calls.append(("checkToolsState", kwargs.get("sensitive")))
            return next(tools_states)
        calls.append((args[4], kwargs.get("sensitive")))
        return "Process list:\n1234 explorer.exe\n"

    monkeypatch.setattr(vm, "vmrun", fake_vmrun)
    info = lp.wait_for_guest_rpc(
        pipeline_cfg,
        vmx,
        user="dfiradmin",
        password="SecretPassword!",
        timeout_s=30,
        poll_interval_s=0.0,
    )
    assert info == {"tools_state": "running", "tools_polls": 2, "rpc_polls": 1, "ready": True}
    assert calls == [
        ("checkToolsState", None),
        ("checkToolsState", None),
        ("listProcessesInGuest", True),
    ]

    # Also handles VMware Workstation 26 headless 'installed' state once vmtoolsd accepts GuestRpc
    installed_states = iter(["not running", "installed", "installed"])
    rpc_attempts = {"n": 0}

    def fake_vmrun_installed(cfg, *args, **kwargs):
        if args[0] == "checkToolsState":
            return next(installed_states)
        rpc_attempts["n"] += 1
        if rpc_attempts["n"] == 1:
            raise PlatformError("VMware Tools are not running in the guest")
        return "Process list:\n100 System\n"

    monkeypatch.setattr(vm, "vmrun", fake_vmrun_installed)
    info2 = lp.wait_for_guest_rpc(
        pipeline_cfg,
        vmx,
        user="dfiradmin",
        password="SecretPassword!",
        timeout_s=30,
        poll_interval_s=0.0,
    )
    assert info2 == {"tools_state": "installed", "tools_polls": 3, "rpc_polls": 2, "ready": True}


def test_full_six_stage_pipeline_lifecycle_and_provenance(pipeline_cfg: Config, tmp_path: Path, monkeypatch):
    """Exercise init -> status -> reset-baseline -> finalize -> abort and verify build_provenance.json + zero password leaks."""
    secret_pw = "UltraSecretLabPw2026!"
    vm_events: list[tuple] = []
    running_set: set[Path] = set()

    def fake_clone(cfg, template_id, name, snapshot=None):
        vm_dir = cfg.location("hot", "active_vms") / name
        vm_dir.mkdir(parents=True)
        clone_vmx = vm_dir / f"{name}.vmx"
        clone_vmx.write_text('displayName = "lab"\n', encoding="utf-8")
        vm_events.append(("clone", template_id, name, snapshot))
        return clone_vmx

    def fake_vmrun(cfg, *args, **kwargs):
        cmd = args[0] if args[0] != "-gu" else args[4]
        vm_events.append((cmd, args))
        if cmd == "start":
            running_set.add(Path(args[1]).resolve())
        elif cmd == "checkToolsState":
            return "running"
        elif cmd == "listProcessesInGuest":
            assert kwargs.get("sensitive") is True
            return "Process list:\n100 System\n"
        return ""

    def fake_destroy(cfg, name):
        vm_dir = cfg.location("hot", "active_vms") / name
        for p in list(running_set):
            if p.is_relative_to(vm_dir.resolve()):
                running_set.discard(p)
        if vm_dir.exists():
            import shutil

            shutil.rmtree(vm_dir)
        vm_events.append(("destroy", name))

    def fake_run_noise(cfg, plan, *, vmx, user, password, dry_run, output_manifest):
        assert password == secret_pw
        Path(output_manifest).write_text(json.dumps({"steps": plan["steps"]}), encoding="utf-8")
        return {"manifest": {"steps": plan["steps"], "executed": True}}

    manifest_out = tmp_path / "cases" / "IR-99" / "case_manifest.yaml"

    def fake_run_capture(cfg, opts: cap.CaptureOptions):
        assert opts.case_id == "IR-99"
        assert opts.mode == "hybrid"
        assert opts.capture_memory is True
        manifest_out.parent.mkdir(parents=True, exist_ok=True)
        manifest_out.write_text("case_id: IR-99\n", encoding="utf-8")
        return {
            "dry_run": False,
            "artifacts": [
                {
                    "id": "ev-kape",
                    "type": "kape_triage",
                    "filename": "IR-99_srv_kape.zip",
                    "size_bytes": 1024,
                    "md5": "a" * 32,
                    "sha256": "b" * 64,
                }
            ],
            "golden_vms": [{"name": "ir99-srv01", "snapshot_name": "post-incident"}],
            "archived": True,
            "ingest_result": {"index": "case_ir_99", "total_events": 250},
            "manifest_path": str(manifest_out),
        }

    monkeypatch.setattr(vm, "clone", fake_clone)
    monkeypatch.setattr(vm, "vmrun", fake_vmrun)
    monkeypatch.setattr(vm, "running", lambda cfg: set(running_set))
    monkeypatch.setattr(vm, "destroy", fake_destroy)
    monkeypatch.setattr(ng, "run_noise", fake_run_noise)
    monkeypatch.setattr(cap, "run_capture", fake_run_capture)
    monkeypatch.setattr(cap, "build_pcap_helper", lambda *a, **kw: {"shell_preview": "tshark -i VMnet8"})

    # 1. init (including Stage 0.5 environment setup script)
    setup_ps1 = tmp_path / "provision_app.ps1"
    setup_ps1.write_text("Write-Output 'APP_READY'\n", encoding="utf-8")

    init_res = lp.init_session(
        pipeline_cfg,
        case_id="IR-99",
        template_id="winserver2022-base",
        mode="hybrid",
        setup_script_path=str(setup_ps1),
        noise_spec_path=str(ROOT / "examples" / "noise_specs" / "enterprise_fileserver_q4.yaml"),
        public_cves=("CVE-2021-42013",),
        user="dfiradmin",
        password=secret_pw,
    )
    assert init_res["ledger"]["state"] == "AWAITING_HUMAN_SIMULATION"
    assert init_res["ledger"]["environment_setup"]["script_filename"] == "provision_app.ps1"
    assert len(init_res["ledger"]["environment_setup"]["script_sha256"]) == 64
    assert secret_pw not in json.dumps(init_res)
    assert secret_pw not in lp.ledger_path(pipeline_cfg, "IR-99").read_text(encoding="utf-8")

    # 2. status
    st = lp.session_status(pipeline_cfg, "IR-99")
    assert st["count"] == 1
    assert st["sessions"][0]["state"] == "AWAITING_HUMAN_SIMULATION"
    assert st["sessions"][0]["work_vm_running"] is True
    assert st["sessions"][0]["approved_change_tickets"] == 2

    # 3. reset-baseline
    rst = lp.reset_baseline(pipeline_cfg, case_id="IR-99", password=secret_pw)
    assert rst["snapshot"] == lp.PRE_INCIDENT_SNAPSHOT
    assert rst["state"] == "AWAITING_HUMAN_SIMULATION"

    # 4. finalize
    fin = lp.finalize_session(
        pipeline_cfg,
        case_id="IR-99",
        password=secret_pw,
        triage_method="kape",
        capture_memory=True,
        ingest_splunk=True,
        archive=True,
        write_manifest=True,
        manifest_dir=str(manifest_out.parent),
        destroy_work_vm=True,
    )
    assert fin["state"] == "PUBLISHED"
    assert fin["work_vm_destroyed"] is True
    prov_path = Path(fin["provenance_path"])
    assert prov_path == manifest_out.parent / lp.PROVENANCE_FILENAME
    prov = json.loads(prov_path.read_text(encoding="utf-8"))
    assert secret_pw not in prov_path.read_text(encoding="utf-8")
    assert prov["architecture"] == "separation-of-concerns-hitl-v1"
    assert prov["environment_setup"]["script_filename"] == "provision_app.ps1"
    assert prov["human_simulation_gate"]["ai_offensive_code_used"] is False
    assert prov["human_simulation_gate"]["public_cves"] == ["CVE-2021-42013"]
    assert prov["acquisition"]["order_of_volatility_enforced"] is True
    assert prov["acquisition"]["pre_triage_snapshot_isolated"] is True
    assert prov["acquisition"]["memory_captured"] is True
    assert len(prov["state_transitions"]) >= 5

    # 5. abort cleans up remaining staging files
    ab = lp.abort_session(pipeline_cfg, case_id="IR-99")
    assert ab["staging_removed"] is True
    assert not lp.ledger_path(pipeline_cfg, "IR-99").exists()


def test_lab_pipeline_cli_help():
    proc = subprocess.run(
        [sys.executable, str(ROOT / "lab/orchestrator/lab_pipeline.py"), "--help"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    assert proc.returncode == 0
    for cmd in ("init", "status", "reset-baseline", "finalize", "abort"):
        assert cmd in proc.stdout
