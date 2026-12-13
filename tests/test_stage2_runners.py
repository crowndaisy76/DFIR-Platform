"""Unit, schema, guardrail, and integration tests for Stage 2 adapters and unattended lab_pipeline.py build."""
from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
from types import SimpleNamespace
import zipfile

from jsonschema import Draft202012Validator, FormatChecker
import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from lab.orchestrator import capture_lab_ir as cap
from lab.orchestrator import lab_pipeline as lp
from lab.orchestrator import noise_generator as ng
from lab.orchestrator import stage2_runners as s2
from lab.orchestrator import vm_manager as vm
from lab.orchestrator.config_loader import Config, PlatformError, read_yaml


def write_yaml(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(yaml.safe_dump(data, sort_keys=False, allow_unicode=True), encoding="utf-8")


@pytest.fixture
def s2_cfg(tmp_path: Path) -> Config:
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

    # Synthetic sealed purple-team archives in tmp_path (hermetic, zero host dependency)
    pt_dir = tmp_path / "warm" / "purple-team"
    pt_dir.mkdir(parents=True)

    inv_zip = pt_dir / "invoke-atomicredteam.zip"
    with zipfile.ZipFile(inv_zip, "w") as zf:
        zf.writestr("invoke-atomicredteam-master/Invoke-AtomicRedTeam.psd1", "@{ RootModule = 'Invoke-AtomicRedTeam.psm1' }")
        zf.writestr("invoke-atomicredteam-master/Invoke-AtomicRedTeam.psm1", "function Invoke-AtomicTest {}")
        zf.writestr("invoke-atomicredteam-master/.github/ci.yml", "ignored")

    pyaml_zip = pt_dir / "powershell-yaml.zip"
    with zipfile.ZipFile(pyaml_zip, "w") as zf:
        zf.writestr("powershell-yaml.psd1", "@{ RootModule = 'powershell-yaml.psm1' }")
        zf.writestr("powershell-yaml.psm1", "function ConvertFrom-Yaml {}")
        zf.writestr("_rels/.rels", "ignored")
        zf.writestr("powershell-yaml.nuspec", "ignored")

    art_zip = pt_dir / "atomic-red-team.zip"
    t1082_yaml = yaml.safe_dump(
        {
            "attack_technique": "T1082",
            "display_name": "System Information Discovery",
            "atomic_tests": [
                {
                    "name": "System Information Discovery",
                    "auto_generated_guid": "00000000-0000-0000-0000-000000001082",
                    "description": "Collect basic host system info using systeminfo.",
                    "supported_platforms": ["windows"],
                    "executor": {"name": "command_prompt", "command": "systeminfo"},
                },
                {
                    "name": "Linux System Information Discovery",
                    "auto_generated_guid": "00000000-0000-0000-0000-000000001083",
                    "description": "Collect Linux uname and release info.",
                    "supported_platforms": ["linux"],
                    "input_arguments": {"out_file": {"default": "/tmp/sysinfo.txt"}},
                    "executor": {"name": "sh", "command": "uname -a > #{out_file}"},
                },
                {
                    "name": "Manual Discovery Step",
                    "supported_platforms": ["windows"],
                    "executor": {"name": "manual", "steps": "Open settings manually"},
                },
            ],
        },
        sort_keys=False,
    )
    t1016_yaml = yaml.safe_dump(
        {
            "attack_technique": "T1016",
            "display_name": "System Network Configuration Discovery",
            "atomic_tests": [
                {
                    "name": "System Network Configuration Discovery",
                    "auto_generated_guid": "00000000-0000-0000-0000-000000001016",
                    "description": "Enumerate local network adapters with ipconfig.",
                    "supported_platforms": ["windows"],
                    "executor": {"name": "command_prompt", "command": "ipconfig /all"},
                }
            ],
        },
        sort_keys=False,
    )
    with zipfile.ZipFile(art_zip, "w") as zf:
        zf.writestr("atomic-red-team-master/atomics/T1082/T1082.yaml", t1082_yaml)
        zf.writestr("atomic-red-team-master/atomics/T1082/src/helper.txt", "helper")
        zf.writestr("atomic-red-team-master/atomics/T1016/T1016.yaml", t1016_yaml)
        zf.writestr("atomic-red-team-master/atomics/T9999/T9999.yaml", "attack_technique: T9999\natomic_tests: []\n")

    storage_file = config_dir / "storage.yaml"
    write_yaml(
        storage_file,
        {
            "storage": {"hot": hot, "warm": warm},
            "tooling": {
                "purple_team": {
                    "purple_team_dir": str(pt_dir),
                    "atomic_red_team_zip": str(art_zip),
                    "invoke_atomic_zip": str(inv_zip),
                    "powershell_yaml_zip": str(pyaml_zip),
                }
            },
        },
    )
    write_yaml(
        config_dir / "images_catalog.yaml",
        {
            "schema_version": 1,
            "windows": [
                {
                    "id": "winserver2022-base",
                    "os_family": "windows",
                    "kind": "vmware_vm",
                    "path": str(tmp_path / "warm" / "base-templates" / "winserver2022-base.vmx"),
                    "base_snapshot": "clean-monitored",
                    "snapshot_names": ["clean-unmonitored", "clean-monitored"],
                    "linked_clone_ready": True,
                }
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


def test_stage2_schema_and_example_plan(s2_cfg: Config):
    schema = read_yaml(ROOT / "schemas" / "stage2_plan.schema.yaml")
    Draft202012Validator.check_schema(schema)
    validator = Draft202012Validator(schema, format_checker=FormatChecker())

    example = ROOT / "examples" / "stage2_plans" / "windows_discovery_telemetry.yaml"
    raw = read_yaml(example)
    errors = [f"{e.json_path}: {e.message}" for e in validator.iter_errors(raw)]
    assert not errors, errors

    validated = s2.load_stage2_plan(s2_cfg, example, expected_os="windows", verify_catalog=True)
    assert validated["adapter"] == "atomic"
    assert len(validated["atomic_tests"]) == 2

    # Also validate against real local D:\DFIR-Platform\purple-team\atomic-red-team.zip if installed
    real_cfg = Config()
    real_zip = Path(real_cfg.tooling.get("purple_team", {}).get("atomic_red_team_zip", ""))
    if real_zip.is_file():
        real_val = s2.load_stage2_plan(real_cfg, example, expected_os="windows", verify_catalog=True)
        assert len(real_val["atomic_tests"]) == 2


def test_validate_stage2_plan_rejects_hallucinated_ids_os_mismatch_and_manual(s2_cfg: Config):
    # Unknown technique ID
    with pytest.raises(PlatformError, match="not found"):
        s2.validate_stage2_plan(
            s2_cfg,
            {
                "plan_id": "bad-tid",
                "adapter": "atomic",
                "os_family": "windows",
                "atomic_tests": [{"technique_id": "T1234", "test_number": 1}],
            },
        )
    # Out-of-range test_number
    with pytest.raises(PlatformError, match="out of range"):
        s2.validate_stage2_plan(
            s2_cfg,
            {
                "plan_id": "bad-num",
                "adapter": "atomic",
                "os_family": "windows",
                "atomic_tests": [{"technique_id": "T1082", "test_number": 9}],
            },
        )
    # OS mismatch (test #2 is linux-only)
    with pytest.raises(PlatformError, match="supports"):
        s2.validate_stage2_plan(
            s2_cfg,
            {
                "plan_id": "bad-os",
                "adapter": "atomic",
                "os_family": "windows",
                "atomic_tests": [{"technique_id": "T1082", "test_number": 2}],
            },
        )
    # Manual executor cannot run unattended
    with pytest.raises(PlatformError, match="manual"):
        s2.validate_stage2_plan(
            s2_cfg,
            {
                "plan_id": "bad-manual",
                "adapter": "atomic",
                "os_family": "windows",
                "atomic_tests": [{"technique_id": "T1082", "test_number": 3}],
            },
        )


def test_package_atomic_offline_bundle_includes_only_requested_techniques(s2_cfg: Config, tmp_path: Path):
    bundle = tmp_path / "bundle.zip"
    meta = s2.package_atomic_offline_bundle(s2_cfg, ["T1082"], bundle, os_family="windows")
    assert meta["techniques"] == ["T1082"]
    assert len(meta["atomic_red_team_zip_sha256"]) == 64
    with zipfile.ZipFile(bundle, "r") as zf:
        names = set(zf.namelist())
    assert "Modules/invoke-atomicredteam/Invoke-AtomicRedTeam.psd1" in names
    assert "Modules/powershell-yaml/powershell-yaml.psd1" in names
    assert "atomics/T1082/T1082.yaml" in names
    assert "atomics/T1082/src/helper.txt" in names
    assert not any("T1016" in n or "T9999" in n or ".github/" in n or "_rels/" in n for n in names)


def test_atomic_adapter_windows_and_linux_execution_and_cleanup(s2_cfg: Config, tmp_path: Path, monkeypatch):
    vmx = tmp_path / "vm.vmx"
    vmx.write_text("", encoding="utf-8")
    calls: list[tuple] = []

    def fake_vmrun(cfg, *args, **kwargs):
        assert kwargs.get("sensitive") is True
        calls.append(args)
        if "copyFileFromGuestToHost" in args:
            idx = args.index("copyFileFromGuestToHost")
            src = str(args[idx + 2])
            dst = Path(args[idx + 3])
            if src.endswith("stage2_results.json"):
                dst.write_text(
                    json.dumps({"adapter": "atomic", "steps": [{"index": 1, "technique_id": "T1082", "test_number": 1, "status": "ok"}]}),
                    encoding="utf-8",
                )
            elif src.endswith(".csv"):
                dst.write_text("Execution Time (UTC),Technique,Test Number\n2026-12-12T00:00:00Z,T1082,1\n", encoding="utf-8")
            elif src.endswith(".jsonl"):
                dst.write_text('{"index":1,"technique_id":"T1082","test_number":2,"exit_code":0}\n', encoding="utf-8")
        return ""

    monkeypatch.setattr(s2, "vmrun", fake_vmrun)

    win_res = s2.run_atomic_adapter(
        s2_cfg,
        case_id="IR-ATW",
        vmx=vmx,
        os_family="windows",
        atomic_tests=[{"technique_id": "T1082", "test_number": 1}],
        password="Secret!",
    )
    assert win_res["status"] == "completed"
    assert len(win_res["steps"]) == 1
    assert win_res["provenance_meta"]["execution_mode"] == "direct"
    assert win_res["provenance_meta"]["guest_module_loaded"] is False
    assert Path(win_res["atomic_csv_path"]).is_file()
    win_call_text = "\n".join(" ".join(str(a) for a in c) for c in calls)
    assert "cmd.exe" in win_call_text.lower()
    assert "rmdir /s /q" in win_call_text.lower()
    assert "invoke-atomicredteam" not in win_call_text.lower()
    assert "run_atomic.ps1" not in win_call_text.lower()
    assert "s2_atomic_bundle.zip" not in win_call_text.lower()

    lnx_res = s2.run_atomic_adapter(
        s2_cfg,
        case_id="IR-ATL",
        vmx=vmx,
        os_family="linux",
        atomic_tests=[{"technique_id": "T1082", "test_number": 2}],
        password="Secret!",
    )
    assert lnx_res["status"] == "completed"
    assert lnx_res["steps"][0]["exit_code"] == 0
    assert any("/bin/rm" in " ".join(str(a) for a in c) for c in calls)


def test_windows_atomic_dummy_guard_blocks_unoverridden_defaults(s2_cfg: Config, tmp_path: Path):
    art_zip = Path(s2_cfg.tooling["purple_team"]["atomic_red_team_zip"])
    t1547_yaml = yaml.safe_dump(
        {
            "attack_technique": "T1547.001",
            "display_name": "Registry Run Keys",
            "atomic_tests": [
                {
                    "name": "Policy Run Key",
                    "auto_generated_guid": "00000000-0000-0000-0000-000000001547",
                    "supported_platforms": ["windows"],
                    "input_arguments": {"val_name": {"default": "atomictest"}},
                    "executor": {
                        "name": "powershell",
                        "command": 'Set-ItemProperty -Path "HKCU:\\Run" -Name "#{val_name}" -Value "calc.exe"',
                    },
                }
            ],
        },
        sort_keys=False,
    )
    with zipfile.ZipFile(art_zip, "a") as zf:
        zf.writestr("atomic-red-team-master/atomics/T1547.001/T1547.001.yaml", t1547_yaml)

    # Without override -> blocked even during dry_run
    with pytest.raises(PlatformError, match="atomictest"):
        s2.run_atomic_adapter(
            s2_cfg,
            case_id="IR-DUMMY-FAIL",
            vmx=None,
            os_family="windows",
            atomic_tests=[{"technique_id": "T1547.001", "test_number": 1}],
            dry_run=True,
        )

    # With clean scenario override -> passes cleanly
    ok = s2.run_atomic_adapter(
        s2_cfg,
        case_id="IR-DUMMY-OK",
        vmx=None,
        os_family="windows",
        atomic_tests=[
            {"technique_id": "T1547.001", "test_number": 1, "input_args": {"val_name": "FinanceSyncAgent"}}
        ],
        dry_run=True,
    )
    assert ok["status"] == "dry_run"
    assert ok["execution_mode"] == "direct"


def test_caldera_adapter_rest_lifecycle_and_secret_redaction(s2_cfg: Config, monkeypatch):
    api_calls: list[tuple[str, str]] = []
    secret_key = "CALDERA-SUPER-SECRET-KEY"

    class FakeResp:
        def __init__(self, status_code: int, body):
            self.status_code = status_code
            self._body = body

        def raise_for_status(self):
            assert self.status_code < 400

        def json(self):
            return self._body

    class FakeSession:
        def __init__(self):
            self.headers = {}

        def get(self, url, timeout=15):
            assert self.headers.get("KEY") == secret_key
            api_calls.append(("GET", url))
            if url.endswith("/api/v2/health"):
                return FakeResp(200, {"application": "caldera"})
            if url.endswith("/api/v2/agents"):
                return FakeResp(200, [{"paw": "abc123", "group": "red"}])
            if url.endswith("/api/v2/operations/op-42"):
                return FakeResp(
                    200,
                    {
                        "id": "op-42",
                        "state": "finished",
                        "chain": [
                            {
                                "paw": "abc123",
                                "status": 0,
                                "decide": "2026-12-12T00:00:01Z",
                                "finish": "2026-12-12T00:00:03Z",
                                "ability": {"technique_id": "T1082", "name": "System Info"},
                            }
                        ],
                    },
                )
            raise AssertionError(f"Unexpected GET {url}")

        def post(self, url, json=None, timeout=30):
            assert self.headers.get("KEY") == secret_key
            api_calls.append(("POST", url))
            if url.endswith("/api/v2/operations"):
                return FakeResp(200, {"id": "op-42", "state": "running"})
            if url.endswith("/api/v2/operations/op-42/report"):
                return FakeResp(200, {"name": "op-42", "steps": {"abc123": {"steps": []}}})
            raise AssertionError(f"Unexpected POST {url}")

    monkeypatch.setattr(s2.requests, "Session", FakeSession)
    res = s2.run_caldera_adapter(
        s2_cfg,
        case_id="IR-CAL",
        adversary_id="adv-uuid-1",
        api_key=secret_key,
        poll_interval_seconds=2,
        timeout_seconds=60,
    )
    assert res["status"] == "completed"
    assert res["provenance_meta"]["operation_id"] == "op-42"
    assert res["steps"][0]["technique_id"] == "T1082"
    assert secret_key not in Path(res["execution_log_path"]).read_text(encoding="utf-8")
    assert secret_key not in Path(res["caldera_report_path"]).read_text(encoding="utf-8")


def test_hook_adapter_isolated_subnet_guardrail_and_host_execution(s2_cfg: Config, tmp_path: Path, monkeypatch):
    vmx = tmp_path / "vm.vmx"
    vmx.write_text("", encoding="utf-8")
    hook = tmp_path / "benign_hook.py"
    hook.write_text("import os, sys; print('TARGET=' + os.environ['DFIR_TARGET_IP'])\n", encoding="utf-8")

    # External / non-lab LAN IP MUST be rejected by guardrail
    monkeypatch.setattr(s2, "vmrun", lambda *a, **kw: "192.168.1.50\n")
    with pytest.raises(PlatformError, match="Safety guardrail"):
        s2.run_hook_adapter(s2_cfg, case_id="IR-HK1", vmx=vmx, os_family="windows", script_path=hook, target="host")

    # Isolated VMnet8 IP (10.10.10.35) succeeds
    monkeypatch.setattr(s2, "vmrun", lambda *a, **kw: "10.10.10.35\n")
    res = s2.run_hook_adapter(s2_cfg, case_id="IR-HK2", vmx=vmx, os_family="windows", script_path=hook, target="host")
    assert res["status"] == "completed"
    assert res["guest_ip"] == "10.10.10.35"
    assert "TARGET=10.10.10.35" in Path(res["hook_output_path"]).read_text(encoding="utf-8")


def test_stage2_planner_prompt_embeds_valid_template_and_candidates(s2_cfg: Config):
    out = s2.build_stage2_planner_prompt(s2_cfg, "Windows system and network discovery telemetry", os_family="windows", top_k=5)
    assert len(out["retrieved_candidates"]) >= 2
    marker = "Exact JSON Schema Template:\n"
    assert marker in out["prompt"]
    template = json.loads(out["prompt"].split(marker, 1)[1].strip())
    validated = s2.validate_stage2_plan(s2_cfg, template, expected_os="windows", verify_catalog=True)
    assert validated["adapter"] == "atomic"


def test_unattended_lab_pipeline_build_end_to_end(s2_cfg: Config, tmp_path: Path, monkeypatch):
    """Single-command lab_pipeline.py build runs Stage 0 -> 1 -> 2 (atomic) -> 3-5 and records automated provenance."""
    secret_pw = "UnattendedSecret2026!"
    running_set: set[Path] = set()
    manifest_out = tmp_path / "cases" / "IR-AUTO" / "case_manifest.yaml"

    def fake_clone(cfg, template_id, name, snapshot=None):
        vm_dir = cfg.location("hot", "active_vms") / name
        vm_dir.mkdir(parents=True)
        clone_vmx = vm_dir / f"{name}.vmx"
        clone_vmx.write_text('displayName = "auto"\n', encoding="utf-8")
        return clone_vmx

    def fake_vmrun(cfg, *args, **kwargs):
        cmd = args[0] if args[0] != "-gu" else args[4]
        if cmd == "start":
            running_set.add(Path(args[1]).resolve())
        elif cmd == "checkToolsState":
            return "running"
        elif cmd == "listProcessesInGuest":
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

    def fake_run_noise(cfg, plan, *, vmx, user, password, dry_run, output_manifest):
        Path(output_manifest).write_text("{}", encoding="utf-8")
        return {"manifest": {"steps": plan["steps"], "executed": True}}

    def fake_execute_s2(cfg, plan, **kwargs):
        return {
            "adapter": "atomic",
            "status": "completed",
            "plan_id": plan["plan_id"],
            "plan_sha256": "c" * 64,
            "os_family": "windows",
            "window_utc": {"start": "2026-12-12T08:00:00Z", "end": "2026-12-12T08:00:10Z"},
            "steps": [{"index": 1, "technique_id": "T1082", "test_number": 1, "status": "ok"}],
            "execution_log_path": str(tmp_path / "s2.json"),
            "provenance_meta": {"framework": "Red Canary Atomic Red Team"},
        }

    def fake_run_capture(cfg, opts: cap.CaptureOptions):
        manifest_out.parent.mkdir(parents=True, exist_ok=True)
        manifest_out.write_text("case_id: IR-AUTO\n", encoding="utf-8")
        return {
            "dry_run": False,
            "artifacts": [{"id": "ev-kape", "type": "kape_triage", "filename": "kape.zip", "size_bytes": 100, "md5": "a" * 32, "sha256": "b" * 64}],
            "golden_vms": [{"name": "irauto-srv01", "snapshot_name": "post-incident"}],
            "archived": True,
            "ingest_result": {"index": "case_ir_auto", "total_events": 120},
            "manifest_path": str(manifest_out),
        }

    monkeypatch.setattr(vm, "clone", fake_clone)
    monkeypatch.setattr(vm, "vmrun", fake_vmrun)
    monkeypatch.setattr(vm, "running", lambda cfg: set(running_set))
    monkeypatch.setattr(vm, "destroy", fake_destroy)
    monkeypatch.setattr(ng, "run_noise", fake_run_noise)
    monkeypatch.setattr(s2, "execute_stage2_plan", fake_execute_s2)
    monkeypatch.setattr(cap, "run_capture", fake_run_capture)
    monkeypatch.setattr(cap, "build_pcap_helper", lambda *a, **kw: None)

    # First check --dry-run
    dry = lp.build_case_unattended(
        s2_cfg,
        case_id="IR-AUTO",
        template_id="winserver2022-base",
        mode="hybrid",
        stage2_plan_path=str(ROOT / "examples" / "stage2_plans" / "windows_discovery_telemetry.yaml"),
        dry_run=True,
    )
    assert dry["dry_run"] is True
    assert dry["architecture"] == "pluggable-stage2-automated-v2"
    assert "STAGE2_RUNNING" in dry["planned_transitions"]
    assert "SIMULATION_COMPLETED" in dry["planned_transitions"]

    # Now full unattended build
    res = lp.build_case_unattended(
        s2_cfg,
        case_id="IR-AUTO",
        template_id="winserver2022-base",
        mode="hybrid",
        stage2_plan_path=str(ROOT / "examples" / "stage2_plans" / "windows_discovery_telemetry.yaml"),
        settle_seconds=0,
        triage_method="kape",
        capture_memory=True,
        ingest_splunk=True,
        archive=True,
        write_manifest=True,
        manifest_dir=str(manifest_out.parent),
        destroy_work_vm=True,
        password=secret_pw,
    )
    assert res["state"] == "PUBLISHED"
    assert res["architecture"] == "pluggable-stage2-automated-v2"
    assert res["work_vm_destroyed"] is True
    prov_text = Path(res["provenance_path"]).read_text(encoding="utf-8")
    assert secret_pw not in prov_text
    prov = json.loads(prov_text)
    assert prov["architecture"] == "pluggable-stage2-automated-v2"
    assert prov["stage2_execution"]["automated"] is True
    assert prov["stage2_execution"]["adapter"] == "atomic"
    states = [t["state"] for t in prov["state_transitions"]]
    assert states == [
        "INIT",
        "PROVISIONED",
        "BASELINE_READY",
        "AWAITING_HUMAN_SIMULATION",
        "STAGE2_RUNNING",
        "SIMULATION_COMPLETED",
        "PUBLISHED",
    ]


def test_stage2_runners_cli_help():
    proc = subprocess.run(
        [sys.executable, str(ROOT / "lab/orchestrator/stage2_runners.py"), "--help"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    assert proc.returncode == 0
    for cmd in ("list-atomics", "validate-plan", "planner-prompt"):
        assert cmd in proc.stdout
