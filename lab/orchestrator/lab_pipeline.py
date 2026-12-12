#!/usr/bin/env python
"""6-stage Separation-of-Concerns IR Lab Production Pipeline & State Machine.

Orchestrates reproducible, full-stack DFIR case construction across isolated
VMware Workstation labs with an explicit Human-in-the-Loop (HITL) simulation gate:

    INIT -> PROVISIONED -> BASELINE_READY -> AWAITING_HUMAN_SIMULATION -> ACQUIRED -> PUBLISHED

Defensive automation handles clean Base VM provisioning, scenario-persona normal
business noise injection (`noise_generator.py`), pre-incident baseline snapshotting,
RFC 3227 Order-of-Volatility acquisition (`capture_lab_ir.py`), SIEM ingestion
(`ingest_logs.py`), 3-Tier Chain-of-Custody archival (`storage_sync.py`), and
immutable build provenance recording (`build_provenance.json`). Incident reproduction
is intentionally delegated to the human operator inside the isolated lab during the
`AWAITING_HUMAN_SIMULATION` gate.
"""
from __future__ import annotations

import argparse
from datetime import UTC, datetime
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import sys
import tempfile
import time
from typing import Any

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from lab.orchestrator import capture_lab_ir as cap
from lab.orchestrator import credentials as creds
from lab.orchestrator import noise_generator as ng
from lab.orchestrator import stage2_runners as s2
from lab.orchestrator import vm_manager as vm
from lab.orchestrator.config_loader import Config, PlatformError, ROOT, checked_path, child
from lab.orchestrator.core import cli, fingerprint, remove_tree

PIPELINE_VERSION = "2.0.0"
ARCHITECTURE_TAG = "separation-of-concerns-hitl-v1"
AUTOMATED_ARCHITECTURE_TAG = "pluggable-stage2-automated-v2"
PRE_INCIDENT_SNAPSHOT = "pre-incident-baseline"
LEDGER_FILENAME = "session_ledger.json"
PROVENANCE_FILENAME = "build_provenance.json"
NOISE_MANIFEST_FILENAME = "baseline_noise_manifest.json"

PIPELINE_STATES = (
    "INIT",
    "PROVISIONED",
    "BASELINE_READY",
    "AWAITING_HUMAN_SIMULATION",
    "STAGE2_RUNNING",
    "SIMULATION_COMPLETED",
    "ACQUIRED",
    "PUBLISHED",
)

CASE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{1,63}$")
SAFE_INSTANCE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{1,63}$")


def _utc_now() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _validate_case_id(case_id: str) -> str:
    if not case_id or not CASE_ID_RE.fullmatch(case_id):
        raise PlatformError(f"Invalid case_id: {case_id!r}")
    return case_id


def _default_work_vm_name(case_id: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", case_id.lower()).strip("-") or "case"
    return f"lab-{slug}"


def _default_golden_vm_name(case_id: str, os_family: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "", case_id.lower()) or "case"
    suffix = "srv01" if os_family == "windows" else "linux01"
    return f"{slug}-{suffix}"


def _default_splunk_index(case_id: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "_", case_id.lower()).strip("_") or "case"
    return f"case_{slug}"


def _default_noise_profile(template_id: str, os_family: str) -> str:
    if os_family == "linux":
        return "linux-web-ops"
    if "server" in template_id.lower():
        return "file-server-ops"
    return "office-worker"


def _atomic_write_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            json.dump(payload, fh, indent=2, ensure_ascii=False)
            fh.write("\n")
        tmp_path.replace(path)
    finally:
        tmp_path.unlink(missing_ok=True)


def _session_dir(cfg: Config, case_id: str) -> Path:
    return child(cfg.location("hot", "staging"), _validate_case_id(case_id))


def ledger_path(cfg: Config, case_id: str) -> Path:
    return _session_dir(cfg, case_id) / LEDGER_FILENAME


def load_ledger(cfg: Config, case_id: str) -> dict[str, Any]:
    path = ledger_path(cfg, case_id)
    if not path.is_file():
        raise PlatformError(f"No active lab pipeline session found for {case_id!r} ({path})")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise PlatformError(f"Corrupt session ledger {path}: {exc}") from exc
    if not isinstance(data, dict) or data.get("case_id") != case_id:
        raise PlatformError(f"Invalid session ledger content in {path}")
    return data


def _record_transition(ledger: dict[str, Any], state: str, note: str, details: dict[str, Any] | None = None) -> None:
    if state not in PIPELINE_STATES:
        raise PlatformError(f"Unsupported pipeline state: {state!r}")
    now = _utc_now()
    ledger["state"] = state
    ledger["updated_at_utc"] = now
    entry: dict[str, Any] = {"state": state, "timestamp_utc": now, "note": note}
    if details:
        entry["details"] = details
    ledger.setdefault("transitions", []).append(entry)


def _canonical_spec_sha256(spec: dict[str, Any]) -> str:
    encoded = json.dumps(spec, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _resolve_template(cfg: Config, template_id: str) -> dict[str, Any]:
    catalog = cfg.catalog()
    entry = catalog.get(template_id)
    if not entry:
        available = ", ".join(sorted(k for k, v in catalog.items() if v.get("linked_clone_ready")))
        raise PlatformError(f"Unknown template {template_id!r} (linked_clone_ready: {available or 'none'})")
    if not entry.get("linked_clone_ready"):
        raise PlatformError(f"Template {template_id!r} is not marked linked_clone_ready in images_catalog.yaml")
    os_family = str(entry.get("os_family", "")).lower()
    if os_family not in ("windows", "linux"):
        raise PlatformError(f"Template {template_id!r} has unsupported os_family {os_family!r}")
    return entry


def wait_for_guest_rpc(
    cfg: Config,
    vmx: Path,
    *,
    user: str,
    password: str,
    timeout_s: int = 240,
    poll_interval_s: float = 4.0,
) -> dict[str, Any]:
    """Wait for VMware Tools Guest RPC to become ready and authenticated.

    Skips credentialed RPC calls while `checkToolsState` reports 'not running' or
    'unknown', then probes `listProcessesInGuest` once Tools reports 'running' or
    'installed' (VMware Workstation 26 headless mode can report 'installed' even
    after vmtoolsd.exe is accepting GuestRpc requests).
    """
    deadline = time.monotonic() + timeout_s
    tools_polls = 0
    rpc_polls = 0
    saw_tools = False
    while time.monotonic() < deadline:
        tools_polls += 1
        state = vm.vmrun(cfg, "checkToolsState", vmx, accepted=(0, 1, 255), timeout=30).strip().lower()
        if state in ("running", "installed"):
            saw_tools = True
            rpc_polls += 1
            try:
                out = vm.vmrun(
                    cfg,
                    "-gu",
                    user,
                    "-gp",
                    password,
                    "listProcessesInGuest",
                    vmx,
                    sensitive=True,
                    timeout=30,
                )
                if out.strip():
                    return {
                        "tools_state": state,
                        "tools_polls": tools_polls,
                        "rpc_polls": rpc_polls,
                        "ready": True,
                    }
            except PlatformError:
                pass
        time.sleep(poll_interval_s)
    if not saw_tools:
        raise PlatformError(f"VMware Tools did not reach 'running'/'installed' state on {vmx.name} within {timeout_s}s")
    raise PlatformError(
        f"Guest RPC authentication timed out on {vmx.name} within {timeout_s}s "
        "(verify VM credentials in LOCAL_CREDENTIALS.txt)"
    )


def _resolve_password(password: str | None) -> str | None:
    if password is not None and password != "":
        return password
    env_pw = os.environ.get("DFIR_GUEST_PASSWORD")
    return env_pw if env_pw else None


def _run_guest_setup_script(
    cfg: Config,
    vmx_file: Path,
    os_family: str,
    setup_file: Path,
    *,
    user: str,
    password: str,
    timeout: int = 300,
) -> dict[str, Any]:
    """Stage 0.5: Provision a scenario-specific service/application environment inside the guest before Stage 1."""
    setup_fp = fingerprint(setup_file)
    start_utc = _utc_now()
    suffix = setup_file.suffix.lower()

    if os_family == "windows":
        guest_dir = r"C:\Windows\Temp\dfir_setup"
        guest_path = rf"{guest_dir}\{setup_file.name}"
        vm.vmrun(
            cfg, "-gu", user, "-gp", password, "createDirectoryInGuest", vmx_file, guest_dir,
            sensitive=True, timeout=60, accepted=(0, 1),
        )
        try:
            vm.vmrun(
                cfg, "-gu", user, "-gp", password, "copyFileFromHostToGuest", vmx_file,
                setup_file, guest_path, sensitive=True, timeout=120,
            )
            if suffix == ".ps1":
                prog = s2.POWERSHELL_GUEST_EXE
                pargs = ("-NoProfile", "-NonInteractive", "-ExecutionPolicy", "RemoteSigned", "-File", guest_path)
            elif suffix in (".bat", ".cmd"):
                prog = r"C:\Windows\System32\cmd.exe"
                pargs = ("/c", guest_path)
            else:
                prog = guest_path
                pargs = ()
            vm.vmrun(
                cfg, "-gu", user, "-gp", password, "runProgramInGuest", vmx_file,
                prog, *pargs, sensitive=True, timeout=timeout,
            )
        finally:
            try:
                vm.vmrun(
                    cfg, "-gu", user, "-gp", password, "runProgramInGuest", vmx_file,
                    s2.POWERSHELL_GUEST_EXE, "-NoProfile", "-ExecutionPolicy", "RemoteSigned", "-Command",
                    f"Remove-Item -LiteralPath '{guest_dir}' -Recurse -Force -ErrorAction SilentlyContinue",
                    sensitive=True, timeout=120, accepted=(0, 1),
                )
            except PlatformError:
                pass
    else:
        guest_dir = "/tmp/dfir_setup"
        guest_path = f"{guest_dir}/{setup_file.name}"
        vm.vmrun(
            cfg, "-gu", user, "-gp", password, "createDirectoryInGuest", vmx_file, guest_dir,
            sensitive=True, timeout=60, accepted=(0, 1),
        )
        try:
            vm.vmrun(
                cfg, "-gu", user, "-gp", password, "copyFileFromHostToGuest", vmx_file,
                setup_file, guest_path, sensitive=True, timeout=120,
            )
            prog = "/usr/bin/python3" if suffix == ".py" else "/bin/bash"
            vm.vmrun(
                cfg, "-gu", user, "-gp", password, "runProgramInGuest", vmx_file,
                prog, guest_path, sensitive=True, timeout=timeout,
            )
        finally:
            try:
                vm.vmrun(
                    cfg, "-gu", user, "-gp", password, "runProgramInGuest", vmx_file,
                    "/bin/rm", "-rf", guest_dir, sensitive=True, timeout=60, accepted=(0, 1),
                )
            except PlatformError:
                pass

    return {
        "script_filename": setup_file.name,
        "script_sha256": setup_fp["sha256"],
        "window_utc": {"start": start_utc, "end": _utc_now()},
    }


def init_session(
    cfg: Config,
    *,
    case_id: str,
    template_id: str,
    mode: str = "hybrid",
    title: str | None = None,
    track: str = "enterprise-ir",
    difficulty: str = "intermediate",
    snapshot: str | None = None,
    work_vm_name: str | None = None,
    golden_vm_name: str | None = None,
    splunk_index: str | None = None,
    public_cves: tuple[str, ...] = (),
    setup_script_path: str | None = None,
    noise_spec_path: str | None = None,
    noise_profile: str | None = None,
    noise_seed: int = 2026,
    noise_rounds: int = 1,
    skip_noise: bool = False,
    user: str = "dfiradmin",
    password: str | None = None,
    gui: bool = False,
    boot_timeout: int = 420,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Stage 0-2: Provision isolated clone, inject scenario noise, snapshot pre-incident baseline, pause at HITL gate."""
    case_id = _validate_case_id(case_id)
    if mode not in cap.VALID_MODES:
        raise PlatformError(f"Invalid acquisition mode {mode!r} (expected one of {', '.join(cap.VALID_MODES)})")
    if track not in cap.VALID_TRACKS:
        raise PlatformError(f"Invalid track {track!r}")
    if difficulty not in cap.VALID_DIFFICULTIES:
        raise PlatformError(f"Invalid difficulty {difficulty!r}")
    for cve in public_cves:
        if not cap.CVE_RE.fullmatch(cve):
            raise PlatformError(f"Invalid CVE identifier: {cve!r}")

    template = _resolve_template(cfg, template_id)
    os_family = str(template["os_family"]).lower()
    snapshot_names = template.get("snapshot_names") or []
    default_snap = "clean-monitored" if "clean-monitored" in snapshot_names else template.get("base_snapshot")
    base_snapshot = snapshot or default_snap
    if not base_snapshot:
        raise PlatformError(f"Template {template_id!r} has no default base_snapshot; specify --snapshot")

    instance_name = work_vm_name or _default_work_vm_name(case_id)
    if not SAFE_INSTANCE_RE.fullmatch(instance_name):
        raise PlatformError(f"Invalid work_vm_name: {instance_name!r}")
    resolved_golden = golden_vm_name or _default_golden_vm_name(case_id, os_family)
    if not SAFE_INSTANCE_RE.fullmatch(resolved_golden):
        raise PlatformError(f"Invalid golden_vm_name: {resolved_golden!r}")
    resolved_index = splunk_index or _default_splunk_index(case_id)
    resolved_title = title or f"{case_id} Incident Response Case"

    if noise_spec_path and noise_profile:
        raise PlatformError("Pass either --noise-spec or --noise-profile, not both")

    setup_file: Path | None = None
    setup_sha256: str | None = None
    if setup_script_path:
        setup_file = checked_path(setup_script_path)
        if not setup_file.is_file():
            raise PlatformError(f"Environment setup script missing: {setup_file}")
        setup_sha256 = fingerprint(setup_file)["sha256"]

    # Resolve & validate scenario noise spec (even in dry-run!).
    noise_plan: dict[str, Any] | None = None
    noise_spec: dict[str, Any] | None = None
    noise_source_label: str | None = None
    noise_spec_sha256: str | None = None
    if not skip_noise:
        if noise_spec_path:
            noise_spec = ng.load_noise_spec(noise_spec_path)
            if noise_spec["os_family"] != os_family:
                raise PlatformError(
                    f"Noise spec os_family={noise_spec['os_family']!r} does not match template os_family={os_family!r}"
                )
            noise_plan = ng.build_noise_plan(noise_spec, seed=noise_seed, rounds=noise_rounds)
            noise_source_label = str(Path(noise_spec_path).resolve())
        else:
            chosen_profile = noise_profile or _default_noise_profile(template_id, os_family)
            noise_spec = ng.builtin_profile_spec(chosen_profile, user=user)
            if noise_spec["os_family"] != os_family:
                raise PlatformError(
                    f"Noise profile {chosen_profile!r} ({noise_spec['os_family']}) "
                    f"does not match template os_family={os_family!r}"
                )
            noise_plan = ng.build_noise_plan(chosen_profile, seed=noise_seed, rounds=noise_rounds, user=user)
            noise_source_label = f"profile:{chosen_profile}"
        noise_spec_sha256 = _canonical_spec_sha256(noise_spec)

    stage_dir = _session_dir(cfg, case_id)
    existing_ledger = stage_dir / LEDGER_FILENAME
    if existing_ledger.is_file() and not dry_run:
        raise PlatformError(
            f"Lab pipeline session already exists for {case_id!r}: {existing_ledger} "
            "(use 'status', 'reset-baseline', 'finalize', or 'abort')"
        )

    planned_vmx = str(cfg.location("hot", "active_vms") / instance_name / f"{instance_name}.vmx")
    finalize_cmd = (
        f"python lab/orchestrator/lab_pipeline.py finalize --case {case_id} "
        f"--user {user} --write-manifest --archive"
    )

    if dry_run:
        return {
            "dry_run": True,
            "pipeline_version": PIPELINE_VERSION,
            "architecture": ARCHITECTURE_TAG,
            "case_id": case_id,
            "mode": mode,
            "template": {
                "id": template_id,
                "os_family": os_family,
                "base_snapshot": base_snapshot,
                "path": template["path"],
            },
            "work_vm": {"name": instance_name, "planned_vmx": planned_vmx, "gui": gui},
            "golden_vm_name": resolved_golden,
            "splunk_index": resolved_index,
            "public_cves": list(public_cves),
            "environment_setup": (
                {"script_filename": setup_file.name, "script_sha256": setup_sha256} if setup_file else None
            ),
            "noise": None
            if skip_noise
            else {
                "source": noise_source_label,
                "scenario_id": noise_spec["scenario_id"],
                "spec_sha256": noise_spec_sha256,
                "persona": noise_spec["persona"],
                "approved_change_tickets": noise_spec["approved_change_tickets"],
                "planned_steps": len(noise_plan["steps"]),
                "seed": noise_seed,
                "rounds": noise_rounds,
            },
            "planned_transitions": [
                "INIT",
                "PROVISIONED",
                "BASELINE_READY" if not skip_noise else "PROVISIONED(skip_noise)",
                "AWAITING_HUMAN_SIMULATION",
            ],
            "pre_incident_snapshot": PRE_INCIDENT_SNAPSHOT,
            "next_command": finalize_cmd,
        }

    resolved_user, resolved_password = creds.resolve_credentials(
        cfg,
        template_id,
        user=user,
        password=password,
        required=(not skip_noise or setup_file is not None),
    )
    user = resolved_user or user

    created_at = _utc_now()
    ledger: dict[str, Any] = {
        "schema_version": 1,
        "pipeline_version": PIPELINE_VERSION,
        "architecture": ARCHITECTURE_TAG,
        "case_id": case_id,
        "title": resolved_title,
        "mode": mode,
        "track": track,
        "difficulty": difficulty,
        "public_cves": list(public_cves),
        "based_on_real_world": bool(public_cves),
        "splunk_index": resolved_index,
        "created_at_utc": created_at,
        "updated_at_utc": created_at,
        "state": "INIT",
        "template": {
            "id": template_id,
            "os_family": os_family,
            "base_snapshot": base_snapshot,
            "source_vmx": template["path"],
        },
        "work_vm": {
            "name": instance_name,
            "vmx": None,
            "user": user,
            "golden_vm_name": resolved_golden,
            "pre_incident_snapshot": PRE_INCIDENT_SNAPSHOT,
        },
        "baseline_noise": {
            "skipped": bool(skip_noise),
            "source": noise_source_label,
            "scenario_id": noise_spec["scenario_id"] if noise_spec else None,
            "spec_sha256": noise_spec_sha256,
            "seed": noise_seed,
            "rounds": noise_rounds,
            "persona": noise_spec["persona"] if noise_spec else None,
            "approved_change_tickets": noise_spec["approved_change_tickets"] if noise_spec else [],
            "manifest_path": None,
            "window_utc": {"start": None, "end": None},
        },
        "human_simulation_gate": {
            "responsibility": "human-operator-isolated-lab",
            "ai_offensive_code_used": False,
            "window_utc": {"start": None, "end": None},
        },
        "transitions": [],
    }
    _record_transition(ledger, "INIT", f"Initialized production session for {case_id} ({mode})")
    _atomic_write_json(existing_ledger, ledger)

    # Stage 0: Linked Clone + Boot + Guest RPC readiness
    clone_vmx = vm.clone(cfg, template_id, instance_name, snapshot=base_snapshot)
    ledger["work_vm"]["vmx"] = str(clone_vmx)
    vm.vmrun(cfg, "start", clone_vmx, "gui" if gui else "nogui", timeout=300)
    rpc_info: dict[str, Any] = {"ready": False, "skipped": True}
    if resolved_password:
        rpc_info = wait_for_guest_rpc(
            cfg,
            clone_vmx,
            user=user,
            password=resolved_password,
            timeout_s=boot_timeout,
        )
    _record_transition(
        ledger,
        "PROVISIONED",
        f"Linked clone {instance_name} booted from {template_id}@{base_snapshot}",
        {"vmx": str(clone_vmx), "rpc": rpc_info},
    )
    _atomic_write_json(existing_ledger, ledger)

    # Stage 0.5: Optional scenario-specific service/application environment provisioning
    if setup_file is not None and resolved_password:
        setup_info = _run_guest_setup_script(
            cfg,
            clone_vmx,
            os_family,
            setup_file,
            user=user,
            password=resolved_password,
        )
        ledger["environment_setup"] = setup_info
        _record_transition(
            ledger,
            "PROVISIONED",
            f"Provisioned scenario environment via {setup_file.name}",
            {"script_sha256": setup_info["script_sha256"]},
        )
        _atomic_write_json(existing_ledger, ledger)

    # Stage 1: Benign corporate baseline noise injection
    if not skip_noise and noise_plan is not None:
        noise_manifest_path = stage_dir / NOISE_MANIFEST_FILENAME
        noise_start = _utc_now()
        noise_result = ng.run_noise(
            cfg,
            noise_plan,
            vmx=clone_vmx,
            user=user,
            password=resolved_password,
            dry_run=False,
            output_manifest=noise_manifest_path,
        )
        noise_end = _utc_now()
        ledger["baseline_noise"]["manifest_path"] = str(noise_manifest_path)
        ledger["baseline_noise"]["window_utc"] = {"start": noise_start, "end": noise_end}
        ledger["baseline_noise"]["steps_executed"] = len(noise_result["manifest"]["steps"])
        _record_transition(
            ledger,
            "BASELINE_READY",
            f"Executed {len(noise_result['manifest']['steps'])} benign baseline activities ({noise_source_label})",
            {"spec_sha256": noise_spec_sha256, "manifest": str(noise_manifest_path)},
        )
        _atomic_write_json(existing_ledger, ledger)

    # Stage 2 Gate: Take clean pre-incident-baseline snapshot & pause for human operator
    vm.vmrun(cfg, "snapshot", clone_vmx, PRE_INCIDENT_SNAPSHOT, timeout=300)
    sim_start = _utc_now()
    ledger["human_simulation_gate"]["window_utc"]["start"] = sim_start
    _record_transition(
        ledger,
        "AWAITING_HUMAN_SIMULATION",
        f"Captured {PRE_INCIDENT_SNAPSHOT} snapshot; paused at Human-in-the-Loop simulation gate",
        {"snapshot": PRE_INCIDENT_SNAPSHOT},
    )
    _atomic_write_json(existing_ledger, ledger)

    pcap_preview: dict[str, Any] | None = None
    try:
        pcap_preview = cap.build_pcap_helper(cfg, case_id=case_id, list_interfaces=False)
    except PlatformError:
        pcap_preview = None

    return {
        "dry_run": False,
        "ledger_path": str(existing_ledger),
        "ledger": ledger,
        "operator_handoff": {
            "state": "AWAITING_HUMAN_SIMULATION",
            "work_vm_name": instance_name,
            "work_vmx": str(clone_vmx),
            "pre_incident_snapshot": PRE_INCIDENT_SNAPSHOT,
            "optional_pcap_command": pcap_preview.get("shell_preview") if pcap_preview else None,
            "retry_baseline_command": f"python lab/orchestrator/lab_pipeline.py reset-baseline --case {case_id}",
            "finalize_command": finalize_cmd,
            "abort_command": f"python lab/orchestrator/lab_pipeline.py abort --case {case_id}",
        },
    }


def session_status(cfg: Config, case_id: str | None = None) -> dict[str, Any]:
    """Inspect one or all lab production session ledgers alongside live VM state."""
    active_vms = vm.running(cfg)
    if case_id:
        ledgers = [load_ledger(cfg, case_id)]
    else:
        staging_root = cfg.location("hot", "staging")
        ledgers = []
        if staging_root.is_dir():
            for file in sorted(staging_root.glob(f"*/{LEDGER_FILENAME}")):
                try:
                    data = json.loads(file.read_text(encoding="utf-8"))
                    if isinstance(data, dict) and data.get("case_id"):
                        ledgers.append(data)
                except (OSError, ValueError):
                    continue

    items = []
    for ledger in ledgers:
        vmx_str = ledger.get("work_vm", {}).get("vmx")
        vm_running = bool(vmx_str and Path(vmx_str).resolve() in active_vms)
        cid = ledger["case_id"]
        state = ledger["state"]
        next_hint = {
            "AWAITING_HUMAN_SIMULATION": f"python lab/orchestrator/lab_pipeline.py finalize --case {cid} --write-manifest --archive",
            "ACQUIRED": f"python lab/orchestrator/lab_pipeline.py finalize --case {cid} --write-manifest --archive",
            "PUBLISHED": f"Case {cid} published. Run 'abort --case {cid}' if temporary Hot clone still needs cleanup.",
        }.get(state, f"Session is in state {state}")
        items.append(
            {
                "case_id": cid,
                "state": state,
                "mode": ledger.get("mode"),
                "work_vm_name": ledger.get("work_vm", {}).get("name"),
                "work_vm_running": vm_running,
                "baseline_window_utc": ledger.get("baseline_noise", {}).get("window_utc"),
                "human_simulation_window_utc": ledger.get("human_simulation_gate", {}).get("window_utc"),
                "approved_change_tickets": len(ledger.get("baseline_noise", {}).get("approved_change_tickets", [])),
                "updated_at_utc": ledger.get("updated_at_utc"),
                "next_hint": next_hint,
            }
        )
    return {"sessions": items, "count": len(items)}


def reset_baseline(
    cfg: Config,
    *,
    case_id: str,
    gui: bool = False,
    password: str | None = None,
    boot_timeout: int = 420,
) -> dict[str, Any]:
    """Revert the active lab clone back to pre-incident-baseline to cleanly retry manual simulation."""
    ledger = load_ledger(cfg, case_id)
    vmx_str = ledger.get("work_vm", {}).get("vmx")
    if not vmx_str or not Path(vmx_str).is_file():
        raise PlatformError(f"Working VM configuration missing for {case_id!r}: {vmx_str}")
    work_vmx = Path(vmx_str)
    snap = ledger["work_vm"].get("pre_incident_snapshot") or PRE_INCIDENT_SNAPSHOT

    vm.vmrun(cfg, "revertToSnapshot", work_vmx, snap, timeout=300)
    if work_vmx.resolve() not in vm.running(cfg):
        vm.vmrun(cfg, "start", work_vmx, "gui" if gui else "nogui", timeout=300)

    resolved_pw = _resolve_password(password)
    rpc_info: dict[str, Any] = {"ready": False, "skipped": True}
    if resolved_pw:
        rpc_info = wait_for_guest_rpc(
            cfg,
            work_vmx,
            user=ledger["work_vm"].get("user") or "dfiradmin",
            password=resolved_pw,
            timeout_s=boot_timeout,
        )

    sim_start = _utc_now()
    ledger["human_simulation_gate"]["window_utc"] = {"start": sim_start, "end": None}
    _record_transition(
        ledger,
        "AWAITING_HUMAN_SIMULATION",
        f"Reverted working VM to {snap} for clean retry",
        {"snapshot": snap, "rpc": rpc_info},
    )
    _atomic_write_json(ledger_path(cfg, case_id), ledger)
    return {"case_id": case_id, "state": ledger["state"], "snapshot": snap, "window_start_utc": sim_start}


def _resolve_stage2_plan_from_args(
    cfg: Config,
    *,
    os_family: str,
    stage2_plan_path: str | None = None,
    stage2_adapter: str | None = None,
    atomic_spec: str | None = None,
    caldera_url: str = "http://127.0.0.1:8888",
    caldera_adversary_id: str | None = None,
    caldera_group: str = "red",
    caldera_planner: str = "atomic",
    caldera_source: str | None = None,
    caldera_timeout: int = 300,
    hook_script: str | None = None,
    hook_target: str = "guest",
    hook_args: tuple[str, ...] = (),
    hook_timeout: int = 300,
    case_id: str = "case",
) -> dict[str, Any]:
    if stage2_plan_path:
        return s2.load_stage2_plan(cfg, stage2_plan_path, expected_os=os_family, verify_catalog=True)
    if not stage2_adapter:
        raise PlatformError("Specify either --stage2-plan or --stage2-adapter (atomic, caldera, or hook)")
    if stage2_adapter == "atomic":
        if not atomic_spec:
            raise PlatformError("--atomic-spec (e.g. T1082:1,T1016:1) is required when --stage2-adapter atomic")
        raw = {
            "plan_id": f"{case_id.lower()}-atomic",
            "adapter": "atomic",
            "os_family": os_family,
            "atomic_tests": s2.parse_atomic_spec_string(atomic_spec),
        }
        return s2.validate_stage2_plan(cfg, raw, expected_os=os_family, verify_catalog=True)
    if stage2_adapter == "caldera":
        if not caldera_adversary_id:
            raise PlatformError("--caldera-adversary-id is required when --stage2-adapter caldera")
        cal: dict[str, Any] = {
            "url": caldera_url,
            "adversary_id": caldera_adversary_id,
            "group": caldera_group,
            "planner": caldera_planner,
            "timeout_seconds": caldera_timeout,
        }
        if caldera_source:
            cal["source"] = caldera_source
        raw = {"plan_id": f"{case_id.lower()}-caldera", "adapter": "caldera", "os_family": os_family, "caldera": cal}
        return s2.validate_stage2_plan(cfg, raw, expected_os=os_family, verify_catalog=False)
    if stage2_adapter == "hook":
        if not hook_script:
            raise PlatformError("--hook-script is required when --stage2-adapter hook")
        raw = {
            "plan_id": f"{case_id.lower()}-hook",
            "adapter": "hook",
            "os_family": os_family,
            "hook": {
                "script_path": str(Path(hook_script)),
                "target": hook_target,
                "args": list(hook_args),
                "timeout_seconds": hook_timeout,
            },
        }
        return s2.validate_stage2_plan(cfg, raw, expected_os=os_family, verify_catalog=False)
    raise PlatformError(f"Unsupported --stage2-adapter: {stage2_adapter!r}")


def run_stage2_session(
    cfg: Config,
    *,
    case_id: str,
    stage2_plan_path: str | None = None,
    stage2_adapter: str | None = None,
    atomic_spec: str | None = None,
    caldera_url: str = "http://127.0.0.1:8888",
    caldera_adversary_id: str | None = None,
    caldera_api_key: str | None = None,
    caldera_group: str = "red",
    caldera_planner: str = "atomic",
    caldera_source: str | None = None,
    caldera_timeout: int = 300,
    hook_script: str | None = None,
    hook_target: str = "guest",
    hook_args: tuple[str, ...] = (),
    hook_timeout: int = 300,
    user: str | None = None,
    password: str | None = None,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Stage 2 (Automated): Execute a validated atomic/caldera/hook plan against an initialized lab session."""
    ledger = load_ledger(cfg, case_id)
    if ledger["state"] not in ("AWAITING_HUMAN_SIMULATION", "SIMULATION_COMPLETED"):
        raise PlatformError(
            f"Cannot run Stage 2 for {case_id!r} from state {ledger['state']!r} "
            "(expected AWAITING_HUMAN_SIMULATION or SIMULATION_COMPLETED)"
        )
    os_family = ledger["template"]["os_family"]
    work_vmx = ledger["work_vm"].get("vmx")
    effective_user = user or ledger["work_vm"].get("user") or "dfiradmin"

    plan = _resolve_stage2_plan_from_args(
        cfg,
        os_family=os_family,
        stage2_plan_path=stage2_plan_path,
        stage2_adapter=stage2_adapter,
        atomic_spec=atomic_spec,
        caldera_url=caldera_url,
        caldera_adversary_id=caldera_adversary_id,
        caldera_group=caldera_group,
        caldera_planner=caldera_planner,
        caldera_source=caldera_source,
        caldera_timeout=caldera_timeout,
        hook_script=hook_script,
        hook_target=hook_target,
        hook_args=hook_args,
        hook_timeout=hook_timeout,
        case_id=case_id,
    )

    if dry_run:
        preview = s2.execute_stage2_plan(
            cfg,
            plan,
            case_id=case_id,
            vmx=work_vmx,
            user=effective_user,
            password=password,
            caldera_api_key=caldera_api_key,
            dry_run=True,
        )
        return {"dry_run": True, "case_id": case_id, "stage2_plan": plan, "preview": preview}

    _record_transition(
        ledger,
        "STAGE2_RUNNING",
        f"Starting automated Stage 2 ({plan['adapter']}: {plan['plan_id']})",
        {"adapter": plan["adapter"], "plan_id": plan["plan_id"]},
    )
    _atomic_write_json(ledger_path(cfg, case_id), ledger)

    s2_result = s2.execute_stage2_plan(
        cfg,
        plan,
        case_id=case_id,
        vmx=work_vmx,
        user=effective_user,
        password=password,
        caldera_api_key=caldera_api_key,
        dry_run=False,
    )

    ledger["stage2_execution"] = {
        "automated": True,
        "adapter": s2_result["adapter"],
        "plan_id": s2_result["plan_id"],
        "plan_sha256": s2_result["plan_sha256"],
        "window_utc": s2_result["window_utc"],
        "steps_executed": len(s2_result.get("steps") or []),
        "steps": s2_result.get("steps") or [],
        "execution_log_path": s2_result.get("execution_log_path"),
        "atomic_csv_path": s2_result.get("atomic_csv_path"),
        "caldera_report_path": s2_result.get("caldera_report_path"),
        "provenance_meta": s2_result.get("provenance_meta") or {},
    }
    ledger["human_simulation_gate"]["window_utc"] = s2_result["window_utc"]
    _record_transition(
        ledger,
        "SIMULATION_COMPLETED",
        f"Completed automated Stage 2 ({s2_result['adapter']}, {len(s2_result.get('steps') or [])} steps)",
        {"adapter": s2_result["adapter"], "plan_sha256": s2_result["plan_sha256"]},
    )
    _atomic_write_json(ledger_path(cfg, case_id), ledger)
    return {
        "dry_run": False,
        "case_id": case_id,
        "state": ledger["state"],
        "stage2_result": s2_result,
    }


def _build_provenance_record(
    ledger: dict[str, Any],
    capture_result: dict[str, Any],
    *,
    triage_method: str,
    capture_memory: bool,
) -> dict[str, Any]:
    s2_exec = ledger.get("stage2_execution")
    arch = AUTOMATED_ARCHITECTURE_TAG if s2_exec else ARCHITECTURE_TAG
    record: dict[str, Any] = {
        "schema_version": 1,
        "pipeline_version": PIPELINE_VERSION,
        "architecture": arch,
        "generated_at_utc": _utc_now(),
        "case_id": ledger["case_id"],
        "title": ledger.get("title"),
        "acquisition_mode": ledger["mode"],
        "base_template": ledger["template"],
        "baseline_noise": ledger["baseline_noise"],
        "human_simulation_gate": {
            **ledger["human_simulation_gate"],
            "public_cves": ledger.get("public_cves", []),
            "pre_incident_snapshot": ledger["work_vm"].get("pre_incident_snapshot"),
        },
        "acquisition": {
            "order_of_volatility_enforced": True,
            "pre_triage_snapshot_isolated": bool(
                ledger["mode"] == "hybrid" and triage_method != "none"
            ),
            "triage_method": triage_method,
            "memory_captured": bool(capture_memory and ledger["mode"] != "live_acquisition"),
            "artifacts": [
                {
                    "id": a.get("id"),
                    "type": a.get("type"),
                    "filename": a.get("filename"),
                    "size_bytes": a.get("size_bytes"),
                    "md5": a.get("md5"),
                    "sha256": a.get("sha256"),
                }
                for a in capture_result.get("artifacts", [])
            ],
            "golden_vms": capture_result.get("golden_vms", []),
            "splunk_ingest": capture_result.get("ingest_result"),
            "archived": bool(capture_result.get("archived", False)),
            "manifest_path": capture_result.get("manifest_path"),
        },
        "state_transitions": ledger.get("transitions", []),
    }
    if ledger.get("environment_setup"):
        record["environment_setup"] = ledger["environment_setup"]
    if s2_exec:
        record["stage2_execution"] = s2_exec
    return record


def finalize_session(
    cfg: Config,
    *,
    case_id: str,
    user: str | None = None,
    password: str | None = None,
    triage_method: str | None = None,
    kape_target: str = "!SANS_Triage",
    extra_paths: tuple[str, ...] = (),
    capture_memory: bool = False,
    verify_vol3: bool = False,
    pcap: str | None = None,
    disk_image: str | None = None,
    ingest_splunk: bool = False,
    export_splunk: bool = False,
    archive: bool = False,
    clean_hot: bool = False,
    cold: bool = False,
    write_manifest: bool = False,
    manifest_dir: str | None = None,
    status: str = "draft",
    snapshot_name: str = "post-incident",
    destroy_work_vm: bool = False,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Stage 3-5: Close HITL window, run RFC 3227 full-stack acquisition, write build_provenance.json, optional cleanup."""
    ledger = load_ledger(cfg, case_id)
    if ledger["state"] not in ("AWAITING_HUMAN_SIMULATION", "SIMULATION_COMPLETED", "ACQUIRED"):
        raise PlatformError(
            f"Cannot finalize session {case_id!r} from state {ledger['state']!r} "
            "(expected AWAITING_HUMAN_SIMULATION, SIMULATION_COMPLETED, or ACQUIRED)"
        )

    os_family = ledger["template"]["os_family"]
    work_vmx = ledger["work_vm"].get("vmx")
    if not work_vmx:
        raise PlatformError(f"Working VM path missing from ledger for {case_id!r}")
    effective_user = user or ledger["work_vm"].get("user") or "dfiradmin"
    effective_triage = triage_method or (
        "none" if ledger["mode"] == "live_acquisition" else ("kape" if os_family == "windows" else "native")
    )

    sim_end = _utc_now()
    opts = cap.CaptureOptions(
        case_id=case_id,
        mode=ledger["mode"],
        title=ledger.get("title"),
        track=ledger.get("track", "enterprise-ir"),
        difficulty=ledger.get("difficulty", "intermediate"),
        status=status,
        vmx=work_vmx,
        os_family=os_family,
        vm_name=ledger["work_vm"].get("golden_vm_name"),
        user=effective_user,
        password=password,
        triage_method=effective_triage,
        kape_target=kape_target,
        extra_paths=extra_paths,
        capture_memory=capture_memory,
        verify_vol3=verify_vol3,
        pcap=pcap,
        disk_image=disk_image,
        splunk_index=ledger.get("splunk_index"),
        ingest_splunk=ingest_splunk,
        export_splunk=export_splunk,
        snapshot_name=snapshot_name,
        archive=archive,
        clean_hot=clean_hot,
        cold=cold,
        write_manifest=write_manifest,
        manifest_dir=manifest_dir,
        based_on_real_world=bool(ledger.get("based_on_real_world")),
        public_cves=tuple(ledger.get("public_cves", ())),
        dry_run=dry_run,
    )

    capture_result = cap.run_capture(cfg, opts)
    if dry_run:
        return {
            "dry_run": True,
            "case_id": case_id,
            "current_state": ledger["state"],
            "planned_next_state": "PUBLISHED" if write_manifest else "ACQUIRED",
            "capture_plan": capture_result,
            "will_destroy_work_vm": bool(destroy_work_vm),
        }

    ledger["human_simulation_gate"]["window_utc"]["end"] = sim_end
    target_state = "PUBLISHED" if write_manifest else "ACQUIRED"
    _record_transition(
        ledger,
        target_state,
        f"Completed RFC 3227 acquisition ({ledger['mode']}, {len(capture_result.get('artifacts', []))} artifacts)",
        {
            "archived": bool(capture_result.get("archived")),
            "golden_vms": len(capture_result.get("golden_vms", [])),
            "manifest_path": capture_result.get("manifest_path"),
        },
    )

    provenance = _build_provenance_record(
        ledger,
        capture_result,
        triage_method=effective_triage,
        capture_memory=capture_memory,
    )

    prov_path = (
        Path(capture_result["manifest_path"]).parent / PROVENANCE_FILENAME
        if capture_result.get("manifest_path")
        else _session_dir(cfg, case_id) / PROVENANCE_FILENAME
    )
    _atomic_write_json(prov_path, provenance)

    # Persist updated ledger unless Hot staging was completely cleaned by storage_sync.
    lpath = ledger_path(cfg, case_id)
    if not clean_hot:
        _atomic_write_json(lpath, ledger)

    work_vm_destroyed = False
    if destroy_work_vm:
        work_name = ledger["work_vm"]["name"]
        vm_dir = cfg.location("hot", "active_vms") / work_name
        if vm_dir.exists():
            vm.destroy(cfg, work_name)
            work_vm_destroyed = True

    return {
        "dry_run": False,
        "case_id": case_id,
        "state": target_state,
        "provenance_path": str(prov_path),
        "provenance": provenance,
        "capture_result": capture_result,
        "work_vm_destroyed": work_vm_destroyed,
    }


def abort_session(cfg: Config, *, case_id: str) -> dict[str, Any]:
    """Stop & destroy temporary Hot working clone and delete Hot staging directory for a case."""
    case_id = _validate_case_id(case_id)
    stage_dir = _session_dir(cfg, case_id)
    work_name = _default_work_vm_name(case_id)
    work_vmx: Path | None = None

    if (stage_dir / LEDGER_FILENAME).is_file():
        try:
            ledger = load_ledger(cfg, case_id)
            work_name = ledger.get("work_vm", {}).get("name") or work_name
            if ledger.get("work_vm", {}).get("vmx"):
                work_vmx = Path(ledger["work_vm"]["vmx"])
        except PlatformError:
            pass

    vm_removed = False
    vm_dir = cfg.location("hot", "active_vms") / work_name
    if vm_dir.exists():
        vm.destroy(cfg, work_name)
        vm_removed = True

    staging_removed = False
    if stage_dir.exists():
        remove_tree(cfg.location("hot", "staging"), stage_dir)
        staging_removed = True

    return {
        "case_id": case_id,
        "aborted": True,
        "work_vm_name": work_name,
        "work_vm_removed": vm_removed,
        "staging_removed": staging_removed,
    }


def build_case_unattended(
    cfg: Config,
    *,
    case_id: str,
    template_id: str,
    mode: str = "hybrid",
    title: str | None = None,
    track: str = "enterprise-ir",
    difficulty: str = "intermediate",
    snapshot: str | None = None,
    work_vm_name: str | None = None,
    golden_vm_name: str | None = None,
    splunk_index: str | None = None,
    public_cves: tuple[str, ...] = (),
    setup_script_path: str | None = None,
    noise_spec_path: str | None = None,
    noise_profile: str | None = None,
    noise_seed: int = 2026,
    noise_rounds: int = 1,
    skip_noise: bool = False,
    stage2_plan_path: str | None = None,
    stage2_adapter: str | None = None,
    atomic_spec: str | None = None,
    caldera_url: str = "http://127.0.0.1:8888",
    caldera_adversary_id: str | None = None,
    caldera_api_key: str | None = None,
    caldera_group: str = "red",
    caldera_planner: str = "atomic",
    caldera_source: str | None = None,
    caldera_timeout: int = 300,
    hook_script: str | None = None,
    hook_target: str = "guest",
    hook_args: tuple[str, ...] = (),
    hook_timeout: int = 300,
    settle_seconds: int = 5,
    triage_method: str | None = None,
    kape_target: str = "!SANS_Triage",
    extra_paths: tuple[str, ...] = (),
    capture_memory: bool = False,
    verify_vol3: bool = False,
    pcap: str | None = None,
    disk_image: str | None = None,
    ingest_splunk: bool = False,
    export_splunk: bool = False,
    archive: bool = False,
    clean_hot: bool = False,
    cold: bool = False,
    write_manifest: bool = False,
    manifest_dir: str | None = None,
    status: str = "draft",
    snapshot_name: str = "post-incident",
    destroy_work_vm: bool = False,
    user: str = "dfiradmin",
    password: str | None = None,
    gui: bool = False,
    boot_timeout: int = 420,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Single-command unattended 6-stage build: Stage 0 -> 1 (Noise) -> 2 (Adapter) -> 3-5 (Acquire/Ingest/Archive)."""
    template = _resolve_template(cfg, template_id)
    os_family = str(template["os_family"]).lower()

    # Validate Stage 2 plan BEFORE booting any VM (fail fast!).
    validated_s2 = _resolve_stage2_plan_from_args(
        cfg,
        os_family=os_family,
        stage2_plan_path=stage2_plan_path,
        stage2_adapter=stage2_adapter,
        atomic_spec=atomic_spec,
        caldera_url=caldera_url,
        caldera_adversary_id=caldera_adversary_id,
        caldera_group=caldera_group,
        caldera_planner=caldera_planner,
        caldera_source=caldera_source,
        caldera_timeout=caldera_timeout,
        hook_script=hook_script,
        hook_target=hook_target,
        hook_args=hook_args,
        hook_timeout=hook_timeout,
        case_id=case_id,
    )
    merged_cves = tuple(dict.fromkeys([*public_cves, *(validated_s2.get("public_cves") or [])]))

    if dry_run:
        init_preview = init_session(
            cfg,
            case_id=case_id,
            template_id=template_id,
            mode=mode,
            title=title,
            track=track,
            difficulty=difficulty,
            snapshot=snapshot,
            work_vm_name=work_vm_name,
            golden_vm_name=golden_vm_name,
            splunk_index=splunk_index,
            public_cves=merged_cves,
            setup_script_path=setup_script_path,
            noise_spec_path=noise_spec_path,
            noise_profile=noise_profile,
            noise_seed=noise_seed,
            noise_rounds=noise_rounds,
            skip_noise=skip_noise,
            user=user,
            password=password,
            gui=gui,
            boot_timeout=boot_timeout,
            dry_run=True,
        )
        s2_preview = s2.execute_stage2_plan(cfg, validated_s2, case_id=case_id, dry_run=True)
        return {
            "dry_run": True,
            "architecture": AUTOMATED_ARCHITECTURE_TAG,
            "case_id": case_id,
            "mode": mode,
            "stage0_1_init": init_preview,
            "stage2_execution": s2_preview,
            "planned_transitions": [
                "INIT",
                "PROVISIONED",
                "BASELINE_READY" if not skip_noise else "PROVISIONED(skip_noise)",
                "AWAITING_HUMAN_SIMULATION",
                "STAGE2_RUNNING",
                "SIMULATION_COMPLETED",
                "PUBLISHED" if write_manifest else "ACQUIRED",
            ],
            "will_destroy_work_vm": bool(destroy_work_vm),
        }

    init_res = init_session(
        cfg,
        case_id=case_id,
        template_id=template_id,
        mode=mode,
        title=title,
        track=track,
        difficulty=difficulty,
        snapshot=snapshot,
        work_vm_name=work_vm_name,
        golden_vm_name=golden_vm_name,
        splunk_index=splunk_index,
        public_cves=merged_cves,
        setup_script_path=setup_script_path,
        noise_spec_path=noise_spec_path,
        noise_profile=noise_profile,
        noise_seed=noise_seed,
        noise_rounds=noise_rounds,
        skip_noise=skip_noise,
        user=user,
        password=password,
        gui=gui,
        boot_timeout=boot_timeout,
        dry_run=False,
    )

    s2_res = run_stage2_session(
        cfg,
        case_id=case_id,
        stage2_plan_path=stage2_plan_path,
        stage2_adapter=stage2_adapter,
        atomic_spec=atomic_spec,
        caldera_url=caldera_url,
        caldera_adversary_id=caldera_adversary_id,
        caldera_api_key=caldera_api_key,
        caldera_group=caldera_group,
        caldera_planner=caldera_planner,
        caldera_source=caldera_source,
        caldera_timeout=caldera_timeout,
        hook_script=hook_script,
        hook_target=hook_target,
        hook_args=hook_args,
        hook_timeout=hook_timeout,
        user=user,
        password=password,
        dry_run=False,
    )

    if settle_seconds > 0:
        time.sleep(settle_seconds)

    fin_res = finalize_session(
        cfg,
        case_id=case_id,
        user=user,
        password=password,
        triage_method=triage_method,
        kape_target=kape_target,
        extra_paths=extra_paths,
        capture_memory=capture_memory,
        verify_vol3=verify_vol3,
        pcap=pcap,
        disk_image=disk_image,
        ingest_splunk=ingest_splunk,
        export_splunk=export_splunk,
        archive=archive,
        clean_hot=clean_hot,
        cold=cold,
        write_manifest=write_manifest,
        manifest_dir=manifest_dir,
        status=status,
        snapshot_name=snapshot_name,
        destroy_work_vm=destroy_work_vm,
        dry_run=False,
    )

    return {
        "dry_run": False,
        "architecture": AUTOMATED_ARCHITECTURE_TAG,
        "case_id": case_id,
        "state": fin_res["state"],
        "init_result": init_res,
        "stage2_result": s2_res["stage2_result"],
        "finalize_result": fin_res,
        "provenance_path": fin_res["provenance_path"],
        "work_vm_destroyed": fin_res["work_vm_destroyed"],
    }


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest="command", required=True)

    p_init = sub.add_parser("init", help="Provision base clone, inject baseline noise, snapshot & pause at HITL gate")
    p_init.add_argument("--case", required=True, help="Case ID (e.g. IR-02)")
    p_init.add_argument("--template", required=True, help="Base VM template ID from config/images_catalog.yaml")
    p_init.add_argument("--mode", choices=cap.VALID_MODES, default="hybrid")
    p_init.add_argument("--title", help="Case title")
    p_init.add_argument("--track", choices=cap.VALID_TRACKS, default="enterprise-ir")
    p_init.add_argument("--difficulty", choices=cap.VALID_DIFFICULTIES, default="intermediate")
    p_init.add_argument("--snapshot", help="Override template base snapshot")
    p_init.add_argument("--work-vm-name", help="Custom temporary Hot working Linked Clone name")
    p_init.add_argument("--golden-vm-name", help="Target post-incident Golden VM name")
    p_init.add_argument("--splunk-index", help="Target Splunk index (default: case_<case_id>)")
    p_init.add_argument("--public-cve", action="append", default=[], dest="public_cves", help="Public CVE ID (repeatable)")
    p_init.add_argument("--setup-script", help="Stage 0.5 guest script to provision scenario apps/services before baseline")
    p_init.add_argument("--noise-spec", help="Path to YAML/JSON scenario persona noise spec")
    p_init.add_argument("--noise-profile", choices=ng.BUILTIN_PROFILES, help="Built-in noise profile")
    p_init.add_argument("--noise-seed", type=int, default=2026)
    p_init.add_argument("--noise-rounds", type=int, default=1)
    p_init.add_argument("--skip-noise", action="store_true", help="Skip baseline noise injection")
    p_init.add_argument("--user", default="dfiradmin", help="Guest OS username (default: dfiradmin)")
    p_init.add_argument("--password", help="Guest OS password (or set DFIR_GUEST_PASSWORD)")
    p_init.add_argument("--gui", action="store_true", help="Open VMware Workstation GUI on boot")
    p_init.add_argument("--boot-timeout", type=int, default=420)
    p_init.add_argument("--dry-run", action="store_true", help="Validate spec & print planned workflow without booting VM")

    p_st = sub.add_parser("status", help="Inspect one or all lab pipeline sessions")
    p_st.add_argument("--case", help="Case ID to inspect (omit or pass --all for all sessions)")
    p_st.add_argument("--all", action="store_true", help="List all active lab pipeline sessions")

    p_rst = sub.add_parser("reset-baseline", help="Revert working VM back to pre-incident-baseline snapshot")
    p_rst.add_argument("--case", required=True, help="Case ID")
    p_rst.add_argument("--gui", action="store_true")
    p_rst.add_argument("--password", help="Optional guest password to verify RPC after revert")
    p_rst.add_argument("--boot-timeout", type=int, default=420)

    p_fin = sub.add_parser("finalize", help="Close HITL window, run RFC 3227 acquisition, write build_provenance.json")
    p_fin.add_argument("--case", required=True, help="Case ID")
    p_fin.add_argument("--user", help="Override guest username")
    p_fin.add_argument("--password", help="Guest password (or set DFIR_GUEST_PASSWORD)")
    p_fin.add_argument("--triage-method", choices=cap.VALID_TRIAGE_METHODS)
    p_fin.add_argument("--kape-target", default="!SANS_Triage")
    p_fin.add_argument("--extra-path", action="append", default=[], dest="extra_paths")
    p_fin.add_argument("--capture-memory", action="store_true")
    p_fin.add_argument("--verify-vol3", action="store_true")
    p_fin.add_argument("--pcap", help="Optional gateway/host PCAP file to stage and hash")
    p_fin.add_argument("--disk-image", help="Optional .E01/.raw disk image to stage and hash")
    p_fin.add_argument("--ingest-splunk", action="store_true")
    p_fin.add_argument("--export-splunk", action="store_true")
    p_fin.add_argument("--archive", action="store_true")
    p_fin.add_argument("--clean-hot", action="store_true")
    p_fin.add_argument("--cold", action="store_true")
    p_fin.add_argument("--write-manifest", action="store_true")
    p_fin.add_argument("--manifest-dir")
    p_fin.add_argument("--status", choices=cap.VALID_STATUSES, default="draft")
    p_fin.add_argument("--snapshot-name", default="post-incident")
    p_fin.add_argument("--destroy-work-vm", action="store_true", help="Destroy temporary Hot clone after finalize")
    p_fin.add_argument("--dry-run", action="store_true")

    p_ab = sub.add_parser("abort", help="Destroy temporary Hot working clone and staging files for a case")
    p_ab.add_argument("--case", required=True, help="Case ID")

    def _add_stage2_flags(sp: argparse.ArgumentParser) -> None:
        sp.add_argument("--stage2-plan", help="Path to YAML/JSON Stage 2 emulation plan (schemas/stage2_plan.schema.yaml)")
        sp.add_argument("--stage2-adapter", choices=s2.STAGE2_ADAPTERS, help="Inline Stage 2 adapter (atomic|caldera|hook)")
        sp.add_argument("--atomic-spec", help="Compact Atomic tests (e.g. T1082:1,T1016:1)")
        sp.add_argument("--caldera-url", default="http://127.0.0.1:8888")
        sp.add_argument("--caldera-adversary-id", help="MITRE Caldera adversary UUID")
        sp.add_argument("--caldera-api-key", help="MITRE Caldera API key (or set CALDERA_API_KEY)")
        sp.add_argument("--caldera-group", default="red")
        sp.add_argument("--caldera-planner", default="atomic")
        sp.add_argument("--caldera-source")
        sp.add_argument("--caldera-timeout", type=int, default=300)
        sp.add_argument("--hook-script", help="Local scenario script path for --stage2-adapter hook")
        sp.add_argument("--hook-target", choices=("guest", "host"), default="guest")
        sp.add_argument("--hook-arg", action="append", default=[], dest="hook_args")
        sp.add_argument("--hook-timeout", type=int, default=300)

    p_s2 = sub.add_parser("run-stage2", help="Run automated Stage 2 adapter (atomic|caldera|hook) on an initialized session")
    p_s2.add_argument("--case", required=True, help="Case ID")
    p_s2.add_argument("--user", help="Override guest username")
    p_s2.add_argument("--password", help="Guest password (or set DFIR_GUEST_PASSWORD)")
    _add_stage2_flags(p_s2)
    p_s2.add_argument("--dry-run", action="store_true")

    p_bld = sub.add_parser("build", help="Unattended single-command 6-stage build (init -> Stage 2 adapter -> finalize)")
    p_bld.add_argument("--case", required=True, help="Case ID (e.g. IR-02)")
    p_bld.add_argument("--template", required=True, help="Base VM template ID from config/images_catalog.yaml")
    p_bld.add_argument("--mode", choices=cap.VALID_MODES, default="hybrid")
    p_bld.add_argument("--title", help="Case title")
    p_bld.add_argument("--track", choices=cap.VALID_TRACKS, default="enterprise-ir")
    p_bld.add_argument("--difficulty", choices=cap.VALID_DIFFICULTIES, default="intermediate")
    p_bld.add_argument("--snapshot", help="Override template base snapshot")
    p_bld.add_argument("--work-vm-name")
    p_bld.add_argument("--golden-vm-name")
    p_bld.add_argument("--splunk-index")
    p_bld.add_argument("--public-cve", action="append", default=[], dest="public_cves")
    p_bld.add_argument("--setup-script", help="Stage 0.5 guest script to provision scenario apps/services before baseline")
    p_bld.add_argument("--noise-spec")
    p_bld.add_argument("--noise-profile", choices=ng.BUILTIN_PROFILES)
    p_bld.add_argument("--noise-seed", type=int, default=2026)
    p_bld.add_argument("--noise-rounds", type=int, default=1)
    p_bld.add_argument("--skip-noise", action="store_true")
    _add_stage2_flags(p_bld)
    p_bld.add_argument("--settle-seconds", type=int, default=5, help="Wait seconds after Stage 2 for OS log flush")
    p_bld.add_argument("--triage-method", choices=cap.VALID_TRIAGE_METHODS)
    p_bld.add_argument("--kape-target", default="!SANS_Triage")
    p_bld.add_argument("--extra-path", action="append", default=[], dest="extra_paths")
    p_bld.add_argument("--capture-memory", action="store_true")
    p_bld.add_argument("--verify-vol3", action="store_true")
    p_bld.add_argument("--pcap")
    p_bld.add_argument("--disk-image")
    p_bld.add_argument("--ingest-splunk", action="store_true")
    p_bld.add_argument("--export-splunk", action="store_true")
    p_bld.add_argument("--archive", action="store_true")
    p_bld.add_argument("--clean-hot", action="store_true")
    p_bld.add_argument("--cold", action="store_true")
    p_bld.add_argument("--write-manifest", action="store_true")
    p_bld.add_argument("--manifest-dir")
    p_bld.add_argument("--status", choices=cap.VALID_STATUSES, default="draft")
    p_bld.add_argument("--snapshot-name", default="post-incident")
    p_bld.add_argument("--destroy-work-vm", action="store_true")
    p_bld.add_argument("--user", default="dfiradmin")
    p_bld.add_argument("--password")
    p_bld.add_argument("--gui", action="store_true")
    p_bld.add_argument("--boot-timeout", type=int, default=420)
    p_bld.add_argument("--dry-run", action="store_true")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    cfg = Config()
    if args.command == "init":
        res = init_session(
            cfg,
            case_id=args.case,
            template_id=args.template,
            mode=args.mode,
            title=args.title,
            track=args.track,
            difficulty=args.difficulty,
            snapshot=args.snapshot,
            work_vm_name=args.work_vm_name,
            golden_vm_name=args.golden_vm_name,
            splunk_index=args.splunk_index,
            public_cves=tuple(args.public_cves),
            setup_script_path=args.setup_script,
            noise_spec_path=args.noise_spec,
            noise_profile=args.noise_profile,
            noise_seed=args.noise_seed,
            noise_rounds=args.noise_rounds,
            skip_noise=args.skip_noise,
            user=args.user,
            password=args.password,
            gui=args.gui,
            boot_timeout=args.boot_timeout,
            dry_run=args.dry_run,
        )
    elif args.command == "status":
        res = session_status(cfg, case_id=None if args.all else args.case)
    elif args.command == "reset-baseline":
        res = reset_baseline(
            cfg,
            case_id=args.case,
            gui=args.gui,
            password=args.password,
            boot_timeout=args.boot_timeout,
        )
    elif args.command == "finalize":
        res = finalize_session(
            cfg,
            case_id=args.case,
            user=args.user,
            password=args.password,
            triage_method=args.triage_method,
            kape_target=args.kape_target,
            extra_paths=tuple(args.extra_paths),
            capture_memory=args.capture_memory,
            verify_vol3=args.verify_vol3,
            pcap=args.pcap,
            disk_image=args.disk_image,
            ingest_splunk=args.ingest_splunk,
            export_splunk=args.export_splunk,
            archive=args.archive,
            clean_hot=args.clean_hot,
            cold=args.cold,
            write_manifest=args.write_manifest,
            manifest_dir=args.manifest_dir,
            status=args.status,
            snapshot_name=args.snapshot_name,
            destroy_work_vm=args.destroy_work_vm,
            dry_run=args.dry_run,
        )
    elif args.command == "run-stage2":
        res = run_stage2_session(
            cfg,
            case_id=args.case,
            stage2_plan_path=args.stage2_plan,
            stage2_adapter=args.stage2_adapter,
            atomic_spec=args.atomic_spec,
            caldera_url=args.caldera_url,
            caldera_adversary_id=args.caldera_adversary_id,
            caldera_api_key=args.caldera_api_key,
            caldera_group=args.caldera_group,
            caldera_planner=args.caldera_planner,
            caldera_source=args.caldera_source,
            caldera_timeout=args.caldera_timeout,
            hook_script=args.hook_script,
            hook_target=args.hook_target,
            hook_args=tuple(args.hook_args),
            hook_timeout=args.hook_timeout,
            user=args.user,
            password=args.password,
            dry_run=args.dry_run,
        )
    elif args.command == "build":
        res = build_case_unattended(
            cfg,
            case_id=args.case,
            template_id=args.template,
            mode=args.mode,
            title=args.title,
            track=args.track,
            difficulty=args.difficulty,
            snapshot=args.snapshot,
            work_vm_name=args.work_vm_name,
            golden_vm_name=args.golden_vm_name,
            splunk_index=args.splunk_index,
            public_cves=tuple(args.public_cves),
            setup_script_path=args.setup_script,
            noise_spec_path=args.noise_spec,
            noise_profile=args.noise_profile,
            noise_seed=args.noise_seed,
            noise_rounds=args.noise_rounds,
            skip_noise=args.skip_noise,
            stage2_plan_path=args.stage2_plan,
            stage2_adapter=args.stage2_adapter,
            atomic_spec=args.atomic_spec,
            caldera_url=args.caldera_url,
            caldera_adversary_id=args.caldera_adversary_id,
            caldera_api_key=args.caldera_api_key,
            caldera_group=args.caldera_group,
            caldera_planner=args.caldera_planner,
            caldera_source=args.caldera_source,
            caldera_timeout=args.caldera_timeout,
            hook_script=args.hook_script,
            hook_target=args.hook_target,
            hook_args=tuple(args.hook_args),
            hook_timeout=args.hook_timeout,
            settle_seconds=args.settle_seconds,
            triage_method=args.triage_method,
            kape_target=args.kape_target,
            extra_paths=tuple(args.extra_paths),
            capture_memory=args.capture_memory,
            verify_vol3=args.verify_vol3,
            pcap=args.pcap,
            disk_image=args.disk_image,
            ingest_splunk=args.ingest_splunk,
            export_splunk=args.export_splunk,
            archive=args.archive,
            clean_hot=args.clean_hot,
            cold=args.cold,
            write_manifest=args.write_manifest,
            manifest_dir=args.manifest_dir,
            status=args.status,
            snapshot_name=args.snapshot_name,
            destroy_work_vm=args.destroy_work_vm,
            user=args.user,
            password=args.password,
            gui=args.gui,
            boot_timeout=args.boot_timeout,
            dry_run=args.dry_run,
        )
    else:
        res = abort_session(cfg, case_id=args.case)

    print(json.dumps(res, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(cli(main))
