#!/usr/bin/env python
"""Multi-VM Simultaneous Lateral-Movement Topology Production Orchestrator.

Builds full-stack multi-host enterprise IR cases across N simultaneous VMs sharing
isolated VMnet8 (10.10.10.0/24) in a single unattended command:

  Stage 0   : Linked-clone all nodes from multi-OS templates, boot concurrently,
              resolve per-template credentials via `credentials.py`, wait for Guest RPC,
              and discover live isolated VMnet8 IPs (`DFIR_NODE_<ALIAS>_IP`).
  Stage 0.5 : Run each node's optional `setup_script` with cross-host IP env vars
              injected so services/apps (HTTP portals, SMB shares, DBs) start cleanly.
  Stage 1   : Inject each node's scenario-persona normal business noise (`noise_generator.py`)
              and snapshot `pre-incident-baseline` on every node.
  Stage 2   : Start zero-Npcap guest kernel PCAP capture (`pktmon` / `tcpdump`) on the
              designated capture node, execute ordered cross-node & per-node steps
              (`atomic`, `caldera`, or cross-host `hook` with live topology IP env vars),
              then stop and retrieve the real `.pcap` artifact.
  Stage 3   : Run RFC 3227 acquisition across every node (RAM -> auto-resume ->
              `_dfir_pre_triage` snapshot isolation -> KAPE/Linux triage + extra guest files
              -> revert/delete isolation snapshot -> post-incident Golden VM freeze).
  Stage 4   : Unified multi-host SIEM ingestion into one Splunk index (`ingest_logs.py`).
  Stage 5   : Archive verified artifacts to Tier-2 Warm vault (`storage_sync.archive`),
              write schema-valid multi-VM `case_manifest.yaml` and `build_provenance.json`,
              and optionally destroy all temporary Hot clones (`--destroy-work-vms`).
"""
from __future__ import annotations

import argparse
from datetime import UTC, datetime
import hashlib
import json
import os
from pathlib import Path
import re
import sys
import tempfile
import time
from typing import Any

from jsonschema import Draft202012Validator, FormatChecker
import yaml

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from lab.orchestrator import acquire
from lab.orchestrator import capture_lab_ir as cap
from lab.orchestrator import credentials as creds
from lab.orchestrator import ingest_logs
from lab.orchestrator import lab_pipeline as lp
from lab.orchestrator import noise_generator as ng
from lab.orchestrator import stage2_runners as s2
from lab.orchestrator import vm_manager as vm
from lab.orchestrator.config_loader import Config, PlatformError, ROOT, checked_path, child, read_yaml
from lab.orchestrator.core import cli, fingerprint, remove_tree
from scripts import storage_sync

TOPOLOGY_ARCHITECTURE_TAG = "multi-vm-topology-automated-v1"
TOPOLOGY_PIPELINE_VERSION = "1.0.0"


def _utc_now() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _canonical_sha256(obj: Any) -> str:
    raw = json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _env_key(alias: str) -> str:
    return "DFIR_NODE_" + re.sub(r"[^A-Za-z0-9]+", "_", alias.upper()).strip("_") + "_IP"


def _resolve_rel_path(raw: str | None, base_dir: Path) -> Path | None:
    if not raw:
        return None
    p = Path(raw)
    if p.is_absolute():
        return checked_path(p)
    cand = (base_dir / p).resolve()
    if cand.is_file():
        return cand
    cand_root = (ROOT / p).resolve()
    if cand_root.is_file():
        return cand_root
    return checked_path(cand_root)


def load_topology(cfg: Config, path: str | Path) -> tuple[dict[str, Any], Path]:
    """Load and strictly validate a multi-VM topology YAML/JSON file."""
    topo_path = checked_path(path)
    if not topo_path.is_file():
        raise PlatformError(f"Topology specification file missing: {topo_path}")
    raw = (
        json.loads(topo_path.read_text(encoding="utf-8-sig"))
        if topo_path.suffix.lower() == ".json"
        else read_yaml(topo_path)
    )
    if not isinstance(raw, dict):
        raise PlatformError("Topology file must contain a mapping")

    schema = read_yaml(ROOT / "schemas" / "topology.schema.yaml")
    Draft202012Validator.check_schema(schema)
    validator = Draft202012Validator(schema, format_checker=FormatChecker())
    errors = [f"{e.json_path}: {e.message}" for e in validator.iter_errors(raw)]
    if errors:
        raise PlatformError("Topology schema validation failed:\n  - " + "\n  - ".join(errors))

    base_dir = topo_path.parent
    catalog = cfg.catalog()
    aliases: set[str] = set()
    nodes_by_alias: dict[str, dict[str, Any]] = {}

    for node in raw["nodes"]:
        alias = node["alias"]
        if alias in aliases:
            raise PlatformError(f"Duplicate node alias in topology: {alias!r}")
        aliases.add(alias)
        entry = catalog.get(node["template"])
        if not entry or not entry.get("linked_clone_ready"):
            raise PlatformError(f"Node {alias!r}: template {node['template']!r} not linked_clone_ready")
        os_family = str(entry["os_family"]).lower()
        node["_os_family"] = os_family
        snap_names = entry.get("snapshot_names") or []
        default_snap = "clean-monitored" if "clean-monitored" in snap_names else entry.get("base_snapshot")
        node["_snapshot"] = node.get("snapshot") or default_snap
        if not node["_snapshot"]:
            raise PlatformError(f"Node {alias!r}: no snapshot configured for template {node['template']!r}")
        if node.get("setup_script"):
            sp = _resolve_rel_path(node["setup_script"], base_dir)
            if not sp or not sp.is_file():
                raise PlatformError(f"Node {alias!r}: setup_script missing: {node['setup_script']}")
            node["_setup_script_resolved"] = str(sp)
        if node.get("noise_spec"):
            nsp = _resolve_rel_path(node["noise_spec"], base_dir)
            if not nsp or not nsp.is_file():
                raise PlatformError(f"Node {alias!r}: noise_spec missing: {node['noise_spec']}")
            spec_obj = ng.load_noise_spec(nsp)
            if spec_obj["os_family"] != os_family:
                raise PlatformError(f"Node {alias!r}: noise_spec OS mismatch ({spec_obj['os_family']} != {os_family})")
            node["_noise_spec_resolved"] = str(nsp)
        nodes_by_alias[alias] = node

    if raw.get("pcap_capture"):
        pcap_node = raw["pcap_capture"]["node"]
        if pcap_node not in nodes_by_alias:
            raise PlatformError(f"pcap_capture.node {pcap_node!r} is not defined in nodes")

    for idx, step in enumerate(raw["stage2_steps"]):
        alias = step["node"]
        if alias not in nodes_by_alias:
            raise PlatformError(f"stage2_steps[{idx}].node {alias!r} is not defined in nodes")
        node_os = nodes_by_alias[alias]["_os_family"]
        adapter = step["adapter"]
        if step.get("plan_path"):
            pp = _resolve_rel_path(step["plan_path"], base_dir)
            if not pp or not pp.is_file():
                raise PlatformError(f"stage2_steps[{idx}].plan_path missing: {step['plan_path']}")
            s2.load_stage2_plan(cfg, pp, expected_os=node_os, verify_catalog=(adapter == "atomic"))
            step["_plan_path_resolved"] = str(pp)
        elif adapter == "atomic":
            if not step.get("atomic_tests"):
                raise PlatformError(f"stage2_steps[{idx}]: atomic adapter requires atomic_tests or plan_path")
            s2.validate_stage2_plan(
                cfg,
                {
                    "plan_id": f"{raw['case_id'].lower()}-s2-{idx + 1}",
                    "adapter": "atomic",
                    "os_family": node_os,
                    "atomic_tests": step["atomic_tests"],
                },
                expected_os=node_os,
                verify_catalog=True,
            )
        elif adapter == "hook":
            hk = step.get("hook")
            if not hk:
                raise PlatformError(f"stage2_steps[{idx}]: hook adapter requires 'hook' config")
            hs = _resolve_rel_path(hk["script_path"], base_dir)
            if not hs or not hs.is_file():
                raise PlatformError(f"stage2_steps[{idx}].hook.script_path missing: {hk['script_path']}")
            hk["_script_path_resolved"] = str(hs)
        elif adapter == "caldera":
            if not step.get("caldera"):
                raise PlatformError(f"stage2_steps[{idx}]: caldera adapter requires 'caldera' config")

    return raw, topo_path


def _discover_guest_ip(cfg: Config, vmx_file: Path, timeout_s: int = 90) -> str:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        try:
            raw = vm.vmrun(cfg, "getGuestIPAddress", vmx_file, timeout=20).strip()
            if raw and not raw.lower().startswith("error") and "." in raw:
                return raw
        except PlatformError:
            pass
        time.sleep(3)
    raise PlatformError(f"Could not obtain isolated IPv4 address for {vmx_file.name} within {timeout_s}s")


def _run_guest_script_with_env(
    cfg: Config,
    vmx_file: Path,
    os_family: str,
    script_file: Path,
    *,
    user: str,
    password: str,
    env_vars: dict[str, str],
    extra_args: tuple[str, ...] = (),
    guest_dir_tag: str = "dfir_topo",
    timeout: int = 300,
) -> dict[str, Any]:
    """Copy a script into a guest and run it with cross-host topology env vars injected cleanly."""
    fp = fingerprint(script_file)
    start_utc = _utc_now()
    suffix = script_file.suffix.lower()

    if os_family == "windows":
        if ":\\" in guest_dir_tag:
            guest_dir = guest_dir_tag.rstrip("\\")
            cleanup_whole_dir = False
        else:
            guest_dir = rf"C:\Windows\Temp\{guest_dir_tag}"
            cleanup_whole_dir = True
        guest_script = rf"{guest_dir}\{script_file.name}"
        guest_wrapper = rf"{guest_dir}\run_wrapper.ps1"
        parts = Path(guest_dir).parts
        if len(parts) > 2:
            parent_dir = str(Path(*parts[:-1]))
            vm.vmrun(
                cfg, "-gu", user, "-gp", password, "createDirectoryInGuest", vmx_file, parent_dir,
                sensitive=True, timeout=60, accepted=(0, 1, -1, 4294967295),
            )
        vm.vmrun(
            cfg, "-gu", user, "-gp", password, "createDirectoryInGuest", vmx_file, guest_dir,
            sensitive=True, timeout=60, accepted=(0, 1, -1, 4294967295),
        )
        try:
            vm.vmrun(
                cfg, "-gu", user, "-gp", password, "copyFileFromHostToGuest", vmx_file,
                script_file, guest_script, sensitive=True, timeout=120,
            )
            env_lines = [
                f"$env:{k} = {s2._ps_quote(v)}"
                for k, v in sorted(env_vars.items())
                if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", k)
            ]
            if not env_lines and not extra_args and suffix == ".ps1":
                vm.vmrun(
                    cfg, "-gu", user, "-gp", password, "runProgramInGuest", vmx_file,
                    s2.POWERSHELL_GUEST_EXE, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "RemoteSigned",
                    "-File", guest_script, sensitive=True, timeout=timeout,
                )
            else:
                arg_str = " ".join(s2._ps_quote(a) for a in extra_args)
                if suffix == ".ps1":
                    invoke_line = f"& {s2._ps_quote(guest_script)} {arg_str}".strip()
                elif suffix in (".bat", ".cmd"):
                    invoke_line = f"& C:\\Windows\\System32\\cmd.exe /c {s2._ps_quote(guest_script)} {arg_str}".strip()
                else:
                    invoke_line = f"& {s2._ps_quote(guest_script)} {arg_str}".strip()
                wrapper_body = "\n".join(
                    [
                        "$ErrorActionPreference = 'Stop'",
                        *env_lines,
                        invoke_line,
                        "if ($LASTEXITCODE -and $LASTEXITCODE -ne 0) { exit $LASTEXITCODE }",
                    ]
                ) + "\n"
                with tempfile.TemporaryDirectory(prefix="dfir-topo-wrap-") as tmp:
                    local_wrap = Path(tmp) / "run_wrapper.ps1"
                    local_wrap.write_text(wrapper_body, encoding="utf-8", newline="\n")
                    vm.vmrun(
                        cfg, "-gu", user, "-gp", password, "copyFileFromHostToGuest", vmx_file,
                        local_wrap, guest_wrapper, sensitive=True, timeout=60,
                    )
                vm.vmrun(
                    cfg, "-gu", user, "-gp", password, "runProgramInGuest", vmx_file,
                    s2.POWERSHELL_GUEST_EXE, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "RemoteSigned",
                    "-File", guest_wrapper, sensitive=True, timeout=timeout,
                )
        finally:
            if cleanup_whole_dir:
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
        guest_dir = f"/tmp/{guest_dir_tag}"
        guest_script = f"{guest_dir}/{script_file.name}"
        guest_wrapper = f"{guest_dir}/run_wrapper.sh"
        vm.vmrun(
            cfg, "-gu", user, "-gp", password, "createDirectoryInGuest", vmx_file, guest_dir,
            sensitive=True, timeout=60, accepted=(0, 1),
        )
        try:
            vm.vmrun(
                cfg, "-gu", user, "-gp", password, "copyFileFromHostToGuest", vmx_file,
                script_file, guest_script, sensitive=True, timeout=120,
            )
            import shlex
            env_lines = [
                f"export {k}={shlex.quote(v)}"
                for k, v in sorted(env_vars.items())
                if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", k)
            ]
            runner = "/usr/bin/python3" if suffix == ".py" else "/bin/bash"
            arg_str = " ".join(shlex.quote(a) for a in extra_args)
            wrapper_body = "\n".join(
                ["#!/usr/bin/env bash", "set -euo pipefail", *env_lines, f"{runner} {shlex.quote(guest_script)} {arg_str}".strip()]
            ) + "\n"
            with tempfile.TemporaryDirectory(prefix="dfir-topo-wrap-") as tmp:
                local_wrap = Path(tmp) / "run_wrapper.sh"
                local_wrap.write_text(wrapper_body, encoding="utf-8", newline="\n")
                vm.vmrun(
                    cfg, "-gu", user, "-gp", password, "copyFileFromHostToGuest", vmx_file,
                    local_wrap, guest_wrapper, sensitive=True, timeout=60,
                )
            vm.vmrun(
                cfg, "-gu", user, "-gp", password, "runProgramInGuest", vmx_file,
                "/bin/bash", guest_wrapper, sensitive=True, timeout=timeout,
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
        "script_filename": script_file.name,
        "script_sha256": fp["sha256"],
        "window_utc": {"start": start_utc, "end": _utc_now()},
    }


def _copy_extra_guest_file(
    cfg: Config,
    vmx_file: Path,
    case_id: str,
    host_label: str,
    spec: dict[str, Any],
    *,
    user: str,
    password: str,
) -> dict[str, Any]:
    stage_dir = acquire.staging(cfg, case_id)
    dest = acquire.fresh(child(stage_dir, spec["dest_filename"]))
    vm.vmrun(
        cfg, "-gu", user, "-gp", password, "copyFileFromGuestToHost", vmx_file,
        spec["guest_path"], dest, sensitive=True, timeout=180,
    )
    if not dest.is_file() or dest.stat().st_size == 0:
        dest.unlink(missing_ok=True)
        raise PlatformError(f"Extra guest file missing or empty: {spec['guest_path']}")
    fp = fingerprint(dest)
    return {
        "id": f"ev-{cap._safe_label(host_label)}-{cap._safe_label(dest.stem)}",
        "type": spec.get("artifact_type") or "misc",
        "filename": dest.name,
        "size_bytes": fp["size_bytes"],
        "md5": fp["md5"],
        "sha256": fp["sha256"],
        "staged_path": str(dest),
        "host": host_label,
        "ingest_source_type": spec.get("ingest_source_type") or "none",
    }


def build_topology(
    cfg: Config,
    topology_path: str | Path,
    *,
    ingest_splunk: bool = False,
    archive: bool = False,
    clean_hot: bool = False,
    cold: bool = False,
    write_manifest: bool = False,
    manifest_dir: str | None = None,
    destroy_work_vms: bool = False,
    settle_seconds: int = 6,
    boot_timeout: int = 420,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Execute or dry-run a full multi-VM simultaneous lateral-movement topology production build."""
    topo, resolved_topo_path = load_topology(cfg, topology_path)
    case_id = topo["case_id"]
    mode = topo["acquisition_mode"]
    splunk_index = topo.get("splunk_index") or lp._default_splunk_index(case_id)
    topo_sha = _canonical_sha256(topo)

    # Pre-resolve credentials for every node (fail fast if a template has no registered credentials!)
    node_creds: dict[str, tuple[str, str]] = {}
    for node in topo["nodes"]:
        u, pw = creds.resolve_credentials(cfg, node["template"], user=node.get("user"), required=not dry_run)
        node_creds[node["alias"]] = (u or "dfiradmin", pw or "")

    if dry_run:
        return {
            "dry_run": True,
            "architecture": TOPOLOGY_ARCHITECTURE_TAG,
            "pipeline_version": TOPOLOGY_PIPELINE_VERSION,
            "case_id": case_id,
            "acquisition_mode": mode,
            "topology_sha256": topo_sha,
            "splunk_index": splunk_index,
            "nodes": [
                {
                    "alias": n["alias"],
                    "template": n["template"],
                    "os_family": n["_os_family"],
                    "snapshot": n["_snapshot"],
                    "golden_vm_name": n["golden_vm_name"],
                    "user": node_creds[n["alias"]][0],
                    "has_credentials": bool(node_creds[n["alias"]][1]),
                    "setup_script": n.get("setup_script"),
                    "capture_memory": bool(n.get("capture_memory")),
                    "freeze_golden": bool(n.get("freeze_golden", mode in ("live_acquisition", "hybrid"))),
                }
                for n in topo["nodes"]
            ],
            "pcap_capture": topo.get("pcap_capture"),
            "stage2_step_count": len(topo["stage2_steps"]),
        }

    transitions: list[dict[str, Any]] = []

    def mark(stage: str, note: str, details: dict[str, Any] | None = None) -> None:
        ts = _utc_now()
        item: dict[str, Any] = {"stage": stage, "timestamp_utc": ts, "note": note}
        if details:
            item["details"] = details
        transitions.append(item)
        print(f"[{ts}] [{case_id}] [{stage}] {note}", file=sys.stderr, flush=True)

    stage_dir = acquire.staging(cfg, case_id)
    work_clones: dict[str, dict[str, Any]] = {}
    node_ips: dict[str, str] = {}
    node_setup_meta: dict[str, Any] = {}
    node_noise_meta: dict[str, Any] = {}
    stage2_logs: list[dict[str, Any]] = []
    artifacts: list[dict[str, Any]] = []
    golden_vms: list[dict[str, Any]] = []
    pcap_started = False
    pcap_node_alias: str | None = None
    earliest_utc = _utc_now()

    mark("INIT", f"Starting multi-VM topology build for {case_id} ({len(topo['nodes'])} nodes, mode={mode})")

    try:
        # Stage 0: Clone & stagger-boot nodes sequentially (prevents USB HDD seek thrashing
        # while leaving all nodes running simultaneously on isolated VMnet8 for Stage 0.5-2).
        for node in topo["nodes"]:
            alias = node["alias"]
            work_name = node.get("work_vm_name") or f"topo-{re.sub(r'[^a-z0-9]+', '-', case_id.lower()).strip('-')}-{alias}"
            clone_vmx = vm.clone(cfg, node["template"], work_name, snapshot=node["_snapshot"])
            work_clones[alias] = {"name": work_name, "vmx": clone_vmx, "node": node}
            vm.vmrun(cfg, "start", clone_vmx, "nogui", timeout=300)
            u, pw = node_creds[alias]
            lp.wait_for_guest_rpc(cfg, clone_vmx, user=u, password=pw, timeout_s=boot_timeout)
            node_ips[alias] = _discover_guest_ip(cfg, clone_vmx, timeout_s=120)
            mark("NODE_READY", f"Node '{alias}' ({node['template']}) online at {node_ips[alias]}")

        mark("PROVISIONED", f"All {len(work_clones)} topology nodes online on isolated VMnet8", {"node_ips": dict(node_ips)})

        topology_env: dict[str, str] = {
            "DFIR_CASE_ID": case_id,
            "DFIR_TOPOLOGY_IPS_JSON": json.dumps(node_ips, sort_keys=True),
            **{_env_key(a): ip for a, ip in node_ips.items()},
        }

        # Stage 0.5: Per-node service/app provisioning with cross-host IP awareness
        for alias, info in work_clones.items():
            node = info["node"]
            if node.get("_setup_script_resolved"):
                u, pw = node_creds[alias]
                env_for_node = {**topology_env, "DFIR_SELF_ALIAS": alias, "DFIR_SELF_IP": node_ips[alias]}
                setup_meta = _run_guest_script_with_env(
                    cfg,
                    info["vmx"],
                    node["_os_family"],
                    Path(node["_setup_script_resolved"]),
                    user=u,
                    password=pw,
                    env_vars=env_for_node,
                    guest_dir_tag="dfir_setup",
                    timeout=300,
                )
                node_setup_meta[alias] = setup_meta
        if node_setup_meta:
            mark("SERVICES_READY", f"Completed Stage 0.5 setup on {len(node_setup_meta)} node(s)")

        # Stage 1: Per-node scenario persona normal business noise + pre-incident-baseline snapshot
        for alias, info in work_clones.items():
            node = info["node"]
            u, pw = node_creds[alias]
            if not node.get("skip_noise", False):
                if node.get("_noise_spec_resolved"):
                    spec_obj = ng.load_noise_spec(node["_noise_spec_resolved"])
                else:
                    prof = node.get("noise_profile") or lp._default_noise_profile(node["template"], node["_os_family"])
                    spec_obj = ng.builtin_profile_spec(prof, user=u)
                plan = ng.build_noise_plan(
                    spec_obj,
                    seed=int(node.get("noise_seed") or 2026),
                    rounds=int(node.get("noise_rounds") or 1),
                )
                n_manifest = stage_dir / f"baseline_noise_{alias}.json"
                n_res = ng.run_noise(
                    cfg, plan, vmx=info["vmx"], user=u, password=pw, dry_run=False, output_manifest=n_manifest
                )
                node_noise_meta[alias] = {
                    "scenario_id": spec_obj["scenario_id"],
                    "steps_executed": len(n_res["manifest"]["steps"]),
                    "approved_change_tickets": spec_obj.get("approved_change_tickets") or [],
                    "manifest_path": str(n_manifest),
                }
        mark("BASELINE_READY", "Injected normal baseline noise across all nodes")

        # Stage 2: Start guest kernel PCAP capture -> execute ordered cross-node steps -> stop & retrieve PCAP
        if topo.get("pcap_capture"):
            pcap_node_alias = topo["pcap_capture"]["node"]
            pinfo = work_clones[pcap_node_alias]
            pu, ppw = node_creds[pcap_node_alias]
            pcap_subnets = topo["pcap_capture"].get("subnets")
            cap.start_guest_pcap(
                cfg,
                pinfo["vmx"],
                pinfo["node"]["_os_family"],
                pu,
                ppw,
                subnets=pcap_subnets if pcap_subnets is not None else cap.DEFAULT_PCAP_SUBNETS,
            )
            pcap_started = True
            mark("PCAP_STARTED", f"Started guest kernel PCAP capture on node '{pcap_node_alias}'")

        stage2_start_utc = _utc_now()
        atomic_csv_records: list[dict[str, str]] = []
        for idx, step in enumerate(topo["stage2_steps"], 1):
            alias = step["node"]
            info = work_clones[alias]
            node = info["node"]
            u, pw = node_creds[alias]
            adapter = step["adapter"]
            step_label = step.get("name") or f"step-{idx}-{alias}-{adapter}"

            if adapter == "atomic":
                if step.get("_plan_path_resolved"):
                    plan_obj = s2.load_stage2_plan(cfg, step["_plan_path_resolved"], expected_os=node["_os_family"])
                    tests = plan_obj["atomic_tests"]
                    pid = plan_obj["plan_id"]
                else:
                    tests = step["atomic_tests"]
                    pid = f"{case_id.lower()}-step{idx}-{alias}"
                res = s2.run_atomic_adapter(
                    cfg,
                    case_id=case_id,
                    vmx=info["vmx"],
                    os_family=node["_os_family"],
                    atomic_tests=tests,
                    user=u,
                    password=pw,
                    plan_id=pid,
                    dry_run=False,
                )
                csv_path_str = res.get("atomic_csv_path")
                if csv_path_str and Path(csv_path_str).is_file():
                    import csv as _csv
                    with Path(csv_path_str).open("r", encoding="utf-8-sig", errors="replace") as _fh:
                        for _row in _csv.DictReader(_fh):
                            _row["topology_step"] = str(idx)
                            _row["topology_node"] = alias
                            atomic_csv_records.append(_row)
            elif adapter == "hook":
                hk = step["hook"]
                script_file = Path(hk["_script_path_resolved"])
                if hk["target"] == "guest":
                    env_for_step = {**topology_env, "DFIR_SELF_ALIAS": alias, "DFIR_SELF_IP": node_ips[alias]}
                    hmeta = _run_guest_script_with_env(
                        cfg,
                        info["vmx"],
                        node["_os_family"],
                        script_file,
                        user=u,
                        password=pw,
                        env_vars=env_for_step,
                        extra_args=tuple(hk.get("args") or ()),
                        guest_dir_tag=f"dfir_s2_{idx}",
                        timeout=int(hk.get("timeout_seconds") or 300),
                    )
                    res = {
                        "adapter": "hook",
                        "status": "completed",
                        "target": "guest",
                        "node": alias,
                        "window_utc": hmeta["window_utc"],
                        "provenance_meta": hmeta,
                    }
                else:
                    # Host-side hook receives DFIR_TARGET_IP plus every DFIR_NODE_<ALIAS>_IP
                    old_env = {k: os.environ.get(k) for k in topology_env}
                    os.environ.update(topology_env)
                    try:
                        res = s2.run_hook_adapter(
                            cfg,
                            case_id=case_id,
                            vmx=info["vmx"],
                            os_family=node["_os_family"],
                            script_path=script_file,
                            target="host",
                            args=tuple(hk.get("args") or ()),
                            user=u,
                            password=pw,
                            timeout_seconds=int(hk.get("timeout_seconds") or 300),
                            dry_run=False,
                        )
                    finally:
                        for k, prev in old_env.items():
                            if prev is None:
                                os.environ.pop(k, None)
                            else:
                                os.environ[k] = prev
            else:
                cal = step["caldera"]
                res = s2.run_caldera_adapter(
                    cfg,
                    case_id=case_id,
                    adversary_id=cal["adversary_id"],
                    caldera_url=cal.get("url", "http://127.0.0.1:8888"),
                    group=cal.get("group", "red"),
                    planner=cal.get("planner", "atomic"),
                    source=cal.get("source"),
                    operation_name=cal.get("operation_name"),
                    poll_interval_seconds=int(cal.get("poll_interval_seconds") or 5),
                    timeout_seconds=int(cal.get("timeout_seconds") or 300),
                    os_family=node["_os_family"],
                    dry_run=False,
                )

            stage2_logs.append({"index": idx, "name": step_label, "node": alias, "adapter": adapter, "result": res})
            delay_s = int(step.get("delay_after_seconds") or 0)
            if delay_s > 0:
                time.sleep(delay_s)

        stage2_end_utc = _utc_now()
        if settle_seconds > 0:
            time.sleep(settle_seconds)

        if pcap_started and pcap_node_alias:
            pinfo = work_clones[pcap_node_alias]
            pu, ppw = node_creds[pcap_node_alias]
            pcap_art = cap.stop_and_retrieve_guest_pcap(
                cfg,
                pinfo["vmx"],
                case_id,
                pinfo["node"]["_os_family"],
                pu,
                ppw,
                dest_name=topo["pcap_capture"].get("filename"),
            )
            pcap_art["host"] = pinfo["node"]["golden_vm_name"]
            artifacts.append(pcap_art)
            pcap_started = False
            mark("PCAP_CAPTURED", f"Captured real guest PCAP {pcap_art['filename']} ({pcap_art['size_bytes']} bytes)")

        mark("SIMULATION_COMPLETED", f"Executed {len(stage2_logs)} cross-node Stage 2 steps")

        # Stage 3: Multi-host RFC 3227 acquisition (memory-capture nodes FIRST; reclaim Hot work VMs progressively)
        ordered_nodes = sorted(
            work_clones.items(),
            key=lambda kv: (0 if (bool(kv[1]["node"].get("capture_memory")) and mode != "live_acquisition") else 1),
        )
        for alias, info in ordered_nodes:
            node = info["node"]
            u, pw = node_creds[alias]
            os_family = node["_os_family"]
            host_label = node["golden_vm_name"]
            vmx_file = info["vmx"]

            do_mem = bool(node.get("capture_memory")) and mode != "live_acquisition"
            triage_method = node.get("triage_method") or (
                "none" if mode == "live_acquisition" else ("kape" if os_family == "windows" else "native")
            )
            do_triage = triage_method != "none" and mode != "live_acquisition"
            do_freeze = bool(node.get("freeze_golden", mode in ("live_acquisition", "hybrid")))

            # 3a. Volatile RAM FIRST (RFC 3227)
            if do_mem:
                mem_info = acquire.memory(
                    cfg,
                    vmx_file,
                    case_id,
                    os_family=os_family,
                    verify_vol3=bool(node.get("verify_vol3", True)),
                )
                mem_path = Path(mem_info["filename"])
                desired_mem = mem_path.parent / f"{case_id.replace('-', '')}_{host_label}.dmp"
                if os_family == "windows" and mem_path != desired_mem and not desired_mem.exists():
                    mem_path.rename(desired_mem)
                    mem_path = desired_mem
                artifacts.append(
                    {
                        "id": f"ev-{host_label}-memory",
                        "type": "memory_dump",
                        "filename": mem_path.name,
                        "size_bytes": mem_info["size_bytes"],
                        "md5": mem_info["md5"],
                        "sha256": mem_info["sha256"],
                        "staged_path": str(mem_path),
                        "host": host_label,
                        "volatility_verified": bool(mem_info.get("volatility_verified", False)),
                    }
                )
                if do_triage or do_freeze or node.get("extra_guest_files"):
                    cap._resume_vm_if_suspended(cfg, vmx_file, user=u, password=pw)

            # 3b. Extra real guest files (e.g., C:\CorpWebApp\logs\access.log) BEFORE triage/freeze
            if mode != "live_acquisition":
                for extra in node.get("extra_guest_files") or []:
                    artifacts.append(
                        _copy_extra_guest_file(cfg, vmx_file, case_id, host_label, extra, user=u, password=pw)
                    )

            # 3c. Host triage with _dfir_pre_triage snapshot isolation when freezing Golden VM
            if do_triage:
                pre_snap = "_dfir_pre_triage"
                took_snap = False
                if do_freeze:
                    vm.vmrun(cfg, "snapshot", vmx_file, pre_snap, timeout=300)
                    took_snap = True
                try:
                    if os_family == "windows":
                        t_art = cap.collect_windows_triage(
                            cfg,
                            vmx_file,
                            case_id,
                            u,
                            pw,
                            method=triage_method,
                            kape_target=node.get("kape_target") or "!SANS_Triage",
                            host_label=host_label,
                        )
                    else:
                        t_art = cap.collect_linux_triage(
                            cfg,
                            vmx_file,
                            case_id,
                            u,
                            pw,
                            extra_paths=tuple(node.get("extra_paths") or ()),
                            host_label=host_label,
                        )
                    artifacts.append(t_art)
                finally:
                    if took_snap:
                        try:
                            vm.vmrun(cfg, "revertToSnapshot", vmx_file, pre_snap, timeout=300)
                        finally:
                            vm.vmrun(cfg, "deleteSnapshot", vmx_file, pre_snap, timeout=300)

            # 3d. Standalone post-incident Golden VM freeze & catalog registration
            if do_freeze:
                g_info = cap.freeze_golden_vm(
                    cfg,
                    vmx_file,
                    case_id,
                    host_label,
                    os_family=os_family,
                    snapshot_name="post-incident",
                    register_catalog=True,
                )
                g_info["role"] = node.get("role") or f"{os_family.title()} Target ({alias})"
                g_info["template_id"] = g_info["name"]
                g_info["credentials_hint"] = f"{u} (see D:\\DFIR-Platform\\base-templates\\LOCAL_CREDENTIALS.txt)"
                golden_vms.append(g_info)

            # Reclaim NVMe Hot space immediately once this node is acquired & frozen
            if destroy_work_vms:
                vm_dir = cfg.location("hot", "active_vms") / info["name"]
                if vm_dir.exists():
                    vm.destroy(cfg, info["name"])

        mark("ACQUIRED", f"Completed RFC 3227 acquisition ({len(artifacts)} artifacts, {len(golden_vms)} Golden VMs)")

        # Stage 4: Unified Multi-Host Splunk HEC Ingestion
        ingest_summary: dict[str, Any] | None = None
        if ingest_splunk:
            prefix = re.sub(r"[^a-z0-9]+", "", case_id.lower()) or "dfir"
            ingest_results = []
            created_flag = False
            for art in artifacts:
                st_type = None
                if art.get("type") == "kape_triage":
                    st_type = "kape_zip"
                elif art.get("type") == "linux_uac":
                    st_type = "linux_tar"
                elif art.get("ingest_source_type") and art["ingest_source_type"] != "none":
                    st_type = art["ingest_source_type"]
                if not st_type:
                    continue
                res_ing = ingest_logs.ingest_to_splunk(
                    cfg,
                    Path(art["staged_path"]),
                    index=splunk_index,
                    source_type=st_type,
                    sourcetype_prefix=prefix,
                    host=art.get("host"),
                    create_index=not created_flag,
                )
                created_flag = True
                ingest_results.append(res_ing)
            ingest_summary = {
                "index": splunk_index,
                "sources_ingested": len(ingest_results),
                "total_events": sum(int(r.get("total_events", 0)) for r in ingest_results),
                "results": ingest_results,
            }
            mark("INGESTED", f"Ingested {ingest_summary['total_events']} multi-host events into Splunk index {splunk_index}")

        # Stage 5: Tier-2 Warm Archival + Multi-VM Manifest + Build Provenance
        archived = False
        archive_msg = None
        if archive and artifacts:
            # Remove helper JSON logs from staging before storage_sync hashes evidence vault? No, keep staging clean or archive evidence only.
            # Actually storage_sync.archive archives everything under staging/<case_id>, so move helper noise manifests into provenance first.
            for helper_json in list(stage_dir.glob("baseline_noise_*.json")) + list(stage_dir.glob("stage2_execution_log.json")) + list(stage_dir.glob("atomic_execution_log.csv")) + list(stage_dir.glob("stage2_hook_output.txt")):
                if helper_json.is_file():
                    helper_json.unlink()
            archive_msg = storage_sync.archive(cfg, case_id, clean=clean_hot, cold=cold)
            archived = True

        latest_utc = _utc_now()
        manifest = cap.build_case_manifest(
            cfg,
            case_id=case_id,
            title=topo["title"],
            acquisition_mode=mode,
            track=topo.get("track", "enterprise-ir"),
            difficulty=topo.get("difficulty", "intermediate"),
            status=topo.get("status", "draft"),
            based_on_real_world=bool(topo.get("based_on_real_world", False)),
            public_cves=tuple(topo.get("public_cves") or ()),
            artifacts=artifacts,
            golden_vms=golden_vms,
            splunk_index=splunk_index,
            os_family=topo["nodes"][0]["_os_family"],
        )
        # Enrich multi-VM roles, template_ids, and real UTC window
        if "live_environment" in manifest and "splunk" in manifest["live_environment"]:
            manifest["live_environment"]["splunk"]["time_range_utc"] = {
                "earliest": earliest_utc,
                "latest": latest_utc,
            }
        if "live_environment" in manifest and "vm_instances" in manifest["live_environment"]:
            by_name = {g["name"]: g for g in golden_vms}
            for inst in manifest["live_environment"]["vm_instances"]:
                meta = by_name.get(inst["name"])
                if meta:
                    inst["role"] = meta.get("role", inst["role"])
                    inst["template_id"] = meta.get("template_id", inst["template_id"])
                    inst["access"]["credentials_hint"] = meta.get("credentials_hint", inst["access"]["credentials_hint"])

        cap.validate_manifest_dict(cfg, manifest)
        manifest_out_dir = checked_path(manifest_dir) if manifest_dir else (ROOT / "cases" / case_id)
        manifest_path: Path | None = None
        if write_manifest:
            manifest_out_dir.mkdir(parents=True, exist_ok=True)
            manifest_path = manifest_out_dir / "case_manifest.yaml"
            cap._atomic_write_text(manifest_path, yaml.safe_dump(manifest, sort_keys=False, allow_unicode=True))

        provenance = {
            "schema_version": 1,
            "pipeline_version": TOPOLOGY_PIPELINE_VERSION,
            "architecture": TOPOLOGY_ARCHITECTURE_TAG,
            "generated_at_utc": _utc_now(),
            "case_id": case_id,
            "title": topo["title"],
            "acquisition_mode": mode,
            "topology_file": resolved_topo_path.name,
            "topology_sha256": topo_sha,
            "time_window_utc": {"earliest": earliest_utc, "latest": latest_utc},
            "stage2_window_utc": {"start": stage2_start_utc, "end": stage2_end_utc},
            "nodes": [
                {
                    "alias": a,
                    "template": info["node"]["template"],
                    "os_family": info["node"]["_os_family"],
                    "snapshot": info["node"]["_snapshot"],
                    "golden_vm_name": info["node"]["golden_vm_name"],
                    "isolated_ip": node_ips.get(a),
                    "environment_setup": node_setup_meta.get(a),
                    "baseline_noise": node_noise_meta.get(a),
                }
                for a, info in work_clones.items()
            ],
            "stage2_steps": stage2_logs,
            "atomic_execution_records": atomic_csv_records,
            "artifacts": [
                {k: a.get(k) for k in ("id", "type", "filename", "size_bytes", "md5", "sha256", "host")}
                for a in artifacts
            ],
            "golden_vms": golden_vms,
            "splunk_ingest": ingest_summary,
            "archived": archived,
            "transitions": transitions,
        }
        prov_path = (manifest_out_dir / "build_provenance.json") if write_manifest else (stage_dir / "build_provenance.json")
        prov_path.parent.mkdir(parents=True, exist_ok=True)
        cap._atomic_write_text(prov_path, json.dumps(provenance, indent=2, ensure_ascii=False) + "\n")

        return {
            "dry_run": False,
            "architecture": TOPOLOGY_ARCHITECTURE_TAG,
            "case_id": case_id,
            "node_ips": node_ips,
            "artifacts": artifacts,
            "golden_vms": golden_vms,
            "splunk_ingest": ingest_summary,
            "archived": archived,
            "archive_message": archive_msg,
            "manifest_path": str(manifest_path) if manifest_path else None,
            "provenance_path": str(prov_path),
            "work_vms_destroyed": bool(destroy_work_vms),
        }
    finally:
        if destroy_work_vms:
            for alias, info in work_clones.items():
                try:
                    vm_dir = cfg.location("hot", "active_vms") / info["name"]
                    if vm_dir.exists():
                        vm.destroy(cfg, info["name"])
                except PlatformError:
                    pass


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest="command", required=True)

    p_val = sub.add_parser("validate", help="Validate a multi-VM topology YAML/JSON file")
    p_val.add_argument("--topology", required=True)

    p_bld = sub.add_parser("build", help="Run unattended multi-VM simultaneous topology production build")
    p_bld.add_argument("--topology", required=True)
    p_bld.add_argument("--ingest-splunk", action="store_true")
    p_bld.add_argument("--archive", action="store_true")
    p_bld.add_argument("--clean-hot", action="store_true")
    p_bld.add_argument("--cold", action="store_true")
    p_bld.add_argument("--write-manifest", action="store_true")
    p_bld.add_argument("--manifest-dir")
    p_bld.add_argument("--destroy-work-vms", action="store_true")
    p_bld.add_argument("--settle-seconds", type=int, default=6)
    p_bld.add_argument("--boot-timeout", type=int, default=420)
    p_bld.add_argument("--dry-run", action="store_true")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    cfg = Config()
    if args.command == "validate":
        topo, path = load_topology(cfg, args.topology)
        res = {
            "valid": True,
            "topology_file": str(path),
            "case_id": topo["case_id"],
            "node_count": len(topo["nodes"]),
            "stage2_step_count": len(topo["stage2_steps"]),
            "pcap_capture": topo.get("pcap_capture"),
        }
    else:
        res = build_topology(
            cfg,
            args.topology,
            ingest_splunk=args.ingest_splunk,
            archive=args.archive,
            clean_hot=args.clean_hot,
            cold=args.cold,
            write_manifest=args.write_manifest,
            manifest_dir=args.manifest_dir,
            destroy_work_vms=args.destroy_work_vms,
            settle_seconds=args.settle_seconds,
            boot_timeout=args.boot_timeout,
            dry_run=args.dry_run,
        )
    print(json.dumps(res, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(cli(main))
