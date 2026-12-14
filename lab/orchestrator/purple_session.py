#!/usr/bin/env python
"""Interactive Pause-and-Resume Purple Team Session Orchestrator.

Enables hands-on real offensive execution from an attacker VM (Kali Linux) against
isolated vulnerable targets (Vulhub CVEs, Windows/Linux hosts) on VMnet8 while
automating everything around the operator's live attack:

  Phase A (`start`):
    1. Linked-clone and boot target VM(s) + attacker Kali VM (GUI open).
    2. Discover live isolated VMnet8 (10.10.10.0/24) IPs.
    3. Provision vulnerable targets (official Vulhub docker compose and/or setup_script).
    4. Inject realistic pre-incident business noise (`noise_generator.py`) and snapshot
       `pre-incident-baseline` on every target VM.
    5. Start zero-Npcap guest kernel PCAP capture (`tcpdump` / `pktmon`) on the target
       capture node so every packet sent from Kali is recorded verbatim.
    6. Render the live-IP offensive-to-defensive study playbook into:
         - `C:\\dfir-hot\\staging\\<case_id>\\operator_guide.md`
         - `/home/kali/Desktop/ATTACK_PLAYBOOK.md` (inside the live Kali VM)
         - `docs/attack-logs/<case_id>_study_log.md` (permanent repo learning log)
    7. Persist session state (`purple_session.json`, zero plaintext passwords) and pause
       for the operator to perform the real attack.

  Phase B (`finalize`):
    1. Load `purple_session.json` and resolve template credentials via `credentials.py`.
    2. Execute optional automated follow-up `post_attack_steps` (`atomic`, `caldera`,
       `hook`) and `post_noise_profile` background business activity.
    3. Stop and retrieve the live `.pcap` capturing the operator's real traffic.
    4. Run RFC 3227 acquisition on every target VM (RAM -> `_dfir_pre_triage` isolation
       snapshot -> KAPE/Linux triage + container/service logs -> revert isolation snapshot
       -> standalone `@post-incident` Golden VM freeze).
    5. Ingest collected logs into Splunk (`ingest_logs.py`).
    6. Archive to Tier-2 Warm vault, optionally sync to Tier-3 Google Drive (`--cold`),
       write `case_manifest.yaml` & `build_provenance.json`, append captured artifact
       hashes & UTC window to `docs/attack-logs/<case_id>_study_log.md`, and clean Hot.
"""
from __future__ import annotations

import argparse
from datetime import UTC, datetime
import hashlib
import json
from pathlib import Path
import re
import shlex
import sys
import tempfile
import time
from typing import Any
import zipfile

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
from lab.orchestrator import topology_pipeline as topo
from lab.orchestrator import vm_manager as vm
from lab.orchestrator.config_loader import Config, PlatformError, ROOT, checked_path, child, read_yaml
from lab.orchestrator.core import cli, fingerprint
from scripts import storage_sync

PURPLE_ARCHITECTURE_TAG = "purple-team-interactive-v1"
PURPLE_PIPELINE_VERSION = "1.0.0"
SESSION_STATE_FILE = "purple_session.json"


def _utc_now() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


VMX_TIME_SYNC_FALSE = {
    "tools.syncTime": "FALSE",
    "time.synchronize.continue": "FALSE",
    "time.synchronize.restore": "FALSE",
    "time.synchronize.resume.disk": "FALSE",
    "time.synchronize.shrink": "FALSE",
    "time.synchronize.tools.startup": "FALSE",
    "time.synchronize.tools.enable": "FALSE",
}


def _apply_vmware_rtc_clock(vmx_file: Path, utc_epoch: int) -> str:
    """Configure VMware hardware BIOS RTC (rtc.startTime) and disable host time sync BEFORE boot.

    Because the virtual motherboard boots directly at utc_epoch from tick 0, the guest OS
    never executes Set-Date or logs Security 4616 / Kernel-General 1 clock-change events.
    """
    iso = datetime.fromtimestamp(int(utc_epoch), UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    if not vmx_file.is_file():
        return iso
    keys_to_set = {**VMX_TIME_SYNC_FALSE, "rtc.startTime": str(int(utc_epoch))}
    lines = vmx_file.read_text(encoding="utf-8", errors="replace").splitlines()
    kept = [
        ln for ln in lines
        if not any(ln.strip().startswith(f"{k} =") or ln.strip().startswith(f"{k}=") for k in keys_to_set)
    ]
    for k, v in keys_to_set.items():
        kept.append(f'{k} = "{v}"')
    vmx_file.write_text("\n".join(kept) + "\n", encoding="utf-8")
    return iso


def _apply_vmware_network_mode(vmx_file: Path, mode: str | None) -> None:
    """Override VMware ethernet0.connectionType ('nat' or 'hostonly') on a clone before boot."""
    if not mode or mode not in ("nat", "hostonly") or not vmx_file.is_file():
        return
    lines = vmx_file.read_text(encoding="utf-8", errors="replace").splitlines()
    kept = [
        ln for ln in lines
        if not ln.strip().startswith("ethernet0.connectionType")
    ]
    kept.append(f'ethernet0.connectionType = "{mode}"')
    vmx_file.write_text("\n".join(kept) + "\n", encoding="utf-8")


def _parse_utc_epoch(iso_utc: str) -> int:
    dt = datetime.fromisoformat(iso_utc.replace("Z", "+00:00")).astimezone(UTC)
    return int(dt.timestamp())


def _vulhub_root(cfg: Config) -> Path:
    pt = cfg.tooling.get("purple_team", {}) if isinstance(cfg.tooling, dict) else {}
    raw = pt.get("vulhub_dir")
    if raw:
        return checked_path(raw)
    return checked_path(cfg.location("warm", "root") / "purple-team" / "vulhub")


def _resolve_rel(raw: str | None, base_dir: Path) -> Path | None:
    if not raw:
        return None
    p = Path(raw)
    if p.is_absolute():
        return checked_path(p)
    cand = (base_dir / p).resolve()
    if cand.is_file():
        return cand
    return checked_path((ROOT / p).resolve())


def load_purple_spec(cfg: Config, spec_path: str | Path) -> tuple[dict[str, Any], Path]:
    """Load and validate an interactive Purple Team lab YAML specification."""
    resolved = checked_path(spec_path)
    if not resolved.is_file():
        raise PlatformError(f"Purple lab spec missing: {resolved}")
    raw = read_yaml(resolved)
    if not isinstance(raw, dict):
        raise PlatformError("Purple lab spec must be a YAML mapping")

    schema = read_yaml(ROOT / "schemas" / "purple_lab.schema.yaml")
    Draft202012Validator.check_schema(schema)
    validator = Draft202012Validator(schema, format_checker=FormatChecker())
    errors = [f"{e.json_path}: {e.message}" for e in validator.iter_errors(raw)]
    if errors:
        raise PlatformError("Purple lab schema validation failed:\n  - " + "\n  - ".join(errors))

    catalog = cfg.catalog()
    base_dir = resolved.parent

    att = raw["attacker"]
    att_entry = catalog.get(att["template"])
    if not att_entry or not att_entry.get("linked_clone_ready"):
        raise PlatformError(f"Attacker template {att['template']!r} is missing or not linked_clone_ready")
    att["_os_family"] = str(att_entry.get("os_family") or "linux").lower()
    att["_snapshot"] = att.get("snapshot") or att_entry.get("base_snapshot") or "clean-base"

    aliases: set[str] = {att["alias"]}
    target_aliases: set[str] = set()
    vh_root = _vulhub_root(cfg)

    for tgt in raw["targets"]:
        alias = tgt["alias"]
        if alias in aliases:
            raise PlatformError(f"Duplicate node alias in purple lab spec: {alias!r}")
        aliases.add(alias)
        target_aliases.add(alias)
        entry = catalog.get(tgt["template"])
        if not entry or not entry.get("linked_clone_ready"):
            raise PlatformError(f"Target template {tgt['template']!r} is missing or not linked_clone_ready")
        os_family = str(entry.get("os_family") or "").lower()
        if os_family not in ("windows", "linux"):
            raise PlatformError(f"Target template {tgt['template']!r} has unsupported os_family={os_family!r}")
        tgt["_os_family"] = os_family
        tgt["_snapshot"] = tgt.get("snapshot") or entry.get("base_snapshot") or "clean-base"
        tgt["boot_phase"] = tgt.get("boot_phase") or "start"

        if tgt.get("vulhub_path"):
            vh_dir = checked_path((vh_root / tgt["vulhub_path"]).resolve())
            if not vh_dir.is_dir() or not (vh_dir / "docker-compose.yml").is_file():
                raise PlatformError(
                    f"Target {alias!r} vulhub_path missing docker-compose.yml: {vh_dir}"
                )
            tgt["_vulhub_dir"] = str(vh_dir)
        else:
            tgt["_vulhub_dir"] = None

        if tgt.get("setup_script"):
            sp = _resolve_rel(tgt["setup_script"], base_dir)
            if not sp or not sp.is_file():
                raise PlatformError(f"Target {alias!r} setup_script not found: {tgt['setup_script']!r}")
            tgt["_setup_script_path"] = str(sp)
        else:
            tgt["_setup_script_path"] = None

        resolved_copies: list[dict[str, str]] = []
        for entry_cp in tgt.get("host_file_copies") or []:
            hp = _resolve_rel(entry_cp["host_path"], base_dir)
            if not hp or not hp.is_file():
                raise PlatformError(
                    f"Target {alias!r} host_file_copies source not found: {entry_cp['host_path']!r}"
                )
            resolved_copies.append({"host_path": str(hp), "guest_path": str(entry_cp["guest_path"])})
        tgt["_host_file_copies"] = resolved_copies

    pcap_cfg = raw.get("pcap_capture")
    if pcap_cfg:
        if pcap_cfg["node"] not in target_aliases:
            raise PlatformError(f"pcap_capture.node={pcap_cfg['node']!r} must reference a target alias")
        pcap_tgt = next(t for t in raw["targets"] if t["alias"] == pcap_cfg["node"])
        if pcap_tgt["boot_phase"] != "start":
            raise PlatformError(
                f"pcap_capture.node={pcap_cfg['node']!r} must use boot_phase='start' to capture Phase A traffic"
            )

    for step in raw.get("post_attack_steps") or []:
        if step["node"] not in target_aliases:
            raise PlatformError(f"post_attack_steps[{step['id']!r}] node={step['node']!r} must reference a target alias")
        if step["adapter"] == "hook":
            hk = step.get("hook") or {}
            sp = _resolve_rel(hk.get("script_path"), base_dir)
            if not sp or not sp.is_file():
                raise PlatformError(
                    f"post_attack_steps[{step['id']!r}] hook.script_path not found: {hk.get('script_path')!r}"
                )

    if raw.get("playbook_template"):
        pb = _resolve_rel(raw["playbook_template"], base_dir)
        if not pb or not pb.is_file():
            raise PlatformError(f"playbook_template not found: {raw['playbook_template']!r}")
        raw["_playbook_template_path"] = str(pb)
    else:
        raw["_playbook_template_path"] = None

    if raw.get("kali_playbook_template"):
        kpb = _resolve_rel(raw["kali_playbook_template"], base_dir)
        if not kpb or not kpb.is_file():
            raise PlatformError(f"kali_playbook_template not found: {raw['kali_playbook_template']!r}")
        raw["_kali_playbook_template_path"] = str(kpb)
    else:
        raw["_kali_playbook_template_path"] = None

    return raw, resolved


def render_playbook(template_text: str, variables: dict[str, str]) -> str:
    """Substitute {{KEY}} placeholders in a Purple Team study playbook template."""
    rendered = template_text
    for key, val in variables.items():
        rendered = rendered.replace(f"{{{{{key}}}}}", str(val))
    return rendered


def _expand_step_placeholders(value: Any, variables: dict[str, str]) -> Any:
    """Recursively expand {{KEY}} placeholders for runtime step arguments/env."""
    if isinstance(value, str):
        return render_playbook(value, variables)
    if isinstance(value, list):
        return [_expand_step_placeholders(v, variables) for v in value]
    if isinstance(value, dict):
        return {k: _expand_step_placeholders(v, variables) for k, v in value.items()}
    return value


def _redact_secrets(value: Any, secrets: list[str]) -> Any:
    """Scrub runtime passwords from logged results before persisting provenance."""
    active = [s for s in secrets if s and len(s) >= 3]
    if not active:
        return value
    if isinstance(value, str):
        out = value
        for sec in active:
            out = out.replace(sec, "<REDACTED>")
        return out
    if isinstance(value, list):
        return [_redact_secrets(v, active) for v in value]
    if isinstance(value, dict):
        return {k: _redact_secrets(v, active) for k, v in value.items()}
    return value


def _provision_vulhub_on_linux_target(
    cfg: Config,
    *,
    vmx_file: Path,
    user: str,
    password: str,
    vulhub_dir: Path,
    alias: str,
    service_port: int | None,
) -> dict[str, Any]:
    """Copy a sealed official Vulhub CVE directory into a Linux guest VM and start docker compose."""
    guest_base = f"/opt/vulhub/{alias}"
    guest_zip = f"/tmp/vh_{alias}.zip"
    with tempfile.TemporaryDirectory(prefix="dfir-vh-") as tmp:
        local_zip = Path(tmp) / f"vh_{alias}.zip"
        file_count = 0
        with zipfile.ZipFile(local_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            for item in sorted(vulhub_dir.rglob("*")):
                if item.is_file():
                    zf.write(item, item.relative_to(vulhub_dir).as_posix())
                    file_count += 1
        vm.vmrun(
            cfg, "-gu", user, "-gp", password, "copyFileFromHostToGuest", vmx_file,
            local_zip, guest_zip, sensitive=True, timeout=180,
        )

    port_check = (
        f"for i in $(seq 1 45); do ss -tln 2>/dev/null | grep -q ':{service_port} ' && break; sleep 2; done"
        if service_port
        else "true"
    )
    deploy_script = "\n".join([
        "#!/usr/bin/env bash",
        "set -euo pipefail",
        f"mkdir -p {guest_base}",
        f"python3 -c 'import zipfile,sys; zipfile.ZipFile(sys.argv[1]).extractall(sys.argv[2])' {guest_zip} {guest_base}",
        f"rm -f {guest_zip}",
        f"cd {guest_base}",
        "if docker compose version >/dev/null 2>&1; then docker compose up -d; else docker-compose up -d; fi",
        port_check,
        "docker ps --format '{{.Names}}:{{.Status}}'",
        "",
    ])
    guest_deploy_sh = f"/tmp/vh_deploy_{alias}.sh"
    with tempfile.TemporaryDirectory(prefix="dfir-vh-sh-") as tmp:
        local_sh = Path(tmp) / f"vh_deploy_{alias}.sh"
        local_sh.write_text(deploy_script, encoding="utf-8", newline="\n")
        vm.vmrun(
            cfg, "-gu", user, "-gp", password, "copyFileFromHostToGuest", vmx_file,
            local_sh, guest_deploy_sh, sensitive=True, timeout=60,
        )
    try:
        vm.vmrun(
            cfg, "-gu", user, "-gp", password, "runProgramInGuest", vmx_file,
            "/usr/bin/sudo", "/bin/bash", guest_deploy_sh, sensitive=True, timeout=600,
        )
    finally:
        try:
            vm.vmrun(
                cfg, "-gu", user, "-gp", password, "runProgramInGuest", vmx_file,
                "/bin/rm", "-f", guest_deploy_sh, sensitive=True, timeout=30, accepted=(0, 1),
            )
        except PlatformError:
            pass
    return {
        "vulhub_dir": str(vulhub_dir),
        "guest_dir": guest_base,
        "files_copied": file_count,
        "service_port": service_port,
        "started_utc": _utc_now(),
    }


def _session_path(cfg: Config, case_id: str) -> Path:
    return child(cfg.location("hot", "staging"), case_id) / SESSION_STATE_FILE


def _study_log_path(case_id: str) -> Path:
    return ROOT / "docs" / "attack-logs" / f"{case_id}_study_log.md"


def start_session(
    cfg: Config,
    spec_path: str | Path,
    *,
    boot_timeout: int = 420,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Phase A: Boot Kali attacker (GUI) + vulnerable targets, inject noise, start PCAP, and pause for attack."""
    spec, resolved_spec = load_purple_spec(cfg, spec_path)
    case_id = spec["case_id"]
    att = spec["attacker"]

    if dry_run:
        return {
            "dry_run": True,
            "architecture": PURPLE_ARCHITECTURE_TAG,
            "case_id": case_id,
            "title": spec["title"],
            "public_cves": spec.get("public_cves") or [],
            "splunk_index": spec["splunk_index"],
            "attacker": {
                "alias": att["alias"],
                "template": att["template"],
                "snapshot": att["_snapshot"],
                "gui": bool(att.get("gui", True)),
            },
            "targets": [
                {
                    "alias": t["alias"],
                    "template": t["template"],
                    "os_family": t["_os_family"],
                    "boot_phase": t["boot_phase"],
                    "snapshot": t["_snapshot"],
                    "vulhub_path": t.get("vulhub_path"),
                    "service_port": t.get("service_port"),
                    "golden_vm_name": t["golden_vm_name"],
                }
                for t in spec["targets"]
            ],
            "pcap_capture": spec.get("pcap_capture"),
            "post_attack_steps_count": len(spec.get("post_attack_steps") or []),
            "playbook_template": spec.get("_playbook_template_path"),
        }

    state_file = _session_path(cfg, case_id)
    if state_file.is_file():
        raise PlatformError(
            f"Active purple session already exists for {case_id}: {state_file}. "
            f"Run `finalize --case {case_id}` or `abort --case {case_id}` first."
        )

    stage_dir = child(cfg.location("hot", "staging"), case_id)
    stage_dir.mkdir(parents=True, exist_ok=True)
    started_utc = _utc_now()
    safe_prefix = re.sub(r"[^A-Za-z0-9_-]+", "", case_id.lower())[:16] or "purple"

    # Resolve credentials without storing plaintext passwords in purple_session.json
    att_user, att_pw = creds.resolve_credentials(cfg, att["template"], user=att.get("user"))
    att_cred = {"user": att_user, "password": att_pw}
    target_creds: dict[str, dict[str, Any]] = {}
    for tgt in spec["targets"]:
        tu, tp = creds.resolve_credentials(cfg, tgt["template"], user=tgt.get("user"))
        target_creds[tgt["alias"]] = {"user": tu, "password": tp}

    clones: dict[str, dict[str, Any]] = {}
    node_ips: dict[str, str] = {}
    provision_meta: dict[str, Any] = {}
    pre_noise_meta: dict[str, Any] = {}

    start_targets = [t for t in spec["targets"] if t["boot_phase"] == "start"]
    deferred_targets = [t for t in spec["targets"] if t["boot_phase"] == "finalize"]
    scenario_clock = spec.get("scenario_clock") or {}
    network_mode = spec.get("network_mode")
    rtc_base_epoch = _parse_utc_epoch(scenario_clock["start_utc"]) if scenario_clock.get("start_utc") else None
    host_boot_epoch = time.time()

    # 1. Clone and boot Phase-A target VMs (headless) + Kali attacker (GUI if requested)
    for tgt in start_targets:
        alias = tgt["alias"]
        clone_name = f"purple-{safe_prefix}-{alias}"
        vmx_file = vm.clone(cfg, tgt["template"], clone_name, snapshot=tgt["_snapshot"])
        _apply_vmware_network_mode(vmx_file, network_mode)
        rtc_iso = _apply_vmware_rtc_clock(vmx_file, rtc_base_epoch) if rtc_base_epoch is not None else None
        vm.vmrun(cfg, "start", vmx_file, "nogui", timeout=180)
        clones[alias] = {
            "role": "target",
            "boot_phase": "start",
            "clone_name": clone_name,
            "vmx": str(vmx_file),
            "template": tgt["template"],
            "os_family": tgt["_os_family"],
            "user": target_creds[alias]["user"],
            "rtc_start_utc": rtc_iso,
        }

    att_clone_name = f"purple-{safe_prefix}-{att['alias']}"
    att_vmx = vm.clone(cfg, att["template"], att_clone_name, snapshot=att["_snapshot"])
    _apply_vmware_network_mode(att_vmx, network_mode)
    vm.vmrun(cfg, "start", att_vmx, "gui" if att.get("gui", True) else "nogui", timeout=180)
    clones[att["alias"]] = {
        "role": "attacker",
        "clone_name": att_clone_name,
        "vmx": str(att_vmx),
        "template": att["template"],
        "os_family": att["_os_family"],
        "user": att_cred["user"],
    }

    # 2. Wait for Guest RPC and discover live VMnet8 IPs
    for alias, info in clones.items():
        pw = att_cred["password"] if info["role"] == "attacker" else target_creds[alias]["password"]
        lp.wait_for_guest_rpc(
            cfg, Path(info["vmx"]), user=info["user"], password=pw, timeout_s=boot_timeout
        )
        ip = topo._discover_guest_ip(cfg, Path(info["vmx"]), timeout_s=120)
        node_ips[alias] = ip

    topo_env = {topo._env_key(a): ip for a, ip in node_ips.items()}
    topo_env["DFIR_CASE_ID"] = case_id

    # 3. Provision Phase-A vulnerable targets (Vulhub + host_file_copies + setup_script) and pre-incident noise
    for tgt in start_targets:
        alias = tgt["alias"]
        vmx_file = Path(clones[alias]["vmx"])
        c = target_creds[alias]
        prov: dict[str, Any] = {}
        if tgt.get("_vulhub_dir"):
            prov["vulhub"] = _provision_vulhub_on_linux_target(
                cfg,
                vmx_file=vmx_file,
                user=c["user"],
                password=c["password"],
                vulhub_dir=Path(tgt["_vulhub_dir"]),
                alias=alias,
                service_port=tgt.get("service_port"),
            )
        if tgt.get("_host_file_copies"):
            copied_files: list[dict[str, str]] = []
            for item_cp in tgt["_host_file_copies"]:
                src_p = Path(item_cp["host_path"])
                dst_p = item_cp["guest_path"]
                vm.vmrun(
                    cfg, "-gu", c["user"], "-gp", c["password"], "copyFileFromHostToGuest",
                    vmx_file, src_p, dst_p, sensitive=True, timeout=300,
                )
                copied_files.append({"host_path": str(src_p), "guest_path": dst_p})
            prov["host_file_copies"] = copied_files
        if tgt.get("_setup_script_path"):
            prov["setup_script"] = topo._run_guest_script_with_env(
                cfg,
                vmx_file,
                tgt["_os_family"],
                Path(tgt["_setup_script_path"]),
                user=c["user"],
                password=c["password"],
                env_vars={},
                guest_dir_tag=r"C:\CorpOps\Deploy" if tgt["_os_family"] == "windows" else "corp_deploy",
                timeout=600,
            )
        provision_meta[alias] = prov

        if tgt.get("pre_noise_profile"):
            plan = ng.build_noise_plan(
                tgt["pre_noise_profile"],
                seed=101,
                rounds=2,
                user=c["user"],
                web_url=(f"http://127.0.0.1:{tgt['service_port']}/" if tgt.get("service_port") else None),
            )
            pre_noise_meta[alias] = ng.run_noise(
                cfg,
                plan,
                vmx=vmx_file,
                user=c["user"],
                password=c["password"],
            )
        vm.vmrun(cfg, "snapshot", vmx_file, "pre-incident-baseline", timeout=420)

    # 4. Start zero-Npcap guest kernel PCAP capture on target capture node
    pcap_handle = None
    pcap_cfg = spec.get("pcap_capture")
    if pcap_cfg:
        cap_alias = pcap_cfg["node"]
        cap_info = clones[cap_alias]
        cap_cred = target_creds[cap_alias]
        pcap_handle = cap.start_guest_pcap(
            cfg,
            Path(cap_info["vmx"]),
            cap_info["os_family"],
            cap_cred["user"],
            cap_cred["password"],
            subnets=(pcap_cfg.get("subnet", "10.10.10.0/24"),),
        )

    # 5. Render live-IP Operator Study Playbook (host staging + Kali Desktop + permanent docs/attack-logs)
    caldera_url = "http://10.10.10.1:8888"
    pb_vars: dict[str, str] = {
        "CASE_ID": case_id,
        "TITLE": spec["title"],
        "STARTED_UTC": started_utc,
        "SPLUNK_INDEX": spec["splunk_index"],
        "SPLUNK_URL": "http://localhost:8000",
        "CALDERA_URL": caldera_url,
        "KALI_IP": node_ips[att["alias"]],
        "KALI_USER": att_cred["user"],
    }
    for tgt in start_targets:
        up = re.sub(r"[^A-Za-z0-9]+", "_", tgt["alias"].upper())
        pb_vars[f"TARGET_{up}_IP"] = node_ips[tgt["alias"]]
        pb_vars[f"TARGET_{up}_PORT"] = str(tgt.get("service_port") or "")
        if len(start_targets) == 1:
            pb_vars["TARGET_IP"] = node_ips[tgt["alias"]]
            pb_vars["TARGET_PORT"] = str(tgt.get("service_port") or "")
    for tgt in deferred_targets:
        up = re.sub(r"[^A-Za-z0-9]+", "_", tgt["alias"].upper())
        pb_vars[f"TARGET_{up}_IP"] = "(Phase B finalize 시 자동 할당)"
        pb_vars[f"TARGET_{up}_PORT"] = str(tgt.get("service_port") or "")

    if spec.get("_playbook_template_path"):
        template_text = Path(spec["_playbook_template_path"]).read_text(encoding="utf-8-sig")
        rendered_playbook = render_playbook(template_text, pb_vars)
    else:
        rendered_playbook = (
            f"# {case_id} — {spec['title']}\n\n"
            f"- Started (UTC): `{started_utc}`\n"
            f"- Kali IP: `{node_ips[att['alias']]}`\n"
            + "".join(f"- Target `{t['alias']}` IP: `{node_ips[t['alias']]}`\n" for t in spec["targets"])
        )

    host_guide_path = stage_dir / "operator_guide.md"
    cap._atomic_write_text(host_guide_path, rendered_playbook)

    study_log = _study_log_path(case_id)
    study_log.parent.mkdir(parents=True, exist_ok=True)
    cap._atomic_write_text(study_log, rendered_playbook)

    kali_desktop_path = att.get("desktop_playbook_path") or "/home/kali/Desktop/ATTACK_PLAYBOOK.md"
    kali_host_copy = host_guide_path
    if spec.get("_kali_playbook_template_path"):
        kali_text = render_playbook(
            Path(spec["_kali_playbook_template_path"]).read_text(encoding="utf-8-sig"),
            pb_vars,
        )
        kali_host_copy = stage_dir / "kali_operator_guide.md"
        cap._atomic_write_text(kali_host_copy, kali_text)
    try:
        parent_dir = str(Path(kali_desktop_path).parent).replace("\\", "/")
        vm.vmrun(
            cfg, "-gu", att_cred["user"], "-gp", att_cred["password"], "runProgramInGuest",
            att_vmx, "/bin/mkdir", "-p", parent_dir, sensitive=True, timeout=60, accepted=(0, 1),
        )
        vm.vmrun(
            cfg, "-gu", att_cred["user"], "-gp", att_cred["password"], "copyFileFromHostToGuest",
            att_vmx, kali_host_copy, kali_desktop_path, sensitive=True, timeout=60,
        )
    except PlatformError:
        kali_desktop_path = None
    finally:
        if kali_host_copy != host_guide_path:
            kali_host_copy.unlink(missing_ok=True)

    # Ensure VMware Linux GUI attacker (Kali Xorg modesetting) uses SWcursor so mouse pointer is visible
    if att["_os_family"] == "linux" and att.get("gui", True):
        cursor_fix_sh = "\n".join([
            "#!/usr/bin/env bash",
            "set -e",
            "PW=\"$1\"",
            "printf '%s\\n' \"$PW\" | sudo -S -p '' /bin/bash -c 'mkdir -p /etc/X11/xorg.conf.d && cat > /etc/X11/xorg.conf.d/20-vmware-swcursor.conf <<\"EOF\"",
            'Section "Device"',
            '    Identifier "VMware Modesetting"',
            '    Driver "modesetting"',
            '    Option "SWcursor" "true"',
            'EndSection',
            "EOF'",
            "printf '%s\\n' \"$PW\" | sudo -S -p '' systemctl restart lightdm 2>/dev/null || true",
            "",
        ])
        with tempfile.TemporaryDirectory(prefix="dfir-kali-cur-") as tmp:
            local_cur = Path(tmp) / "fix_swcursor.sh"
            local_cur.write_text(cursor_fix_sh, encoding="utf-8", newline="\n")
            try:
                vm.vmrun(
                    cfg, "-gu", att_cred["user"], "-gp", att_cred["password"], "copyFileFromHostToGuest",
                    att_vmx, local_cur, "/tmp/fix_swcursor.sh", sensitive=True, timeout=60,
                )
                vm.vmrun(
                    cfg, "-gu", att_cred["user"], "-gp", att_cred["password"], "runProgramInGuest",
                    att_vmx, "/bin/bash", "/tmp/fix_swcursor.sh", att_cred["password"],
                    sensitive=True, timeout=90, accepted=(0, 1),
                )
                vm.vmrun(
                    cfg, "-gu", att_cred["user"], "-gp", att_cred["password"], "runProgramInGuest",
                    att_vmx, "/bin/rm", "-f", "/tmp/fix_swcursor.sh",
                    sensitive=True, timeout=30, accepted=(0, 1),
                )
            except PlatformError:
                pass

    session_state = {
        "schema_version": 1,
        "architecture": PURPLE_ARCHITECTURE_TAG,
        "pipeline_version": PURPLE_PIPELINE_VERSION,
        "status": "awaiting_operator_attack",
        "case_id": case_id,
        "spec_path": str(resolved_spec),
        "started_utc": started_utc,
        "rtc_base_epoch": rtc_base_epoch,
        "host_boot_epoch": host_boot_epoch,
        "node_ips": node_ips,
        "clones": clones,
        "deferred_targets": [t["alias"] for t in deferred_targets],
        "provision_meta": provision_meta,
        "pre_noise_meta": pre_noise_meta,
        "pcap_handle": pcap_handle,
        "operator_guide_path": str(host_guide_path),
        "kali_playbook_path": kali_desktop_path,
        "study_log_path": str(study_log),
    }
    cap._atomic_write_text(state_file, json.dumps(session_state, indent=2, ensure_ascii=False) + "\n")
    return session_state


def finalize_session(
    cfg: Config,
    case_id: str,
    *,
    skip_post_steps: bool = False,
    ingest_splunk: bool = True,
    archive: bool = True,
    cold: bool = True,
    clean_hot: bool = True,
    write_manifest: bool = True,
    destroy_work_vms: bool = True,
    settle_seconds: int = 8,
) -> dict[str, Any]:
    """Phase B: Run follow-up actions/post-noise, stop PCAP, acquire RFC 3227 evidence, ingest Splunk, archive & backup."""
    state_file = _session_path(cfg, case_id)
    if not state_file.is_file():
        raise PlatformError(f"No active purple session found for {case_id} ({state_file})")
    state = json.loads(state_file.read_text(encoding="utf-8-sig"))
    spec, _ = load_purple_spec(cfg, state["spec_path"])

    clones = state["clones"]
    node_ips = state["node_ips"]
    provision_meta = dict(state.get("provision_meta") or {})
    pre_noise_meta = dict(state.get("pre_noise_meta") or {})
    scenario_clock = spec.get("scenario_clock") or {}
    safe_prefix = re.sub(r"[^A-Za-z0-9_-]+", "", case_id.lower())[:16] or "purple"
    stage_dir = child(cfg.location("hot", "staging"), case_id)
    stage_dir.mkdir(parents=True, exist_ok=True)
    topo_env = {topo._env_key(a): ip for a, ip in node_ips.items()}
    topo_env["DFIR_CASE_ID"] = case_id

    target_creds: dict[str, dict[str, Any]] = {}
    for tgt in spec["targets"]:
        alias = tgt["alias"]
        tu, tp = creds.resolve_credentials(cfg, tgt["template"], user=tgt.get("user"))
        target_creds[alias] = {"user": tu, "password": tp}

    secret_values = [c["password"] for c in target_creds.values() if c.get("password")]
    post_step_logs: list[dict[str, Any]] = []
    post_noise_meta: dict[str, Any] = {}
    artifacts: list[dict[str, Any]] = []
    golden_vms: list[dict[str, Any]] = []
    destroyed_early: set[str] = set()
    ingest_summary = {"index": spec["splunk_index"], "sources": []} if ingest_splunk else None
    prefix = re.sub(r"[^a-z0-9]+", "", case_id.lower()) or "purple"
    archive_msgs: list[str] = []

    try:
        # 0. Destroy attacker VM (Kali) FIRST to reclaim 4 GB RAM + Hot SSD before deferred lateral-movement targets boot
        if destroy_work_vms:
            for alias, info in list(clones.items()):
                if info.get("role") == "attacker":
                    try:
                        vm_dir = cfg.location("hot", "active_vms") / info["clone_name"]
                        if vm_dir.exists():
                            vm.destroy(cfg, info["clone_name"])
                            destroyed_early.add(info["clone_name"])
                    except PlatformError:
                        pass

        # 0b. Boot & provision any deferred (`boot_phase: finalize`) targets (e.g. internal server for Lateral Movement)
        deferred_targets = [t for t in spec["targets"] if t["boot_phase"] == "finalize"]
        network_mode = spec.get("network_mode")
        rtc_base_epoch = state.get("rtc_base_epoch")
        host_boot_epoch = state.get("host_boot_epoch")
        for tgt in deferred_targets:
            alias = tgt["alias"]
            clone_name = f"purple-{safe_prefix}-{alias}"
            vmx_file = vm.clone(cfg, tgt["template"], clone_name, snapshot=tgt["_snapshot"])
            _apply_vmware_network_mode(vmx_file, network_mode)
            rtc_iso = None
            if rtc_base_epoch is not None and host_boot_epoch is not None:
                synced_epoch = int(rtc_base_epoch + max(0.0, time.time() - float(host_boot_epoch)))
                rtc_iso = _apply_vmware_rtc_clock(vmx_file, synced_epoch)
            vm.vmrun(cfg, "start", vmx_file, "nogui", timeout=180)
            c = target_creds[alias]
            clones[alias] = {
                "role": "target",
                "boot_phase": "finalize",
                "clone_name": clone_name,
                "vmx": str(vmx_file),
                "template": tgt["template"],
                "os_family": tgt["_os_family"],
                "user": c["user"],
                "rtc_start_utc": rtc_iso,
            }
            lp.wait_for_guest_rpc(cfg, vmx_file, user=c["user"], password=c["password"], timeout_s=420)
            ip = topo._discover_guest_ip(cfg, vmx_file, timeout_s=120)
            node_ips[alias] = ip
            topo_env[topo._env_key(alias)] = ip

            prov: dict[str, Any] = {}
            if rtc_iso:
                prov["rtc_start_utc"] = rtc_iso
            if tgt.get("_vulhub_dir"):
                prov["vulhub"] = _provision_vulhub_on_linux_target(
                    cfg,
                    vmx_file=vmx_file,
                    user=c["user"],
                    password=c["password"],
                    vulhub_dir=Path(tgt["_vulhub_dir"]),
                    alias=alias,
                    service_port=tgt.get("service_port"),
                )
            if tgt.get("_host_file_copies"):
                copied_files: list[dict[str, str]] = []
                for item_cp in tgt["_host_file_copies"]:
                    src_p = Path(item_cp["host_path"])
                    dst_p = item_cp["guest_path"]
                    vm.vmrun(
                        cfg, "-gu", c["user"], "-gp", c["password"], "copyFileFromHostToGuest",
                        vmx_file, src_p, dst_p, sensitive=True, timeout=300,
                    )
                    copied_files.append({"host_path": str(src_p), "guest_path": dst_p})
                prov["host_file_copies"] = copied_files
            if tgt.get("_setup_script_path"):
                prov["setup_script"] = topo._run_guest_script_with_env(
                    cfg,
                    vmx_file,
                    tgt["_os_family"],
                    Path(tgt["_setup_script_path"]),
                    user=c["user"],
                    password=c["password"],
                    env_vars={},
                    guest_dir_tag="CorpDeploy",
                    timeout=300,
                )
            if tgt.get("pre_noise_profile"):
                plan = ng.build_noise_plan(
                    tgt["pre_noise_profile"],
                    seed=105,
                    rounds=2,
                    user=c["user"],
                    web_url=(f"http://127.0.0.1:{tgt['service_port']}/" if tgt.get("service_port") else None),
                )
                pre_noise_meta[alias] = ng.run_noise(
                    cfg,
                    plan,
                    vmx=vmx_file,
                    user=c["user"],
                    password=c["password"],
                )
            provision_meta[alias] = prov

        # Build runtime placeholder map (in-memory only; passwords are never written to provenance)
        runtime_vars: dict[str, str] = {"CASE_ID": case_id, "SPLUNK_INDEX": spec["splunk_index"]}
        for alias, ip in node_ips.items():
            up = re.sub(r"[^A-Za-z0-9]+", "_", alias.upper())
            runtime_vars[f"NODE_{up}_IP"] = ip
            runtime_vars[f"TARGET_{up}_IP"] = ip
            if alias in target_creds:
                runtime_vars[f"TARGET_{up}_USER"] = target_creds[alias]["user"]
                runtime_vars[f"TARGET_{up}_PASSWORD"] = target_creds[alias]["password"]

        # 1. Automated follow-up actions (post-exploitation & real Lateral Movement across live targets)
        if not skip_post_steps:
            for step in spec.get("post_attack_steps") or []:
                alias = step["node"]
                tgt = next(t for t in spec["targets"] if t["alias"] == alias)
                vmx_file = Path(clones[alias]["vmx"])
                c = target_creds[alias]
                adapter = step["adapter"]
                if adapter == "atomic":
                    expanded_tests = _expand_step_placeholders(step.get("atomic_tests") or [], runtime_vars)
                    res = s2.run_atomic_adapter(
                        cfg,
                        case_id=f"{case_id}_{step['id']}",
                        vmx=vmx_file,
                        os_family=tgt["_os_family"],
                        atomic_tests=expanded_tests,
                        user=c["user"],
                        password=c["password"],
                        plan_id=f"{case_id.lower()}-{step['id']}",
                    )
                elif adapter == "caldera":
                    cal = step.get("caldera") or {}
                    res = s2.run_caldera_adapter(
                        cfg,
                        case_id=f"{case_id}_{step['id']}",
                        adversary_id=cal["adversary_id"],
                        caldera_url=cal.get("url"),
                        group=cal.get("group", "red"),
                        planner=cal.get("planner", "atomic"),
                        timeout_seconds=int(cal.get("timeout_seconds", 600)),
                    )
                else:
                    hk = step.get("hook") or {}
                    script_p = _resolve_rel(hk["script_path"], Path(state["spec_path"]).parent)
                    raw_env = {str(k): str(v) for k, v in (hk.get("env") or {}).items()}
                    expanded_env = _expand_step_placeholders(raw_env, runtime_vars)
                    hook_target = str(hk.get("target") or hk.get("location") or "guest").lower()
                    hook_args = tuple(
                        str(a) for a in _expand_step_placeholders(list(hk.get("args") or ()), runtime_vars)
                    )
                    hook_timeout = int(hk.get("timeout_seconds", 300))
                    guest_tag = str(hk.get("guest_dir_tag") or "MSCache")
                    if hook_target == "guest":
                        res = topo._run_guest_script_with_env(
                            cfg,
                            vmx_file,
                            tgt["_os_family"],
                            script_p,
                            user=c["user"],
                            password=c["password"],
                            env_vars=expanded_env,
                            extra_args=hook_args,
                            guest_dir_tag=guest_tag,
                            timeout=hook_timeout,
                        )
                    else:
                        res = s2.run_hook_adapter(
                            cfg,
                            case_id=f"{case_id}_{step['id']}",
                            vmx=vmx_file,
                            os_family=tgt["_os_family"],
                            script_path=script_p,
                            target="host",
                            args=hook_args,
                            user=c["user"],
                            password=c["password"],
                            timeout_seconds=hook_timeout,
                        )
                post_step_logs.append({
                    "id": step["id"],
                    "node": alias,
                    "adapter": adapter,
                    "result": _redact_secrets(res, secret_values),
                })
                delay_after = int(step.get("delay_after_seconds") or 0)
                if delay_after > 0:
                    time.sleep(delay_after)

        if settle_seconds > 0:
            time.sleep(settle_seconds)

        # 2. Stop & download live PCAP BEFORE any post_noise_utc clock advance (avoids ETW/PCAP skew)
        if state.get("pcap_handle") and spec.get("pcap_capture"):
            pcap_cfg = spec["pcap_capture"]
            cap_alias = pcap_cfg["node"]
            cap_info = clones[cap_alias]
            c = target_creds[cap_alias]
            pcap_art = cap.stop_and_retrieve_guest_pcap(
                cfg,
                Path(cap_info["vmx"]),
                case_id,
                cap_info["os_family"],
                c["user"],
                c["password"],
                dest_name=pcap_cfg["filename"],
            )
            pcap_art["id"] = f"{case_id.lower()}-pcap"
            pcap_art["host"] = cap_alias
            artifacts.append(pcap_art)

        # 3. Inject post-incident normal business noise (without changing guest OS clock)
        for tgt in spec["targets"]:
            alias = tgt["alias"]
            c = target_creds[alias]
            vmx_file = Path(clones[alias]["vmx"])
            if tgt.get("post_noise_profile"):
                plan = ng.build_noise_plan(
                    tgt["post_noise_profile"],
                    seed=202,
                    rounds=2,
                    user=c["user"],
                    web_url=(f"http://127.0.0.1:{tgt['service_port']}/" if tgt.get("service_port") else None),
                )
                post_noise_meta[alias] = ng.run_noise(
                    cfg,
                    plan,
                    vmx=vmx_file,
                    user=c["user"],
                    password=c["password"],
                )

        # Remove session state files BEFORE sequential archival so hashes.json contains only real evidence
        state_file.unlink(missing_ok=True)
        guide_file = stage_dir / "operator_guide.md"
        guide_file.unlink(missing_ok=True)

        # 4. Sequential per-host RFC 3227 acquisition -> Splunk ingest -> Warm archive flush -> Hot VM cleanup
        multi_target = len(spec["targets"]) > 1
        for tgt in spec["targets"]:
            alias = tgt["alias"]
            info = clones[alias]
            vmx_file = Path(info["vmx"])
            c = target_creds[alias]
            os_fam = tgt["_os_family"]
            stage_dir.mkdir(parents=True, exist_ok=True)
            host_triage_archives: list[tuple[Path, str, str]] = []
            host_extra_logs: list[tuple[Path, str, str]] = []

            if tgt.get("capture_memory", True):
                try:
                    vm.vmrun(cfg, "deleteSnapshot", vmx_file, "pre-incident-baseline", timeout=420, accepted=(0, 1))
                except PlatformError:
                    pass
                mem_art = acquire.memory(cfg, str(vmx_file), case_id, os_fam, verify_vol3=False)
                mem_path = Path(mem_art["filename"])
                renamed_mem = stage_dir / f"{case_id}_{tgt['golden_vm_name']}{mem_path.suffix}"
                if mem_path != renamed_mem:
                    mem_path.replace(renamed_mem)
                    mem_art["filename"] = str(renamed_mem)
                mem_art["id"] = f"{case_id.lower()}-{alias}-memory"
                mem_art["type"] = "memory_dump"
                mem_art["host"] = alias
                artifacts.append(mem_art)
                vm.vmrun(cfg, "start", vmx_file, "nogui", timeout=180)
                lp.wait_for_guest_rpc(cfg, vmx_file, user=c["user"], password=c["password"], timeout_s=240)

            vm.vmrun(cfg, "snapshot", vmx_file, "_dfir_pre_triage", timeout=420)
            try:
                if tgt.get("capture_triage", True):
                    if os_fam == "windows":
                        triage_art = cap.collect_windows_triage(
                            cfg,
                            vmx_file,
                            case_id,
                            c["user"],
                            c["password"],
                            method="kape",
                            kape_target=tgt.get("kape_target", "!SANS_Triage"),
                            host_label=tgt["golden_vm_name"],
                        )
                    else:
                        triage_art = cap.collect_linux_triage(
                            cfg,
                            vmx_file,
                            case_id,
                            c["user"],
                            c["password"],
                            host_label=tgt["golden_vm_name"],
                        )
                    triage_art["id"] = f"{case_id.lower()}-{alias}-triage"
                    triage_art["host"] = alias
                    artifacts.append(triage_art)
                    host_triage_archives.append((Path(triage_art["filename"]), os_fam, tgt["golden_vm_name"]))

                if tgt.get("vulhub_path") and os_fam == "linux":
                    guest_dlog = f"/tmp/{alias}_vulhub_docker.log"
                    guest_dump_sh = f"/tmp/vh_logs_{alias}.sh"
                    dump_script = "\n".join([
                        "#!/usr/bin/env bash",
                        f"cd /opt/vulhub/{alias} || exit 0",
                        f"(docker compose logs --no-color --timestamps || docker-compose logs --no-color --timestamps) > {guest_dlog} 2>&1 || true",
                        "",
                    ])
                    with tempfile.TemporaryDirectory(prefix="dfir-vh-log-") as tmp:
                        local_dsh = Path(tmp) / f"vh_logs_{alias}.sh"
                        local_dsh.write_text(dump_script, encoding="utf-8", newline="\n")
                        vm.vmrun(
                            cfg, "-gu", c["user"], "-gp", c["password"], "copyFileFromHostToGuest",
                            vmx_file, local_dsh, guest_dump_sh, sensitive=True, timeout=60,
                        )
                    vm.vmrun(
                        cfg, "-gu", c["user"], "-gp", c["password"], "runProgramInGuest", vmx_file,
                        "/usr/bin/sudo", "/bin/bash", guest_dump_sh, sensitive=True, timeout=120, accepted=(0, 1),
                    )
                    vm.vmrun(
                        cfg, "-gu", c["user"], "-gp", c["password"], "runProgramInGuest", vmx_file,
                        "/bin/rm", "-f", guest_dump_sh, sensitive=True, timeout=30, accepted=(0, 1),
                    )
                    host_dlog = stage_dir / f"{case_id}_{tgt['golden_vm_name']}_vulhub.log"
                    try:
                        vm.vmrun(
                            cfg, "-gu", c["user"], "-gp", c["password"], "copyFileFromGuestToHost",
                            vmx_file, guest_dlog, host_dlog, sensitive=True, timeout=120,
                        )
                        fp = fingerprint(host_dlog)
                        artifacts.append({
                            "id": f"{case_id.lower()}-{alias}-vulhub-log",
                            "type": "log_file",
                            "filename": str(host_dlog),
                            "host": alias,
                            **fp,
                        })
                        host_extra_logs.append((host_dlog, "apache", tgt["golden_vm_name"]))
                    except PlatformError:
                        pass

                for extra in tgt.get("extra_guest_files") or []:
                    host_extra = stage_dir / extra["filename"]
                    vm.vmrun(
                        cfg, "-gu", c["user"], "-gp", c["password"], "copyFileFromGuestToHost",
                        vmx_file, extra["guest_path"], host_extra, sensitive=True, timeout=120,
                    )
                    fp = fingerprint(host_extra)
                    artifacts.append({
                        "id": f"{case_id.lower()}-{alias}-{Path(extra['filename']).stem}",
                        "type": "log_file",
                        "filename": str(host_extra),
                        "host": alias,
                        **fp,
                    })
                    if extra.get("sourcetype"):
                        host_extra_logs.append((host_extra, extra["sourcetype"], tgt["golden_vm_name"]))
            finally:
                vm.vmrun(cfg, "revertToSnapshot", vmx_file, "_dfir_pre_triage", timeout=420)
                vm.vmrun(cfg, "deleteSnapshot", vmx_file, "_dfir_pre_triage", timeout=420, accepted=(0, 1))

            if tgt.get("freeze_golden", True):
                golden_info = cap.freeze_golden_vm(
                    cfg,
                    vmx_file,
                    case_id,
                    tgt["golden_vm_name"],
                    os_family=os_fam,
                )
                golden_info["role"] = tgt.get("role", "vulnerable_target")
                golden_info["template_id"] = tgt["golden_vm_name"]
                golden_vms.append(golden_info)

            # Ingest this target's logs into Splunk before flushing Hot staging
            if ingest_splunk and ingest_summary is not None:
                for triage_path, _os_fam, host_label in host_triage_archives:
                    res = ingest_logs.ingest_to_splunk(
                        cfg,
                        triage_path,
                        index=spec["splunk_index"],
                        source_type="auto",
                        sourcetype_prefix=prefix,
                        host=host_label,
                        create_index=True,
                    )
                    ingest_summary["sources"].append(res)
                for log_path, stype, host_label in host_extra_logs:
                    res = ingest_logs.ingest_to_splunk(
                        cfg,
                        log_path,
                        index=spec["splunk_index"],
                        source_type=stype if stype in ("auto", "evtx", "apache", "syslog", "auth", "jsonl") else "auto",
                        sourcetype_prefix=prefix,
                        host=host_label,
                        create_index=True,
                    )
                    ingest_summary["sources"].append(res)

            # For multi-host topologies, flush this host's artifacts to Warm (D:) and destroy its Hot VM right away
            if multi_target and archive and clean_hot and stage_dir.is_dir() and any(stage_dir.iterdir()):
                archive_msgs.append(storage_sync.archive(cfg, case_id, clean=True, cold=False))
            if destroy_work_vms:
                try:
                    vm_dir = cfg.location("hot", "active_vms") / info["clone_name"]
                    if vm_dir.exists():
                        vm.destroy(cfg, info["clone_name"])
                        destroyed_early.add(info["clone_name"])
                except PlatformError:
                    pass

        ended_utc = _utc_now()

        # 5. Final Warm archive flush (single-target or remaining files) + optional Tier-3 Cold Google Drive sync
        cold_sync_summary = None
        if archive and stage_dir.is_dir() and any(stage_dir.iterdir()):
            archive_msgs.append(storage_sync.archive(cfg, case_id, clean=clean_hot, cold=False))
        archive_msg = " | ".join(archive_msgs) if archive_msgs else None
        if archive and cold:
            cold_sync_summary = {
                "evidence": storage_sync.sync_cold(cfg, scope="evidence", case=case_id, max_file_mb=500),
                "golden": storage_sync.sync_cold(cfg, scope="golden", case=case_id, max_file_mb=500) if golden_vms else {},
            }

        # 7. Append capture summary to permanent offensive-to-defensive study log
        study_log = _study_log_path(case_id)
        if study_log.is_file():
            rows = [
                "",
                "---",
                "",
                f"## 채증 및 아카이브 결과 (`{ended_utc}`)",
                "",
                f"- **공격·채증 구간 (UTC)**: `{state['started_utc']}` ~ `{ended_utc}`",
                f"- **Splunk 인덱스**: `index={spec['splunk_index']}`",
                "- **채증 증거물 SHA-256**:",
                "",
                "| 파일명 | 호스트 | 크기 (Bytes) | SHA-256 |",
                "| --- | --- | ---: | --- |",
            ]
            for art in artifacts:
                rows.append(
                    f"| `{Path(art['filename']).name}` | `{art.get('host', '')}` | "
                    f"{art.get('size_bytes', 0):,} | `{art.get('sha256', '')}` |"
                )
            with study_log.open("a", encoding="utf-8") as fh:
                fh.write("\n".join(rows) + "\n")

        # 8. Write manifest & build provenance
        case_out = ROOT / "cases" / case_id
        manifest_path = None
        if write_manifest:
            case_out.mkdir(parents=True, exist_ok=True)
            manifest = cap.build_case_manifest(
                cfg,
                case_id=case_id,
                title=spec["title"],
                acquisition_mode="hybrid",
                track="enterprise-ir",
                difficulty=spec["difficulty"],
                status="draft",
                based_on_real_world=bool(spec.get("public_cves")),
                public_cves=tuple(spec.get("public_cves") or ()),
                artifacts=artifacts,
                golden_vms=golden_vms,
                splunk_index=spec["splunk_index"],
                os_family=spec["targets"][0]["_os_family"],
            )
            manifest_path = case_out / "case_manifest.yaml"
            cap._atomic_write_text(manifest_path, yaml.safe_dump(manifest, sort_keys=False, allow_unicode=True))
            prov = {
                "schema_version": 1,
                "architecture": PURPLE_ARCHITECTURE_TAG,
                "pipeline_version": PURPLE_PIPELINE_VERSION,
                "case_id": case_id,
                "started_utc": state["started_utc"],
                "ended_utc": ended_utc,
                "node_ips": node_ips,
                "provision_meta": state.get("provision_meta"),
                "pre_noise_meta": state.get("pre_noise_meta"),
                "post_noise_meta": post_noise_meta,
                "post_attack_steps": post_step_logs,
                "artifacts": artifacts,
                "golden_vms": golden_vms,
                "splunk_ingest": ingest_summary,
                "cold_sync_summary": cold_sync_summary,
                "study_log_path": str(study_log),
            }
            cap._atomic_write_text(case_out / "build_provenance.json", json.dumps(prov, indent=2, ensure_ascii=False) + "\n")

        return {
            "status": "finalized",
            "case_id": case_id,
            "started_utc": state["started_utc"],
            "ended_utc": ended_utc,
            "artifacts": artifacts,
            "golden_vms": golden_vms,
            "splunk_ingest": ingest_summary,
            "archive_message": archive_msg,
            "cold_sync_summary": cold_sync_summary,
            "manifest_path": str(manifest_path) if manifest_path else None,
            "study_log_path": str(study_log),
        }
    finally:
        if destroy_work_vms:
            for info in clones.values():
                if info["clone_name"] in destroyed_early:
                    continue
                try:
                    vm_dir = cfg.location("hot", "active_vms") / info["clone_name"]
                    if vm_dir.exists():
                        vm.destroy(cfg, info["clone_name"])
                except PlatformError:
                    pass


def abort_session(cfg: Config, case_id: str) -> dict[str, Any]:
    """Stop and destroy all temporary Hot VMs and clear an active Purple Team session."""
    state_file = _session_path(cfg, case_id)
    if not state_file.is_file():
        raise PlatformError(f"No active purple session found for {case_id}")
    state = json.loads(state_file.read_text(encoding="utf-8-sig"))
    destroyed: list[str] = []
    for info in (state.get("clones") or {}).values():
        cname = info["clone_name"]
        try:
            vm_dir = cfg.location("hot", "active_vms") / cname
            if vm_dir.exists():
                vm.destroy(cfg, cname)
                destroyed.append(cname)
        except PlatformError:
            pass
    stage_dir = child(cfg.location("hot", "staging"), case_id)
    for fname in (SESSION_STATE_FILE, "operator_guide.md"):
        (stage_dir / fname).unlink(missing_ok=True)
    if stage_dir.is_dir() and not any(stage_dir.iterdir()):
        stage_dir.rmdir()
    return {"status": "aborted", "case_id": case_id, "destroyed_vms": destroyed}


def list_sessions(cfg: Config) -> list[dict[str, Any]]:
    staging = cfg.location("hot", "staging")
    out = []
    if staging.is_dir():
        for sf in sorted(staging.glob(f"*/{SESSION_STATE_FILE}")):
            try:
                out.append(json.loads(sf.read_text(encoding="utf-8-sig")))
            except (OSError, ValueError):
                continue
    return out


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest="command", required=True)

    pv = sub.add_parser("validate", help="Validate a Purple Team lab specification")
    pv.add_argument("--spec", required=True)

    ps = sub.add_parser("start", help="Phase A: Boot Kali + targets, inject pre-noise, start PCAP, pause for attack")
    ps.add_argument("--spec", required=True)
    ps.add_argument("--boot-timeout", type=int, default=420)
    ps.add_argument("--dry-run", action="store_true")

    sub.add_parser("status", help="List active Purple Team sessions")

    pf = sub.add_parser("finalize", help="Phase B: Run post-steps/post-noise, capture evidence, ingest Splunk, archive")
    pf.add_argument("--case", required=True)
    pf.add_argument("--skip-post-steps", action="store_true")
    pf.add_argument("--no-splunk", action="store_true")
    pf.add_argument("--no-archive", action="store_true")
    pf.add_argument("--no-cold", action="store_true")
    pf.add_argument("--keep-hot", action="store_true")
    pf.add_argument("--keep-vms", action="store_true")
    pf.add_argument("--settle-seconds", type=int, default=8)

    pa = sub.add_parser("abort", help="Abort an active Purple Team session and destroy temporary VMs")
    pa.add_argument("--case", required=True)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    cfg = Config()
    if args.command == "validate":
        spec, path = load_purple_spec(cfg, args.spec)
        res = {
            "valid": True,
            "spec_path": str(path),
            "case_id": spec["case_id"],
            "attacker": spec["attacker"]["template"],
            "targets": [t["alias"] for t in spec["targets"]],
        }
    elif args.command == "start":
        res = start_session(cfg, args.spec, boot_timeout=args.boot_timeout, dry_run=args.dry_run)
    elif args.command == "status":
        res = {"active_sessions": list_sessions(cfg)}
    elif args.command == "finalize":
        res = finalize_session(
            cfg,
            args.case,
            skip_post_steps=args.skip_post_steps,
            ingest_splunk=not args.no_splunk,
            archive=not args.no_archive,
            cold=not args.no_cold,
            clean_hot=not args.keep_hot,
            destroy_work_vms=not args.keep_vms,
            settle_seconds=args.settle_seconds,
        )
    else:
        res = abort_session(cfg, args.case)
    print(json.dumps(res, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(cli(main))
