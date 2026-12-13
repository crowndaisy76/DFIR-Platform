#!/usr/bin/env python
"""Stage 2 Pluggable Automated Emulation Adapters & Catalog Planner Interface.

Provides three official/defensive Stage 2 automation adapters for `lab_pipeline.py`:
  1. `atomic`  - Offline Red Canary Atomic Red Team (`Invoke-AtomicRedTeam`) runner
                 using sealed local archives in `D:\\DFIR-Platform\\purple-team\\`
                 (extracts only requested technique folders into the isolated VM so
                 the host OS stays clean and zero internet access is needed).
  2. `caldera` - Official MITRE Caldera v5 REST API operation runner & report exporter.
  3. `hook`    - User-supplied local scenario script runner (`guest` via vmrun or
                 `host` strictly guarded to isolated VMnet8/VMnet1 lab subnets).

Also exposes official Atomic Red Team catalog indexing, strict `stage2_plan.schema.yaml`
validation, and a Retrieval-Augmented Structured Outputs prompt builder (`planner-prompt`)
so a local LLM (Ollama / llama.cpp / QLoRA sLM) can compose verified multi-step scenarios
from official Blue Team test catalogs rather than hallucinating raw scripts.
"""
from __future__ import annotations

import argparse
import csv
from datetime import UTC, datetime
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys
import tempfile
import time
from typing import Any
import zipfile

from jsonschema import Draft202012Validator, FormatChecker
import requests
import yaml

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from lab.orchestrator.config_loader import Config, PlatformError, ROOT, checked_path, child, read_yaml
from lab.orchestrator.core import cli, fingerprint
from lab.orchestrator.vm_manager import vmrun, vmx_path

STAGE2_ADAPTERS = ("atomic", "caldera", "hook")
TECHNIQUE_ID_RE = re.compile(r"^T\d{4}(?:\.\d{3})?$")
SAFE_PLAN_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{1,63}$")
SHELL_META_ARG_RE = re.compile(r"[\x00\r\n]")

GUEST_WIN_S2_DIR = r"C:\Windows\Temp\dfir_s2"
GUEST_WIN_DIRECT_DIR = r"C:\Windows\Temp\wcache"
GUEST_LINUX_S2_DIR = "/tmp/dfir_s2"
CMD_GUEST_EXE = r"C:\Windows\System32\cmd.exe"
POWERSHELL_GUEST_EXE = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"

# Patterns indicating un-overridden Atomic Red Team test defaults or loader strings.
ATOMIC_DUMMY_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("Atomic Red Team", re.compile(r"atomic\s+red\s+team", re.I)),
    ("atomictest", re.compile(r"\batomictest\b", re.I)),
    ("/TN spawn", re.compile(r"/tn\s+[\"\']?spawn\b", re.I)),
    ("C:\\AtomicRedTeam", re.compile(r"c:\\atomicredteam", re.I)),
    ("Invoke-AtomicRedTeam", re.compile(r"invoke-atomicredteam", re.I)),
)

# Hard safety guardrail for host-side hooks: only isolated VMware lab subnets are permitted.
ISOLATED_LAB_SUBNETS = (
    ipaddress.ip_network("10.10.10.0/24"),       # VMnet8 NAT
    ipaddress.ip_network("192.168.213.0/24"),    # VMnet1 Host-Only
)

_CATALOG_CACHE: dict[tuple[str, int, int], dict[str, dict[str, Any]]] = {}


def _utc_now() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _ps_quote(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"


def _canonical_sha256(obj: Any) -> str:
    raw = json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _resolve_password(password: str | None) -> str | None:
    if password is not None and password != "":
        return password
    env_pw = os.environ.get("DFIR_GUEST_PASSWORD")
    return env_pw if env_pw else None


def _purple_team_archive(cfg: Config, key: str, default_name: str) -> Path:
    section = cfg.tooling.get("purple_team", {}) if isinstance(cfg.tooling, dict) else {}
    raw = section.get(key)
    if raw:
        path = checked_path(raw)
        if path.is_file():
            return path
        raise PlatformError(f"Configured purple_team archive missing ({key}): {path}")
    fallback = cfg.location("warm", "root") / "purple-team" / default_name
    if fallback.is_file():
        return fallback
    raise PlatformError(
        f"Purple-team archive missing ({key}): expected at {fallback}. "
        "Download official Red Canary archives into D:\\DFIR-Platform\\purple-team\\."
    )


def _find_zip_prefix(zf: zipfile.ZipFile, marker: str) -> str:
    for name in zf.namelist():
        idx = name.find(marker)
        if idx >= 0:
            return name[:idx]
    raise PlatformError(f"Expected marker {marker!r} not found in archive {zf.filename}")


def load_atomic_technique(cfg: Config, technique_id: str) -> dict[str, Any]:
    """Load and parse a single official Red Canary technique YAML directly from atomic-red-team.zip."""
    tid = technique_id.strip().upper()
    if not TECHNIQUE_ID_RE.fullmatch(tid):
        raise PlatformError(f"Invalid MITRE ATT&CK technique ID: {technique_id!r}")
    art_zip = _purple_team_archive(cfg, "atomic_red_team_zip", "atomic-red-team.zip")
    with zipfile.ZipFile(art_zip, "r") as zf:
        suffix = f"/atomics/{tid}/{tid}.yaml"
        matches = [n for n in zf.namelist() if n.endswith(suffix)]
        if not matches:
            raise PlatformError(f"Technique {tid} not found in {art_zip.name}")
        raw_text = zf.read(matches[0]).decode("utf-8", errors="replace")
    parsed = yaml.safe_load(raw_text)
    if not isinstance(parsed, dict) or not isinstance(parsed.get("atomic_tests"), list):
        raise PlatformError(f"Unexpected YAML structure for {tid} in {art_zip.name}")
    return parsed


def load_atomic_catalog(cfg: Config) -> dict[str, dict[str, Any]]:
    """Index all official Atomic Red Team technique YAMLs directly from atomic-red-team.zip (in-memory)."""
    art_zip = _purple_team_archive(cfg, "atomic_red_team_zip", "atomic-red-team.zip")
    st = art_zip.stat()
    cache_key = (str(art_zip.resolve()), st.st_size, st.st_mtime_ns)
    if cache_key in _CATALOG_CACHE:
        return _CATALOG_CACHE[cache_key]

    catalog: dict[str, dict[str, Any]] = {}
    with zipfile.ZipFile(art_zip, "r") as zf:
        yaml_entries = [
            n
            for n in zf.namelist()
            if "/atomics/T" in n and n.endswith(".yaml") and n.count("/") == 3
        ]
        for entry in sorted(yaml_entries):
            parts = entry.split("/")
            tid = parts[2].upper()
            if not TECHNIQUE_ID_RE.fullmatch(tid):
                continue
            try:
                doc = yaml.safe_load(zf.read(entry).decode("utf-8", errors="replace"))
            except yaml.YAMLError:
                continue
            if not isinstance(doc, dict):
                continue
            tests_out = []
            for idx, test in enumerate(doc.get("atomic_tests") or [], 1):
                if not isinstance(test, dict):
                    continue
                executor = test.get("executor") if isinstance(test.get("executor"), dict) else {}
                platforms = [str(p).lower() for p in (test.get("supported_platforms") or [])]
                tests_out.append(
                    {
                        "test_number": idx,
                        "name": str(test.get("name") or f"{tid} Test {idx}"),
                        "auto_generated_guid": str(test.get("auto_generated_guid") or ""),
                        "description": " ".join(str(test.get("description") or "").split())[:220],
                        "supported_platforms": platforms,
                        "executor_name": str(executor.get("name") or ""),
                        "elevation_required": bool(executor.get("elevation_required", False)),
                        "has_cleanup": bool(executor.get("cleanup_command")),
                        "input_arguments": sorted((test.get("input_arguments") or {}).keys())
                        if isinstance(test.get("input_arguments"), dict)
                        else [],
                    }
                )
            catalog[tid] = {
                "technique_id": tid,
                "display_name": str(doc.get("display_name") or tid),
                "test_count": len(tests_out),
                "tests": tests_out,
            }
    _CATALOG_CACHE[cache_key] = catalog
    return catalog


def search_atomic_catalog(
    cfg: Config,
    *,
    query: str = "",
    os_family: str | None = None,
    limit: int = 20,
) -> list[dict[str, Any]]:
    """Search official Red Canary Atomic Red Team tests by keyword and OS platform."""
    catalog = load_atomic_catalog(cfg)
    tokens = [tok.lower() for tok in re.findall(r"[A-Za-z0-9_.]+", query or "") if len(tok) >= 2]
    target_os = os_family.lower() if os_family else None

    scored: list[tuple[int, dict[str, Any]]] = []
    for tid, tech in catalog.items():
        for test in tech["tests"]:
            if target_os and target_os not in test["supported_platforms"]:
                continue
            if test["executor_name"] == "manual":
                continue
            haystack = f"{tid} {tech['display_name']} {test['name']} {test['description']}".lower()
            if tokens:
                score = sum(3 if tok == tid.lower() else (2 if tok in test["name"].lower() else 1) for tok in tokens if tok in haystack)
                if score == 0:
                    continue
            else:
                score = 1
            scored.append(
                (
                    score,
                    {
                        "technique_id": tid,
                        "display_name": tech["display_name"],
                        "test_number": test["test_number"],
                        "name": test["name"],
                        "guid": test["auto_generated_guid"],
                        "supported_platforms": test["supported_platforms"],
                        "executor_name": test["executor_name"],
                        "elevation_required": test["elevation_required"],
                        "description": test["description"],
                    },
                )
            )
    scored.sort(key=lambda item: (-item[0], item[1]["technique_id"], item[1]["test_number"]))
    return [item for _, item in scored[: max(1, limit)]]


def parse_atomic_spec_string(raw: str) -> list[dict[str, Any]]:
    """Parse compact CLI atomic spec such as 'T1082:1,T1016:1' into atomic_tests list."""
    items: list[dict[str, Any]] = []
    for chunk in (raw or "").split(","):
        token = chunk.strip()
        if not token:
            continue
        if ":" in token:
            tid_part, num_part = token.split(":", 1)
            try:
                test_num = int(num_part.strip())
            except ValueError as exc:
                raise PlatformError(f"Invalid atomic test number in {token!r}") from exc
        else:
            tid_part, test_num = token, 1
        tid = tid_part.strip().upper()
        if not TECHNIQUE_ID_RE.fullmatch(tid):
            raise PlatformError(f"Invalid technique ID in --atomic-spec: {token!r}")
        if test_num < 1 or test_num > 99:
            raise PlatformError(f"Atomic test number out of range (1..99): {token!r}")
        items.append({"technique_id": tid, "test_number": test_num, "delay_seconds": 2, "cleanup": False})
    if not items:
        raise PlatformError("At least one Atomic Red Team test (e.g. T1082:1) is required")
    return items


def validate_stage2_plan(
    cfg: Config,
    plan: dict[str, Any],
    *,
    expected_os: str | None = None,
    verify_catalog: bool = True,
) -> dict[str, Any]:
    """Validate a Stage 2 plan against stage2_plan.schema.yaml and (for atomic) the local Red Canary catalog."""
    if not isinstance(plan, dict):
        raise PlatformError("Stage 2 plan must be a YAML/JSON object")

    schema = read_yaml(ROOT / "schemas" / "stage2_plan.schema.yaml")
    Draft202012Validator.check_schema(schema)
    validator = Draft202012Validator(schema, format_checker=FormatChecker())
    errors = [f"{e.json_path}: {e.message}" for e in validator.iter_errors(plan)]
    if errors:
        raise PlatformError("Stage 2 plan schema validation failed:\n  - " + "\n  - ".join(errors))

    os_family = plan["os_family"]
    if expected_os and os_family != expected_os:
        raise PlatformError(f"Stage 2 plan os_family={os_family!r} does not match expected OS {expected_os!r}")

    adapter = plan["adapter"]
    normalized = json.loads(json.dumps(plan))

    if adapter == "atomic":
        tests = normalized.get("atomic_tests")
        if not tests:
            raise PlatformError("Stage 2 plan with adapter='atomic' must declare non-empty atomic_tests")
        for idx, item in enumerate(tests):
            item["technique_id"] = item["technique_id"].upper()
            item.setdefault("delay_seconds", 2)
            item.setdefault("timeout_seconds", 120)
            item.setdefault("get_prereqs", False)
            item.setdefault("cleanup", False)
            item.setdefault("input_args", {})
            for arg_k, arg_v in item["input_args"].items():
                if SHELL_META_ARG_RE.search(arg_k) or SHELL_META_ARG_RE.search(arg_v):
                    raise PlatformError(f"atomic_tests[{idx}].input_args contains disallowed control characters")
            if verify_catalog:
                tech = load_atomic_technique(cfg, item["technique_id"])
                atomic_list = tech.get("atomic_tests") or []
                tnum = item["test_number"]
                if tnum < 1 or tnum > len(atomic_list):
                    raise PlatformError(
                        f"atomic_tests[{idx}]: {item['technique_id']} has {len(atomic_list)} tests; "
                        f"test_number={tnum} is out of range"
                    )
                tdef = atomic_list[tnum - 1]
                platforms = [str(p).lower() for p in (tdef.get("supported_platforms") or [])]
                if os_family not in platforms:
                    raise PlatformError(
                        f"atomic_tests[{idx}]: {item['technique_id']} #{tnum} supports {platforms}, "
                        f"not {os_family!r}"
                    )
                exec_name = str((tdef.get("executor") or {}).get("name") or "")
                if exec_name == "manual":
                    raise PlatformError(
                        f"atomic_tests[{idx}]: {item['technique_id']} #{tnum} uses 'manual' executor "
                        "and cannot run unattended"
                    )
                item.setdefault("label", str(tdef.get("name") or f"{item['technique_id']} #{tnum}"))
    elif adapter == "caldera":
        cal = normalized.get("caldera")
        if not cal:
            raise PlatformError("Stage 2 plan with adapter='caldera' must declare 'caldera' configuration")
        cal.setdefault("url", "http://127.0.0.1:8888")
        cal.setdefault("group", "red")
        cal.setdefault("planner", "atomic")
        cal.setdefault("poll_interval_seconds", 5)
        cal.setdefault("timeout_seconds", 300)
    elif adapter == "hook":
        hk = normalized.get("hook")
        if not hk:
            raise PlatformError("Stage 2 plan with adapter='hook' must declare 'hook' configuration")
        hk.setdefault("args", [])
        hk.setdefault("timeout_seconds", 300)
        for a in hk["args"]:
            if SHELL_META_ARG_RE.search(a):
                raise PlatformError("hook.args contains disallowed newline/null characters")
    else:
        raise PlatformError(f"Unsupported Stage 2 adapter: {adapter!r}")

    return normalized


def load_stage2_plan(
    cfg: Config,
    path: str | Path,
    *,
    expected_os: str | None = None,
    verify_catalog: bool = True,
) -> dict[str, Any]:
    file = checked_path(path)
    if not file.is_file():
        raise PlatformError(f"Stage 2 plan file missing: {file}")
    suffix = file.suffix.lower()
    if suffix == ".json":
        try:
            raw = json.loads(file.read_text(encoding="utf-8-sig"))
        except (OSError, ValueError) as exc:
            raise PlatformError(f"{file}: {exc}") from exc
    elif suffix in (".yaml", ".yml"):
        raw = read_yaml(file)
    else:
        raise PlatformError(f"{file}: Stage 2 plan must be .yaml, .yml, or .json")
    return validate_stage2_plan(cfg, raw, expected_os=expected_os, verify_catalog=verify_catalog)


def build_stage2_planner_prompt(
    cfg: Config,
    brief: str,
    *,
    os_family: str = "windows",
    top_k: int = 12,
) -> dict[str, Any]:
    """Build a Retrieval-Augmented Structured Outputs prompt for a local LLM Purple-Team Scenario Planner.

    Retrieves official Red Canary Atomic Red Team tests matching `brief` and `os_family`,
    and embeds the exact `stage2_plan.schema.yaml` JSON template so a local LLM (Ollama /
    llama.cpp / fine-tuned sLM) composes verified test IDs rather than raw shell scripts.
    """
    if os_family not in ("windows", "linux"):
        raise PlatformError(f"Unsupported os_family: {os_family!r}")
    if not brief or not brief.strip():
        raise PlatformError("--brief must be non-empty")

    candidates = search_atomic_catalog(cfg, query=brief, os_family=os_family, limit=top_k)
    if not candidates:
        candidates = search_atomic_catalog(cfg, query="", os_family=os_family, limit=top_k)

    catalog_lines = []
    for c in candidates:
        catalog_lines.append(
            f"- {c['technique_id']} #{c['test_number']} | {c['display_name']} :: {c['name']} "
            f"[executor={c['executor_name']}, elevated={c['elevation_required']}] -- {c['description']}"
        )

    sample_tid = candidates[0]["technique_id"] if candidates else "T1082"
    sample_num = candidates[0]["test_number"] if candidates else 1
    template = {
        "plan_id": f"{os_family}-purple-scenario-01",
        "description": f"Automated Atomic Red Team telemetry plan for: {brief.strip()[:180]}",
        "adapter": "atomic",
        "os_family": os_family,
        "atomic_tests": [
            {
                "technique_id": sample_tid,
                "test_number": sample_num,
                "label": candidates[0]["name"] if candidates else "System Information Discovery",
                "delay_seconds": 3,
                "timeout_seconds": 120,
                "cleanup": False,
            }
        ],
    }

    prompt = (
        "You are a Purple-Team DFIR Lab Scenario Planner.\n"
        "Your task is to compose a realistic, ordered Stage 2 telemetry emulation plan for an isolated\n"
        f"{os_family.upper()} DFIR training VM by selecting ONLY from the official Red Canary Atomic Red Team\n"
        "tests listed below.\n\n"
        "STRICT RULES:\n"
        "1. Output ONLY valid JSON conforming to schemas/stage2_plan.schema.yaml (no markdown prose).\n"
        "2. Do NOT invent raw shell scripts or nonexistent technique IDs. Every technique_id and test_number\n"
        "   MUST be chosen from the Retrieved Official Catalog below and MUST pass validate_stage2_plan().\n"
        "3. Set cleanup=false so host artifacts remain intact for Stage 3 RFC 3227 DFIR acquisition.\n\n"
        f"Scenario Brief:\n{brief.strip()}\n\n"
        f"Retrieved Official Red Canary Atomic Red Team Candidates ({len(candidates)} items, os={os_family}):\n"
        + "\n".join(catalog_lines)
        + "\n\nExact JSON Schema Template:\n"
        + json.dumps(template, indent=2, ensure_ascii=False)
    )
    return {
        "os_family": os_family,
        "brief": brief.strip(),
        "retrieved_candidates": candidates,
        "prompt": prompt,
    }


# ---------------------------------------------------------------------------
# Adapter 1: Official Red Canary Atomic Red Team (Offline Bundle Runner)
# ---------------------------------------------------------------------------


def package_atomic_offline_bundle(
    cfg: Config,
    technique_ids: list[str],
    dest_zip: Path,
    *,
    os_family: str = "windows",
) -> dict[str, Any]:
    """Package ONLY requested Atomic technique folders (+ PS modules on Windows) into a compact offline zip."""
    unique_tids = sorted({tid.upper() for tid in technique_ids})
    art_zip = _purple_team_archive(cfg, "atomic_red_team_zip", "atomic-red-team.zip")
    art_sha = fingerprint(art_zip)["sha256"]
    bundled_files = 0
    meta: dict[str, Any] = {
        "atomic_red_team_zip_sha256": art_sha,
        "techniques": unique_tids,
    }

    with zipfile.ZipFile(dest_zip, "w", compression=zipfile.ZIP_DEFLATED) as out_zf:
        if os_family == "windows":
            inv_zip = _purple_team_archive(cfg, "invoke_atomic_zip", "invoke-atomicredteam.zip")
            yaml_zip = _purple_team_archive(cfg, "powershell_yaml_zip", "powershell-yaml.zip")
            meta["invoke_atomic_zip_sha256"] = fingerprint(inv_zip)["sha256"]
            meta["powershell_yaml_zip_sha256"] = fingerprint(yaml_zip)["sha256"]

            with zipfile.ZipFile(inv_zip, "r") as izf:
                prefix = _find_zip_prefix(izf, "Invoke-AtomicRedTeam.psd1")
                for info in izf.infolist():
                    if info.is_dir() or not info.filename.startswith(prefix):
                        continue
                    rel = info.filename[len(prefix) :]
                    if not rel or rel.startswith(".github/"):
                        continue
                    out_zf.writestr(f"Modules/invoke-atomicredteam/{rel}", izf.read(info))
                    bundled_files += 1

            with zipfile.ZipFile(yaml_zip, "r") as yzf:
                for info in yzf.infolist():
                    if info.is_dir():
                        continue
                    rel = info.filename.lstrip("/")
                    if (
                        not rel
                        or rel.startswith(("_rels/", "package/"))
                        or rel == "[Content_Types].xml"
                        or rel.endswith(".nuspec")
                    ):
                        continue
                    out_zf.writestr(f"Modules/powershell-yaml/{rel}", yzf.read(info))
                    bundled_files += 1

        with zipfile.ZipFile(art_zip, "r") as azf:
            art_prefix = _find_zip_prefix(azf, "atomics/")
            for tid in unique_tids:
                folder_prefix = f"{art_prefix}atomics/{tid}/"
                matched = [info for info in azf.infolist() if not info.is_dir() and info.filename.startswith(folder_prefix)]
                if not matched:
                    raise PlatformError(f"Technique folder atomics/{tid}/ missing in {art_zip.name}")
                for info in matched:
                    rel = info.filename[len(art_prefix) :]
                    out_zf.writestr(rel, azf.read(info))
                    bundled_files += 1

    meta["bundle_files"] = bundled_files
    meta["bundle_size_bytes"] = dest_zip.stat().st_size
    return meta


def check_atomic_dummy_strings(text: str) -> list[str]:
    """Return labels of known Atomic Red Team default dummy strings present in rendered command text."""
    if not text:
        return []
    return [label for label, pattern in ATOMIC_DUMMY_PATTERNS if pattern.search(text)]


def _render_windows_atomic_command(
    tdef: dict[str, Any],
    input_args: dict[str, str],
    support_guest_dir: str,
) -> dict[str, Any]:
    """Resolve a Red Canary Atomic YAML test on the host into native cmd/powershell commands."""
    executor = tdef.get("executor") or {}
    exec_name = str(executor.get("name") or "").lower()
    if exec_name not in ("command_prompt", "powershell"):
        raise PlatformError(f"Windows direct atomic runner supports command_prompt/powershell (got {exec_name!r})")

    defaults = tdef.get("input_arguments") if isinstance(tdef.get("input_arguments"), dict) else {}
    resolved_args: dict[str, str] = {}
    for k, meta in defaults.items():
        if isinstance(meta, dict) and meta.get("default") is not None:
            resolved_args[str(k)] = str(meta["default"])
    resolved_args.update({str(k): str(v) for k, v in (input_args or {}).items()})

    needs_support = False

    def _subst(raw_text: str) -> str:
        nonlocal needs_support
        rendered = raw_text or ""
        for k, v in resolved_args.items():
            rendered = rendered.replace(f"#{{{k}}}", v)
        if "PathToAtomicsFolder" in rendered:
            needs_support = True
            rendered = rendered.replace("PathToAtomicsFolder", support_guest_dir)
        return rendered

    command = _subst(str(executor.get("command") or ""))
    cleanup_command = _subst(str(executor.get("cleanup_command") or ""))
    prereq_commands: list[str] = []
    for dep in tdef.get("dependencies") or []:
        if isinstance(dep, dict) and dep.get("get_prereq_command"):
            prereq_commands.append(_subst(str(dep["get_prereq_command"])))

    dummy_hits = sorted(
        set(check_atomic_dummy_strings(command))
        | set(check_atomic_dummy_strings(cleanup_command))
        | {hit for pc in prereq_commands for hit in check_atomic_dummy_strings(pc)}
    )
    return {
        "executor_name": exec_name,
        "command": command,
        "cleanup_command": cleanup_command,
        "prereq_commands": prereq_commands,
        "resolved_args": resolved_args,
        "needs_support_files": needs_support,
        "auto_generated_guid": str(tdef.get("auto_generated_guid") or ""),
        "dummy_hits": dummy_hits,
    }


def _package_atomic_support_files(
    cfg: Config,
    technique_ids: list[str],
    dest_zip: Path,
) -> int:
    """Package ONLY non-YAML support assets (src/, bin/, etc.) for tests referencing PathToAtomicsFolder."""
    unique_tids = sorted({tid.upper() for tid in technique_ids})
    art_zip = _purple_team_archive(cfg, "atomic_red_team_zip", "atomic-red-team.zip")
    count = 0
    with zipfile.ZipFile(dest_zip, "w", compression=zipfile.ZIP_DEFLATED) as out_zf:
        with zipfile.ZipFile(art_zip, "r") as azf:
            art_prefix = _find_zip_prefix(azf, "atomics/")
            for tid in unique_tids:
                folder_prefix = f"{art_prefix}atomics/{tid}/"
                for info in azf.infolist():
                    if info.is_dir() or not info.filename.startswith(folder_prefix):
                        continue
                    rel_after_atomics = info.filename[len(art_prefix) + len("atomics/") :]
                    if rel_after_atomics.lower().endswith((".yaml", ".yml", ".md")):
                        continue
                    out_zf.writestr(rel_after_atomics, azf.read(info))
                    count += 1
    return count


def _run_windows_native_command(
    cfg: Config,
    *,
    vmx_file: Path,
    user: str,
    password: str,
    executor_name: str,
    command_text: str,
    work_dir_created: list[bool],
    step_tag: str,
    timeout: int,
) -> int:
    """Execute a resolved Windows command natively without importing any Atomic PowerShell module."""
    stripped_lines = [ln.strip() for ln in command_text.splitlines() if ln.strip()]
    if not stripped_lines:
        return 0

    def _ensure_dir() -> None:
        if not work_dir_created[0]:
            vmrun(
                cfg, "-gu", user, "-gp", password, "createDirectoryInGuest", vmx_file, GUEST_WIN_DIRECT_DIR,
                sensitive=True, timeout=60, accepted=(0, 1),
            )
            work_dir_created[0] = True

    if executor_name == "command_prompt":
        _ensure_dir()
        guest_cmd = rf"{GUEST_WIN_DIRECT_DIR}\{step_tag}.cmd"
        with tempfile.TemporaryDirectory(prefix="dfir-s2-cmd-") as tmp:
            local_cmd = Path(tmp) / f"{step_tag}.cmd"
            local_cmd.write_text("@echo off\r\n" + "\r\n".join(stripped_lines) + "\r\n", encoding="utf-8")
            vmrun(
                cfg, "-gu", user, "-gp", password, "copyFileFromHostToGuest", vmx_file,
                local_cmd, guest_cmd, sensitive=True, timeout=60,
            )
        vmrun(
            cfg, "-gu", user, "-gp", password, "runProgramInGuest", vmx_file,
            CMD_GUEST_EXE, "/d", "/c", guest_cmd,
            sensitive=True, timeout=timeout, accepted=(0, 1),
        )
        return 0

    if executor_name == "powershell":
        _ensure_dir()
        guest_ps1 = rf"{GUEST_WIN_DIRECT_DIR}\{step_tag}.ps1"
        with tempfile.TemporaryDirectory(prefix="dfir-s2-ps-") as tmp:
            local_ps1 = Path(tmp) / f"{step_tag}.ps1"
            local_ps1.write_text(command_text.rstrip() + "\r\n", encoding="utf-8-sig")
            vmrun(
                cfg, "-gu", user, "-gp", password, "copyFileFromHostToGuest", vmx_file,
                local_ps1, guest_ps1, sensitive=True, timeout=60,
            )
        vmrun(
            cfg, "-gu", user, "-gp", password, "runProgramInGuest", vmx_file,
            POWERSHELL_GUEST_EXE, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "RemoteSigned",
            "-File", guest_ps1,
            sensitive=True, timeout=timeout, accepted=(0, 1),
        )
        return 0

    raise PlatformError(f"Unsupported Windows native executor: {executor_name!r}")


def _build_windows_atomic_runner_script(tests: list[dict[str, Any]]) -> str:
    spec_json = json.dumps(tests, ensure_ascii=False)
    lines = [
        "$ErrorActionPreference = 'Continue'",
        f"$base = '{GUEST_WIN_S2_DIR}'",
        "$bundleZip = Join-Path $base 's2_atomic_bundle.zip'",
        "$workDir = Join-Path $base 'work'",
        "$execCsv = Join-Path $base 'atomic_execution_log.csv'",
        "$resJson = Join-Path $base 'stage2_results.json'",
        "Remove-Item $workDir, $execCsv, $resJson -Recurse -Force -ErrorAction SilentlyContinue",
        "New-Item -ItemType Directory -Force -Path $workDir | Out-Null",
        "Expand-Archive -LiteralPath $bundleZip -DestinationPath $workDir -Force",
        "$modRoot = Join-Path $workDir 'Modules'",
        "$atomicsRoot = Join-Path $workDir 'atomics'",
        "$env:PSModulePath = $modRoot + ';' + $env:PSModulePath",
        "$yamlPsd1 = Join-Path $modRoot 'powershell-yaml\\powershell-yaml.psd1'",
        "$yamlPsm1 = Join-Path $modRoot 'powershell-yaml\\powershell-yaml.psm1'",
        "if (Test-Path -LiteralPath $yamlPsd1) { Import-Module $yamlPsd1 -Force -ErrorAction Stop } else { Import-Module $yamlPsm1 -Force -ErrorAction Stop }",
        "$invPsd1 = Join-Path $modRoot 'invoke-atomicredteam\\Invoke-AtomicRedTeam.psd1'",
        "Import-Module $invPsd1 -Force -ErrorAction Stop",
        f"$tests = ConvertFrom-Json -InputObject {_ps_quote(spec_json)}",
        "if ($tests -isnot [System.Array]) { $tests = @($tests) }",
        "$results = New-Object System.Collections.Generic.List[object]",
        "$idx = 0",
        "foreach ($t in $tests) {",
        "  $idx++",
        "  $tid = [string]$t.technique_id",
        "  $tnum = [int]$t.test_number",
        "  $timeout = if ($t.timeout_seconds) { [int]$t.timeout_seconds } else { 120 }",
        "  $started = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')",
        "  $status = 'ok'",
        "  $errMsg = ''",
        "  try {",
        "    $params = @{",
        "      AtomicTechnique = $tid",
        "      TestNumbers = @($tnum)",
        "      PathToAtomicsFolder = $atomicsRoot",
        "      ExecutionLogPath = $execCsv",
        "      TimeoutSeconds = $timeout",
        "      Confirm = $false",
        "    }",
        "    if ($t.input_args) {",
        "      $ht = @{}",
        "      $t.input_args.PSObject.Properties | ForEach-Object { $ht[$_.Name] = [string]$_.Value }",
        "      if ($ht.Count -gt 0) { $params['InputArgs'] = $ht }",
        "    }",
        "    if ($t.get_prereqs -eq $true) {",
        "      Invoke-AtomicTest -AtomicTechnique $tid -TestNumbers @($tnum) -PathToAtomicsFolder $atomicsRoot -GetPrereqs -Confirm:$false | Out-Null",
        "    }",
        "    Invoke-AtomicTest @params | Out-Null",
        "    if ($t.cleanup -eq $true) {",
        "      Invoke-AtomicTest -AtomicTechnique $tid -TestNumbers @($tnum) -PathToAtomicsFolder $atomicsRoot -Cleanup -Confirm:$false | Out-Null",
        "    }",
        "  } catch {",
        "    $status = 'error'",
        "    $errMsg = $_.Exception.Message",
        "  }",
        "  $ended = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')",
        "  $results.Add([ordered]@{",
        "    index = $idx",
        "    technique_id = $tid",
        "    test_number = $tnum",
        "    label = [string]$t.label",
        "    started_utc = $started",
        "    ended_utc = $ended",
        "    status = $status",
        "    error = $errMsg",
        "  })",
        "  if ($t.delay_seconds -and [int]$t.delay_seconds -gt 0) { Start-Sleep -Seconds ([int]$t.delay_seconds) }",
        "}",
        "$payload = [ordered]@{ adapter = 'atomic'; steps = $results; execution_csv_present = (Test-Path -LiteralPath $execCsv) }",
        "$payload | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $resJson -Encoding UTF8",
        "Write-Output 'STAGE2_ATOMIC_DONE'",
    ]
    return "\n".join(lines) + "\n"


def _render_linux_atomic_command(
    tdef: dict[str, Any],
    input_args: dict[str, str],
    atomics_guest_dir: str,
) -> tuple[str, str]:
    executor = tdef.get("executor") or {}
    exec_name = str(executor.get("name") or "sh").lower()
    if exec_name not in ("sh", "bash"):
        raise PlatformError(f"Linux atomic runner only supports sh/bash executors (got {exec_name!r})")
    cmd = str(executor.get("command") or "")
    defaults = tdef.get("input_arguments") if isinstance(tdef.get("input_arguments"), dict) else {}
    resolved_args: dict[str, str] = {}
    for k, meta in defaults.items():
        if isinstance(meta, dict) and meta.get("default") is not None:
            resolved_args[str(k)] = str(meta["default"])
    resolved_args.update({str(k): str(v) for k, v in input_args.items()})
    for k, v in resolved_args.items():
        cmd = cmd.replace(f"#{{{k}}}", v)
    cmd = cmd.replace("PathToAtomicsFolder", atomics_guest_dir)
    shell_bin = "/bin/bash" if exec_name == "bash" else "/bin/sh"
    return shell_bin, cmd


def _build_linux_atomic_runner_script(cfg: Config, tests: list[dict[str, Any]]) -> str:
    atomics_dir = f"{GUEST_LINUX_S2_DIR}/work/atomics"
    lines = [
        "#!/usr/bin/env bash",
        "set -u",
        f'BASE={shlex.quote(GUEST_LINUX_S2_DIR)}',
        'WORK="$BASE/work"',
        'RES="$BASE/stage2_results.jsonl"',
        'rm -rf "$WORK" "$RES"',
        'mkdir -p "$WORK"',
        'python3 -c "import zipfile,sys; zipfile.ZipFile(sys.argv[1]).extractall(sys.argv[2])" "$BASE/s2_atomic_bundle.zip" "$WORK" 2>/dev/null || unzip -qo "$BASE/s2_atomic_bundle.zip" -d "$WORK"',
    ]
    for idx, item in enumerate(tests, 1):
        tech = load_atomic_technique(cfg, item["technique_id"])
        tdef = tech["atomic_tests"][item["test_number"] - 1]
        shell_bin, cmd_text = _render_linux_atomic_command(tdef, item.get("input_args") or {}, atomics_dir)
        step_script = f"$BASE/step_{idx}.sh"
        cmd_b64 = __import__("base64").b64encode(cmd_text.encode("utf-8")).decode("ascii")
        lines.extend(
            [
                f'S_{idx}=$(date -u "+%Y-%m-%dT%H:%M:%SZ")',
                f"printf '%s' {shlex.quote(cmd_b64)} | base64 -d > {step_script}",
                f'{shell_bin} {step_script} >/dev/null 2>&1',
                f"RC_{idx}=$?",
                f'E_{idx}=$(date -u "+%Y-%m-%dT%H:%M:%SZ")',
                f'printf \'{{"index":{idx},"technique_id":"{item["technique_id"]}","test_number":{item["test_number"]},"started_utc":"%s","ended_utc":"%s","exit_code":%d}}\\n\' "$S_{idx}" "$E_{idx}" "$RC_{idx}" >> "$RES"',
            ]
        )
        delay = int(item.get("delay_seconds") or 0)
        if delay > 0:
            lines.append(f"sleep {delay}")
    lines.append("echo STAGE2_ATOMIC_DONE")
    return "\n".join(lines) + "\n"


def run_atomic_adapter(
    cfg: Config,
    *,
    case_id: str,
    vmx: str | Path | None,
    os_family: str,
    atomic_tests: list[dict[str, Any]],
    user: str = "dfiradmin",
    password: str | None = None,
    plan_id: str = "cli-atomic-plan",
    dry_run: bool = False,
    timeout: int = 900,
    execution_mode: str = "direct",
    allow_dummy_defaults: bool = False,
) -> dict[str, Any]:
    """Execute official Red Canary Atomic Red Team tests inside an isolated VM.

    On Windows, `execution_mode='direct'` (default) resolves official Red Canary YAML
    files on the host and executes only the native `cmd.exe` / single-command PowerShell
    payload inside the guest so zero `Invoke-AtomicRedTeam.psm1` or `powershell-yaml`
    module traces appear in PowerShell Event ID 4104, Sysmon, Prefetch, or $MFT.
    """
    if execution_mode not in ("direct", "module"):
        raise PlatformError(f"Unsupported atomic execution_mode={execution_mode!r} (expected 'direct' or 'module')")

    plan = validate_stage2_plan(
        cfg,
        {
            "plan_id": plan_id,
            "adapter": "atomic",
            "os_family": os_family,
            "atomic_tests": atomic_tests,
        },
        expected_os=os_family,
        verify_catalog=True,
    )
    plan_sha = _canonical_sha256(plan)

    # Pre-render and dummy-guard Windows direct plans even during dry_run so defects fail fast.
    rendered_windows_steps: list[dict[str, Any]] = []
    if os_family == "windows" and execution_mode == "direct":
        for idx, item in enumerate(plan["atomic_tests"], 1):
            tech = load_atomic_technique(cfg, item["technique_id"])
            tdef = tech["atomic_tests"][item["test_number"] - 1]
            rendered = _render_windows_atomic_command(tdef, item.get("input_args") or {}, GUEST_WIN_DIRECT_DIR)
            if rendered["dummy_hits"] and not allow_dummy_defaults:
                raise PlatformError(
                    f"Atomic test {item['technique_id']} #{item['test_number']} rendered un-overridden dummy "
                    f"string(s) {rendered['dummy_hits']}. Override input_args with scenario-aligned values "
                    f"or pass allow_dummy_defaults=True."
                )
            rendered_windows_steps.append({"index": idx, "spec": item, "rendered": rendered})

    if dry_run:
        return {
            "adapter": "atomic",
            "status": "dry_run",
            "plan_id": plan["plan_id"],
            "plan_sha256": plan_sha,
            "os_family": os_family,
            "execution_mode": execution_mode,
            "steps": plan["atomic_tests"],
            "window_utc": {"start": None, "end": None},
            "execution_log_path": None,
            "provenance_meta": {
                "framework": (
                    "Red Canary Atomic Red Team (host-resolved YAML, zero guest module footprint)"
                    if (os_family == "windows" and execution_mode == "direct")
                    else "Red Canary Atomic Red Team (offline bundle)"
                ),
                "execution_mode": execution_mode,
                "techniques": sorted({t["technique_id"] for t in plan["atomic_tests"]}),
            },
        }

    if not vmx:
        raise PlatformError("--vmx is required for non-dry-run Atomic Red Team execution")
    resolved_pw = _resolve_password(password)
    if not resolved_pw:
        raise PlatformError("Guest password is required (pass --password or DFIR_GUEST_PASSWORD)")

    vmx_file = vmx_path(cfg, vmx)
    stage_dir = child(cfg.location("hot", "staging"), case_id)
    stage_dir.mkdir(parents=True, exist_ok=True)
    host_log_json = stage_dir / "stage2_execution_log.json"
    host_atomic_csv = stage_dir / "atomic_execution_log.csv"

    started_utc = _utc_now()
    tids = [t["technique_id"] for t in plan["atomic_tests"]]

    if os_family == "windows" and execution_mode == "direct":
        art_zip = _purple_team_archive(cfg, "atomic_red_team_zip", "atomic-red-team.zip")
        bundle_meta: dict[str, Any] = {
            "atomic_red_team_zip_sha256": fingerprint(art_zip)["sha256"],
            "techniques": sorted({tid.upper() for tid in tids}),
            "execution_mode": "direct",
            "guest_module_loaded": False,
        }
        work_dir_created = [False]
        steps: list[dict[str, Any]] = []
        csv_rows: list[dict[str, Any]] = []

        needs_support_tids = [
            entry["spec"]["technique_id"]
            for entry in rendered_windows_steps
            if entry["rendered"]["needs_support_files"]
        ]
        try:
            if needs_support_tids:
                with tempfile.TemporaryDirectory(prefix="dfir-s2-sup-") as tmp:
                    sup_zip = Path(tmp) / "assets.zip"
                    sup_count = _package_atomic_support_files(cfg, needs_support_tids, sup_zip)
                    bundle_meta["support_files_copied"] = sup_count
                    if sup_count > 0:
                        vmrun(
                            cfg, "-gu", user, "-gp", resolved_pw, "createDirectoryInGuest", vmx_file,
                            GUEST_WIN_DIRECT_DIR, sensitive=True, timeout=60, accepted=(0, 1),
                        )
                        work_dir_created[0] = True
                        guest_zip = rf"{GUEST_WIN_DIRECT_DIR}\assets.zip"
                        vmrun(
                            cfg, "-gu", user, "-gp", resolved_pw, "copyFileFromHostToGuest", vmx_file,
                            sup_zip, guest_zip, sensitive=True, timeout=180,
                        )
                        vmrun(
                            cfg, "-gu", user, "-gp", resolved_pw, "runProgramInGuest", vmx_file,
                            CMD_GUEST_EXE, "/d", "/c",
                            f'tar.exe -xf "{guest_zip}" -C "{GUEST_WIN_DIRECT_DIR}"',
                            sensitive=True, timeout=120, accepted=(0, 1),
                        )

            for entry in rendered_windows_steps:
                idx = entry["index"]
                item = entry["spec"]
                rendered = entry["rendered"]
                step_timeout = int(item.get("timeout_seconds") or timeout)
                step_started = _utc_now()
                step_status = "ok"
                step_error = ""
                try:
                    if item.get("get_prereqs"):
                        for p_idx, p_cmd in enumerate(rendered["prereq_commands"], 1):
                            _run_windows_native_command(
                                cfg,
                                vmx_file=vmx_file,
                                user=user,
                                password=resolved_pw,
                                executor_name=rendered["executor_name"],
                                command_text=p_cmd,
                                work_dir_created=work_dir_created,
                                step_tag=f"p{idx}_{p_idx}",
                                timeout=step_timeout,
                            )
                    _run_windows_native_command(
                        cfg,
                        vmx_file=vmx_file,
                        user=user,
                        password=resolved_pw,
                        executor_name=rendered["executor_name"],
                        command_text=rendered["command"],
                        work_dir_created=work_dir_created,
                        step_tag=f"t{idx}",
                        timeout=step_timeout,
                    )
                    if item.get("cleanup") and rendered["cleanup_command"]:
                        _run_windows_native_command(
                            cfg,
                            vmx_file=vmx_file,
                            user=user,
                            password=resolved_pw,
                            executor_name=rendered["executor_name"],
                            command_text=rendered["cleanup_command"],
                            work_dir_created=work_dir_created,
                            step_tag=f"c{idx}",
                            timeout=step_timeout,
                        )
                except PlatformError as exc:
                    step_status = "error"
                    step_error = str(exc)

                step_ended = _utc_now()
                cmd_sha = hashlib.sha256(rendered["command"].encode("utf-8")).hexdigest()
                steps.append(
                    {
                        "index": idx,
                        "technique_id": item["technique_id"],
                        "test_number": item["test_number"],
                        "label": str(item.get("label") or f"{item['technique_id']} #{item['test_number']}"),
                        "guid": rendered["auto_generated_guid"],
                        "executor": rendered["executor_name"],
                        "command_sha256": cmd_sha,
                        "started_utc": step_started,
                        "ended_utc": step_ended,
                        "status": step_status,
                        "error": step_error,
                    }
                )
                csv_rows.append(
                    {
                        "Execution Time (UTC)": step_started,
                        "Technique": item["technique_id"],
                        "Test Number": str(item["test_number"]),
                        "Test Name": str(item.get("label") or ""),
                        "Test Guid": rendered["auto_generated_guid"],
                        "Executor": rendered["executor_name"],
                        "Command SHA256": cmd_sha,
                        "Status": step_status,
                    }
                )
                delay = int(item.get("delay_seconds") or 0)
                if delay > 0:
                    time.sleep(delay)
        finally:
            if work_dir_created[0]:
                try:
                    vmrun(
                        cfg, "-gu", user, "-gp", resolved_pw, "runProgramInGuest", vmx_file,
                        CMD_GUEST_EXE, "/d", "/c", f'rmdir /s /q "{GUEST_WIN_DIRECT_DIR}"',
                        sensitive=True, timeout=120, accepted=(0, 1),
                    )
                except PlatformError:
                    pass

        with host_atomic_csv.open("w", encoding="utf-8", newline="") as fh:
            writer = csv.DictWriter(
                fh,
                fieldnames=[
                    "Execution Time (UTC)",
                    "Technique",
                    "Test Number",
                    "Test Name",
                    "Test Guid",
                    "Executor",
                    "Command SHA256",
                    "Status",
                ],
            )
            writer.writeheader()
            writer.writerows(csv_rows)
    elif os_family == "windows":
        vmrun(
            cfg, "-gu", user, "-gp", resolved_pw, "createDirectoryInGuest", vmx_file, GUEST_WIN_S2_DIR,
            sensitive=True, timeout=60, accepted=(0, 1),
        )
        try:
            with tempfile.TemporaryDirectory(prefix="dfir-s2-atomic-") as tmp:
                tmp_dir = Path(tmp)
                bundle_zip = tmp_dir / "s2_atomic_bundle.zip"
                bundle_meta = package_atomic_offline_bundle(cfg, tids, bundle_zip, os_family="windows")
                runner_ps1 = tmp_dir / "run_atomic.ps1"
                runner_ps1.write_text(_build_windows_atomic_runner_script(plan["atomic_tests"]), encoding="utf-8", newline="\n")

                vmrun(
                    cfg, "-gu", user, "-gp", resolved_pw, "copyFileFromHostToGuest", vmx_file,
                    bundle_zip, rf"{GUEST_WIN_S2_DIR}\s2_atomic_bundle.zip", sensitive=True, timeout=300,
                )
                vmrun(
                    cfg, "-gu", user, "-gp", resolved_pw, "copyFileFromHostToGuest", vmx_file,
                    runner_ps1, rf"{GUEST_WIN_S2_DIR}\run_atomic.ps1", sensitive=True, timeout=60,
                )
            vmrun(
                cfg, "-gu", user, "-gp", resolved_pw, "runProgramInGuest", vmx_file,
                POWERSHELL_GUEST_EXE, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "RemoteSigned",
                "-File", rf"{GUEST_WIN_S2_DIR}\run_atomic.ps1",
                sensitive=True, timeout=timeout,
            )
            vmrun(
                cfg, "-gu", user, "-gp", resolved_pw, "copyFileFromGuestToHost", vmx_file,
                rf"{GUEST_WIN_S2_DIR}\stage2_results.json", host_log_json, sensitive=True, timeout=60,
            )
            try:
                vmrun(
                    cfg, "-gu", user, "-gp", resolved_pw, "copyFileFromGuestToHost", vmx_file,
                    rf"{GUEST_WIN_S2_DIR}\atomic_execution_log.csv", host_atomic_csv, sensitive=True, timeout=60,
                )
            except PlatformError:
                pass
        finally:
            try:
                vmrun(
                    cfg, "-gu", user, "-gp", resolved_pw, "runProgramInGuest", vmx_file,
                    POWERSHELL_GUEST_EXE, "-NoProfile", "-ExecutionPolicy", "RemoteSigned", "-Command",
                    f"Remove-Item -LiteralPath '{GUEST_WIN_S2_DIR}' -Recurse -Force -ErrorAction SilentlyContinue",
                    sensitive=True, timeout=120, accepted=(0, 1),
                )
            except PlatformError:
                pass
        raw_res = json.loads(host_log_json.read_text(encoding="utf-8-sig"))
        steps = raw_res.get("steps") or []
    else:
        vmrun(
            cfg, "-gu", user, "-gp", resolved_pw, "createDirectoryInGuest", vmx_file, GUEST_LINUX_S2_DIR,
            sensitive=True, timeout=60, accepted=(0, 1),
        )
        try:
            with tempfile.TemporaryDirectory(prefix="dfir-s2-atomic-lnx-") as tmp:
                tmp_dir = Path(tmp)
                bundle_zip = tmp_dir / "s2_atomic_bundle.zip"
                bundle_meta = package_atomic_offline_bundle(cfg, tids, bundle_zip, os_family="linux")
                runner_sh = tmp_dir / "run_atomic.sh"
                runner_sh.write_text(_build_linux_atomic_runner_script(cfg, plan["atomic_tests"]), encoding="utf-8", newline="\n")
                vmrun(
                    cfg, "-gu", user, "-gp", resolved_pw, "copyFileFromHostToGuest", vmx_file,
                    bundle_zip, f"{GUEST_LINUX_S2_DIR}/s2_atomic_bundle.zip", sensitive=True, timeout=300,
                )
                vmrun(
                    cfg, "-gu", user, "-gp", resolved_pw, "copyFileFromHostToGuest", vmx_file,
                    runner_sh, f"{GUEST_LINUX_S2_DIR}/run_atomic.sh", sensitive=True, timeout=60,
                )
            vmrun(
                cfg, "-gu", user, "-gp", resolved_pw, "runProgramInGuest", vmx_file,
                "/bin/bash", f"{GUEST_LINUX_S2_DIR}/run_atomic.sh", sensitive=True, timeout=timeout,
            )
            raw_jsonl = stage_dir / "stage2_results.jsonl"
            vmrun(
                cfg, "-gu", user, "-gp", resolved_pw, "copyFileFromGuestToHost", vmx_file,
                f"{GUEST_LINUX_S2_DIR}/stage2_results.jsonl", raw_jsonl, sensitive=True, timeout=60,
            )
            steps = [json.loads(line) for line in raw_jsonl.read_text(encoding="utf-8").splitlines() if line.strip()]
            raw_jsonl.unlink(missing_ok=True)
        finally:
            try:
                vmrun(
                    cfg, "-gu", user, "-gp", resolved_pw, "runProgramInGuest", vmx_file,
                    "/bin/rm", "-rf", GUEST_LINUX_S2_DIR, sensitive=True, timeout=60, accepted=(0, 1),
                )
            except PlatformError:
                pass

    ended_utc = _utc_now()
    result = {
        "adapter": "atomic",
        "status": "completed",
        "plan_id": plan["plan_id"],
        "plan_sha256": plan_sha,
        "os_family": os_family,
        "window_utc": {"start": started_utc, "end": ended_utc},
        "steps": steps,
        "execution_log_path": str(host_log_json),
        "atomic_csv_path": str(host_atomic_csv) if host_atomic_csv.is_file() else None,
        "provenance_meta": {
            "framework": (
                "Red Canary Atomic Red Team (host-resolved YAML, zero guest module footprint)"
                if (os_family == "windows" and execution_mode == "direct")
                else "Red Canary Atomic Red Team (offline bundle)"
            ),
            **bundle_meta,
        },
    }
    host_log_json.write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return result


# ---------------------------------------------------------------------------
# Adapter 2: Official MITRE Caldera v5 REST API Runner
# ---------------------------------------------------------------------------


def _load_caldera_env(cfg: Config) -> dict[str, str]:
    values: dict[str, str] = {}
    env_file = cfg.root / "lab" / "caldera" / ".env"
    if env_file.is_file():
        for raw_line in env_file.read_text(encoding="utf-8-sig").splitlines():
            line = raw_line.strip().removeprefix("export ")
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            val = v.strip()
            if val[:1] in ("'", '"') and val.endswith(val[0]):
                val = val[1:-1]
            values[k.strip()] = val
    return values


def _resolve_caldera_api_key(cfg: Config, api_key: str | None = None) -> str | None:
    if api_key:
        return api_key
    env_val = os.environ.get("CALDERA_API_KEY")
    if env_val:
        return env_val
    return _load_caldera_env(cfg).get("CALDERA_API_KEY") or None


def check_caldera_status(
    cfg: Config,
    *,
    caldera_url: str | None = None,
    api_key: str | None = None,
) -> dict[str, Any]:
    """Query local MITRE Caldera v5 health, version, enabled plugins, adversaries, and active agents."""
    env_map = _load_caldera_env(cfg)
    base_url = (caldera_url or os.environ.get("CALDERA_URL") or env_map.get("CALDERA_URL") or "http://127.0.0.1:8888").rstrip("/")
    resolved_key = _resolve_caldera_api_key(cfg, api_key)
    headers = {"KEY": resolved_key} if resolved_key else {}
    session = requests.Session()
    session.headers.update(headers)
    h = session.get(f"{base_url}/api/v2/health", timeout=15)
    if h.status_code >= 400:
        raise PlatformError(f"Caldera health check failed: HTTP {h.status_code}")
    health = h.json()
    adv_count = None
    ability_count = None
    agent_count = None
    if resolved_key:
        r_adv = session.get(f"{base_url}/api/v2/adversaries", timeout=15)
        if r_adv.status_code < 400 and isinstance(r_adv.json(), list):
            adv_count = len(r_adv.json())
        r_ab = session.get(f"{base_url}/api/v2/abilities", timeout=15)
        if r_ab.status_code < 400 and isinstance(r_ab.json(), list):
            ability_count = len(r_ab.json())
        r_ag = session.get(f"{base_url}/api/v2/agents", timeout=15)
        if r_ag.status_code < 400 and isinstance(r_ag.json(), list):
            agent_count = len(r_ag.json())
    plugins = [p.get("name") for p in (health.get("plugins") or []) if isinstance(p, dict) and p.get("enabled")]
    return {
        "reachable": True,
        "url": base_url,
        "version": health.get("version"),
        "application": health.get("application"),
        "api_key_configured": bool(resolved_key),
        "enabled_plugins": plugins,
        "adversaries_count": adv_count,
        "abilities_count": ability_count,
        "active_agents_count": agent_count,
    }


def run_caldera_adapter(
    cfg: Config,
    *,
    case_id: str,
    adversary_id: str,
    caldera_url: str = "http://127.0.0.1:8888",
    api_key: str | None = None,
    group: str = "red",
    planner: str = "atomic",
    source: str | None = None,
    operation_name: str | None = None,
    poll_interval_seconds: int = 5,
    timeout_seconds: int = 300,
    os_family: str = "windows",
    dry_run: bool = False,
) -> dict[str, Any]:
    """Trigger an official MITRE Caldera v5 operation via REST API, wait for completion, and export report."""
    cal_cfg = {
        "url": caldera_url.rstrip("/"),
        "adversary_id": adversary_id,
        "group": group,
        "planner": planner,
        "poll_interval_seconds": poll_interval_seconds,
        "timeout_seconds": timeout_seconds,
    }
    if source:
        cal_cfg["source"] = source
    if operation_name:
        cal_cfg["operation_name"] = operation_name

    plan = validate_stage2_plan(
        cfg,
        {
            "plan_id": f"caldera-{case_id.lower()}",
            "adapter": "caldera",
            "os_family": os_family,
            "caldera": cal_cfg,
        },
        expected_os=os_family,
        verify_catalog=False,
    )
    plan_sha = _canonical_sha256(plan)
    base_url = plan["caldera"]["url"]
    op_name = operation_name or f"dfir-{case_id}-{datetime.now(UTC).strftime('%Y%m%d%H%M%S')}"

    if dry_run:
        return {
            "adapter": "caldera",
            "status": "dry_run",
            "plan_id": plan["plan_id"],
            "plan_sha256": plan_sha,
            "os_family": os_family,
            "window_utc": {"start": None, "end": None},
            "steps": [],
            "execution_log_path": None,
            "provenance_meta": {
                "framework": "MITRE Caldera v5 REST API",
                "caldera_url": base_url,
                "adversary_id": adversary_id,
                "group": group,
                "planner": planner,
                "planned_operation_name": op_name,
            },
        }

    resolved_key = _resolve_caldera_api_key(cfg, api_key)
    if not resolved_key:
        raise PlatformError("Caldera API key is required (pass --caldera-api-key, set CALDERA_API_KEY, or configure lab/caldera/.env)")

    headers = {"KEY": resolved_key, "Content-Type": "application/json"}
    stage_dir = child(cfg.location("hot", "staging"), case_id)
    stage_dir.mkdir(parents=True, exist_ok=True)
    report_path = stage_dir / "caldera_operation_report.json"
    host_log_json = stage_dir / "stage2_execution_log.json"

    started_utc = _utc_now()
    session = requests.Session()
    session.headers.update(headers)

    try:
        # 1. Verify Caldera health and active agents in target group
        health_resp = session.get(f"{base_url}/api/v2/health", timeout=15)
        if health_resp.status_code >= 400:
            raise PlatformError(f"Caldera health check failed: HTTP {health_resp.status_code}")

        agents_resp = session.get(f"{base_url}/api/v2/agents", timeout=15)
        agents_resp.raise_for_status()
        agents = agents_resp.json()
        matching_agents = [a for a in agents if not group or a.get("group") == group]
        if not matching_agents:
            raise PlatformError(f"No active Caldera agents found for group={group!r} at {base_url}")

        # 2. Launch operation
        op_payload: dict[str, Any] = {
            "name": op_name,
            "adversary": {"adversary_id": adversary_id},
            "planner": {"id": planner},
            "group": group,
            "auto_close": True,
            "state": "running",
        }
        if source:
            op_payload["source"] = {"id": source}
        create_resp = session.post(f"{base_url}/api/v2/operations", json=op_payload, timeout=30)
        create_resp.raise_for_status()
        op_data = create_resp.json()
        op_id = str(op_data.get("id") or "")
        if not op_id:
            raise PlatformError("Caldera did not return an operation ID")

        # 3. Poll until operation finishes
        deadline = time.monotonic() + timeout_seconds
        final_state = str(op_data.get("state") or "running")
        while time.monotonic() < deadline:
            poll_resp = session.get(f"{base_url}/api/v2/operations/{op_id}", timeout=15)
            poll_resp.raise_for_status()
            op_data = poll_resp.json()
            final_state = str(op_data.get("state") or "")
            if final_state in ("finished", "cleanup", "out_of_time"):
                break
            time.sleep(poll_interval_seconds)

        # 4. Export full operation report (for ground-truth timeline correlation)
        rep_resp = session.post(f"{base_url}/api/v2/operations/{op_id}/report", json={"enable_agent_output": True}, timeout=30)
        report_data = rep_resp.json() if rep_resp.status_code < 400 else op_data
    except requests.RequestException as exc:
        raise PlatformError(f"Caldera REST API error ({base_url}): {exc}") from exc

    report_path.write_text(json.dumps(report_data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    ended_utc = _utc_now()

    steps = []
    for idx, link in enumerate(op_data.get("chain") or [], 1):
        ability = link.get("ability") if isinstance(link.get("ability"), dict) else {}
        steps.append(
            {
                "index": idx,
                "technique_id": ability.get("technique_id"),
                "label": ability.get("name") or f"link-{idx}",
                "paw": link.get("paw"),
                "started_utc": link.get("decide"),
                "ended_utc": link.get("finish"),
                "status": "ok" if link.get("status") == 0 else f"status:{link.get('status')}",
            }
        )

    result = {
        "adapter": "caldera",
        "status": "completed",
        "plan_id": plan["plan_id"],
        "plan_sha256": plan_sha,
        "os_family": os_family,
        "window_utc": {"start": started_utc, "end": ended_utc},
        "steps": steps,
        "execution_log_path": str(host_log_json),
        "caldera_report_path": str(report_path),
        "provenance_meta": {
            "framework": "MITRE Caldera v5 REST API",
            "caldera_url": base_url,
            "operation_id": op_id,
            "operation_name": op_name,
            "adversary_id": adversary_id,
            "group": group,
            "final_state": final_state,
            "agent_count": len(matching_agents),
        },
    }
    host_log_json.write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return result


# ---------------------------------------------------------------------------
# Adapter 3: User-Supplied Local Scenario Hook (Guest or Isolated-Subnet Host)
# ---------------------------------------------------------------------------


def _assert_isolated_lab_ip(ip_str: str) -> str:
    try:
        addr = ipaddress.ip_address(ip_str.strip())
    except ValueError as exc:
        raise PlatformError(f"Invalid guest IP returned by VMware: {ip_str!r}") from exc
    if not any(addr in net for net in ISOLATED_LAB_SUBNETS):
        allowed = ", ".join(str(n) for n in ISOLATED_LAB_SUBNETS)
        raise PlatformError(
            f"Safety guardrail blocked host-side hook targeting non-lab IP {addr} (allowed isolated subnets: {allowed})"
        )
    return str(addr)


def run_hook_adapter(
    cfg: Config,
    *,
    case_id: str,
    vmx: str | Path | None,
    os_family: str,
    script_path: str | Path,
    target: str = "guest",
    args: tuple[str, ...] = (),
    user: str = "dfiradmin",
    password: str | None = None,
    timeout_seconds: int = 300,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Run a user-supplied local scenario script in the isolated guest VM or from host against the isolated VM IP."""
    hook_file = checked_path(script_path)
    if not hook_file.is_file():
        raise PlatformError(f"Stage 2 hook script missing: {hook_file}")

    plan = validate_stage2_plan(
        cfg,
        {
            "plan_id": f"hook-{case_id.lower()}",
            "adapter": "hook",
            "os_family": os_family,
            "hook": {
                "script_path": str(hook_file),
                "target": target,
                "args": list(args),
                "timeout_seconds": timeout_seconds,
            },
        },
        expected_os=os_family,
        verify_catalog=False,
    )
    hook_fp = fingerprint(hook_file)
    plan_sha = _canonical_sha256(plan)

    if dry_run:
        return {
            "adapter": "hook",
            "status": "dry_run",
            "plan_id": plan["plan_id"],
            "plan_sha256": plan_sha,
            "os_family": os_family,
            "window_utc": {"start": None, "end": None},
            "steps": [{"index": 1, "label": hook_file.name, "target": target}],
            "execution_log_path": None,
            "provenance_meta": {
                "framework": "User-Supplied Local Scenario Hook",
                "hook_filename": hook_file.name,
                "hook_sha256": hook_fp["sha256"],
                "target": target,
            },
        }

    if not vmx:
        raise PlatformError("--vmx is required for non-dry-run hook execution")
    vmx_file = vmx_path(cfg, vmx)
    stage_dir = child(cfg.location("hot", "staging"), case_id)
    stage_dir.mkdir(parents=True, exist_ok=True)
    host_log_json = stage_dir / "stage2_execution_log.json"
    host_out_txt = stage_dir / "stage2_hook_output.txt"

    started_utc = _utc_now()
    guest_ip: str | None = None
    exit_code = 0

    if target == "host":
        raw_ip = vmrun(cfg, "getGuestIPAddress", vmx_file, timeout=30).strip()
        guest_ip = _assert_isolated_lab_ip(raw_ip)
        suffix = hook_file.suffix.lower()
        if suffix == ".py":
            argv = [sys.executable, str(hook_file), *args]
        elif suffix == ".ps1":
            argv = ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "RemoteSigned", "-File", str(hook_file), *args]
        else:
            argv = [str(hook_file), *args]
        env = dict(os.environ)
        env["DFIR_TARGET_IP"] = guest_ip
        env["DFIR_CASE_ID"] = case_id
        env["DFIR_STAGING_DIR"] = str(stage_dir)
        proc = subprocess.run(
            argv,
            cwd=ROOT,
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_seconds,
        )
        exit_code = proc.returncode
        host_out_txt.write_text(
            f"=== EXIT {exit_code} ===\n--- STDOUT ---\n{proc.stdout}\n--- STDERR ---\n{proc.stderr}\n",
            encoding="utf-8",
        )
        if exit_code != 0:
            raise PlatformError(f"Host hook script {hook_file.name} exited with code {exit_code} (see {host_out_txt})")
    else:
        resolved_pw = _resolve_password(password)
        if not resolved_pw:
            raise PlatformError("Guest password is required for guest hook execution (pass --password or DFIR_GUEST_PASSWORD)")
        suffix = hook_file.suffix.lower()
        if os_family == "windows":
            guest_script = rf"{GUEST_WIN_S2_DIR}\{hook_file.name}"
            vmrun(
                cfg, "-gu", user, "-gp", resolved_pw, "createDirectoryInGuest", vmx_file, GUEST_WIN_S2_DIR,
                sensitive=True, timeout=60, accepted=(0, 1),
            )
            try:
                vmrun(
                    cfg, "-gu", user, "-gp", resolved_pw, "copyFileFromHostToGuest", vmx_file,
                    hook_file, guest_script, sensitive=True, timeout=120,
                )
                if suffix == ".ps1":
                    prog = POWERSHELL_GUEST_EXE
                    prog_args = ("-NoProfile", "-NonInteractive", "-ExecutionPolicy", "RemoteSigned", "-File", guest_script, *args)
                elif suffix in (".bat", ".cmd"):
                    prog = r"C:\Windows\System32\cmd.exe"
                    prog_args = ("/c", guest_script, *args)
                else:
                    prog = guest_script
                    prog_args = tuple(args)
                vmrun(
                    cfg, "-gu", user, "-gp", resolved_pw, "runProgramInGuest", vmx_file,
                    prog, *prog_args, sensitive=True, timeout=timeout_seconds,
                )
            finally:
                try:
                    vmrun(
                        cfg, "-gu", user, "-gp", resolved_pw, "runProgramInGuest", vmx_file,
                        POWERSHELL_GUEST_EXE, "-NoProfile", "-ExecutionPolicy", "RemoteSigned", "-Command",
                        f"Remove-Item -LiteralPath '{GUEST_WIN_S2_DIR}' -Recurse -Force -ErrorAction SilentlyContinue",
                        sensitive=True, timeout=120, accepted=(0, 1),
                    )
                except PlatformError:
                    pass
        else:
            guest_script = f"{GUEST_LINUX_S2_DIR}/{hook_file.name}"
            vmrun(
                cfg, "-gu", user, "-gp", resolved_pw, "createDirectoryInGuest", vmx_file, GUEST_LINUX_S2_DIR,
                sensitive=True, timeout=60, accepted=(0, 1),
            )
            try:
                vmrun(
                    cfg, "-gu", user, "-gp", resolved_pw, "copyFileFromHostToGuest", vmx_file,
                    hook_file, guest_script, sensitive=True, timeout=120,
                )
                prog = "/usr/bin/python3" if suffix == ".py" else "/bin/bash"
                vmrun(
                    cfg, "-gu", user, "-gp", resolved_pw, "runProgramInGuest", vmx_file,
                    prog, guest_script, *args, sensitive=True, timeout=timeout_seconds,
                )
            finally:
                try:
                    vmrun(
                        cfg, "-gu", user, "-gp", resolved_pw, "runProgramInGuest", vmx_file,
                        "/bin/rm", "-rf", GUEST_LINUX_S2_DIR, sensitive=True, timeout=60, accepted=(0, 1),
                    )
                except PlatformError:
                    pass

    ended_utc = _utc_now()
    result = {
        "adapter": "hook",
        "status": "completed",
        "plan_id": plan["plan_id"],
        "plan_sha256": plan_sha,
        "os_family": os_family,
        "guest_ip": guest_ip,
        "window_utc": {"start": started_utc, "end": ended_utc},
        "steps": [
            {
                "index": 1,
                "label": hook_file.name,
                "target": target,
                "started_utc": started_utc,
                "ended_utc": ended_utc,
                "exit_code": exit_code,
                "status": "ok",
            }
        ],
        "execution_log_path": str(host_log_json),
        "hook_output_path": str(host_out_txt) if host_out_txt.is_file() else None,
        "provenance_meta": {
            "framework": "User-Supplied Local Scenario Hook",
            "hook_filename": hook_file.name,
            "hook_sha256": hook_fp["sha256"],
            "target": target,
        },
    }
    host_log_json.write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return result


def execute_stage2_plan(
    cfg: Config,
    plan: dict[str, Any],
    *,
    case_id: str,
    vmx: str | Path | None = None,
    user: str = "dfiradmin",
    password: str | None = None,
    caldera_api_key: str | None = None,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Dispatch a validated Stage 2 plan dict to the matching adapter (`atomic`, `caldera`, or `hook`)."""
    validated = validate_stage2_plan(cfg, plan, verify_catalog=(plan.get("adapter") == "atomic"))
    adapter = validated["adapter"]
    os_family = validated["os_family"]
    if adapter == "atomic":
        return run_atomic_adapter(
            cfg,
            case_id=case_id,
            vmx=vmx,
            os_family=os_family,
            atomic_tests=validated["atomic_tests"],
            user=user,
            password=password,
            plan_id=validated["plan_id"],
            dry_run=dry_run,
        )
    if adapter == "caldera":
        cal = validated["caldera"]
        return run_caldera_adapter(
            cfg,
            case_id=case_id,
            adversary_id=cal["adversary_id"],
            caldera_url=cal["url"],
            api_key=caldera_api_key,
            group=cal["group"],
            planner=cal["planner"],
            source=cal.get("source"),
            operation_name=cal.get("operation_name"),
            poll_interval_seconds=cal["poll_interval_seconds"],
            timeout_seconds=cal["timeout_seconds"],
            os_family=os_family,
            dry_run=dry_run,
        )
    hk = validated["hook"]
    return run_hook_adapter(
        cfg,
        case_id=case_id,
        vmx=vmx,
        os_family=os_family,
        script_path=hk["script_path"],
        target=hk["target"],
        args=tuple(hk.get("args") or ()),
        user=user,
        password=password,
        timeout_seconds=hk["timeout_seconds"],
        dry_run=dry_run,
    )


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest="command", required=True)

    p_list = sub.add_parser("list-atomics", help="Search official Red Canary Atomic Red Team tests in local zip")
    p_list.add_argument("--os", choices=("windows", "linux"), dest="os_family")
    p_list.add_argument("--query", default="")
    p_list.add_argument("--limit", type=int, default=20)

    p_val = sub.add_parser("validate-plan", help="Validate a Stage 2 YAML/JSON plan against schema & official catalog")
    p_val.add_argument("--plan", required=True)
    p_val.add_argument("--os", choices=("windows", "linux"), dest="os_family")
    p_val.add_argument("--skip-catalog", action="store_true")

    p_pr = sub.add_parser("planner-prompt", help="Build a RAG + Structured Outputs prompt for a local LLM scenario planner")
    p_pr.add_argument("--brief", required=True)
    p_pr.add_argument("--os", choices=("windows", "linux"), default="windows", dest="os_family")
    p_pr.add_argument("--top-k", type=int, default=12)

    p_cs = sub.add_parser("caldera-status", help="Check live MITRE Caldera v5 API health, plugins, adversaries, and agents")
    p_cs.add_argument("--url", help="Override Caldera URL (default: lab/caldera/.env or http://127.0.0.1:8888)")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    cfg = Config()
    if args.command == "list-atomics":
        items = search_atomic_catalog(cfg, query=args.query, os_family=args.os_family, limit=args.limit)
        print(json.dumps({"count": len(items), "tests": items}, indent=2, ensure_ascii=False))
    elif args.command == "validate-plan":
        plan = load_stage2_plan(cfg, args.plan, expected_os=args.os_family, verify_catalog=not args.skip_catalog)
        print(json.dumps({"valid": True, "plan_sha256": _canonical_sha256(plan), "plan": plan}, indent=2, ensure_ascii=False))
    elif args.command == "caldera-status":
        print(json.dumps(check_caldera_status(cfg, caldera_url=args.url), indent=2, ensure_ascii=False))
    else:
        res = build_stage2_planner_prompt(cfg, args.brief, os_family=args.os_family, top_k=args.top_k)
        print(res["prompt"])
    return 0


if __name__ == "__main__":
    raise SystemExit(cli(main))
