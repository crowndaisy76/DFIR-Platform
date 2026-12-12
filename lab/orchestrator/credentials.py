#!/usr/bin/env python
"""Multi-OS Lab VM Credential Registry & Linux/Windows Template Verification Helper.

Reads and maintains `D:\\DFIR-Platform\\base-templates\\LOCAL_CREDENTIALS.txt`
(format: `<template_id> <username> <password>`, outside Git) so multi-OS pipelines
(`lab_pipeline.py` and `topology_pipeline.py`) can resolve per-template Windows and
Linux credentials cleanly without embedding secrets in YAML specs, ledgers, or logs.
"""
from __future__ import annotations

import argparse
import getpass
import json
import os
from pathlib import Path
import sys
import tempfile
import time
from typing import Any

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from lab.orchestrator import vm_manager as vm
from lab.orchestrator.config_loader import Config, PlatformError
from lab.orchestrator.core import cli

CREDENTIAL_FILENAME = "LOCAL_CREDENTIALS.txt"


def credentials_file(cfg: Config) -> Path:
    return cfg.location("warm", "base_templates") / CREDENTIAL_FILENAME


def load_credential_store(cfg: Config) -> dict[str, tuple[str, str]]:
    """Parse `<template_id> <username> <password>` entries from LOCAL_CREDENTIALS.txt."""
    path = credentials_file(cfg)
    entries: dict[str, tuple[str, str]] = {}
    if not path.is_file():
        return entries
    for raw_line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(None, 2)
        if len(parts) == 3:
            entries[parts[0]] = (parts[1], parts[2])
    return entries


def resolve_credentials(
    cfg: Config,
    template_id: str,
    *,
    user: str | None = None,
    password: str | None = None,
    required: bool = True,
) -> tuple[str | None, str | None]:
    """Resolve guest `(username, password)` from explicit args, env var, or LOCAL_CREDENTIALS.txt."""
    store = load_credential_store(cfg)
    stored_user, stored_pw = store.get(template_id, (None, None))

    resolved_user = user or stored_user or "dfiradmin"
    resolved_pw = password if (password is not None and password != "") else None
    if resolved_pw is None:
        env_pw = os.environ.get("DFIR_GUEST_PASSWORD")
        if env_pw:
            resolved_pw = env_pw
    if resolved_pw is None:
        resolved_pw = stored_pw

    if required and not resolved_pw:
        raise PlatformError(
            f"No guest credentials registered for template {template_id!r}. "
            f"Pass --password / DFIR_GUEST_PASSWORD or register it via:\n"
            f"  python lab/orchestrator/credentials.py register --template {template_id} --user <username>"
        )
    return resolved_user, resolved_pw


def register_credential(cfg: Config, template_id: str, user: str, password: str) -> dict[str, Any]:
    """Atomically upsert `<template_id> <user> <password>` into LOCAL_CREDENTIALS.txt without printing the password."""
    if not template_id or any(ch.isspace() for ch in template_id):
        raise PlatformError(f"Invalid template_id: {template_id!r}")
    if not user or any(ch.isspace() for ch in user):
        raise PlatformError(f"Invalid username: {user!r}")
    if not password or "\n" in password or "\r" in password:
        raise PlatformError("Password must be non-empty and single-line")

    path = credentials_file(cfg)
    path.parent.mkdir(parents=True, exist_ok=True)
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines() if path.is_file() else []

    new_line = f"{template_id} {user} {password}"
    updated = False
    out_lines: list[str] = []
    for raw in lines:
        stripped = raw.strip()
        if stripped and not stripped.startswith("#"):
            parts = stripped.split(None, 2)
            if parts and parts[0] == template_id:
                out_lines.append(new_line)
                updated = True
                continue
        out_lines.append(raw)
    if not updated:
        if out_lines and out_lines[-1].strip():
            out_lines.append("")
        out_lines.append(new_line)

    fd, tmp_name = tempfile.mkstemp(dir=path.parent, prefix=".creds-", suffix=".tmp")
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fh.write("\n".join(out_lines) + "\n")
        tmp_path.replace(path)
    finally:
        tmp_path.unlink(missing_ok=True)

    return {
        "template_id": template_id,
        "user": user,
        "updated_existing": updated,
        "credentials_file": str(path),
    }


def list_registered(cfg: Config) -> dict[str, Any]:
    """Report credential registration status for all linked-clone-ready templates (passwords redacted)."""
    store = load_credential_store(cfg)
    catalog = cfg.catalog()
    rows = []
    for tid, entry in sorted(catalog.items()):
        if not entry.get("linked_clone_ready"):
            continue
        user = store[tid][0] if tid in store else None
        rows.append(
            {
                "template_id": tid,
                "os_family": entry.get("os_family"),
                "base_snapshot": entry.get("base_snapshot"),
                "credentials_registered": tid in store,
                "registered_user": user,
            }
        )
    return {
        "credentials_file": str(credentials_file(cfg)),
        "templates": rows,
        "registered_count": sum(1 for r in rows if r["credentials_registered"]),
        "total_ready_templates": len(rows),
    }


def verify_template_credentials(
    cfg: Config,
    template_id: str,
    *,
    user: str | None = None,
    password: str | None = None,
    snapshot: str | None = None,
    save: bool = False,
    timeout_s: int = 300,
) -> dict[str, Any]:
    """Boot a disposable linked clone of a Windows or Linux template, verify Guest RPC login, and optionally register."""
    catalog = cfg.catalog()
    entry = catalog.get(template_id)
    if not entry or not entry.get("linked_clone_ready"):
        raise PlatformError(f"Template {template_id!r} is missing or not linked_clone_ready")
    resolved_user, resolved_pw = resolve_credentials(cfg, template_id, user=user, password=password, required=True)
    assert resolved_user and resolved_pw

    snap = snapshot or (
        "clean-monitored" if "clean-monitored" in (entry.get("snapshot_names") or []) else entry.get("base_snapshot")
    )
    temp_name = f"_credcheck-{template_id[:24]}"
    vmx_file = vm.clone(cfg, template_id, temp_name, snapshot=snap)
    try:
        vm.vmrun(cfg, "start", vmx_file, "nogui", timeout=300)
        deadline = time.monotonic() + timeout_s
        verified = False
        while time.monotonic() < deadline:
            state = vm.vmrun(cfg, "checkToolsState", vmx_file, accepted=(0, 1, 255), timeout=30).strip().lower()
            if state in ("running", "installed"):
                try:
                    out = vm.vmrun(
                        cfg, "-gu", resolved_user, "-gp", resolved_pw,
                        "listProcessesInGuest", vmx_file, sensitive=True, timeout=30,
                    )
                    if out.strip():
                        verified = True
                        break
                except PlatformError:
                    pass
            time.sleep(4)
        if not verified:
            raise PlatformError(f"Guest RPC authentication failed for {template_id} (user={resolved_user})")
        guest_ip = ""
        try:
            guest_ip = vm.vmrun(cfg, "getGuestIPAddress", vmx_file, timeout=30).strip()
        except PlatformError:
            pass
    finally:
        vm.destroy(cfg, temp_name)

    saved = register_credential(cfg, template_id, resolved_user, resolved_pw) if save else None
    return {
        "template_id": template_id,
        "os_family": entry.get("os_family"),
        "snapshot": snap,
        "user": resolved_user,
        "verified": True,
        "guest_ip": guest_ip,
        "saved": bool(saved),
    }


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest="command", required=True)

    sub.add_parser("list", help="List credential registration coverage across all ready Windows & Linux Base VMs")

    p_reg = sub.add_parser("register", help="Register or update a template's guest credentials in LOCAL_CREDENTIALS.txt")
    p_reg.add_argument("--template", required=True)
    p_reg.add_argument("--user", required=True)
    p_reg.add_argument("--password", help="Omit to enter interactively via getpass or set DFIR_GUEST_PASSWORD")

    p_ver = sub.add_parser("verify-template", help="Smoke-verify credentials on a disposable Linked Clone")
    p_ver.add_argument("--template", required=True)
    p_ver.add_argument("--user")
    p_ver.add_argument("--password")
    p_ver.add_argument("--snapshot")
    p_ver.add_argument("--save", action="store_true", help="Save verified credentials into LOCAL_CREDENTIALS.txt")
    p_ver.add_argument("--timeout", type=int, default=300)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    cfg = Config()
    if args.command == "list":
        res = list_registered(cfg)
    elif args.command == "register":
        pw = args.password or os.environ.get("DFIR_GUEST_PASSWORD") or getpass.getpass(f"Password for {args.template}/{args.user}: ")
        res = register_credential(cfg, args.template, args.user, pw)
    else:
        res = verify_template_credentials(
            cfg,
            args.template,
            user=args.user,
            password=args.password,
            snapshot=args.snapshot,
            save=args.save,
            timeout_s=args.timeout,
        )
    print(json.dumps(res, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(cli(main))
