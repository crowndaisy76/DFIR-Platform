"""Unified full-stack IR capture, Golden VM freeze, and case packaging orchestrator.

Supports three DFIR case acquisition modes:
  1. ``pre_acquired``: Collects offline artifacts (Windows KAPE/native triage, Linux
     triage, RAM dumps, external PCAP/disk images, Splunk exports) into Hot staging,
     verifies MD5/SHA-256, optionally archives to Warm vault, and writes a schema-valid
     ``case_manifest.yaml``.
  2. ``live_acquisition``: Skips host KAPE/triage/RAM pre-collection (accepting only an
     optional external gateway ``--pcap``), freezes the compromised VM into a standalone
     Golden VM at ``post-incident``, registers it idempotently in ``images_catalog.yaml``,
     and writes ``case_manifest.yaml`` with ``live_acquisition_guide``.
  3. ``hybrid``: Performs both full-stack offline acquisition and post-incident Golden
     VM freezing.
"""
from __future__ import annotations

import argparse
from contextlib import nullcontext
from dataclasses import dataclass
import datetime as dt
import importlib
import json
import ntpath
import os
from pathlib import Path
import re
import shlex
import shutil
import sys
import tempfile
from tempfile import NamedTemporaryFile
import time
from types import SimpleNamespace
from typing import Any, Sequence
import zipfile

from jsonschema import Draft202012Validator, FormatChecker
import yaml

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from lab.orchestrator import acquire
from lab.orchestrator.config_loader import (
    CATALOG,
    Config,
    PlatformError,
    ROOT,
    checked_path,
    child,
    mapping,
    read_yaml,
)
from lab.orchestrator.core import (
    check_space,
    cli,
    fingerprint,
    remove_tree,
    run,
    storage_lock,
    tree_bytes,
)
from lab.orchestrator.splunk_client import index_name
from lab.orchestrator.vm_manager import (
    detach_missing_optical_media,
    ensure_guest_clipboard,
    running,
    vm_settings,
    vmrun,
    vmx_path,
)
from scripts import storage_sync

VALID_MODES = ("pre_acquired", "live_acquisition", "hybrid")
VALID_TRACKS = ("enterprise-ir", "digital-forensics")
VALID_DIFFICULTIES = ("beginner", "intermediate", "advanced")
VALID_STATUSES = ("draft", "building", "ready", "archived")
VALID_OS = ("windows", "linux")
VALID_TRIAGE_METHODS = ("kape", "native", "none")
VALID_ARTIFACT_TYPES = (
    "disk_image",
    "memory_dump",
    "kape_triage",
    "pcap",
    "splunk_export",
    "linux_uac",
    "misc",
    "mobile_backup",
    "android_image",
    "apk_package",
)

CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")
SAFE_NAME_RE = re.compile(r"[\w][\w. -]*")
SAFE_KAPE_TARGET_RE = re.compile(r"^[A-Za-z0-9_!,.-]+$")

GUEST_WIN_DIR = r"C:\Windows\Temp\dfir_acq"
GUEST_LINUX_TAR = "/tmp/dfir_triage.tar.gz"
GUEST_LINUX_SCRIPT = "/tmp/dfir_collect.sh"
POWERSHELL_GUEST_EXE = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"

LINUX_DEFAULT_PATHS = (
    "/var/log",
    "/etc/crontab",
    "/etc/cron.d",
    "/etc/systemd/system",
    "/etc/passwd",
    "/etc/group",
)


@dataclass
class CaptureOptions:
    """Normalized configuration for a single capture orchestration run."""

    case_id: str
    mode: str = "pre_acquired"
    title: str | None = None
    track: str = "enterprise-ir"
    difficulty: str = "intermediate"
    status: str = "draft"
    vmx: str | None = None
    os_family: str = "windows"
    vm_name: str | None = None
    vm_role: str | None = None
    snapshot_name: str = "post-incident"
    user: str | None = None
    password: str | None = None
    triage_method: str = "kape"
    kape_target: str = "!SANS_Triage"
    extra_paths: tuple[str, ...] = ()
    capture_memory: bool = False
    verify_vol3: bool = False
    linux_offsets: str | None = None
    pcap: str | None = None
    disk_image: str | None = None
    splunk_index: str | None = None
    splunk_earliest: str = "0"
    splunk_latest: str = "now"
    export_splunk: bool = False
    ingest_splunk: bool = False
    archive: bool = False
    clean_hot: bool = False
    cold: bool = False
    write_manifest: bool = False
    manifest_dir: str | None = None
    public_cves: tuple[str, ...] = ()
    based_on_real_world: bool | None = None
    credentials_hint: str = ""
    dry_run: bool = False


def _validate_safe_name(name: str, label: str = "name") -> str:
    if (
        not isinstance(name, str)
        or not SAFE_NAME_RE.fullmatch(name)
        or name.endswith((".", " "))
        or ntpath.isreserved(name)
    ):
        raise PlatformError(f"Invalid {label}: {name!r}")
    return name


def _safe_label(value: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", str(value)).strip("._- ")
    if not cleaned or ntpath.isreserved(cleaned):
        raise PlatformError(f"Invalid host label: {value!r}")
    return cleaned


def _resolve_password(password: str | None) -> str | None:
    if password is not None and password != "":
        return password
    return os.environ.get("DFIR_GUEST_PASSWORD") or None


def _golden_root_path(cfg: Config) -> Path:
    warm_cfg = cfg.storage.get("warm") or {}
    if warm_cfg.get("golden_images"):
        return cfg.location("warm", "golden_images")
    return checked_path(cfg.location("warm") / "golden-images")


def _atomic_write_text(path: Path, content: str, encoding: str = "utf-8") -> None:
    path = checked_path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = NamedTemporaryFile(
        dir=path.parent,
        prefix=f".{path.name}.",
        suffix=".tmp",
        mode="w",
        encoding=encoding,
        newline="\n",
        delete=False,
    )
    temp_path = Path(temp.name)
    try:
        with temp:
            temp.write(content)
        temp_path.replace(path)
    finally:
        temp_path.unlink(missing_ok=True)


def _vmrun_guest(
    cfg: Config,
    user: str | None,
    password: str | None,
    *args: Any,
    timeout: int = 300,
    accepted: tuple[int, ...] = (0,),
) -> str:
    if not user or not password:
        raise PlatformError("Guest credentials (--user and --password or DFIR_GUEST_PASSWORD) are required")
    return vmrun(cfg, "-gu", user, "-gp", password, *args, timeout=timeout, accepted=accepted, sensitive=True)


def _parse_positive_int(raw: Any, default: int) -> int:
    try:
        val = int(str(raw).strip())
        return val if val > 0 else default
    except (TypeError, ValueError):
        return default


def _build_windows_kape_script(kape_target: str, output_filename: str) -> str:
    if not SAFE_KAPE_TARGET_RE.fullmatch(kape_target):
        raise PlatformError(f"Unsafe KAPE target specification: {kape_target!r}")
    zip_stem = Path(output_filename).stem
    guest_zip = rf"{GUEST_WIN_DIR}\{output_filename}"
    return (
        "$ErrorActionPreference = 'Stop'\n"
        f"$base = '{GUEST_WIN_DIR}'\n"
        "$kapeDir = Join-Path $base 'kape'\n"
        "$outDir = Join-Path $base 'out'\n"
        f"$finalZip = '{guest_zip}'\n"
        "Remove-Item $kapeDir, $outDir, $finalZip -Recurse -Force -ErrorAction SilentlyContinue\n"
        "New-Item -ItemType Directory -Force -Path $kapeDir, $outDir | Out-Null\n"
        "Expand-Archive -LiteralPath (Join-Path $base 'kape_bundle.zip') -DestinationPath $kapeDir -Force\n"
        "$kapeExe = Join-Path $kapeDir 'kape.exe'\n"
        f"& $kapeExe --tsource C: --target '{kape_target}' --tdest $outDir --zip '{zip_stem}' --zv false | Out-Null\n"
        "$produced = Get-ChildItem -Path $outDir -Filter '*.zip' -File -ErrorAction SilentlyContinue "
        "| Sort-Object LastWriteTime -Descending | Select-Object -First 1\n"
        "if ($produced) {\n"
        "    Move-Item -LiteralPath $produced.FullName -Destination $finalZip -Force\n"
        "} else {\n"
        "    Compress-Archive -Path (Join-Path $outDir '*') -DestinationPath $finalZip -Force\n"
        "}\n"
        "if (-not (Test-Path -LiteralPath $finalZip)) { throw 'KAPE archive was not created' }\n"
        "Write-Output 'KAPE_COLLECT_OK'\n"
    )


def _build_windows_native_script(output_filename: str) -> str:
    guest_zip = rf"{GUEST_WIN_DIR}\{output_filename}"
    return (
        "$ErrorActionPreference = 'Continue'\n"
        f"$base = '{GUEST_WIN_DIR}'\n"
        "$outDir = Join-Path $base 'out'\n"
        f"$finalZip = '{guest_zip}'\n"
        "Remove-Item $outDir, $finalZip -Recurse -Force -ErrorAction SilentlyContinue\n"
        "$dirs = @('Prefetch', 'EVTX', 'LNK', 'Tasks', 'Registry')\n"
        "foreach ($d in $dirs) { New-Item -ItemType Directory -Force -Path (Join-Path $outDir $d) | Out-Null }\n"
        "Copy-Item -Path 'C:\\Windows\\Prefetch\\*.pf' -Destination (Join-Path $outDir 'Prefetch') -Force -ErrorAction SilentlyContinue\n"
        "Copy-Item -Path 'C:\\Windows\\System32\\winevt\\Logs\\*.evtx' -Destination (Join-Path $outDir 'EVTX') -Force -ErrorAction SilentlyContinue\n"
        "Get-ChildItem -Path 'C:\\Users' -Directory -ErrorAction SilentlyContinue | ForEach-Object {\n"
        "    $u = $_.Name\n"
        "    $lnkRoots = @(\n"
        "        (Join-Path $_.FullName 'AppData\\Roaming\\Microsoft\\Windows\\Recent'),\n"
        "        (Join-Path $_.FullName 'Desktop'),\n"
        "        (Join-Path $_.FullName 'Downloads')\n"
        "    )\n"
        "    foreach ($r in $lnkRoots) {\n"
        "        if (Test-Path -LiteralPath $r) {\n"
        "            Get-ChildItem -Path $r -Filter '*.lnk' -File -ErrorAction SilentlyContinue | ForEach-Object {\n"
        "                $dst = Join-Path (Join-Path $outDir 'LNK') ($u + '_' + $_.Name)\n"
        "                Copy-Item -LiteralPath $_.FullName -Destination $dst -Force -ErrorAction SilentlyContinue\n"
        "            }\n"
        "        }\n"
        "    }\n"
        "}\n"
        "Copy-Item -Path 'C:\\Windows\\System32\\Tasks\\*' -Destination (Join-Path $outDir 'Tasks') -Recurse -Force -ErrorAction SilentlyContinue\n"
        "$regDir = Join-Path $outDir 'Registry'\n"
        "& reg.exe save 'HKLM\\SYSTEM' (Join-Path $regDir 'SYSTEM') /y | Out-Null\n"
        "& reg.exe save 'HKLM\\SOFTWARE' (Join-Path $regDir 'SOFTWARE') /y | Out-Null\n"
        "& reg.exe save 'HKLM\\SAM' (Join-Path $regDir 'SAM') /y | Out-Null\n"
        "& reg.exe save 'HKU\\.DEFAULT' (Join-Path $regDir 'DEFAULT') /y | Out-Null\n"
        "$ErrorActionPreference = 'Stop'\n"
        "Compress-Archive -Path (Join-Path $outDir '*') -DestinationPath $finalZip -Force\n"
        "if (-not (Test-Path -LiteralPath $finalZip)) { throw 'Native triage archive was not created' }\n"
        "Write-Output 'NATIVE_COLLECT_OK'\n"
    )


def _package_kape_bundle(kape_exe: Path, bundle_zip: Path) -> None:
    kape_dir = kape_exe.parent
    with zipfile.ZipFile(bundle_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.write(kape_exe, "kape.exe")
        targets_dir = kape_dir / "Targets"
        if targets_dir.is_dir():
            for path in sorted(targets_dir.rglob("*.tkape")):
                if path.is_file():
                    zf.write(path, path.relative_to(kape_dir).as_posix())


def collect_windows_triage(
    cfg: Config,
    vmx: str | Path,
    case_id: str,
    user: str,
    password: str,
    *,
    method: str = "kape",
    kape_target: str = "!SANS_Triage",
    host_label: str | None = None,
) -> dict[str, Any]:
    """Collect Windows forensic triage artifacts (KAPE or native) from a running guest."""
    if method not in ("kape", "native"):
        raise PlatformError(f"Unsupported Windows triage method: {method!r}")
    resolved_password = _resolve_password(password)
    if not user or not resolved_password:
        raise PlatformError("Guest credentials (--user and --password or DFIR_GUEST_PASSWORD) are required")

    vmx_file = vmx_path(cfg, vmx)
    host = _safe_label(host_label or vmx_file.stem)
    filename = f"{_validate_safe_name(case_id, 'case_id')}_{host}_kape.zip"
    check_space(cfg)
    stage_dir = acquire.staging(cfg, case_id)
    dest_zip = acquire.fresh(child(stage_dir, filename))

    guest_zip = rf"{GUEST_WIN_DIR}\{filename}"
    guest_script = rf"{GUEST_WIN_DIR}\collect_{method}.ps1"

    kape_exe = cfg.tool("kape_exe", "kape", names=("kape.exe",)) if method == "kape" else None

    _vmrun_guest(
        cfg,
        user,
        resolved_password,
        "createDirectoryInGuest",
        vmx_file,
        GUEST_WIN_DIR,
        timeout=60,
        accepted=(0, 1),
    )

    try:
        with tempfile.TemporaryDirectory(prefix="dfir-win-triage-") as tmp:
            tmp_dir = Path(tmp)
            if method == "kape":
                assert kape_exe is not None
                bundle_zip = tmp_dir / "kape_bundle.zip"
                _package_kape_bundle(kape_exe, bundle_zip)
                _vmrun_guest(
                    cfg,
                    user,
                    resolved_password,
                    "copyFileFromHostToGuest",
                    vmx_file,
                    bundle_zip,
                    rf"{GUEST_WIN_DIR}\kape_bundle.zip",
                    timeout=300,
                )
                script_text = _build_windows_kape_script(kape_target, filename)
            else:
                script_text = _build_windows_native_script(filename)

            local_script = tmp_dir / f"collect_{method}.ps1"
            local_script.write_text(script_text, encoding="utf-8", newline="\n")
            _vmrun_guest(
                cfg,
                user,
                resolved_password,
                "copyFileFromHostToGuest",
                vmx_file,
                local_script,
                guest_script,
                timeout=60,
            )

        _vmrun_guest(
            cfg,
            user,
            resolved_password,
            "runProgramInGuest",
            vmx_file,
            POWERSHELL_GUEST_EXE,
            "-NoProfile",
            "-ExecutionPolicy",
            "RemoteSigned",
            "-File",
            guest_script,
            timeout=1800,
        )

        try:
            _vmrun_guest(
                cfg,
                user,
                resolved_password,
                "copyFileFromGuestToHost",
                vmx_file,
                guest_zip,
                dest_zip,
                timeout=600,
            )
        except Exception:
            dest_zip.unlink(missing_ok=True)
            raise
    finally:
        try:
            _vmrun_guest(
                cfg,
                user,
                resolved_password,
                "runProgramInGuest",
                vmx_file,
                POWERSHELL_GUEST_EXE,
                "-NoProfile",
                "-ExecutionPolicy",
                "RemoteSigned",
                "-Command",
                f"Remove-Item -LiteralPath '{GUEST_WIN_DIR}' -Recurse -Force -ErrorAction SilentlyContinue",
                timeout=120,
                accepted=(0, 1),
            )
        except PlatformError:
            try:
                _vmrun_guest(
                    cfg,
                    user,
                    resolved_password,
                    "deleteDirectoryInGuest",
                    vmx_file,
                    GUEST_WIN_DIR,
                    timeout=60,
                    accepted=(0, 1),
                )
            except PlatformError:
                pass

    if not dest_zip.is_file() or dest_zip.stat().st_size == 0:
        dest_zip.unlink(missing_ok=True)
        raise PlatformError(f"Windows triage archive missing or empty: {dest_zip}")

    fp = fingerprint(dest_zip)
    return {
        "id": f"ev-{host}-kape",
        "type": "kape_triage",
        "filename": dest_zip.name,
        "size_bytes": fp["size_bytes"],
        "md5": fp["md5"],
        "sha256": fp["sha256"],
        "staged_path": str(dest_zip),
        "method": method,
        "host": host,
    }


def _build_linux_triage_script(extra_paths: Sequence[str] = ()) -> str:
    paths: list[str] = list(LINUX_DEFAULT_PATHS)
    for raw in extra_paths:
        if not isinstance(raw, str) or not raw.strip() or "\n" in raw or "\r" in raw or "\x00" in raw:
            raise PlatformError(f"Invalid Linux extra triage path: {raw!r}")
        paths.append(raw.strip())
    quoted_paths = " ".join(shlex.quote(p) for p in paths)
    return (
        "#!/bin/sh\n"
        "set -u\n"
        'WORK="/tmp/dfir_triage_work"\n'
        f'OUT={shlex.quote(GUEST_LINUX_TAR)}\n'
        'rm -rf "$WORK" "$OUT"\n'
        'mkdir -p "$WORK/live" "$WORK/fs"\n'
        'trap \'rm -rf "$WORK"\' EXIT\n'
        'date -u "+%Y-%m-%dT%H:%M:%SZ" > "$WORK/live/collected_utc.txt" 2>&1 || true\n'
        'uname -a > "$WORK/live/uname.txt" 2>&1 || true\n'
        'ps auxww > "$WORK/live/ps_auxww.txt" 2>&1 || true\n'
        '(ss -tunap 2>/dev/null || netstat -tunap 2>/dev/null || true) > "$WORK/live/network_sockets.txt" 2>&1\n'
        '(ip addr 2>/dev/null || ifconfig -a 2>/dev/null || true) > "$WORK/live/ip_addr.txt" 2>&1\n'
        f"for p in {quoted_paths}; do\n"
        '    if [ -e "$p" ]; then\n'
        '        cp -a --parents "$p" "$WORK/fs" 2>/dev/null || (\n'
        '            tar -cf - "$p" 2>/dev/null | (cd "$WORK/fs" && tar -xf - 2>/dev/null)\n'
        "        ) || true\n"
        "    fi\n"
        "done\n"
        'tar -czf "$OUT" -C "$WORK" .\n'
        'test -s "$OUT"\n'
    )


def collect_linux_triage(
    cfg: Config,
    vmx: str | Path,
    case_id: str,
    user: str,
    password: str,
    *,
    extra_paths: Sequence[str] = (),
    host_label: str | None = None,
) -> dict[str, Any]:
    """Collect read-only Linux triage artifacts and live volatile telemetry from a guest."""
    resolved_password = _resolve_password(password)
    if not user or not resolved_password:
        raise PlatformError("Guest credentials (--user and --password or DFIR_GUEST_PASSWORD) are required")

    vmx_file = vmx_path(cfg, vmx)
    host = _safe_label(host_label or vmx_file.stem)
    filename = f"{_validate_safe_name(case_id, 'case_id')}_{host}_triage.tar.gz"
    check_space(cfg)
    stage_dir = acquire.staging(cfg, case_id)
    dest_tar = acquire.fresh(child(stage_dir, filename))

    script_text = _build_linux_triage_script(extra_paths)

    try:
        with tempfile.TemporaryDirectory(prefix="dfir-linux-triage-") as tmp:
            local_script = Path(tmp) / "dfir_collect.sh"
            local_script.write_text(script_text, encoding="utf-8", newline="\n")
            _vmrun_guest(
                cfg,
                user,
                resolved_password,
                "copyFileFromHostToGuest",
                vmx_file,
                local_script,
                GUEST_LINUX_SCRIPT,
                timeout=60,
            )

        _vmrun_guest(
            cfg,
            user,
            resolved_password,
            "runProgramInGuest",
            vmx_file,
            "/bin/sh",
            GUEST_LINUX_SCRIPT,
            timeout=1800,
        )

        try:
            _vmrun_guest(
                cfg,
                user,
                resolved_password,
                "copyFileFromGuestToHost",
                vmx_file,
                GUEST_LINUX_TAR,
                dest_tar,
                timeout=600,
            )
        except Exception:
            dest_tar.unlink(missing_ok=True)
            raise
    finally:
        for guest_file in (GUEST_LINUX_TAR, GUEST_LINUX_SCRIPT):
            try:
                _vmrun_guest(
                    cfg,
                    user,
                    resolved_password,
                    "deleteFileInGuest",
                    vmx_file,
                    guest_file,
                    timeout=60,
                    accepted=(0, 1),
                )
            except PlatformError:
                pass

    if not dest_tar.is_file() or dest_tar.stat().st_size == 0:
        dest_tar.unlink(missing_ok=True)
        raise PlatformError(f"Linux triage archive missing or empty: {dest_tar}")

    fp = fingerprint(dest_tar)
    return {
        "id": f"ev-{host}-linux",
        "type": "linux_uac",
        "filename": dest_tar.name,
        "size_bytes": fp["size_bytes"],
        "md5": fp["md5"],
        "sha256": fp["sha256"],
        "staged_path": str(dest_tar),
        "host": host,
    }


def stage_external_file(
    cfg: Config,
    src_path: str | Path,
    case_id: str,
    artifact_type: str,
    dest_name: str | None = None,
) -> dict[str, Any]:
    """Copy an external artifact (.pcap, .E01, etc.) into Hot staging and verify SHA-256."""
    if artifact_type not in VALID_ARTIFACT_TYPES:
        raise PlatformError(f"Unsupported artifact type: {artifact_type!r}")
    src = checked_path(src_path)
    if not src.is_file():
        raise PlatformError(f"External artifact file missing: {src}")

    src_fp = fingerprint(src)
    check_space(cfg, src_fp["size_bytes"])
    stage_dir = acquire.staging(cfg, _validate_safe_name(case_id, "case_id"))
    target_name = dest_name or src.name
    dest = acquire.fresh(child(stage_dir, target_name))

    with tempfile.TemporaryDirectory(dir=stage_dir, prefix=".stage-") as tmp:
        part = Path(tmp) / target_name
        shutil.copy2(src, part)
        dst_fp = fingerprint(part)
        if dst_fp["sha256"] != src_fp["sha256"] or dst_fp["size_bytes"] != src_fp["size_bytes"]:
            raise PlatformError(f"Staged artifact SHA-256 verification failed: {target_name}")
        part.replace(dest)

    return {
        "id": f"ev-{artifact_type}",
        "type": artifact_type,
        "filename": dest.name,
        "size_bytes": dst_fp["size_bytes"],
        "md5": dst_fp["md5"],
        "sha256": dst_fp["sha256"],
        "staged_path": str(dest),
        "source_path": str(src),
    }


GUEST_WIN_PCAP_DIR = r"C:\ProgramData\NetDiag\capture"
GUEST_LINUX_PCAP_DIR = "/tmp/dfir_pcap"
DEFAULT_PCAP_SUBNETS = ("10.10.10.0/24", "192.168.213.0/24")
SAFE_CIDR_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}/(?:[0-9]|[12][0-9]|3[0-2])$")


def _validate_pcap_subnets(subnets: Sequence[str] | None) -> tuple[str, ...]:
    if subnets is None:
        return DEFAULT_PCAP_SUBNETS
    validated: list[str] = []
    for raw in subnets:
        cidr = str(raw).strip()
        if not cidr:
            continue
        if not SAFE_CIDR_RE.fullmatch(cidr):
            raise PlatformError(f"Unsafe or invalid IPv4 CIDR for PCAP filter: {raw!r}")
        octets = [int(o) for o in cidr.split("/")[0].split(".")]
        if any(o > 255 for o in octets):
            raise PlatformError(f"Invalid IPv4 octet in PCAP filter: {raw!r}")
        validated.append(cidr)
    return tuple(validated)


def start_guest_pcap(
    cfg: Config,
    vmx: str | Path,
    os_family: str,
    user: str,
    password: str,
    *,
    subnets: Sequence[str] | None = DEFAULT_PCAP_SUBNETS,
) -> dict[str, Any]:
    """Start zero-Npcap kernel packet capture inside a running guest (Windows pktmon / Linux tcpdump).

    When ``subnets`` is non-empty (default: isolated VMware subnets VMnet8/VMnet1), kernel-level
    filtering limits capture to traffic where BOTH source and destination belong to the isolated lab
    subnets, preventing Windows Update / external CDN traffic from overflowing ETW buffers.
    """
    if os_family not in VALID_OS:
        raise PlatformError(f"Unsupported os_family for guest PCAP: {os_family!r}")
    resolved_pw = _resolve_password(password)
    if not user or not resolved_pw:
        raise PlatformError("Guest credentials are required for guest PCAP capture")
    vmx_file = vmx_path(cfg, vmx)
    filter_subnets = _validate_pcap_subnets(subnets)

    if os_family == "windows":
        filter_cmds = " ".join(
            f"& C:\\Windows\\System32\\pktmon.exe filter add LabNet{idx} -i {cidr} {cidr} | Out-Null;"
            for idx, cidr in enumerate(filter_subnets)
        )
        ps_start = (
            "$ErrorActionPreference = 'Continue'; "
            f"$d = '{GUEST_WIN_PCAP_DIR}'; "
            "New-Item -ItemType Directory -Force -Path $d | Out-Null; "
            "cmd.exe /c 'C:\\Windows\\System32\\pktmon.exe stop >nul 2>&1'; "
            "cmd.exe /c 'C:\\Windows\\System32\\pktmon.exe filter remove >nul 2>&1'; "
            f"{filter_cmds} "
            "Remove-Item (Join-Path $d 'capture.*') -Force -ErrorAction SilentlyContinue; "
            "$etl = Join-Path $d 'capture.etl'; "
            "& C:\\Windows\\System32\\pktmon.exe start --capture --comp nics --pkt-size 0 "
            "--log-mode circular --file-size 256 --file-name $etl | Out-Null; "
            "if ($LASTEXITCODE -ne 0) { Write-Error \"pktmon start failed ($LASTEXITCODE)\"; exit $LASTEXITCODE }"
        )
        _vmrun_guest(
            cfg,
            user,
            resolved_pw,
            "runProgramInGuest",
            vmx_file,
            POWERSHELL_GUEST_EXE,
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "RemoteSigned",
            "-Command",
            ps_start,
            timeout=120,
        )
        return {
            "engine": "windows_pktmon",
            "vmx": str(vmx_file),
            "subnets": list(filter_subnets),
            "started_utc": dt.datetime.now(dt.UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        }

    clauses = (
        " or ".join(f"(src net {cidr} and dst net {cidr})" for cidr in filter_subnets)
        if filter_subnets
        else ""
    )
    _vmrun_guest(
        cfg, user, resolved_pw, "runProgramInGuest", vmx_file,
        "/usr/bin/sudo", "-n", "/bin/mkdir", "-p", GUEST_LINUX_PCAP_DIR,
        timeout=60, accepted=(0, 1),
    )
    _vmrun_guest(
        cfg, user, resolved_pw, "runProgramInGuest", vmx_file,
        "/usr/bin/sudo", "-n", "/bin/rm", "-f",
        f"{GUEST_LINUX_PCAP_DIR}/capture.pcap", f"{GUEST_LINUX_PCAP_DIR}/tcpdump.pid",
        timeout=60, accepted=(0, 1),
    )
    tcpdump_args: list[Any] = [
        "runProgramInGuest", vmx_file, "-noWait",
        "/usr/bin/sudo", "-n", "/usr/bin/tcpdump",
        "-i", "any", "-s", "0", "-w", f"{GUEST_LINUX_PCAP_DIR}/capture.pcap",
    ]
    if clauses:
        tcpdump_args.append(clauses)
    _vmrun_guest(cfg, user, resolved_pw, *tcpdump_args, timeout=60)
    return {
        "engine": "linux_tcpdump",
        "vmx": str(vmx_file),
        "subnets": list(filter_subnets),
        "started_utc": dt.datetime.now(dt.UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }


def stop_and_retrieve_guest_pcap(
    cfg: Config,
    vmx: str | Path,
    case_id: str,
    os_family: str,
    user: str,
    password: str,
    *,
    dest_name: str | None = None,
) -> dict[str, Any]:
    """Stop guest kernel PCAP capture, convert to standard .pcap (pktmon etl2pcap + editcap), stage & hash."""
    if os_family not in VALID_OS:
        raise PlatformError(f"Unsupported os_family for guest PCAP: {os_family!r}")
    resolved_pw = _resolve_password(password)
    if not user or not resolved_pw:
        raise PlatformError("Guest credentials are required for guest PCAP retrieval")

    vmx_file = vmx_path(cfg, vmx)
    safe_case = _validate_safe_name(case_id, "case_id")
    target_name = dest_name or f"{safe_case}_vmnet8_capture.pcap"
    check_space(cfg)
    stage_dir = acquire.staging(cfg, safe_case)
    dest_pcap = acquire.fresh(child(stage_dir, target_name))

    try:
        if os_family == "windows":
            ps_stop = (
                "$ErrorActionPreference = 'Continue'; "
                f"$d = '{GUEST_WIN_PCAP_DIR}'; "
                "$etl = Join-Path $d 'capture.etl'; "
                "$pcapng = Join-Path $d 'capture.pcapng'; "
                "cmd.exe /c 'C:\\Windows\\System32\\pktmon.exe stop >nul 2>&1'; "
                "Start-Sleep -Seconds 2; "
                "if (-not (Test-Path -LiteralPath $etl)) { Write-Error 'pktmon capture.etl missing'; exit 2 }; "
                "& C:\\Windows\\System32\\pktmon.exe etl2pcap $etl --out $pcapng | Out-Null; "
                "if (-not (Test-Path -LiteralPath $pcapng)) { Write-Error 'pktmon etl2pcap did not produce capture.pcapng'; exit 3 }"
            )
            _vmrun_guest(
                cfg,
                user,
                resolved_pw,
                "runProgramInGuest",
                vmx_file,
                POWERSHELL_GUEST_EXE,
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "RemoteSigned",
                "-Command",
                ps_stop,
                timeout=300,
            )
            with tempfile.TemporaryDirectory(prefix="dfir-pcap-conv-") as tmp:
                local_pcapng = Path(tmp) / "capture.pcapng"
                _vmrun_guest(
                    cfg,
                    user,
                    resolved_pw,
                    "copyFileFromGuestToHost",
                    vmx_file,
                    rf"{GUEST_WIN_PCAP_DIR}\capture.pcapng",
                    local_pcapng,
                    timeout=300,
                )
                try:
                    editcap = cfg.tool("editcap_exe", names=("editcap.exe", "editcap"))
                except PlatformError:
                    editcap = None
                if editcap and target_name.lower().endswith(".pcap"):
                    run([editcap, "-F", "pcap", str(local_pcapng), str(dest_pcap)], timeout=180)
                else:
                    shutil.copy2(local_pcapng, dest_pcap)
        else:
            _vmrun_guest(
                cfg, user, resolved_pw, "runProgramInGuest", vmx_file,
                "/usr/bin/sudo", "-n", "/usr/bin/pkill", "-INT", "-f", f"{GUEST_LINUX_PCAP_DIR}/capture.pcap",
                timeout=60, accepted=(0, 1),
            )
            time.sleep(1.5)
            _vmrun_guest(
                cfg, user, resolved_pw, "runProgramInGuest", vmx_file,
                "/usr/bin/sudo", "-n", "/bin/chmod", "644", f"{GUEST_LINUX_PCAP_DIR}/capture.pcap",
                timeout=60, accepted=(0, 1),
            )
            _vmrun_guest(
                cfg,
                user,
                resolved_pw,
                "copyFileFromGuestToHost",
                vmx_file,
                f"{GUEST_LINUX_PCAP_DIR}/capture.pcap",
                dest_pcap,
                timeout=300,
            )
    finally:
        try:
            if os_family == "windows":
                _vmrun_guest(
                    cfg,
                    user,
                    resolved_pw,
                    "runProgramInGuest",
                    vmx_file,
                    POWERSHELL_GUEST_EXE,
                    "-NoProfile",
                    "-ExecutionPolicy",
                    "RemoteSigned",
                    "-Command",
                    f"Remove-Item -LiteralPath '{GUEST_WIN_PCAP_DIR}' -Recurse -Force -ErrorAction SilentlyContinue",
                    timeout=60,
                    accepted=(0, 1),
                )
            else:
                _vmrun_guest(
                    cfg,
                    user,
                    resolved_pw,
                    "runProgramInGuest",
                    vmx_file,
                    "/bin/rm",
                    "-rf",
                    GUEST_LINUX_PCAP_DIR,
                    timeout=60,
                    accepted=(0, 1),
                )
        except PlatformError:
            pass

    if not dest_pcap.is_file() or dest_pcap.stat().st_size == 0:
        dest_pcap.unlink(missing_ok=True)
        raise PlatformError(f"Guest PCAP capture missing or empty: {dest_pcap}")

    fp = fingerprint(dest_pcap)
    return {
        "id": f"ev-{_safe_label(vmx_file.stem)}-pcap",
        "type": "pcap",
        "filename": dest_pcap.name,
        "size_bytes": fp["size_bytes"],
        "md5": fp["md5"],
        "sha256": fp["sha256"],
        "staged_path": str(dest_pcap),
        "engine": "windows_pktmon" if os_family == "windows" else "linux_tcpdump",
    }


def update_images_catalog(cfg: Config, entry: dict[str, Any], os_family: str) -> Path:
    """Atomically and idempotently insert or update a VM entry in images_catalog.yaml."""
    if os_family not in VALID_OS:
        raise PlatformError(f"Unsupported catalog OS family: {os_family!r}")
    image_id = entry.get("id")
    if not isinstance(image_id, str) or not image_id:
        raise PlatformError("Catalog entry requires a non-empty string 'id'")

    catalog_file = cfg.file.with_name(CATALOG)
    if catalog_file.is_file():
        data = mapping(read_yaml(catalog_file), catalog_file)
    else:
        data = {"schema_version": 1, "windows": [], "linux": []}

    groups = mapping(data["images"], catalog_file) if isinstance(data.get("images"), dict) else data

    # Remove any conflicting duplicate id in other groups to guarantee unique IDs.
    for group_name in ("windows", "linux", "mobile", "appliance", "ios", "android"):
        if group_name == os_family:
            continue
        existing_list = groups.get(group_name)
        if isinstance(existing_list, list):
            groups[group_name] = [
                item for item in existing_list if not (isinstance(item, dict) and item.get("id") == image_id)
            ]

    section = groups.get(os_family)
    if section is None:
        section = []
        groups[os_family] = section
    if not isinstance(section, list):
        raise PlatformError(f"{catalog_file}: {os_family} must be a list")

    replaced = False
    for idx, item in enumerate(section):
        if isinstance(item, dict) and item.get("id") == image_id:
            section[idx] = entry
            replaced = True
            break
    if not replaced:
        section.append(entry)

    rendered = yaml.safe_dump(data, sort_keys=False, allow_unicode=True)
    _atomic_write_text(catalog_file, rendered, encoding="utf-8")
    # Self-verify that Config.catalog() accepts the written file cleanly.
    cfg.catalog()
    return catalog_file


def freeze_golden_vm(
    cfg: Config,
    source_vmx: str | Path,
    case_id: str,
    vm_name: str,
    *,
    os_family: str = "windows",
    snapshot_name: str = "post-incident",
    register_catalog: bool = True,
) -> dict[str, Any]:
    """Stop source VM cleanly, clone a standalone Golden VM, snapshot it, and register in catalog."""
    if os_family not in VALID_OS:
        raise PlatformError(f"Unsupported OS family for Golden VM: {os_family!r}")
    _validate_safe_name(case_id, "case_id")
    _validate_safe_name(vm_name, "vm_name")
    if not snapshot_name or not snapshot_name.strip():
        raise PlatformError("snapshot_name must be non-empty")

    src = vmx_path(cfg, source_vmx)

    # Stop source VM gracefully first, falling back to hard stop if still active.
    if src in running(cfg):
        try:
            vmrun(cfg, "stop", src, "soft", timeout=300)
        except PlatformError:
            pass
        if src in running(cfg):
            vmrun(cfg, "stop", src, "hard", timeout=180)
        if src in running(cfg):
            raise PlatformError(f"Source VM is still running after stop: {src}")

    ensure_guest_clipboard(src)

    golden_root = _golden_root_path(cfg)
    golden_root.mkdir(parents=True, exist_ok=True)
    case_golden_dir = child(golden_root, case_id)
    case_golden_dir.mkdir(parents=True, exist_ok=True)
    dest_dir = child(case_golden_dir, vm_name)
    dest_vmx = checked_path(dest_dir / f"{vm_name}.vmx")

    if dest_dir.exists():
        active_dest = {p for p in running(cfg) if p.is_relative_to(dest_dir)}
        if active_dest:
            raise PlatformError(f"Cannot overwrite running Golden VM in {dest_dir}")
        remove_tree(case_golden_dir, dest_dir)

    dest_dir.mkdir(parents=True, exist_ok=False)
    try:
        vmrun(cfg, "clone", src, dest_vmx, "full", f"-cloneName={vm_name}", timeout=1800)
        if not dest_vmx.is_file():
            raise PlatformError(f"VMware did not create Golden VM configuration: {dest_vmx}")
        detach_missing_optical_media(dest_vmx)
        ensure_guest_clipboard(dest_vmx)
        vmrun(cfg, "snapshot", dest_vmx, snapshot_name, timeout=300)
    except Exception:
        if dest_dir.exists() and not any(dest_dir.iterdir()):
            dest_dir.rmdir()
        raise

    settings = vm_settings(dest_vmx)
    ram_mib = _parse_positive_int(settings.get("memsize"), default=4096)
    vcpus = _parse_positive_int(settings.get("numvcpus"), default=2)
    guest_os = settings.get("guestos") or ("windows9-64" if os_family == "windows" else "ubuntu-64")
    size_bytes = tree_bytes(dest_dir)
    size_gb = round(size_bytes / 1_000_000_000, 6)

    catalog_entry = {
        "id": vm_name,
        "os_family": os_family,
        "os_version": f"{os_family.title()} ({case_id} Post-Incident Golden)",
        "arch": "x86_64",
        "kind": "vmware_vm",
        "path": str(dest_vmx),
        "size_gb": size_gb,
        "size_bytes": size_bytes,
        "guest_os": guest_os,
        "ram_mib": ram_mib,
        "vcpus": vcpus,
        "base_snapshot": snapshot_name,
        "snapshot_names": [snapshot_name],
        "snapshot_count": 1,
        "linked_clone_ready": True,
        "notes": f"Standalone post-incident golden VM for case {case_id}.",
    }

    catalog_path = update_images_catalog(cfg, catalog_entry, os_family) if register_catalog else None

    return {
        "id": vm_name,
        "name": vm_name,
        "case_id": case_id,
        "os": os_family,
        "vmware_vmx": str(dest_vmx),
        "snapshot_name": snapshot_name,
        "size_bytes": size_bytes,
        "guest_os": guest_os,
        "resources": {"vcpu": vcpus, "ram_mb": ram_mib},
        "catalog_registered": bool(register_catalog),
        "catalog_path": str(catalog_path) if catalog_path else None,
    }


def build_live_acquisition_guide(
    cfg: Config,
    case_id: str,
    *,
    os_family: str = "windows",
    vm_name: str | None = None,
    splunk_index: str | None = None,
) -> dict[str, Any]:
    """Generate structured live-acquisition operator instructions for live_acquisition cases."""
    working_dir = str(cfg.location("hot", "active_analysis") / case_id)
    target_index = splunk_index or f"case_{re.sub(r'[^a-z0-9]+', '_', case_id.lower()).strip('_')}"

    if os_family == "linux":
        collection_tools = [
            "UAC / tar (read-only /var/log, /etc, systemd, cron)",
            "vmss2core + Volatility 3 (RAM capture & analysis)",
            "ss / ps / ip addr (live volatile telemetry)",
            "Wireshark / tshark",
            "The Sleuth Kit (fls / icat)",
        ]
        recommended_steps = [
            f"Launch a linked clone of {vm_name or 'the post-incident Golden VM'} from snapshot post-incident.",
            f"Prepare local analysis workspace at {working_dir}.",
            "Capture volatile state first: suspend/dump RAM (acquire.py memory --os linux) and record live ps/ss/ip output.",
            "Collect host logs and persistence configs (/var/log, /etc/crontab, /etc/systemd/system, /etc/passwd) into a tar.gz archive.",
            "Compute SHA-256/MD5 chain-of-custody hashes (acquire.py hash) before parsing artifacts.",
            "Correlate collected host logs and network PCAP with Splunk SPL queries.",
        ]
    else:
        collection_tools = [
            "KAPE (!SANS_Triage)",
            "FTK Imager / vmss2core + Volatility 3",
            "Eric Zimmerman Tools (PECmd, LECmd, EvtxECmd, RECmd, MFTECmd)",
            "Hayabusa / Chainsaw",
            "Sysinternals (Autoruns64, Process Explorer)",
            "Wireshark / tshark",
        ]
        recommended_steps = [
            f"Launch a linked clone of {vm_name or 'the post-incident Golden VM'} from snapshot post-incident.",
            f"Prepare local analysis workspace at {working_dir}.",
            "Acquire volatile RAM first (vmss2core via acquire.py memory --os windows --verify-vol3) before altering live state.",
            "Run KAPE (!SANS_Triage) or FTK Imager inside the live VM to collect EVTX, Prefetch, LNK, Registry hives, and $MFT.",
            "Transfer collected archives to your analysis workspace and record MD5/SHA-256 chain-of-custody hashes (acquire.py hash).",
            "Parse EVTX/Registry/Prefetch with Hayabusa & Zimmerman Tools and correlate with Splunk SPL.",
        ]

    splunk_ingest_hint = (
        f'python lab/orchestrator/ingest_logs.py --source "{working_dir}" '
        f"--index {target_index} --create-index"
    )
    return {
        "working_dir": working_dir,
        "collection_tools": collection_tools,
        "recommended_steps": recommended_steps,
        "splunk_ingest_hint": splunk_ingest_hint,
    }


def _default_tools_used(
    *,
    acquisition_mode: str,
    os_family: str,
    artifacts: Sequence[dict[str, Any]],
    live_splunk: bool,
) -> list[str]:
    tools: list[str] = []
    if live_splunk:
        tools.append("Splunk (SPL)")
    art_types = {a.get("type") for a in artifacts}
    if "kape_triage" in art_types or (acquisition_mode == "live_acquisition" and os_family == "windows"):
        tools.extend(["KAPE", "Eric Zimmerman Tools", "Hayabusa"])
    if "linux_uac" in art_types or (acquisition_mode == "live_acquisition" and os_family == "linux"):
        tools.extend(["Linux Triage (tar/UAC)", "The Sleuth Kit"])
    if "memory_dump" in art_types or acquisition_mode == "live_acquisition":
        tools.append("Volatility 3")
    if "pcap" in art_types:
        tools.append("Wireshark / tshark")
    if "disk_image" in art_types:
        tools.extend(["FTK Imager", "Autopsy"])
    if acquisition_mode in ("live_acquisition", "hybrid"):
        tools.append("VMware Workstation")
    # Preserve order while deduplicating.
    return list(dict.fromkeys(tools)) or ["DFIR Toolkit"]


def build_case_manifest(
    cfg: Config,
    *,
    case_id: str,
    title: str,
    acquisition_mode: str,
    track: str = "enterprise-ir",
    difficulty: str = "intermediate",
    status: str = "draft",
    created_at: str | None = None,
    based_on_real_world: bool | None = None,
    public_cves: Sequence[str] = (),
    artifacts: Sequence[dict[str, Any]] = (),
    golden_vms: Sequence[dict[str, Any]] = (),
    splunk_index: str | None = None,
    splunk_time_range: dict[str, str] | None = None,
    splunk_export_archive: str | None = None,
    tools_used: Sequence[str] | None = None,
    mitre_attack: dict[str, list[str]] | None = None,
    os_family: str = "windows",
    vm_role: str | None = None,
    credentials_hint: str = "",
    live_acquisition_guide: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build a schema-valid case manifest dictionary for any acquisition mode."""
    _validate_safe_name(case_id, "case_id")
    if acquisition_mode not in VALID_MODES:
        raise PlatformError(f"Unsupported acquisition_mode: {acquisition_mode!r}")
    if track not in VALID_TRACKS:
        raise PlatformError(f"Unsupported track: {track!r}")
    if difficulty not in VALID_DIFFICULTIES:
        raise PlatformError(f"Unsupported difficulty: {difficulty!r}")
    if status not in VALID_STATUSES:
        raise PlatformError(f"Unsupported status: {status!r}")

    cves = list(public_cves)
    for cve in cves:
        if not isinstance(cve, str) or not CVE_RE.fullmatch(cve):
            raise PlatformError(f"Invalid CVE identifier: {cve!r}")

    if splunk_index:
        index_name(splunk_index)

    vault_case_dir = cfg.location("warm", "evidence_vault") / case_id
    normalized_artifacts: list[dict[str, Any]] = []
    for idx, art in enumerate(artifacts, start=1):
        art_type = art.get("type")
        if art_type not in VALID_ARTIFACT_TYPES:
            raise PlatformError(f"Unsupported evidence artifact type: {art_type!r}")
        filename = str(art["filename"])
        warm_path = art.get("storage", {}).get("warm_path") or str(vault_case_dir / filename)
        gdrive_id = art.get("storage", {}).get("gdrive_file_id", "")
        normalized_artifacts.append(
            {
                "id": f"ev-{idx:03d}",
                "type": art_type,
                "filename": filename,
                "size_bytes": int(art["size_bytes"]),
                "md5": str(art["md5"]),
                "sha256": str(art["sha256"]),
                "storage": {
                    "warm_path": str(warm_path),
                    "gdrive_file_id": str(gdrive_id),
                },
            }
        )

    live_splunk = bool(splunk_index)
    if acquisition_mode == "pre_acquired":
        delivery_modes = {
            "offline_evidence": True,
            "live_vm_instance": False,
            "live_splunk": live_splunk,
        }
    elif acquisition_mode == "live_acquisition":
        delivery_modes = {
            "offline_evidence": bool(normalized_artifacts),
            "live_vm_instance": True,
            "live_splunk": live_splunk,
        }
    else:  # hybrid
        delivery_modes = {
            "offline_evidence": True,
            "live_vm_instance": True,
            "live_splunk": live_splunk,
        }

    now_utc = dt.datetime.now(dt.timezone.utc)
    created = created_at or now_utc.date().isoformat()
    real_world = bool(cves) if based_on_real_world is None else bool(based_on_real_world)

    manifest: dict[str, Any] = {
        "case_id": case_id,
        "title": title or f"{case_id} Incident Response Case",
        "track": track,
        "difficulty": difficulty,
        "status": status,
        "created_at": created,
        "acquisition_mode": acquisition_mode,
        "based_on_real_world": real_world,
        "public_cves": cves,
        "delivery_modes": delivery_modes,
        "tools_used": list(tools_used)
        if tools_used is not None
        else _default_tools_used(
            acquisition_mode=acquisition_mode,
            os_family=os_family,
            artifacts=normalized_artifacts,
            live_splunk=live_splunk,
        ),
        "mitre_attack": {
            "tactics": list((mitre_attack or {}).get("tactics", [])),
            "techniques": list((mitre_attack or {}).get("techniques", [])),
        },
        "evidence_artifacts": normalized_artifacts,
    }

    if acquisition_mode == "live_acquisition" or live_acquisition_guide is not None:
        primary_vm_name = golden_vms[0]["name"] if golden_vms else None
        manifest["live_acquisition_guide"] = (
            live_acquisition_guide
            if live_acquisition_guide is not None
            else build_live_acquisition_guide(
                cfg,
                case_id,
                os_family=os_family,
                vm_name=primary_vm_name,
                splunk_index=splunk_index,
            )
        )

    if delivery_modes["live_vm_instance"] or delivery_modes["live_splunk"]:
        live_env: dict[str, Any] = {}
        if delivery_modes["live_splunk"]:
            assert splunk_index is not None
            time_range = splunk_time_range or {
                "earliest": (now_utc - dt.timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "latest": now_utc.strftime("%Y-%m-%dT%H:%M:%SZ"),
            }
            splunk_block: dict[str, Any] = {
                "index": splunk_index,
                "time_range_utc": time_range,
            }
            if splunk_export_archive:
                splunk_block["export_archive"] = str(splunk_export_archive)
            live_env["splunk"] = splunk_block

        if delivery_modes["live_vm_instance"]:
            if not golden_vms:
                raise PlatformError("live_vm_instance is enabled but no Golden VM metadata was supplied")
            vm_entries = []
            for gvm in golden_vms:
                vm_os = gvm.get("os", os_family)
                protocol = "rdp" if vm_os == "windows" else "ssh"
                resources = gvm.get("resources") or {}
                vm_entries.append(
                    {
                        "name": gvm["name"],
                        "os": vm_os,
                        "role": gvm.get("role") or vm_role or f"compromised-{vm_os}-host",
                        "template_id": gvm.get("id", gvm["name"]),
                        "golden_image": {
                            "vmware_vmx": str(gvm["vmware_vmx"]),
                            "snapshot_name": str(gvm.get("snapshot_name", "post-incident")),
                        },
                        "resources": {
                            "vcpu": _parse_positive_int(resources.get("vcpu"), default=2),
                            "ram_mb": _parse_positive_int(resources.get("ram_mb"), default=4096),
                        },
                        "access": {
                            "protocol": protocol,
                            "credentials_hint": credentials_hint
                            or r"dfiradmin (see D:\DFIR-Platform\base-templates\LOCAL_CREDENTIALS.txt)",
                        },
                        "active_persistence": True,
                    }
                )
            live_env["vm_instances"] = vm_entries
        manifest["live_environment"] = live_env

    return manifest


def validate_manifest_dict(cfg: Config, manifest: dict[str, Any]) -> None:
    """Validate a manifest dictionary against schemas/case_manifest.schema.yaml."""
    schema_path = cfg.root / "schemas" / "case_manifest.schema.yaml"
    if not schema_path.is_file():
        schema_path = ROOT / "schemas" / "case_manifest.schema.yaml"
    schema = read_yaml(schema_path)
    Draft202012Validator.check_schema(schema)
    validator = Draft202012Validator(schema, format_checker=FormatChecker())
    errors = [f"case_manifest.yaml{err.json_path[1:]}: {err.message}" for err in validator.iter_errors(manifest)]
    if errors:
        raise PlatformError("\n".join(errors))


def _default_vm_name(options: CaptureOptions) -> str:
    if options.vm_name:
        return _validate_safe_name(options.vm_name, "vm_name")
    if options.vmx:
        stem = Path(options.vmx).stem
        if stem:
            return _safe_label(stem)
    prefix = re.sub(r"[^a-z0-9]+", "", options.case_id.lower()) or "case"
    suffix = "wkstn01" if options.os_family == "windows" else "srv01"
    return f"{prefix}-{suffix}"


def _manifest_target_path(cfg: Config, options: CaptureOptions) -> Path:
    if options.manifest_dir:
        return checked_path(Path(options.manifest_dir)) / "case_manifest.yaml"
    return checked_path(cfg.root / "cases") / options.case_id / "case_manifest.yaml"


def validate_options(cfg: Config, options: CaptureOptions) -> dict[str, Any]:
    """Validate CaptureOptions and mode rules without mutating VMs or files."""
    _validate_safe_name(options.case_id, "case_id")
    if options.mode not in VALID_MODES:
        raise PlatformError(f"Unsupported acquisition mode: {options.mode!r}")
    if options.track not in VALID_TRACKS:
        raise PlatformError(f"Unsupported track: {options.track!r}")
    if options.difficulty not in VALID_DIFFICULTIES:
        raise PlatformError(f"Unsupported difficulty: {options.difficulty!r}")
    if options.status not in VALID_STATUSES:
        raise PlatformError(f"Unsupported status: {options.status!r}")
    if options.os_family not in VALID_OS:
        raise PlatformError(f"Unsupported OS family: {options.os_family!r}")
    if options.triage_method not in VALID_TRIAGE_METHODS:
        raise PlatformError(f"Unsupported triage method: {options.triage_method!r}")
    if options.triage_method == "kape" and options.os_family == "windows":
        if not SAFE_KAPE_TARGET_RE.fullmatch(options.kape_target):
            raise PlatformError(f"Unsafe KAPE target specification: {options.kape_target!r}")
    for cve in options.public_cves:
        if not CVE_RE.fullmatch(cve):
            raise PlatformError(f"Invalid CVE identifier: {cve!r}")
    if options.splunk_index:
        index_name(options.splunk_index)
    if (options.export_splunk or options.ingest_splunk) and not options.splunk_index:
        raise PlatformError("--splunk-index is required when --export-splunk or --ingest-splunk is enabled")
    if options.mode in ("live_acquisition", "hybrid") and not options.vmx:
        raise PlatformError(f"--mode {options.mode} requires --vmx to freeze a post-incident Golden VM")
    if options.capture_memory and not options.vmx and options.mode != "live_acquisition":
        raise PlatformError("--capture-memory requires --vmx")

    will_triage = options.mode != "live_acquisition" and bool(options.vmx) and options.triage_method != "none"
    will_memory = options.mode != "live_acquisition" and bool(options.vmx) and bool(options.capture_memory)
    will_pcap = bool(options.pcap)
    will_disk = options.mode != "live_acquisition" and bool(options.disk_image)
    will_export_splunk = options.mode != "live_acquisition" and bool(options.export_splunk)

    has_offline_source = any((will_triage, will_memory, will_pcap, will_disk, will_export_splunk))
    if options.mode in ("pre_acquired", "hybrid") and not has_offline_source:
        raise PlatformError(
            f"--mode {options.mode} requires at least one artifact source "
            "(--vmx with triage/memory, --pcap, --disk-image, or --export-splunk)"
        )

    vm_name = _default_vm_name(options) if options.vmx or options.mode != "pre_acquired" else None
    return {
        "will_triage": will_triage,
        "will_memory": will_memory,
        "will_pcap": will_pcap,
        "will_disk": will_disk,
        "will_export_splunk": will_export_splunk,
        "will_freeze_golden": options.mode in ("live_acquisition", "hybrid"),
        "will_ingest_splunk": bool(options.ingest_splunk),
        "has_offline_source": has_offline_source,
        "vm_name": vm_name,
    }


INGESTIBLE_ARTIFACT_TYPES = ("kape_triage", "linux_uac", "splunk_export")


def _run_splunk_ingest(
    cfg: Config,
    case_id: str,
    splunk_index: str,
    artifacts: Sequence[dict[str, Any]],
) -> Any:
    try:
        ingest_mod = importlib.import_module("lab.orchestrator.ingest_logs")
    except ModuleNotFoundError as exc:
        raise PlatformError(
            "lab.orchestrator.ingest_logs is not available; cannot run --ingest-splunk"
        ) from exc

    staged_paths = [Path(a["staged_path"]) for a in artifacts if a.get("staged_path")]
    if hasattr(ingest_mod, "ingest_to_splunk"):
        prefix = re.sub(r"[^a-z0-9]+", "", case_id.lower()) or "dfir"
        ingest_targets = [
            a for a in artifacts if a.get("staged_path") and a.get("type") in INGESTIBLE_ARTIFACT_TYPES
        ]
        results = []
        for idx_num, art in enumerate(ingest_targets):
            source_type = {
                "kape_triage": "kape_zip",
                "linux_uac": "linux_tar",
                "splunk_export": "jsonl",
            }.get(art["type"], "auto")
            res = ingest_mod.ingest_to_splunk(
                cfg,
                Path(art["staged_path"]),
                index=splunk_index,
                source_type=source_type,
                sourcetype_prefix=prefix,
                host=art.get("host"),
                create_index=(idx_num == 0),
            )
            results.append(res)
        return {
            "index": splunk_index,
            "sources_ingested": len(results),
            "total_events": sum(int(r.get("total_events", 0)) for r in results),
            "results": results,
        }
    if hasattr(ingest_mod, "ingest_case_artifacts"):
        return ingest_mod.ingest_case_artifacts(cfg, case_id, splunk_index, staged_paths)
    if hasattr(ingest_mod, "ingest_directory"):
        return ingest_mod.ingest_directory(cfg, cfg.location("hot", "staging") / case_id, index=splunk_index)
    if hasattr(ingest_mod, "ingest_files"):
        return ingest_mod.ingest_files(cfg, staged_paths, index=splunk_index)
    if hasattr(ingest_mod, "ingest"):
        return ingest_mod.ingest(cfg, case_id=case_id, index=splunk_index, paths=staged_paths)
    raise PlatformError("lab.orchestrator.ingest_logs does not expose a supported ingest entrypoint")


def _resume_vm_if_suspended(
    cfg: Config,
    vmx_file: Path,
    *,
    user: str | None,
    password: str | None,
    timeout_s: int = 120,
) -> None:
    """Resume a VM suspended by acquire.memory() and wait for Guest RPC before running live triage."""
    listed = {
        Path(line.strip()).resolve()
        for line in vmrun(cfg, "list").splitlines()[1:]
        if line.strip()
    }
    if vmx_file.resolve() in listed:
        return
    vmrun(cfg, "start", vmx_file, "nogui", timeout=300)
    if not user or not password:
        return
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        try:
            _vmrun_guest(cfg, user, password, "listProcessesInGuest", vmx_file, timeout=30)
            return
        except PlatformError:
            time.sleep(3)
    raise PlatformError(f"Guest RPC did not recover within {timeout_s}s after resuming {vmx_file.name}")


def run_capture(cfg: Config, options: CaptureOptions) -> dict[str, Any]:
    """Execute or dry-run the full-stack IR capture and case packaging pipeline."""
    flags = validate_options(cfg, options)
    vm_name = flags["vm_name"]
    title = options.title or f"{options.case_id} Incident Response Case"
    manifest_path = _manifest_target_path(cfg, options)

    planned_steps: list[dict[str, Any]] = []
    warnings_list: list[str] = []

    if options.mode == "live_acquisition":
        if options.triage_method != "none" or options.capture_memory or options.disk_image or options.export_splunk:
            warnings_list.append(
                "live_acquisition mode skips host KAPE/Linux triage, RAM dumps, disk images, and Splunk export."
            )
    if flags["will_memory"]:
        planned_steps.append(
            {
                "step": "acquire_memory",
                "vmx": options.vmx,
                "os": options.os_family,
                "verify_vol3": options.verify_vol3,
            }
        )
    if flags["will_triage"]:
        planned_steps.append(
            {
                "step": "collect_windows_triage" if options.os_family == "windows" else "collect_linux_triage",
                "vmx": options.vmx,
                "os": options.os_family,
                "method": options.triage_method if options.os_family == "windows" else "linux_shell",
                "isolate_pre_triage_snapshot": bool(flags["will_freeze_golden"]),
            }
        )
    if flags["will_pcap"]:
        planned_steps.append({"step": "stage_pcap", "source": options.pcap})
    if flags["will_disk"]:
        planned_steps.append({"step": "stage_disk_image", "source": options.disk_image})
    if flags["will_export_splunk"]:
        planned_steps.append(
            {
                "step": "export_splunk",
                "index": options.splunk_index,
                "earliest": options.splunk_earliest,
                "latest": options.splunk_latest,
            }
        )
    if flags["will_ingest_splunk"]:
        planned_steps.append({"step": "ingest_splunk", "index": options.splunk_index})
    if flags["will_freeze_golden"]:
        planned_steps.append(
            {
                "step": "freeze_golden_vm",
                "vmx": options.vmx,
                "vm_name": vm_name,
                "os": options.os_family,
                "snapshot_name": options.snapshot_name,
                "register_catalog": True,
            }
        )
    if options.archive and flags["has_offline_source"]:
        planned_steps.append(
            {
                "step": "archive_evidence",
                "case_id": options.case_id,
                "clean_hot": options.clean_hot,
                "cold": options.cold,
            }
        )
    if options.write_manifest:
        planned_steps.append({"step": "write_case_manifest", "path": str(manifest_path)})

    if options.dry_run:
        return {
            "dry_run": True,
            "case_id": options.case_id,
            "mode": options.mode,
            "title": title,
            "track": options.track,
            "difficulty": options.difficulty,
            "os_family": options.os_family,
            "delivery_modes": {
                "offline_evidence": True if options.mode in ("pre_acquired", "hybrid") else flags["will_pcap"],
                "live_vm_instance": flags["will_freeze_golden"],
                "live_splunk": bool(options.splunk_index),
            },
            "steps": planned_steps,
            "outputs": {
                "staging_dir": str(cfg.location("hot", "staging") / options.case_id),
                "vault_dir": str(cfg.location("warm", "evidence_vault") / options.case_id)
                if options.archive and flags["has_offline_source"]
                else None,
                "golden_vm_dir": str(_golden_root_path(cfg) / options.case_id / vm_name)
                if flags["will_freeze_golden"] and vm_name
                else None,
                "manifest_path": str(manifest_path) if options.write_manifest else None,
            },
            "warnings": warnings_list,
        }

    artifacts: list[dict[str, Any]] = []
    golden_vms: list[dict[str, Any]] = []
    splunk_export_archive: str | None = None
    ingest_result: Any = None
    archive_message: str | None = None

    resolved_password = _resolve_password(options.password)

    # 1. Volatile memory capture FIRST (RFC 3227 Order of Volatility: RAM before live triage).
    if flags["will_memory"]:
        assert options.vmx is not None
        mem_info = acquire.memory(
            cfg,
            options.vmx,
            options.case_id,
            os_family=options.os_family,
            verify_vol3=options.verify_vol3,
            linux_offsets=options.linux_offsets,
        )
        mem_path = Path(mem_info["filename"])
        artifacts.append(
            {
                "id": f"ev-{vm_name or 'host'}-memory",
                "type": "memory_dump",
                "filename": mem_path.name,
                "size_bytes": mem_info["size_bytes"],
                "md5": mem_info["md5"],
                "sha256": mem_info["sha256"],
                "staged_path": str(mem_path),
                "volatility_verified": bool(mem_info.get("volatility_verified", False)),
            }
        )

    # 2. Host triage (pre_acquired & hybrid only; skipped in live_acquisition).
    # If acquire.memory() suspended the VM in step 1, resume it before running guest triage.
    # In hybrid mode, snapshot before triage and revert+delete afterward so the Golden VM
    # stays uncontaminated by KAPE / native collector Prefetch & EVTX artifacts.
    if flags["will_triage"]:
        assert options.vmx is not None
        pre_triage_snap = "_dfir_pre_triage"
        took_pre_triage_snap = False
        src_vmx_file = vmx_path(cfg, options.vmx)
        if flags["will_memory"]:
            _resume_vm_if_suspended(
                cfg,
                src_vmx_file,
                user=options.user,
                password=resolved_password,
            )
        if flags["will_freeze_golden"]:
            vmrun(cfg, "snapshot", src_vmx_file, pre_triage_snap, timeout=300)
            took_pre_triage_snap = True
        try:
            if options.os_family == "windows":
                triage_art = collect_windows_triage(
                    cfg,
                    options.vmx,
                    options.case_id,
                    options.user or "",
                    resolved_password or "",
                    method=options.triage_method,
                    kape_target=options.kape_target,
                    host_label=vm_name,
                )
            else:
                triage_art = collect_linux_triage(
                    cfg,
                    options.vmx,
                    options.case_id,
                    options.user or "",
                    resolved_password or "",
                    extra_paths=options.extra_paths,
                    host_label=vm_name,
                )
            artifacts.append(triage_art)
        finally:
            if took_pre_triage_snap:
                try:
                    vmrun(cfg, "revertToSnapshot", src_vmx_file, pre_triage_snap, timeout=300)
                finally:
                    vmrun(cfg, "deleteSnapshot", src_vmx_file, pre_triage_snap, timeout=300)

    # 3. External PCAP (accepted in ALL modes, including optional gateway PCAP in live_acquisition).
    if flags["will_pcap"]:
        assert options.pcap is not None
        pcap_art = stage_external_file(cfg, options.pcap, options.case_id, "pcap")
        artifacts.append(pcap_art)

    # 4. External disk image (pre_acquired & hybrid only).
    if flags["will_disk"]:
        assert options.disk_image is not None
        disk_art = stage_external_file(cfg, options.disk_image, options.case_id, "disk_image")
        artifacts.append(disk_art)

    # 5. Splunk index export (pre_acquired & hybrid only).
    if flags["will_export_splunk"]:
        assert options.splunk_index is not None
        exp_args = SimpleNamespace(
            case=options.case_id,
            index=options.splunk_index,
            earliest=options.splunk_earliest,
            latest=options.splunk_latest,
        )
        exp_info = acquire.export(cfg, exp_args)
        exp_path = Path(exp_info["filename"])
        artifacts.append(
            {
                "id": f"ev-{options.splunk_index}-splunk",
                "type": "splunk_export",
                "filename": exp_path.name,
                "size_bytes": exp_info["size_bytes"],
                "md5": exp_info["md5"],
                "sha256": exp_info["sha256"],
                "staged_path": str(exp_path),
                "events": exp_info.get("events", 0),
            }
        )
        splunk_export_archive = str(cfg.location("warm", "evidence_vault") / options.case_id / exp_path.name)

    # 6. Optional Splunk ingestion via lazy import of lab.orchestrator.ingest_logs.
    if flags["will_ingest_splunk"]:
        assert options.splunk_index is not None
        ingest_result = _run_splunk_ingest(cfg, options.case_id, options.splunk_index, artifacts)

    # 7. Freeze standalone Golden VM & update catalog (live_acquisition & hybrid).
    if flags["will_freeze_golden"]:
        assert options.vmx is not None and vm_name is not None
        golden = freeze_golden_vm(
            cfg,
            options.vmx,
            options.case_id,
            vm_name,
            os_family=options.os_family,
            snapshot_name=options.snapshot_name,
            register_catalog=True,
        )
        golden_vms.append(golden)

    # 8. Archive verified staged artifacts to Tier 2 Warm vault.
    archived = False
    if options.archive and artifacts:
        archive_message = storage_sync.archive(
            cfg,
            options.case_id,
            clean=options.clean_hot,
            cold=options.cold,
        )
        archived = True
    elif options.archive and not artifacts:
        archive_message = "Skipped archive (no offline artifacts staged)"

    # 9. Assemble and validate case manifest.
    manifest = build_case_manifest(
        cfg,
        case_id=options.case_id,
        title=title,
        acquisition_mode=options.mode,
        track=options.track,
        difficulty=options.difficulty,
        status=options.status,
        based_on_real_world=options.based_on_real_world,
        public_cves=options.public_cves,
        artifacts=artifacts,
        golden_vms=golden_vms,
        splunk_index=options.splunk_index,
        splunk_export_archive=splunk_export_archive,
        os_family=options.os_family,
        vm_role=options.vm_role,
        credentials_hint=options.credentials_hint,
    )
    validate_manifest_dict(cfg, manifest)

    written_manifest_path: str | None = None
    if options.write_manifest:
        rendered_manifest = yaml.safe_dump(manifest, sort_keys=False, allow_unicode=True)
        _atomic_write_text(manifest_path, rendered_manifest, encoding="utf-8")
        written_manifest_path = str(manifest_path)

    return {
        "dry_run": False,
        "case_id": options.case_id,
        "mode": options.mode,
        "artifacts": artifacts,
        "golden_vms": golden_vms,
        "archived": archived,
        "archive_message": archive_message,
        "ingest_result": ingest_result,
        "manifest_path": written_manifest_path,
        "manifest": manifest,
        "warnings": warnings_list,
    }


def _find_tshark(cfg: Config) -> Path:
    try:
        return cfg.tool("tshark_exe", "tshark", names=("tshark.exe", "tshark"))
    except PlatformError:
        found = shutil.which("tshark")
        if found:
            return Path(found)
        raise PlatformError("tshark executable not found in config/storage.yaml or PATH") from None


def _parse_tshark_interfaces(output: str) -> list[dict[str, str]]:
    interfaces: list[dict[str, str]] = []
    for line in output.splitlines():
        match = re.match(r"^\s*(\d+)\.\s+(.+?)(?:\s+\((.+)\))?\s*$", line)
        if match:
            interfaces.append(
                {
                    "index": match.group(1),
                    "device": match.group(2).strip(),
                    "label": (match.group(3) or match.group(2)).strip(),
                }
            )
    return interfaces


def build_pcap_helper(
    cfg: Config,
    *,
    interface: str | None = None,
    case_id: str | None = None,
    output: str | None = None,
    bpf_filter: str = "",
    duration: int | None = None,
    snaplen: int = 0,
    fmt: str = "pcap",
    list_interfaces: bool = False,
) -> dict[str, Any]:
    """List interfaces via ``tshark -D`` and/or build a validated live capture command."""
    if fmt not in ("pcap", "pcapng"):
        raise PlatformError(f"Unsupported capture format: {fmt!r}")
    if duration is not None and duration <= 0:
        raise PlatformError("--duration must be a positive integer (seconds)")
    if snaplen < 0:
        raise PlatformError("--snaplen must be >= 0")

    tshark = _find_tshark(cfg)
    result: dict[str, Any] = {"tshark": str(tshark)}

    if list_interfaces:
        try:
            raw_listing = run([tshark, "-D"], timeout=30)
            result["interfaces"] = _parse_tshark_interfaces(raw_listing)
            result["raw_listing"] = raw_listing
            result["npcap_missing"] = False
        except PlatformError as exc:
            err_text = str(exc)
            if "npcap" in err_text.lower() or "wpcap.dll" in err_text.lower():
                result["interfaces"] = _parse_tshark_interfaces(err_text)
                result["raw_listing"] = err_text
                result["npcap_missing"] = True
                result["warning"] = (
                    "Npcap (wpcap.dll) is not installed on this Windows host. "
                    "Install Npcap for host VMnet8/VMnet1 live capture, or capture inside a Linux gateway VM "
                    "using tcpdump -i any -s 0 -w /tmp/capture.pcap."
                )
            else:
                raise
        if not interface and not output and not case_id:
            return result

    iface = (interface or "VMnet8").strip()
    if not iface:
        raise PlatformError("--interface cannot be empty")

    if output:
        out_path = checked_path(output)
    elif case_id:
        safe_case = _validate_safe_name(case_id, "case_id")
        out_path = cfg.location("hot", "staging") / safe_case / f"{safe_case}_capture.{fmt}"
    else:
        out_path = cfg.location("hot", "staging") / f"live_capture.{fmt}"

    cmd: list[str] = [str(tshark), "-i", iface, "-F", fmt, "-w", str(out_path)]
    if snaplen > 0:
        cmd.extend(["-s", str(snaplen)])
    if bpf_filter:
        cmd.extend(["-f", bpf_filter])
    if duration is not None:
        cmd.extend(["-a", f"duration:{duration}"])

    shell_preview = " ".join(f'"{arg}"' if " " in arg else arg for arg in cmd)
    result.update(
        {
            "interface": iface,
            "format": fmt,
            "output": str(out_path),
            "command": cmd,
            "shell_preview": shell_preview,
            "stop_hint": "Press Ctrl+C to stop capture cleanly, then pass --pcap to capture_lab_ir.py capture.",
        }
    )
    return result


def parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest="command", required=True)

    cap = sub.add_parser("capture", help="Run full-stack IR capture and case packaging")
    cap.add_argument("--case", dest="case_id", required=True, help="Case ID (e.g., IR-02)")
    cap.add_argument("--mode", choices=VALID_MODES, default="pre_acquired")
    cap.add_argument("--title", default=None)
    cap.add_argument("--track", choices=VALID_TRACKS, default="enterprise-ir")
    cap.add_argument("--difficulty", choices=VALID_DIFFICULTIES, default="intermediate")
    cap.add_argument("--status", choices=VALID_STATUSES, default="draft")
    cap.add_argument("--vmx", default=None, help="Source VMX path or active VM name")
    cap.add_argument("--os", dest="os_family", choices=VALID_OS, default="windows")
    cap.add_argument("--vm-name", default=None, help="Target Golden VM / host identifier")
    cap.add_argument("--vm-role", default=None, help="Host role description for manifest")
    cap.add_argument("--snapshot-name", default="post-incident")
    cap.add_argument("--user", default=None, help="Guest OS username for vmrun")
    cap.add_argument("--password", default=None, help="Guest OS password (or env DFIR_GUEST_PASSWORD)")
    cap.add_argument("--triage-method", choices=VALID_TRIAGE_METHODS, default="kape")
    cap.add_argument("--kape-target", default="!SANS_Triage")
    cap.add_argument("--extra-path", action="append", default=[], help="Extra Linux path to collect (repeatable)")
    cap.add_argument("--capture-memory", action="store_true")
    cap.add_argument("--verify-vol3", action="store_true")
    cap.add_argument("--linux-offsets", default=None)
    cap.add_argument("--pcap", default=None, help="External PCAP/PCAPNG file to stage")
    cap.add_argument("--disk-image", default=None, help="External E01/raw disk image to stage")
    cap.add_argument("--splunk-index", default=None)
    cap.add_argument("--splunk-earliest", default="0")
    cap.add_argument("--splunk-latest", default="now")
    cap.add_argument("--export-splunk", action="store_true")
    cap.add_argument("--ingest-splunk", action="store_true")
    cap.add_argument("--archive", action="store_true", help="Archive staged artifacts to Warm evidence vault")
    cap.add_argument("--clean-hot", action="store_true", help="Remove verified Hot staging files after archive")
    cap.add_argument("--cold", action="store_true", help="Also sync archived evidence to Google Drive Cold tier")
    cap.add_argument("--write-manifest", action="store_true", help="Write cases/<CASE>/case_manifest.yaml")
    cap.add_argument("--manifest-dir", default=None, help="Optional override directory for case_manifest.yaml")
    cap.add_argument("--public-cve", action="append", default=[], help="Related public CVE (repeatable)")
    cap.add_argument("--based-on-real-world", action="store_true", default=None)
    cap.add_argument("--credentials-hint", default="")
    cap.add_argument("--dry-run", action="store_true", help="Validate plan and print JSON without side effects")

    pcap_cmd = sub.add_parser("pcap-helper", help="Inspect tshark interfaces and preview live capture commands")
    pcap_cmd.add_argument("--list-interfaces", action="store_true", help="Run tshark -D to list capture interfaces")
    pcap_cmd.add_argument("--interface", default=None, help="Interface name or index (default: VMnet8)")
    pcap_cmd.add_argument("--case", dest="case_id", default=None, help="Case ID for default staging PCAP filename")
    pcap_cmd.add_argument("--output", default=None, help="Explicit PCAP output path")
    pcap_cmd.add_argument("--filter", dest="bpf_filter", default="", help="Optional BPF capture filter")
    pcap_cmd.add_argument("--duration", type=int, default=None, help="Optional autostop capture duration in seconds")
    pcap_cmd.add_argument("--snaplen", type=int, default=0, help="Optional packet snaplen (0 = full)")
    pcap_cmd.add_argument("--format", dest="fmt", choices=("pcap", "pcapng"), default="pcap")

    return p


def _options_from_args(args: argparse.Namespace) -> CaptureOptions:
    return CaptureOptions(
        case_id=args.case_id,
        mode=args.mode,
        title=args.title,
        track=args.track,
        difficulty=args.difficulty,
        status=args.status,
        vmx=args.vmx,
        os_family=args.os_family,
        vm_name=args.vm_name,
        vm_role=args.vm_role,
        snapshot_name=args.snapshot_name,
        user=args.user,
        password=args.password,
        triage_method=args.triage_method,
        kape_target=args.kape_target,
        extra_paths=tuple(args.extra_path or ()),
        capture_memory=args.capture_memory,
        verify_vol3=args.verify_vol3,
        linux_offsets=args.linux_offsets,
        pcap=args.pcap,
        disk_image=args.disk_image,
        splunk_index=args.splunk_index,
        splunk_earliest=args.splunk_earliest,
        splunk_latest=args.splunk_latest,
        export_splunk=args.export_splunk,
        ingest_splunk=args.ingest_splunk,
        archive=args.archive,
        clean_hot=args.clean_hot,
        cold=args.cold,
        write_manifest=args.write_manifest,
        manifest_dir=args.manifest_dir,
        public_cves=tuple(args.public_cve or ()),
        based_on_real_world=args.based_on_real_world,
        credentials_hint=args.credentials_hint,
        dry_run=args.dry_run,
    )


def main(argv: Sequence[str] | None = None) -> int:
    args = parser().parse_args(argv)
    cfg = Config()
    if args.command == "pcap-helper":
        result = build_pcap_helper(
            cfg,
            interface=args.interface,
            case_id=args.case_id,
            output=args.output,
            bpf_filter=args.bpf_filter,
            duration=args.duration,
            snaplen=args.snaplen,
            fmt=args.fmt,
            list_interfaces=args.list_interfaces,
        )
        print(json.dumps(result, indent=2, ensure_ascii=False))
        return 0

    options = _options_from_args(args)
    lock_ctx = nullcontext() if options.dry_run else storage_lock(cfg)
    with lock_ctx:
        result = run_capture(cfg, options)
    print(json.dumps(result, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(cli(main))
