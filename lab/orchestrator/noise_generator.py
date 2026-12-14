"""Generate deterministic, benign corporate baseline activity inside Windows/Linux lab VMs."""
from __future__ import annotations

import argparse
import base64
import copy
from datetime import UTC, datetime
import hashlib
import json
import ntpath
import os
from pathlib import Path, PurePosixPath, PureWindowsPath
import random
import re
import shlex
import sys
import tempfile
from urllib.parse import urlsplit

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from lab.orchestrator.config_loader import Config, PlatformError, read_yaml
from lab.orchestrator.core import cli
from lab.orchestrator.vm_manager import vmrun, vmx_path

BUILTIN_PROFILES = ("office-worker", "file-server-ops", "linux-web-ops")

ALLOWED_DIAGNOSTICS = {
    "windows": ("whoami", "ipconfig", "certutil_hash", "get_service", "disk_health"),
    "linux": ("uname", "df", "ps_summary"),
}

ALLOWED_DOC_EXTENSIONS = frozenset({
    ".txt", ".csv", ".md", ".log", ".json", ".yaml", ".yml", ".ini", ".conf", ".xml", ".tsv",
})

ALLOWED_SHORTCUT_VIEWERS = frozenset({
    r"c:\windows\system32\notepad.exe",
    r"c:\windows\explorer.exe",
})

WINDOWS_ALLOWED_ROOTS = (
    PureWindowsPath(r"C:\CorpShares"),
    PureWindowsPath(r"C:\Backups"),
    PureWindowsPath(r"C:\CorpWork"),
    PureWindowsPath(r"C:\Temp"),
    PureWindowsPath(r"C:\ProgramData\CorpOps"),
)

LINUX_ALLOWED_ROOTS = (
    PurePosixPath("/tmp"),
    PurePosixPath("/var/tmp"),
    PurePosixPath("/srv/corp"),
    PurePosixPath("/opt/corp"),
)

SPEC_TOP_KEYS = frozenset({
    "scenario_id",
    "os_family",
    "persona",
    "approved_change_tickets",
    "documents",
    "shortcuts",
    "archive_jobs",
    "web_requests",
    "syslog_messages",
    "diagnostics",
})

PERSONA_KEYS = frozenset({"name", "department", "role", "username", "hostname", "work_hours_utc"})
TICKET_KEYS = frozenset({"ticket_id", "summary", "schedule_utc", "actor"})
SHELL_META_RE = re.compile(r"[;|&`$<>()\"'%^!\r\n\x00]")
LINUX_META_RE = re.compile(r"[;|&`$<>()\"'\\*?!\r\n\x00]")
SUSPICIOUS_ARG_RE = re.compile(
    r"(?i)(?:^|\s)(?:-enc(?:odedcommand)?|/c|/k|bypass|iex|invoke-expression|downloadstring)(?:\s|$)"
)
SAFE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
SAFE_TAG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,47}$")
SAFE_FILENAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._ -]{0,127}$")
MAX_DOC_LINES = 500
MAX_DOC_BYTES = 65536


def _require_str(value, label, *, max_len=256, allow_empty=False):
    if not isinstance(value, str):
        raise PlatformError(f"{label}: expected a string")
    if "\x00" in value or "\r" in value or "\n" in value:
        raise PlatformError(f"{label}: control characters are not permitted")
    if not allow_empty and not value.strip():
        raise PlatformError(f"{label}: must not be empty")
    if len(value) > max_len:
        raise PlatformError(f"{label}: exceeds maximum length ({max_len})")
    return value


def _check_windows_segment(segment, label):
    if not segment or segment in (".", ".."):
        raise PlatformError(f"{label}: path traversal or empty segment is not permitted")
    if SHELL_META_RE.search(segment) or any(c in segment for c in ':*?"<>|/\t\\'):
        raise PlatformError(f"{label}: unsafe character in path segment {segment!r}")
    if segment.endswith((".", " ")) or ntpath.isreserved(segment):
        raise PlatformError(f"{label}: reserved or invalid Windows path segment {segment!r}")


def _check_linux_segment(segment, label):
    if not segment or segment in (".", ".."):
        raise PlatformError(f"{label}: path traversal or empty segment is not permitted")
    if LINUX_META_RE.search(segment) or "/" in segment or "\t" in segment or segment.startswith("~"):
        raise PlatformError(f"{label}: unsafe character in Linux path segment {segment!r}")


def _validate_windows_path(raw_path, username, label, *, allow_viewer=False):
    text = _require_str(raw_path, label, max_len=240).strip()
    if text.startswith("\\\\") or "/" in text:
        raise PlatformError(f"{label}: UNC paths and forward slashes are not permitted ({text!r})")
    if SHELL_META_RE.search(text):
        raise PlatformError(f"{label}: shell metacharacters are not permitted ({text!r})")

    if allow_viewer and text.casefold() in ALLOWED_SHORTCUT_VIEWERS:
        return r"C:\Windows\System32\notepad.exe" if text.casefold().endswith("notepad.exe") else r"C:\Windows\explorer.exe"

    is_abs = bool(re.match(r"^[A-Za-z]:\\", text))
    if not is_abs:
        if ":" in text or text.startswith("\\"):
            raise PlatformError(f"{label}: invalid Windows path ({text!r})")
        parts = [p for p in text.split("\\") if p != ""]
        if not parts:
            raise PlatformError(f"{label}: empty relative path")
        for seg in parts:
            _check_windows_segment(seg, label)
        normalized = PureWindowsPath(rf"C:\Users\{username}", *parts)
    else:
        if not text[:3].casefold() == "c:\\":
            raise PlatformError(f"{label}: only paths on C:\\ are permitted ({text!r})")
        rest = text[3:]
        parts = rest.split("\\")
        if not parts or any(p == "" for p in parts):
            raise PlatformError(f"{label}: invalid empty segment in Windows path ({text!r})")
        for seg in parts:
            _check_windows_segment(seg, label)
        normalized = PureWindowsPath("C:\\", *parts)

    lowered = PureWindowsPath(*(p.casefold() for p in normalized.parts))
    allowed_fixed = any(
        lowered == PureWindowsPath(*(p.casefold() for p in root.parts))
        or lowered.is_relative_to(PureWindowsPath(*(p.casefold() for p in root.parts)))
        for root in WINDOWS_ALLOWED_ROOTS
    )
    users_root = PureWindowsPath("c:\\", "users")
    allowed_user = (
        lowered.is_relative_to(users_root)
        and len(normalized.parts) >= 3
        and normalized.parts[2].casefold() in {username.casefold(), "public"}
    )
    if not (allowed_fixed or allowed_user):
        raise PlatformError(
            f"{label}: Windows path must stay inside allowed user/corp/backup/temp directories ({normalized})"
        )
    return str(normalized)


def _validate_linux_path(raw_path, username, label):
    text = _require_str(raw_path, label, max_len=240).strip()
    if "\\" in text or LINUX_META_RE.search(text):
        raise PlatformError(f"{label}: unsafe characters in Linux path ({text!r})")

    if not text.startswith("/"):
        parts = [p for p in text.split("/") if p != ""]
        if not parts:
            raise PlatformError(f"{label}: empty relative Linux path")
        for seg in parts:
            _check_linux_segment(seg, label)
        normalized = PurePosixPath("/tmp/corp-ops", *parts)
    else:
        parts = [p for p in text.split("/") if p != ""]
        if not parts:
            raise PlatformError(f"{label}: root '/' is not permitted")
        for seg in parts:
            _check_linux_segment(seg, label)
        normalized = PurePosixPath("/", *parts)

    allowed_fixed = any(normalized == root or normalized.is_relative_to(root) for root in LINUX_ALLOWED_ROOTS)
    home_root = PurePosixPath("/home", username)
    allowed_home = normalized == home_root or normalized.is_relative_to(home_root)
    if not (allowed_fixed or allowed_home):
        raise PlatformError(
            f"{label}: Linux path must stay inside /tmp, /var/tmp, /srv/corp, /opt/corp, or /home/{username} ({normalized})"
        )
    return str(normalized)


def _validate_guest_path(raw_path, os_family, username, label, *, allow_viewer=False):
    if os_family == "windows":
        return _validate_windows_path(raw_path, username, label, allow_viewer=allow_viewer)
    return _validate_linux_path(raw_path, username, label)


def _validate_filename(name, label, *, allowed_extensions=ALLOWED_DOC_EXTENSIONS):
    text = _require_str(name, label, max_len=128)
    if "/" in text or "\\" in text or not SAFE_FILENAME_RE.fullmatch(text):
        raise PlatformError(f"{label}: unsafe filename {text!r}")
    if text in (".", "..") or text.endswith((".", " ")) or ntpath.isreserved(text):
        raise PlatformError(f"{label}: reserved or invalid filename {text!r}")
    if allowed_extensions is not None:
        ext = Path(text).suffix.lower()
        if ext not in allowed_extensions:
            raise PlatformError(f"{label}: disallowed file extension {ext!r} (allowed: {sorted(allowed_extensions)})")
    return text


def _validate_url(raw_url, label):
    url = _require_str(raw_url, label, max_len=512).strip()
    if any(ch.isspace() for ch in url) or SHELL_META_RE.search(url) or "\\" in url:
        raise PlatformError(f"{label}: URL contains forbidden characters ({url!r})")
    parsed = urlsplit(url)
    if parsed.scheme.lower() not in ("http", "https") or not parsed.hostname:
        raise PlatformError(f"{label}: only http/https URLs with a hostname are allowed ({url!r})")
    return url


def _validate_user_agent(raw_ua, label):
    ua = _require_str(raw_ua, label, max_len=128).strip()
    if not all(32 <= ord(c) < 127 for c in ua) or SHELL_META_RE.search(ua) or "\\" in ua:
        raise PlatformError(f"{label}: unsafe User-Agent string ({ua!r})")
    return ua


def validate_noise_spec(spec: dict) -> dict:
    """Strictly validate a declarative scenario persona noise spec and return a normalized copy."""
    if not isinstance(spec, dict):
        raise PlatformError("Noise spec must be a JSON/YAML mapping")
    extra_keys = sorted(set(spec.keys()) - SPEC_TOP_KEYS)
    if extra_keys:
        raise PlatformError(f"Noise spec contains unsupported field(s): {', '.join(extra_keys)}")

    scenario_id = _require_str(spec.get("scenario_id"), "scenario_id", max_len=64)
    if not SAFE_ID_RE.fullmatch(scenario_id):
        raise PlatformError(f"scenario_id: invalid identifier {scenario_id!r}")

    os_family = spec.get("os_family")
    if os_family not in ("windows", "linux"):
        raise PlatformError("os_family: must be 'windows' or 'linux'")

    persona_raw = spec.get("persona")
    if not isinstance(persona_raw, dict):
        raise PlatformError("persona: expected a mapping")
    missing_persona = sorted(PERSONA_KEYS - set(persona_raw.keys()))
    extra_persona = sorted(set(persona_raw.keys()) - PERSONA_KEYS)
    if missing_persona or extra_persona:
        raise PlatformError(
            f"persona: keys must be {sorted(PERSONA_KEYS)} (missing={missing_persona}, extra={extra_persona})"
        )
    username = _require_str(persona_raw["username"], "persona.username", max_len=64)
    if not SAFE_ID_RE.fullmatch(username) or ntpath.isreserved(username):
        raise PlatformError(f"persona.username: unsafe username {username!r}")
    hostname = _require_str(persona_raw["hostname"], "persona.hostname", max_len=64)
    if not SAFE_ID_RE.fullmatch(hostname):
        raise PlatformError(f"persona.hostname: unsafe hostname {hostname!r}")
    persona = {
        "name": _require_str(persona_raw["name"], "persona.name", max_len=128),
        "department": _require_str(persona_raw["department"], "persona.department", max_len=128),
        "role": _require_str(persona_raw["role"], "persona.role", max_len=128),
        "username": username,
        "hostname": hostname,
        "work_hours_utc": _require_str(persona_raw["work_hours_utc"], "persona.work_hours_utc", max_len=64),
    }
    for key in ("name", "department", "role", "work_hours_utc"):
        if SHELL_META_RE.search(persona[key]):
            raise PlatformError(f"persona.{key}: shell metacharacters are not permitted")

    tickets_raw = spec.get("approved_change_tickets", [])
    if not isinstance(tickets_raw, list):
        raise PlatformError("approved_change_tickets: expected a list")
    tickets = []
    for idx, item in enumerate(tickets_raw):
        if not isinstance(item, dict):
            raise PlatformError(f"approved_change_tickets[{idx}]: expected a mapping")
        if set(item.keys()) != TICKET_KEYS:
            raise PlatformError(f"approved_change_tickets[{idx}]: keys must be {sorted(TICKET_KEYS)}")
        tickets.append({
            key: _require_str(item[key], f"approved_change_tickets[{idx}].{key}", max_len=256)
            for key in ("ticket_id", "summary", "schedule_utc", "actor")
        })

    docs_raw = spec.get("documents")
    if not isinstance(docs_raw, list):
        raise PlatformError("documents: expected a list")
    documents = []
    for idx, item in enumerate(docs_raw):
        if not isinstance(item, dict) or set(item.keys()) != {"dir", "filename", "content_lines"}:
            raise PlatformError(f"documents[{idx}]: keys must be ['content_lines', 'dir', 'filename']")
        doc_dir = _validate_guest_path(item["dir"], os_family, username, f"documents[{idx}].dir")
        filename = _validate_filename(item["filename"], f"documents[{idx}].filename")
        lines = item["content_lines"]
        if not isinstance(lines, list) or not lines or len(lines) > MAX_DOC_LINES:
            raise PlatformError(f"documents[{idx}].content_lines: must be a list of 1..{MAX_DOC_LINES} strings")
        validated_lines = []
        total_bytes = 0
        for line_idx, line in enumerate(lines):
            if not isinstance(line, str) or "\x00" in line or "\r" in line or "\n" in line:
                raise PlatformError(f"documents[{idx}].content_lines[{line_idx}]: invalid line string")
            total_bytes += len(line.encode("utf-8")) + 1
            if total_bytes > MAX_DOC_BYTES:
                raise PlatformError(f"documents[{idx}]: document exceeds {MAX_DOC_BYTES} bytes")
            validated_lines.append(line)
        documents.append({"dir": doc_dir, "filename": filename, "content_lines": validated_lines})

    shortcuts_raw = spec.get("shortcuts", [])
    if not isinstance(shortcuts_raw, list):
        raise PlatformError("shortcuts: expected a list")
    if shortcuts_raw and os_family != "windows":
        raise PlatformError("shortcuts: only supported for os_family='windows'")
    shortcuts = []
    for idx, item in enumerate(shortcuts_raw):
        if not isinstance(item, dict):
            raise PlatformError(f"shortcuts[{idx}]: expected a mapping")
        extra_s = set(item.keys()) - {"name", "target", "arguments", "dir"}
        if extra_s or "name" not in item or "target" not in item:
            raise PlatformError(f"shortcuts[{idx}]: requires 'name' and 'target' (optional: 'arguments', 'dir')")
        raw_name = _validate_filename(item["name"], f"shortcuts[{idx}].name", allowed_extensions=None)
        if not raw_name.lower().endswith(".lnk"):
            raw_name = f"{raw_name}.lnk"
        target = _validate_windows_path(item["target"], username, f"shortcuts[{idx}].target", allow_viewer=True)
        if target.casefold() not in ALLOWED_SHORTCUT_VIEWERS:
            ext = Path(target).suffix.lower()
            if ext and ext not in ALLOWED_DOC_EXTENSIONS:
                raise PlatformError(f"shortcuts[{idx}].target: disallowed target file extension {ext!r}")
        arguments = _require_str(item.get("arguments", ""), f"shortcuts[{idx}].arguments", max_len=256, allow_empty=True)
        if SHELL_META_RE.search(arguments) or SUSPICIOUS_ARG_RE.search(arguments):
            raise PlatformError(f"shortcuts[{idx}].arguments: unsafe characters or switch in shortcut arguments")
        shortcut_dir = _validate_windows_path(
            item.get("dir", rf"C:\Users\{username}\Desktop"),
            username,
            f"shortcuts[{idx}].dir",
        )
        shortcuts.append({"dir": shortcut_dir, "name": raw_name, "target": target, "arguments": arguments})

    archives_raw = spec.get("archive_jobs", [])
    if not isinstance(archives_raw, list):
        raise PlatformError("archive_jobs: expected a list")
    archive_jobs = []
    allowed_archive_exts = (".zip",) if os_family == "windows" else (".zip", ".tar.gz", ".tgz")
    for idx, item in enumerate(archives_raw):
        if not isinstance(item, dict) or set(item.keys()) != {"source_dir", "dest_zip"}:
            raise PlatformError(f"archive_jobs[{idx}]: keys must be ['dest_zip', 'source_dir']")
        source_dir = _validate_guest_path(item["source_dir"], os_family, username, f"archive_jobs[{idx}].source_dir")
        dest_zip = _validate_guest_path(item["dest_zip"], os_family, username, f"archive_jobs[{idx}].dest_zip")
        if not dest_zip.lower().endswith(allowed_archive_exts):
            raise PlatformError(f"archive_jobs[{idx}].dest_zip: must end with {allowed_archive_exts}")
        archive_jobs.append({"source_dir": source_dir, "dest_zip": dest_zip})

    web_raw = spec.get("web_requests", [])
    if not isinstance(web_raw, list):
        raise PlatformError("web_requests: expected a list")
    web_requests = []
    for idx, item in enumerate(web_raw):
        if not isinstance(item, dict):
            raise PlatformError(f"web_requests[{idx}]: expected a mapping")
        extra_w = set(item.keys()) - {"url", "user_agent", "repeat"}
        if extra_w or "url" not in item:
            raise PlatformError(f"web_requests[{idx}]: requires 'url' (optional: 'user_agent', 'repeat')")
        url = _validate_url(item["url"], f"web_requests[{idx}].url")
        ua = _validate_user_agent(item.get("user_agent", "CorpHealthCheck/1.0"), f"web_requests[{idx}].user_agent")
        repeat = item.get("repeat", 1)
        if type(repeat) is not int or not 1 <= repeat <= 20:
            raise PlatformError(f"web_requests[{idx}].repeat: must be an integer between 1 and 20")
        web_requests.append({"url": url, "user_agent": ua, "repeat": repeat})

    syslog_raw = spec.get("syslog_messages", [])
    if not isinstance(syslog_raw, list):
        raise PlatformError("syslog_messages: expected a list")
    if syslog_raw and os_family != "linux":
        raise PlatformError("syslog_messages: only supported for os_family='linux'")
    syslog_messages = []
    for idx, item in enumerate(syslog_raw):
        if not isinstance(item, dict) or set(item.keys()) != {"tag", "message"}:
            raise PlatformError(f"syslog_messages[{idx}]: keys must be ['message', 'tag']")
        tag = _require_str(item["tag"], f"syslog_messages[{idx}].tag", max_len=48)
        if not SAFE_TAG_RE.fullmatch(tag):
            raise PlatformError(f"syslog_messages[{idx}].tag: unsafe syslog tag {tag!r}")
        message = _require_str(item["message"], f"syslog_messages[{idx}].message", max_len=256)
        if re.search(r"[;|&`<>]|\$\(", message):
            raise PlatformError(f"syslog_messages[{idx}].message: shell metacharacters are not permitted")
        syslog_messages.append({"tag": tag, "message": message})

    diag_raw = spec.get("diagnostics", [])
    if not isinstance(diag_raw, list):
        raise PlatformError("diagnostics: expected a list")
    allowed_diag = set(ALLOWED_DIAGNOSTICS[os_family])
    diagnostics = []
    for idx, item in enumerate(diag_raw):
        if not isinstance(item, str) or item not in allowed_diag:
            raise PlatformError(
                f"diagnostics[{idx}]: {item!r} is not in allowlisted {os_family} diagnostics ({sorted(allowed_diag)})"
            )
        if item not in diagnostics:
            diagnostics.append(item)

    if not (documents or shortcuts or archive_jobs or web_requests or syslog_messages or diagnostics):
        raise PlatformError("Noise spec must declare at least one benign activity")

    return {
        "scenario_id": scenario_id,
        "os_family": os_family,
        "persona": persona,
        "approved_change_tickets": tickets,
        "documents": documents,
        "shortcuts": shortcuts,
        "archive_jobs": archive_jobs,
        "web_requests": web_requests,
        "syslog_messages": syslog_messages,
        "diagnostics": diagnostics,
    }


def load_noise_spec(path: str | Path) -> dict:
    """Load and strictly validate a YAML or JSON scenario persona noise spec."""
    file = Path(path)
    if not file.is_file():
        raise PlatformError(f"Noise spec file missing: {file}")
    suffix = file.suffix.lower()
    if suffix == ".json":
        try:
            data = json.loads(file.read_text(encoding="utf-8-sig"))
        except (OSError, ValueError) as exc:
            raise PlatformError(f"{file}: {exc}") from exc
    elif suffix in (".yaml", ".yml"):
        data = read_yaml(file)
    else:
        raise PlatformError(f"{file}: spec must be .yaml, .yml, or .json")
    return validate_noise_spec(data)


def builtin_profile_spec(profile: str, *, user: str | None = None, web_url: str | None = None) -> dict:
    """Build one of the three built-in benign profiles using the unified persona spec schema."""
    if profile not in BUILTIN_PROFILES:
        raise PlatformError(f"Unknown noise profile {profile!r} (expected one of {', '.join(BUILTIN_PROFILES)})")

    guest_user = user or "dfiradmin"
    extra_web = ([{"url": web_url, "user_agent": "CorpHealthCheck/1.0", "repeat": 1}] if web_url else [])

    if profile == "office-worker":
        doc_dir = rf"C:\Users\{guest_user}\Documents\CorpWork"
        spec = {
            "scenario_id": "baseline-office-worker",
            "os_family": "windows",
            "persona": {
                "name": "Minji Park",
                "department": "Finance Operations",
                "role": "Financial Analyst",
                "username": guest_user,
                "hostname": "WKSTN-FIN01",
                "work_hours_utc": "00:00-09:00",
            },
            "approved_change_tickets": [
                {
                    "ticket_id": "CHG-BASE-101",
                    "summary": "Routine workstation CorpWork document updates and SHA-256 verification",
                    "schedule_utc": "Daily 01:00-08:00 UTC",
                    "actor": guest_user,
                }
            ],
            "documents": [
                {
                    "dir": doc_dir,
                    "filename": "quarterly_budget.csv",
                    "content_lines": [
                        "cost_center,category,budget_krw,actual_krw,status",
                        "CC-104,Cloud Hosting,18500000,17240000,Approved",
                        "CC-208,Security Tooling,9400000,9120000,Approved",
                        "CC-312,Training,4200000,3850000,InReview",
                    ],
                },
                {
                    "dir": doc_dir,
                    "filename": "weekly_status.md",
                    "content_lines": [
                        "# Weekly Finance Operations Sync",
                        "- Reconciled vendor invoices for current billing cycle.",
                        "- Confirmed Q3 audit readiness checklist with Internal Audit.",
                        "- Next review scheduled with IT Operations.",
                    ],
                },
                {
                    "dir": doc_dir,
                    "filename": "vendor_checklist.txt",
                    "content_lines": [
                        "Vendor Onboarding Compliance Checklist",
                        "[x] NDA countersigned",
                        "[x] Billing bank account verified",
                        "[x] Security questionnaire archived",
                    ],
                },
            ],
            "shortcuts": [
                {
                    "dir": rf"C:\Users\{guest_user}\Desktop",
                    "name": "CorpWork_Weekly_Status.lnk",
                    "target": rf"{doc_dir}\weekly_status.md",
                    "arguments": "",
                }
            ],
            "archive_jobs": [],
            "web_requests": extra_web,
            "syslog_messages": [],
            "diagnostics": ["whoami", "ipconfig", "certutil_hash", "get_service"],
        }
        return validate_noise_spec(spec)

    if profile == "file-server-ops":
        spec = {
            "scenario_id": "baseline-file-server-ops",
            "os_family": "windows",
            "persona": {
                "name": "Junho Kim",
                "department": "IT Infrastructure",
                "role": "Storage Administrator",
                "username": guest_user,
                "hostname": "SRV-FS01",
                "work_hours_utc": "00:00-23:59",
            },
            "approved_change_tickets": [
                {
                    "ticket_id": "CHG-BASE-202",
                    "summary": "Scheduled daily Compress-Archive backup of CorpShares to C:\\Backups\\daily",
                    "schedule_utc": "Daily 02:00 UTC",
                    "actor": guest_user,
                }
            ],
            "documents": [
                {
                    "dir": r"C:\CorpShares\Operations",
                    "filename": "shift_handoff.csv",
                    "content_lines": [
                        "shift,engineer,ticket_count,backup_state",
                        "AM,jkim,14,Healthy",
                        "PM,slee,11,Healthy",
                    ],
                },
                {
                    "dir": r"C:\CorpShares\Operations",
                    "filename": "ops_runbook.txt",
                    "content_lines": [
                        "File Server Routine Maintenance Runbook",
                        "1. Verify free space on C: volume.",
                        "2. Archive Operations and Finance shares into C:\\Backups\\daily.",
                        "3. Confirm Windows core services are running.",
                    ],
                },
                {
                    "dir": r"C:\CorpShares\Finance",
                    "filename": "q3_ledger.csv",
                    "content_lines": [
                        "entry_id,account,amount_krw,approved_by",
                        "LED-901,Operating Expense,12450000,mpark",
                        "LED-902,Software Licenses,6800000,mpark",
                    ],
                },
                {
                    "dir": r"C:\CorpShares\Finance",
                    "filename": "invoice_register.txt",
                    "content_lines": [
                        "Monthly Invoice Register",
                        "INV-2026-0412 | Hanbit Cloud | Settled",
                        "INV-2026-0419 | Seoul Telecom | Settled",
                    ],
                },
            ],
            "shortcuts": [],
            "archive_jobs": [
                {
                    "source_dir": r"C:\CorpShares\Operations",
                    "dest_zip": r"C:\Backups\daily\operations_backup.zip",
                },
                {
                    "source_dir": r"C:\CorpShares\Finance",
                    "dest_zip": r"C:\Backups\daily\finance_backup.zip",
                },
            ],
            "web_requests": extra_web,
            "syslog_messages": [],
            "diagnostics": ["disk_health", "get_service", "whoami"],
        }
        return validate_noise_spec(spec)

    # linux-web-ops
    spec = {
        "scenario_id": "baseline-linux-web-ops",
        "os_family": "linux",
        "persona": {
            "name": "Seoyeon Lee",
            "department": "Web Platform SRE",
            "role": "Site Reliability Engineer",
            "username": guest_user,
            "hostname": "WEB-APP01",
            "work_hours_utc": "00:00-23:59",
        },
        "approved_change_tickets": [
            {
                "ticket_id": "CHG-BASE-303",
                "summary": "Scheduled web tier healthcheck, operational log rotation notice, and capacity snapshot",
                "schedule_utc": "Hourly UTC",
                "actor": guest_user,
            }
        ],
        "documents": [
            {
                "dir": "/var/tmp/corp-ops",
                "filename": "deploy_notes.md",
                "content_lines": [
                    "# Web Tier Maintenance Log",
                    "- Verified TLS certificate renewal schedule.",
                    "- Confirmed upstream healthcheck endpoint returns HTTP 200.",
                ],
            },
            {
                "dir": "/var/tmp/corp-ops",
                "filename": "health_metrics.csv",
                "content_lines": [
                    "service,status,latency_ms,owner",
                    "nginx-edge,healthy,14,sre",
                    "app-api,healthy,32,sre",
                ],
            },
            {
                "dir": "/tmp/corp-ops",
                "filename": "ops_heartbeat.txt",
                "content_lines": [
                    "Routine corporate web operations heartbeat.",
                    "Host baseline health check nominal.",
                ],
            },
        ],
        "shortcuts": [],
        "archive_jobs": [],
        "web_requests": extra_web,
        "syslog_messages": [
            {"tag": "corp-ops", "message": "routine healthcheck cycle started"},
            {"tag": "corp-ops", "message": "web tier metrics snapshot recorded"},
        ],
        "diagnostics": ["uname", "df", "ps_summary"],
    }
    return validate_noise_spec(spec)


def build_persona_prompt(scenario_brief: str, os_family: str, department: str) -> str:
    """Return a structured LLM prompt and JSON schema template for AI Persona-based noise specs."""
    brief = _require_str(scenario_brief, "scenario_brief", max_len=2000)
    dept = _require_str(department, "department", max_len=128)
    if os_family not in ("windows", "linux"):
        raise PlatformError("os_family must be 'windows' or 'linux'")

    allowed_dirs = (
        r"C:\Users\<username>\..., C:\CorpShares\..., C:\Backups\..., C:\CorpWork\..., C:\Temp\..., C:\ProgramData\CorpOps\..."
        if os_family == "windows"
        else "/tmp/..., /var/tmp/..., /home/<username>/..., /srv/corp/..., /opt/corp/..."
    )
    allowed_diag = ", ".join(ALLOWED_DIAGNOSTICS[os_family])
    sample_doc_dir = (
        r"C:\Users\dfiradmin\Documents\CorpWork" if os_family == "windows" else "/var/tmp/corp-ops"
    )
    sample_shortcuts = (
        [{"name": "Daily_Report.lnk", "target": rf"{sample_doc_dir}\daily_report.txt", "arguments": ""}]
        if os_family == "windows"
        else []
    )
    sample_syslog = (
        [{"tag": "corp-ops", "message": "routine healthcheck completed"}]
        if os_family == "linux"
        else []
    )
    template = {
        "scenario_id": "CASE-XXX-baseline",
        "os_family": os_family,
        "persona": {
            "name": "Realistic Employee Name",
            "department": dept,
            "role": "Job Title",
            "username": "dfiradmin",
            "hostname": "WKSTN-01" if os_family == "windows" else "WEB-01",
            "work_hours_utc": "00:00-09:00",
        },
        "approved_change_tickets": [
            {
                "ticket_id": "CHG-2026-0001",
                "summary": "Approved routine operational activity matching the scenario",
                "schedule_utc": "Daily 02:00 UTC",
                "actor": "dfiradmin",
            }
        ],
        "documents": [
            {
                "dir": sample_doc_dir,
                "filename": "daily_report.txt",
                "content_lines": ["Header line", "Benign business content line"],
            }
        ],
        "shortcuts": sample_shortcuts,
        "archive_jobs": [],
        "web_requests": [
            {"url": "http://127.0.0.1/healthz", "user_agent": "CorpHealthCheck/1.0", "repeat": 1}
        ],
        "syslog_messages": sample_syslog,
        "diagnostics": list(ALLOWED_DIAGNOSTICS[os_family][:2]),
    }

    return "\n".join([
        "You are a DFIR Lab Baseline Persona Designer.",
        "Generate a STRICTLY BENIGN corporate background-noise specification in valid JSON only (no markdown fences).",
        "",
        f"Target OS Family: {os_family}",
        f"Department: {dept}",
        f"Scenario Brief: {brief}",
        "",
        "Mandatory Safety & Validation Rules (enforced by validate_noise_spec):",
        "1. Output ONLY declarative JSON matching the exact schema below; do NOT include shell commands or extra keys.",
        f"2. Allowed file/archive directories: {allowed_dirs}. Path traversal ('..') is forbidden.",
        f"3. Allowed document extensions: {', '.join(sorted(ALLOWED_DOC_EXTENSIONS))}. Never generate scripts or executables.",
        f"4. Allowed diagnostics for {os_family}: {allowed_diag}.",
        "5. web_requests must use http:// or https:// URLs only, with repeat between 1 and 20.",
        "6. Never include shell metacharacters (;, |, &, `, $, <, >, quotes) in paths, arguments, tags, or URLs.",
        "7. Include realistic approved_change_tickets explaining legitimate IT/business activity (good baseline red herrings).",
        "",
        "Exact JSON Schema Template:",
        json.dumps(template, indent=2, ensure_ascii=False),
    ])


def _apply_overrides(spec: dict, *, user: str | None, web_url: str | None) -> dict:
    updated = copy.deepcopy(spec)
    if user and user != updated["persona"]["username"]:
        old_user = updated["persona"]["username"]
        updated["persona"]["username"] = user
        if updated["os_family"] == "windows":
            old_prefix = rf"C:\Users\{old_user}".casefold()
            new_prefix = rf"C:\Users\{user}"

            def rewrite_win(value: str) -> str:
                if value.casefold() == old_prefix or value.casefold().startswith(old_prefix + "\\"):
                    return new_prefix + value[len(old_prefix):]
                return value

            for doc in updated["documents"]:
                doc["dir"] = rewrite_win(doc["dir"])
            for shortcut in updated["shortcuts"]:
                shortcut["dir"] = rewrite_win(shortcut["dir"])
                shortcut["target"] = rewrite_win(shortcut["target"])
            for job in updated["archive_jobs"]:
                job["source_dir"] = rewrite_win(job["source_dir"])
                job["dest_zip"] = rewrite_win(job["dest_zip"])
        else:
            old_prefix = f"/home/{old_user}"
            new_prefix = f"/home/{user}"

            def rewrite_lin(value: str) -> str:
                if value == old_prefix or value.startswith(old_prefix + "/"):
                    return new_prefix + value[len(old_prefix):]
                return value

            for doc in updated["documents"]:
                doc["dir"] = rewrite_lin(doc["dir"])
            for job in updated["archive_jobs"]:
                job["source_dir"] = rewrite_lin(job["source_dir"])
                job["dest_zip"] = rewrite_lin(job["dest_zip"])

    if web_url:
        updated.setdefault("web_requests", []).append({
            "url": web_url,
            "user_agent": "CorpHealthCheck/1.0",
            "repeat": 1,
        })
    return validate_noise_spec(updated)


def _join_guest_path(os_family: str, directory: str, filename: str) -> str:
    if os_family == "windows":
        return str(PureWindowsPath(directory) / filename)
    return str(PurePosixPath(directory) / filename)


def _round_archive_path(os_family: str, dest_zip: str, round_idx: int) -> str:
    if dest_zip.lower().endswith(".tar.gz"):
        return f"{dest_zip[:-7]}_r{round_idx:02d}.tar.gz"
    if dest_zip.lower().endswith(".tgz"):
        return f"{dest_zip[:-4]}_r{round_idx:02d}.tgz"
    if dest_zip.lower().endswith(".zip"):
        return f"{dest_zip[:-4]}_r{round_idx:02d}.zip"
    return f"{dest_zip}_r{round_idx:02d}"


def build_noise_plan(
    spec_or_profile: str | dict,
    *,
    seed: int = 42,
    rounds: int = 3,
    user: str | None = None,
    web_url: str | None = None,
) -> dict:
    """Compile a deterministic multi-round benign activity plan from a profile or persona spec."""
    if type(seed) is not int:
        raise PlatformError("seed must be an integer")
    if type(rounds) is not int or not 1 <= rounds <= 100:
        raise PlatformError("rounds must be an integer between 1 and 100")

    profile_name = None
    if isinstance(spec_or_profile, str):
        profile_name = spec_or_profile
        spec = builtin_profile_spec(spec_or_profile, user=user, web_url=web_url)
    elif isinstance(spec_or_profile, dict):
        spec = _apply_overrides(validate_noise_spec(spec_or_profile), user=user, web_url=web_url)
    else:
        raise PlatformError("spec_or_profile must be a built-in profile name or a validated spec mapping")

    rng = random.Random(seed)
    os_family = spec["os_family"]
    steps = []
    step_num = 0
    created_doc_paths = []

    def add_step(round_idx: int, action: str, target: str, **details):
        nonlocal step_num
        step_num += 1
        entry = {
            "step_id": f"step-{step_num:04d}",
            "round": round_idx,
            "action": action,
            "target": target,
            **details,
        }
        steps.append(entry)
        return entry

    for round_idx in range(1, rounds + 1):
        batch_code = f"B{seed:04d}-R{round_idx:02d}-{rng.randint(1000, 9999)}"
        doc_indices = list(range(len(spec["documents"])))
        rng.shuffle(doc_indices)

        for doc_idx in doc_indices:
            doc = spec["documents"][doc_idx]
            full_path = _join_guest_path(os_family, doc["dir"], doc["filename"])
            lines = list(doc["content_lines"])
            ext = Path(doc["filename"]).suffix.lower()
            metric_val = rng.randint(10, 999)
            if ext == ".csv":
                lines.append(f"batch_{batch_code},{spec['persona']['department']},{metric_val},verified")
            elif ext == ".json":
                # Keep JSON documents structurally valid when updating
                pass
            else:
                lines.append(
                    f"[Round {round_idx} | Batch {batch_code} | Actor {spec['persona']['username']}] "
                    f"routine check metric={metric_val}"
                )
            content_text = "\n".join(lines) + "\n"
            content_bytes = content_text.encode("utf-8")
            content_sha256 = hashlib.sha256(content_bytes).hexdigest()
            created_doc_paths.append(full_path)
            add_step(
                round_idx,
                "write_document",
                full_path,
                directory=doc["dir"],
                filename=doc["filename"],
                batch_code=batch_code,
                content_b64=base64.b64encode(content_bytes).decode("ascii"),
                content_sha256=content_sha256,
                size_bytes=len(content_bytes),
            )

        if round_idx == 1:
            for shortcut in spec["shortcuts"]:
                lnk_path = _join_guest_path(os_family, shortcut["dir"], shortcut["name"])
                add_step(
                    round_idx,
                    "create_shortcut",
                    lnk_path,
                    directory=shortcut["dir"],
                    shortcut_target=shortcut["target"],
                    arguments=shortcut["arguments"],
                )

        for job in spec["archive_jobs"]:
            dest_path = _round_archive_path(os_family, job["dest_zip"], round_idx)
            dest_dir = str(PureWindowsPath(dest_path).parent if os_family == "windows" else PurePosixPath(dest_path).parent)
            add_step(
                round_idx,
                "archive_directory",
                dest_path,
                source_dir=job["source_dir"],
                dest_dir=dest_dir,
            )

        for msg in spec["syslog_messages"]:
            add_step(
                round_idx,
                "syslog",
                msg["tag"],
                message=f"[{batch_code}] {msg['message']}",
            )

        for req in spec["web_requests"]:
            for attempt in range(1, req["repeat"] + 1):
                add_step(
                    round_idx,
                    "web_request",
                    req["url"],
                    user_agent=req["user_agent"],
                    attempt=attempt,
                )

        for diag in spec["diagnostics"]:
            extra = {}
            if diag == "certutil_hash":
                hash_target = created_doc_paths[-1] if created_doc_paths else ""
                if not hash_target:
                    continue
                extra["file_path"] = hash_target
            add_step(round_idx, f"diagnostic:{diag}", diag, **extra)

    return {
        "schema_version": 1,
        "scenario_id": spec["scenario_id"],
        "profile": profile_name,
        "os_family": os_family,
        "seed": seed,
        "rounds": rounds,
        "persona": copy.deepcopy(spec["persona"]),
        "approved_change_tickets": copy.deepcopy(spec["approved_change_tickets"]),
        "steps": steps,
    }


def _ps_quote(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"


def _render_windows_script(plan: dict) -> str:
    lines = [
        "$ErrorActionPreference = 'Stop'",
        "# Scheduled corporate server and workstation maintenance routine",
        "try {",
    ]
    for step in plan["steps"]:
        action = step["action"]
        if action == "write_document":
            lines.append(f"  New-Item -ItemType Directory -Force -Path {_ps_quote(step['directory'])} | Out-Null")
            lines.append(
                f"  [System.IO.File]::WriteAllBytes({_ps_quote(step['target'])}, "
                f"[System.Convert]::FromBase64String({_ps_quote(step['content_b64'])}))"
            )
        elif action == "create_shortcut":
            lines.append(f"  New-Item -ItemType Directory -Force -Path {_ps_quote(step['directory'])} | Out-Null")
            lines.append("  $wsh = New-Object -ComObject WScript.Shell")
            lines.append(f"  $lnk = $wsh.CreateShortcut({_ps_quote(step['target'])})")
            lines.append(f"  $lnk.TargetPath = {_ps_quote(step['shortcut_target'])}")
            if step.get("arguments"):
                lines.append(f"  $lnk.Arguments = {_ps_quote(step['arguments'])}")
            lines.append("  $lnk.Save()")
        elif action == "archive_directory":
            lines.append(f"  New-Item -ItemType Directory -Force -Path {_ps_quote(step['dest_dir'])} | Out-Null")
            src_glob = step["source_dir"].rstrip("\\") + r"\*"
            lines.append(
                f"  Compress-Archive -Path {_ps_quote(src_glob)} -DestinationPath {_ps_quote(step['target'])} -Force"
            )
        elif action == "web_request":
            lines.append(
                f"  try {{ Invoke-WebRequest -Uri {_ps_quote(step['target'])} "
                f"-UserAgent {_ps_quote(step['user_agent'])} -UseBasicParsing -TimeoutSec 15 | Out-Null }} catch {{ }}"
            )
        elif action == "diagnostic:whoami":
            lines.append("  & whoami.exe | Out-Null")
        elif action == "diagnostic:ipconfig":
            lines.append("  & ipconfig.exe /all | Out-Null")
        elif action == "diagnostic:certutil_hash":
            lines.append(f"  & certutil.exe -hashfile {_ps_quote(step['file_path'])} SHA256 | Out-Null")
        elif action == "diagnostic:get_service":
            lines.append("  Get-Service | Select-Object -First 25 | Out-Null")
        elif action == "diagnostic:disk_health":
            lines.append("  Get-PSDrive -PSProvider FileSystem | Out-Null")
        else:
            raise PlatformError(f"Unsupported Windows plan action: {action}")

    lines.extend([
        "} finally {",
        "  if ($PSCommandPath) { Remove-Item -LiteralPath $PSCommandPath -Force -ErrorAction SilentlyContinue }",
        "}",
    ])
    return "\n".join(lines) + "\n"


def _render_linux_script(plan: dict) -> str:
    lines = [
        "#!/usr/bin/env bash",
        "set -euo pipefail",
        'trap \'rm -f -- "$0"\' EXIT',
        "# Scheduled server maintenance routine",
    ]
    for step in plan["steps"]:
        action = step["action"]
        if action == "write_document":
            lines.append(f"mkdir -p -- {shlex.quote(step['directory'])}")
            lines.append(
                f"printf '%s' {shlex.quote(step['content_b64'])} | base64 -d > {shlex.quote(step['target'])}"
            )
        elif action == "archive_directory":
            lines.append(f"mkdir -p -- {shlex.quote(step['dest_dir'])}")
            if step["target"].lower().endswith(".zip"):
                lines.append(
                    f"(cd {shlex.quote(step['source_dir'])} && zip -rq {shlex.quote(step['target'])} .)"
                )
            else:
                lines.append(
                    f"tar -czf {shlex.quote(step['target'])} -C {shlex.quote(step['source_dir'])} ."
                )
        elif action == "syslog":
            lines.append(f"logger -t {shlex.quote(step['target'])} -- {shlex.quote(step['message'])}")
        elif action == "web_request":
            lines.append(
                f"curl -fsS -A {shlex.quote(step['user_agent'])} --max-time 15 "
                f"{shlex.quote(step['target'])} > /dev/null || true"
            )
        elif action == "diagnostic:uname":
            lines.append("uname -a > /dev/null")
        elif action == "diagnostic:df":
            lines.append("df -h > /dev/null")
        elif action == "diagnostic:ps_summary":
            lines.append("ps -ef | head -n 30 > /dev/null")
        else:
            raise PlatformError(f"Unsupported Linux plan action: {action}")
    return "\n".join(lines) + "\n"


def render_guest_script(plan: dict) -> str:
    """Render a deterministic, strictly benign PowerShell or Bash script for a compiled noise plan."""
    if not isinstance(plan, dict) or "os_family" not in plan or "steps" not in plan:
        raise PlatformError("Invalid noise plan: expected compiled plan dict from build_noise_plan")
    if plan["os_family"] == "windows":
        return _render_windows_script(plan)
    if plan["os_family"] == "linux":
        return _render_linux_script(plan)
    raise PlatformError(f"Unsupported os_family in plan: {plan['os_family']!r}")


def _manifest_steps(plan: dict) -> list[dict]:
    sanitized = []
    for step in plan["steps"]:
        item = {k: v for k, v in step.items() if k != "content_b64"}
        sanitized.append(item)
    return sanitized


def _utc_now() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def run_noise(
    cfg: Config,
    plan: dict,
    *,
    vmx: str | Path | None = None,
    user: str | None = None,
    password: str | None = None,
    dry_run: bool = False,
    output_manifest: str | Path | None = None,
    timeout: int = 600,
) -> dict:
    """Execute a compiled benign noise plan inside a running guest VM (or dry-run and emit manifest)."""
    script = render_guest_script(plan)
    script_sha256 = hashlib.sha256(script.encode("utf-8")).hexdigest()
    guest_user = user or plan["persona"]["username"]
    os_family = plan["os_family"]
    generated_at = _utc_now()
    started_at = None
    completed_at = None
    executed = False
    guest_script_path = (
        r"C:\CorpOps\Scripts\DailyOpsMaintenance.ps1"
        if os_family == "windows"
        else "/var/tmp/ops_maintenance.sh"
    )

    if not dry_run:
        if not vmx:
            raise PlatformError("--vmx is required unless --dry-run is set")
        guest_password = password if password is not None else os.environ.get("DFIR_GUEST_PASSWORD")
        if not guest_password:
            raise PlatformError("Guest password is required (pass --password or set DFIR_GUEST_PASSWORD)")
        vmx_file = vmx_path(cfg, vmx)
        started_at = _utc_now()
        suffix = ".ps1" if os_family == "windows" else ".sh"
        with tempfile.TemporaryDirectory(prefix="dfir-noise-") as tmp:
            host_script = Path(tmp) / f"DailyOpsMaintenance{suffix}"
            host_script.write_bytes(script.encode("utf-8"))
            if os_family == "windows":
                for d in (r"C:\CorpOps", r"C:\CorpOps\Scripts"):
                    vmrun(
                        cfg,
                        "-gu",
                        guest_user,
                        "-gp",
                        guest_password,
                        "createDirectoryInGuest",
                        vmx_file,
                        d,
                        sensitive=True,
                        timeout=60,
                        accepted=(0, 1, -1, 4294967295),
                    )
            vmrun(
                cfg,
                "-gu",
                guest_user,
                "-gp",
                guest_password,
                "CopyFileFromHostToGuest",
                vmx_file,
                host_script,
                guest_script_path,
                sensitive=True,
                timeout=timeout,
            )
            if os_family == "windows":
                # Use RemoteSigned (never -EncodedCommand or -ExecutionPolicy Bypass) to stay realistic
                # and avoid triggering encoded/bypass PowerShell detection rules during benign baseline runs.
                program = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
                prog_args = (
                    "-NoProfile",
                    "-NonInteractive",
                    "-ExecutionPolicy",
                    "RemoteSigned",
                    "-File",
                    guest_script_path,
                )
            else:
                program = "/bin/bash"
                prog_args = (guest_script_path,)
            vmrun(
                cfg,
                "-gu",
                guest_user,
                "-gp",
                guest_password,
                "runProgramInGuest",
                vmx_file,
                program,
                *prog_args,
                sensitive=True,
                timeout=timeout,
            )
        completed_at = _utc_now()
        executed = True

    manifest = {
        "schema_version": 1,
        "scenario_id": plan["scenario_id"],
        "profile": plan.get("profile"),
        "os_family": os_family,
        "seed": plan["seed"],
        "rounds": plan["rounds"],
        "guest_user": guest_user,
        "persona": copy.deepcopy(plan["persona"]),
        "approved_change_tickets": copy.deepcopy(plan["approved_change_tickets"]),
        "dry_run": bool(dry_run),
        "executed": executed,
        "generated_at_utc": generated_at,
        "started_at_utc": started_at,
        "completed_at_utc": completed_at,
        "script_sha256": script_sha256,
        "step_count": len(plan["steps"]),
        "steps": _manifest_steps(plan),
    }

    manifest_path = None
    if output_manifest:
        out_path = Path(output_manifest)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        manifest_path = str(out_path)

    return {
        "manifest": manifest,
        "manifest_path": manifest_path,
        "script": script,
    }


def parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest="command", required=True)

    run_cmd = sub.add_parser("run", help="Generate and optionally execute benign baseline activity inside a VM")
    source_group = run_cmd.add_mutually_exclusive_group(required=True)
    source_group.add_argument("--profile", choices=BUILTIN_PROFILES, help="Built-in benign activity profile")
    source_group.add_argument("--spec", help="Path to a scenario persona noise spec (.yaml/.json)")
    run_cmd.add_argument("--vmx", help="VMX path or active VM instance name (required unless --dry-run)")
    run_cmd.add_argument("--user", help="Guest username (defaults to persona username)")
    run_cmd.add_argument("--password", help="Guest password (or set DFIR_GUEST_PASSWORD)")
    run_cmd.add_argument("--seed", type=int, default=42, help="Deterministic PRNG seed (default: 42)")
    run_cmd.add_argument("--rounds", type=int, default=3, help="Number of benign activity rounds (default: 3)")
    run_cmd.add_argument("--web-url", help="Optional benign HTTP/HTTPS URL (e.g. /healthz) to fetch")
    run_cmd.add_argument("--output-manifest", help="Write baseline manifest JSON to this path")
    run_cmd.add_argument("--dry-run", action="store_true", help="Print script + manifest JSON without calling vmrun")

    val_cmd = sub.add_parser("validate-spec", help="Validate a hand-written or AI-generated persona noise spec")
    val_cmd.add_argument("--spec", required=True, help="Path to persona noise spec (.yaml/.json)")

    prompt_cmd = sub.add_parser("persona-prompt", help="Print an AI persona spec prompt + JSON schema template")
    prompt_cmd.add_argument("--brief", required=True, help="Short scenario brief for tailoring baseline activity")
    prompt_cmd.add_argument("--os", dest="os_family", choices=("windows", "linux"), required=True)
    prompt_cmd.add_argument("--department", required=True, help="Target corporate department for the persona")
    return p


def main(argv=None):
    args = parser().parse_args(argv)
    if args.command == "persona-prompt":
        print(build_persona_prompt(args.brief, args.os_family, args.department))
        return 0

    if args.command == "validate-spec":
        spec = load_noise_spec(args.spec)
        summary = {
            "valid": True,
            "scenario_id": spec["scenario_id"],
            "os_family": spec["os_family"],
            "persona": spec["persona"],
            "counts": {
                "approved_change_tickets": len(spec["approved_change_tickets"]),
                "documents": len(spec["documents"]),
                "shortcuts": len(spec["shortcuts"]),
                "archive_jobs": len(spec["archive_jobs"]),
                "web_requests": len(spec["web_requests"]),
                "syslog_messages": len(spec["syslog_messages"]),
                "diagnostics": len(spec["diagnostics"]),
            },
        }
        print(json.dumps(summary, indent=2, ensure_ascii=False))
        return 0

    spec_or_profile = load_noise_spec(args.spec) if args.spec else args.profile
    plan = build_noise_plan(
        spec_or_profile,
        seed=args.seed,
        rounds=args.rounds,
        user=args.user,
        web_url=args.web_url,
    )
    cfg = None if args.dry_run else Config()
    result = run_noise(
        cfg,
        plan,
        vmx=args.vmx,
        user=args.user,
        password=args.password,
        dry_run=args.dry_run,
        output_manifest=args.output_manifest,
    )
    output = result if args.dry_run else {"manifest": result["manifest"], "manifest_path": result["manifest_path"]}
    print(json.dumps(output, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(cli(main))
