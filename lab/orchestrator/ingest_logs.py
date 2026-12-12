"""Parse Windows/Linux host logs and ingest normalized events into Splunk HEC in batches."""
from __future__ import annotations

import argparse
from collections import Counter
from datetime import UTC, datetime
from fnmatch import fnmatch
import gzip
import io
import json
import math
from pathlib import Path
import re
import stat
import sys
import tarfile
import tempfile
import zipfile

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from lab.orchestrator.config_loader import Config, PlatformError, checked_path
from lab.orchestrator.core import cli, files_under, run
from lab.orchestrator.splunk_client import Splunk, index_name

SOURCE_TYPES = ("auto", "evtx", "kape_zip", "linux_tar", "apache", "syslog", "jsonl")
INDEXES_ENDPOINT = "/services/data/indexes"
HEC_INPUT_ENDPOINT = "/servicesNS/nobody/dfir_base/data/inputs/http/dfir_hec"
HEC_COLLECTOR_PATH = "/services/collector/event"

MAX_ARCHIVE_MEMBER_BYTES = 256 * 1024 * 1024  # 256 MiB per member
MAX_ARCHIVE_TOTAL_BYTES = 1024 * 1024 * 1024  # 1 GiB per archive

APACHE_ACCESS_RE = re.compile(
    r'^(?P<src_ip>\S+)\s+(?P<ident>\S+)\s+(?P<user>\S+)\s+\[(?P<ts>[^\]]+)\]\s+'
    r'"(?P<request>[^"]*)"\s+(?P<status>\d{3}|-)\s+(?P<bytes_out>\d+|-)'
    r'(?:\s+"(?P<referer>[^"]*)"\s+"(?P<user_agent>[^"]*)")?\s*$'
)

APACHE_ERROR_RE = re.compile(
    r'^\[(?P<ts>[A-Z][a-z]{2}\s+[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}(?:\.\d+)?\s+\d{4})\]\s+'
    r'\[(?:(?P<module>[^:\]]+):)?(?P<level>[^\]]+)\]\s+'
    r'(?:\[pid\s+(?P<pid>\d+)(?::tid\s+\d+)?\]\s+)?'
    r'(?:\[client\s+(?P<client>[^\]]+)\]\s+)?'
    r'(?P<message>.*)$'
)

NGINX_ERROR_RE = re.compile(
    r'^(?P<ts>\d{4}/\d{2}/\d{2}\s+\d{2}:\d{2}:\d{2})\s+\[(?P<level>\w+)\]\s+'
    r'(?P<pid>\d+)#\d+:\s+(?:\*\d+\s+)?(?P<message>.*)$'
)

SYSLOG_ISO_RE = re.compile(
    r'^(?P<ts>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+'
    r'(?P<host>\S+)\s+(?P<process>[^\s:\[]+?)(?:\[(?P<pid>\d+)\])?:\s*(?P<message>.*)$'
)

SYSLOG_BSD_RE = re.compile(
    r'^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+'
    r'(?P<host>\S+)\s+(?P<process>[^\s:\[]+?)(?:\[(?P<pid>\d+)\])?:\s*(?P<message>.*)$'
)

AUDIT_RE = re.compile(
    r'^type=(?P<audit_type>\S+)\s+msg=audit\((?P<epoch>\d+(?:\.\d+)?):(?P<serial>\d+)\):(?P<rest>.*)$'
)

AUDIT_KV_RE = re.compile(r'\b([A-Za-z0-9_-]+)=("[^"]*"|\S+)')

EVTX_SYSMON_LIFT_FIELDS = (
    "Image",
    "ParentImage",
    "CommandLine",
    "ParentCommandLine",
    "User",
    "TargetImage",
    "SourceImage",
    "GrantedAccess",
    "CallTrace",
    "DestinationIp",
    "DestinationPort",
    "SourceIp",
    "TargetFilename",
    "TargetObject",
    "Hashes",
    "NewProcessName",
    "ProcessCommandLine",
)


def _format_utc(dt: datetime) -> str:
    return dt.astimezone(UTC).isoformat().replace("+00:00", "Z")


def _parse_iso_utc(value) -> tuple[float | None, str | None]:
    if value is None:
        return None, None
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        if math.isfinite(float(value)):
            dt = datetime.fromtimestamp(float(value), UTC)
            return dt.timestamp(), _format_utc(dt)
        return None, None
    text = str(value).strip()
    if not text:
        return None, None
    try:
        num = float(text)
        if math.isfinite(num):
            dt = datetime.fromtimestamp(num, UTC)
            return dt.timestamp(), _format_utc(dt)
    except ValueError:
        pass
    normalized = re.sub(r"\s+(?:UTC|GMT)$", "+00:00", text, flags=re.I)
    if normalized.endswith(("Z", "z")):
        normalized = normalized[:-1] + "+00:00"
    # Truncate .NET 7-digit fractional ticks to 6 microsecond digits for strict ISO parsing.
    normalized = re.sub(r"(\.\d{6})\d+", r"\1", normalized)
    try:
        dt = datetime.fromisoformat(normalized)
        dt = (dt if dt.tzinfo else dt.replace(tzinfo=UTC)).astimezone(UTC)
        return dt.timestamp(), _format_utc(dt)
    except (ValueError, OverflowError):
        return None, None


def _parse_apache_access_ts(ts: str) -> tuple[float | None, str | None]:
    try:
        dt = datetime.strptime(ts.strip(), "%d/%b/%Y:%H:%M:%S %z").astimezone(UTC)
        return dt.timestamp(), _format_utc(dt)
    except ValueError:
        return None, None


def _parse_apache_error_ts(ts: str) -> tuple[float | None, str | None]:
    cleaned = re.sub(r"\s+", " ", ts.strip())
    for fmt in ("%a %b %d %H:%M:%S.%f %Y", "%a %b %d %H:%M:%S %Y", "%Y/%m/%d %H:%M:%S"):
        try:
            dt = datetime.strptime(cleaned, fmt).replace(tzinfo=UTC)
            return dt.timestamp(), _format_utc(dt)
        except ValueError:
            continue
    return None, None


def _parse_syslog_bsd_ts(ts: str, default_year: int) -> tuple[float | None, str | None]:
    cleaned = re.sub(r"\s+", " ", ts.strip())
    try:
        dt = datetime.strptime(f"{default_year} {cleaned}", "%Y %b %d %H:%M:%S").replace(tzinfo=UTC)
        return dt.timestamp(), _format_utc(dt)
    except ValueError:
        return None, None


def _safe_archive_parts(raw_name: str) -> list[str]:
    if not raw_name or "\x00" in raw_name:
        raise PlatformError(f"Unsafe archive member path: {raw_name!r}")
    if raw_name.startswith(("/", "\\")) or re.match(r"^[A-Za-z]:", raw_name) or ":" in raw_name:
        raise PlatformError(f"Unsafe archive member path (absolute/drive): {raw_name!r}")
    parts = [p for p in re.split(r"[/\\]", raw_name) if p not in ("", ".")]
    if any(p == ".." for p in parts):
        raise PlatformError(f"Unsafe archive member path (traversal): {raw_name!r}")
    return parts


def _classify_linux_log(filename: str) -> str | None:
    name = Path(filename).name.lower()
    if fnmatch(name, "audit.log*"):
        return "linux_audit"
    if fnmatch(name, "access*.log*") or fnmatch(name, "*_access*.log*") or fnmatch(name, "*-access*.log*"):
        return "apache_access"
    if fnmatch(name, "error*.log*") or fnmatch(name, "*_error*.log*") or fnmatch(name, "*-error*.log*"):
        return "apache_error"
    if any(fnmatch(name, pat) for pat in ("syslog*", "auth.log*", "secure*", "messages*")):
        return "linux_syslog"
    return None


def _open_text_lines(path: Path):
    if path.suffix.lower() == ".gz":
        with gzip.open(path, "rt", encoding="utf-8-sig", errors="replace") as stream:
            yield from stream
    else:
        with path.open("r", encoding="utf-8-sig", errors="replace") as stream:
            yield from stream


def _parse_apache_access_line(line: str, source: str, prefix: str, default_host: str) -> dict | None:
    match = APACHE_ACCESS_RE.match(line)
    if not match:
        return None
    request = match.group("request")
    req_parts = request.split()
    method = req_parts[0] if len(req_parts) >= 1 else ""
    uri = req_parts[1] if len(req_parts) >= 2 else ""
    protocol = req_parts[2] if len(req_parts) >= 3 else ""
    status_raw = match.group("status")
    bytes_raw = match.group("bytes_out")
    epoch, ts_utc = _parse_apache_access_ts(match.group("ts"))
    event = {
        "src_ip": match.group("src_ip"),
        "user": None if match.group("user") == "-" else match.group("user"),
        "method": method,
        "uri": uri,
        "protocol": protocol,
        "status": int(status_raw) if status_raw.isdigit() else None,
        "bytes_out": int(bytes_raw) if bytes_raw.isdigit() else 0,
        "referer": match.group("referer") or "",
        "user_agent": match.group("user_agent") or "",
        "timestamp_utc": ts_utc,
        "raw": line,
    }
    return {
        "time": epoch,
        "host": default_host,
        "source": source,
        "sourcetype": f"{prefix}:apache_access",
        "event": event,
    }


def _parse_apache_error_line(line: str, source: str, prefix: str, default_host: str) -> dict | None:
    match = APACHE_ERROR_RE.match(line) or NGINX_ERROR_RE.match(line)
    if not match:
        return None
    groups = match.groupdict()
    epoch, ts_utc = _parse_apache_error_ts(groups["ts"])
    event = {
        "level": groups["level"],
        "message": groups["message"].strip(),
        "timestamp_utc": ts_utc,
        "raw": line,
    }
    if groups.get("module"):
        event["module"] = groups["module"]
    if groups.get("pid"):
        event["pid"] = int(groups["pid"])
    if groups.get("client"):
        event["client"] = groups["client"]
    return {
        "time": epoch,
        "host": default_host,
        "source": source,
        "sourcetype": f"{prefix}:apache_error",
        "event": event,
    }


def _parse_syslog_line(line: str, source: str, prefix: str, default_host: str, default_year: int) -> dict | None:
    match = SYSLOG_ISO_RE.match(line)
    if match:
        epoch, ts_utc = _parse_iso_utc(match.group("ts"))
    else:
        match = SYSLOG_BSD_RE.match(line)
        if not match:
            return None
        epoch, ts_utc = _parse_syslog_bsd_ts(match.group("ts"), default_year)
    host = match.group("host") or default_host
    pid_raw = match.group("pid")
    event = {
        "host": host,
        "process": match.group("process"),
        "pid": int(pid_raw) if pid_raw else None,
        "message": match.group("message"),
        "timestamp_utc": ts_utc,
        "raw": line,
    }
    return {
        "time": epoch,
        "host": host,
        "source": source,
        "sourcetype": f"{prefix}:linux_syslog",
        "event": event,
    }


def _parse_audit_line(line: str, source: str, prefix: str, default_host: str) -> dict | None:
    match = AUDIT_RE.match(line)
    if not match:
        return None
    epoch = float(match.group("epoch"))
    ts_utc = _format_utc(datetime.fromtimestamp(epoch, UTC))
    fields = {
        k: v.strip('"')
        for k, v in AUDIT_KV_RE.findall(match.group("rest"))
        if k not in ("audit_type", "epoch", "raw")
    }
    event = {
        "audit_type": match.group("audit_type"),
        "epoch": epoch,
        "serial": int(match.group("serial")),
        "timestamp_utc": ts_utc,
        **fields,
        "raw": line,
    }
    return {
        "time": epoch,
        "host": fields.get("node") or default_host,
        "source": source,
        "sourcetype": f"{prefix}:linux_audit",
        "event": event,
    }


def _parse_linux_stream(lines, *, kind: str, source: str, prefix: str, default_host: str, default_year: int):
    for raw_line in lines:
        line = raw_line.rstrip("\r\n")
        if not line.strip():
            continue
        parsed = None
        if kind == "apache_access":
            parsed = _parse_apache_access_line(line, source, prefix, default_host)
        elif kind == "apache_error":
            parsed = _parse_apache_error_line(line, source, prefix, default_host)
        elif kind == "linux_syslog":
            parsed = _parse_syslog_line(line, source, prefix, default_host, default_year)
        elif kind == "linux_audit":
            parsed = _parse_audit_line(line, source, prefix, default_host)
        elif kind == "apache_auto":
            parsed = (
                _parse_apache_access_line(line, source, prefix, default_host)
                or _parse_apache_error_line(line, source, prefix, default_host)
            )
        elif kind == "syslog_auto":
            parsed = (
                _parse_audit_line(line, source, prefix, default_host)
                or _parse_syslog_line(line, source, prefix, default_host, default_year)
            )
        if parsed is not None:
            yield parsed


def _lift_evtx_payload(record: dict) -> dict:
    lifted = {}
    payload_raw = record.get("Payload")
    if isinstance(payload_raw, str) and payload_raw.lstrip().startswith("{"):
        try:
            payload = json.loads(payload_raw)
        except ValueError:
            payload = None
        if isinstance(payload, dict):
            data_items = (payload.get("EventData") or {}).get("Data")
            if isinstance(data_items, list):
                for item in data_items:
                    if isinstance(item, dict) and item.get("@Name") in EVTX_SYSMON_LIFT_FIELDS:
                        val = item.get("#text")
                        if val is not None and item["@Name"] not in lifted:
                            lifted[item["@Name"]] = val
            elif isinstance(data_items, dict):
                name = data_items.get("@Name")
                val = data_items.get("#text")
                if name in EVTX_SYSMON_LIFT_FIELDS and val is not None:
                    lifted[name] = val
    return lifted


def _normalize_evtx_record(record: dict, source: str, prefix: str, default_host: str) -> dict:
    epoch, ts_utc = _parse_iso_utc(record.get("TimeCreated"))
    host = str(record.get("Computer") or default_host or "unknown")
    event_code = record.get("EventId")
    if event_code is None:
        event_code = record.get("EventCode", record.get("EventID"))
    channel = str(record.get("Channel") or "")
    provider = str(record.get("Provider") or "")
    sourcetype = f"{prefix}:sysmon" if "sysmon" in channel.lower() else f"{prefix}:evtx"

    lifted = _lift_evtx_payload(record)
    event = {
        **record,
        **{k: v for k, v in lifted.items() if k not in record},
        "TimeCreated": ts_utc or record.get("TimeCreated"),
        "Computer": host,
        "EventCode": event_code,
        "Channel": channel,
        "Provider": provider,
    }
    return {
        "time": epoch,
        "host": host,
        "source": str(record.get("SourceFile") or source),
        "sourcetype": sourcetype,
        "event": event,
    }


def _parse_evtx_json_file(json_file: Path, source: str, prefix: str, default_host: str):
    if not json_file.is_file():
        return
    raw_text = json_file.read_text(encoding="utf-8-sig", errors="replace").strip()
    if not raw_text:
        return
    if raw_text.startswith("["):
        records = json.loads(raw_text)
        if not isinstance(records, list):
            raise PlatformError(f"Unexpected JSON array in {json_file}")
        for rec in records:
            if isinstance(rec, dict):
                yield _normalize_evtx_record(rec, source, prefix, default_host)
        return
    for lineno, line in enumerate(raw_text.splitlines(), 1):
        line = line.strip()
        if not line:
            continue
        try:
            rec = json.loads(line)
        except ValueError as exc:
            raise PlatformError(f"Invalid EvtxECmd JSON on line {lineno}: {exc}") from exc
        if isinstance(rec, dict):
            yield _normalize_evtx_record(rec, source, prefix, default_host)


def _extract_evtx_via_7zip(
    zip_path: Path,
    dest_root: Path,
    member_names: list[str],
    *,
    cfg: Config | None = None,
) -> int:
    """Fallback extractor for Zip archives using Deflate64 (e.g. KAPE --zip) via 7za.exe."""
    active_cfg = cfg or Config()
    sevenzip = active_cfg.tool("sevenzip_exe", names=("7za.exe", "7z.exe", "7z"))
    with tempfile.NamedTemporaryFile(
        mode="w",
        encoding="utf-8",
        suffix=".txt",
        prefix="dfir-7z-list-",
        delete=False,
    ) as list_fh:
        list_path = Path(list_fh.name)
        for name in member_names:
            list_fh.write(name + "\n")
    try:
        run(
            [
                sevenzip,
                "x",
                "-y",
                "-scsUTF-8",
                "-bb0",
                f"-o{dest_root}",
                str(zip_path),
                f"@{list_path}",
            ],
            timeout=600,
        )
    finally:
        list_path.unlink(missing_ok=True)

    extracted = 0
    total_bytes = 0
    for path in files_under(dest_root):
        if path.is_symlink():
            raise PlatformError(f"7-Zip extracted unexpected symlink: {path}")
        resolved = path.resolve()
        if not resolved.is_relative_to(dest_root):
            raise PlatformError(f"7-Zip extraction path escape detected: {path}")
        if path.suffix.lower() != ".evtx":
            continue
        size = path.stat().st_size
        total_bytes += size
        if size > MAX_ARCHIVE_MEMBER_BYTES or total_bytes > MAX_ARCHIVE_TOTAL_BYTES:
            raise PlatformError(f"Zip archive exceeds decompressed size limit at {path.name!r}")
        extracted += 1
    if extracted == 0:
        raise PlatformError(f"7-Zip extracted 0 .evtx files from archive: {zip_path}")
    return extracted


def _extract_evtx_from_zip(zip_path: Path, dest_dir: Path, *, cfg: Config | None = None) -> int:
    dest_root = dest_dir.resolve()
    try:
        zf = zipfile.ZipFile(zip_path, "r")
    except (OSError, zipfile.BadZipFile) as exc:
        raise PlatformError(f"Invalid zip archive {zip_path}: {exc}") from exc

    validated_entries: list[tuple[zipfile.ZipInfo, Path]] = []
    declared_total = 0
    with zf:
        for info in zf.infolist():
            mode = (info.external_attr >> 16) & 0o170000
            if mode == stat.S_IFLNK:
                raise PlatformError(f"Zip archive contains disallowed symlink member: {info.filename!r}")
            parts = _safe_archive_parts(info.filename)
            if info.is_dir() or not parts:
                continue
            if not parts[-1].lower().endswith(".evtx"):
                continue
            if info.file_size > MAX_ARCHIVE_MEMBER_BYTES:
                raise PlatformError(f"Zip member exceeds size limit: {info.filename!r}")
            declared_total += info.file_size
            if declared_total > MAX_ARCHIVE_TOTAL_BYTES:
                raise PlatformError(f"Zip archive exceeds decompressed size limit at {info.filename!r}")
            target = dest_root.joinpath(*parts)
            resolved = target.resolve()
            if not resolved.is_relative_to(dest_root):
                raise PlatformError(f"Zip Slip path escape rejected: {info.filename!r}")
            validated_entries.append((info, resolved))

        if not validated_entries:
            raise PlatformError(f"No .evtx files found in zip archive: {zip_path}")

        extracted = 0
        total_bytes = 0
        needs_7zip = False
        for info, resolved in validated_entries:
            resolved.parent.mkdir(parents=True, exist_ok=True)
            written = 0
            try:
                with zf.open(info, "r") as src, resolved.open("wb") as dst:
                    for chunk in iter(lambda: src.read(65536), b""):
                        written += len(chunk)
                        total_bytes += len(chunk)
                        if written > MAX_ARCHIVE_MEMBER_BYTES or total_bytes > MAX_ARCHIVE_TOTAL_BYTES:
                            raise PlatformError(f"Zip archive exceeds decompressed size limit at {info.filename!r}")
                        dst.write(chunk)
                extracted += 1
            except NotImplementedError:
                resolved.unlink(missing_ok=True)
                needs_7zip = True
                break

    if needs_7zip:
        return _extract_evtx_via_7zip(
            zip_path,
            dest_root,
            [info.filename for info, _ in validated_entries],
            cfg=cfg,
        )
    return extracted


def _iter_evtx(target: Path, *, cfg: Config, source_label: str, prefix: str, default_host: str):
    exe = cfg.tool("evtxecmd_exe", names=("EvtxECmd.exe",))
    with tempfile.TemporaryDirectory(prefix="dfir-evtx-") as out_tmp:
        out_dir = Path(out_tmp)
        flag = "-f" if target.is_file() else "-d"
        run([exe, flag, str(target), "--json", str(out_dir), "--jsonf", "evtx_out.json"], timeout=600)
        yield from _parse_evtx_json_file(out_dir / "evtx_out.json", source_label, prefix, default_host)


def _iter_kape_zip(zip_path: Path, *, cfg: Config, prefix: str, default_host: str):
    with tempfile.TemporaryDirectory(prefix="dfir-kape-zip-") as extract_tmp:
        extract_dir = Path(extract_tmp)
        _extract_evtx_from_zip(zip_path, extract_dir, cfg=cfg)
        yield from _iter_evtx(extract_dir, cfg=cfg, source_label=str(zip_path), prefix=prefix, default_host=default_host)


def _iter_linux_tar(tar_path: Path, *, prefix: str, default_host: str, default_year: int):
    try:
        tf = tarfile.open(tar_path, "r:*")
    except (OSError, tarfile.TarError) as exc:
        raise PlatformError(f"Invalid tar archive {tar_path}: {exc}") from exc

    with tf:
        members = tf.getmembers()
        total_size = 0
        validated = []
        for member in members:
            parts = _safe_archive_parts(member.name)
            rel_name = "/".join(parts)
            if member.isdev() or member.ischr() or member.isblk() or member.isfifo():
                raise PlatformError(f"Tar archive contains disallowed special file: {member.name!r}")
            if member.issym() or member.islnk():
                if _classify_linux_log(rel_name) is not None:
                    raise PlatformError(f"Tar archive contains disallowed link member: {member.name!r}")
                # Real Linux triage tarballs include OS symlinks under /etc/systemd/system; skip without extracting.
                continue
            if member.size < 0 or member.size > MAX_ARCHIVE_MEMBER_BYTES:
                raise PlatformError(f"Tar member exceeds size limit: {member.name!r} ({member.size} bytes)")
            total_size += member.size
            if total_size > MAX_ARCHIVE_TOTAL_BYTES:
                raise PlatformError(f"Tar archive exceeds total size limit ({MAX_ARCHIVE_TOTAL_BYTES} bytes)")
            if member.isfile() and parts:
                validated.append((member, rel_name))

        for member, rel_name in validated:
            kind = _classify_linux_log(rel_name)
            if not kind:
                continue
            raw_stream = tf.extractfile(member)
            if raw_stream is None:
                continue
            with raw_stream:
                if rel_name.lower().endswith(".gz"):
                    with gzip.GzipFile(fileobj=raw_stream) as gz_stream:
                        text_stream = io.TextIOWrapper(gz_stream, encoding="utf-8-sig", errors="replace")
                        yield from _parse_linux_stream(
                            text_stream,
                            kind=kind,
                            source=f"{tar_path}:{rel_name}",
                            prefix=prefix,
                            default_host=default_host,
                            default_year=default_year,
                        )
                else:
                    text_stream = io.TextIOWrapper(raw_stream, encoding="utf-8-sig", errors="replace")
                    yield from _parse_linux_stream(
                        text_stream,
                        kind=kind,
                        source=f"{tar_path}:{rel_name}",
                        prefix=prefix,
                        default_host=default_host,
                        default_year=default_year,
                    )


def _iter_linux_dir(directory: Path, *, mode: str, prefix: str, default_host: str, default_year: int):
    for file in files_under(directory):
        kind = _classify_linux_log(file.name)
        if mode == "apache" and kind not in ("apache_access", "apache_error"):
            continue
        if mode == "syslog" and kind not in ("linux_syslog", "linux_audit"):
            continue
        if not kind:
            continue
        yield from _parse_linux_stream(
            _open_text_lines(file),
            kind=kind,
            source=str(file),
            prefix=prefix,
            default_host=default_host,
            default_year=default_year,
        )


def _iter_jsonl_file(path: Path, *, prefix: str, default_host: str):
    for lineno, raw_line in enumerate(_open_text_lines(path), 1):
        line = raw_line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except ValueError as exc:
            raise PlatformError(f"{path}:{lineno}: invalid JSON line ({exc})") from exc
        if not isinstance(obj, dict):
            raise PlatformError(f"{path}:{lineno}: expected JSON object per line")

        if "event" in obj and isinstance(obj["event"], (dict, str)) and any(
            k in obj for k in ("sourcetype", "index", "source", "host", "time")
        ):
            epoch, _ = _parse_iso_utc(obj.get("time"))
            yield {
                "time": epoch,
                "host": str(obj.get("host") or default_host or "unknown"),
                "source": str(obj.get("source") or path),
                "sourcetype": str(obj.get("sourcetype") or f"{prefix}:jsonl"),
                "event": obj["event"],
            }
        else:
            ts_candidate = next(
                (obj[k] for k in ("_time", "time", "timestamp_utc", "timestamp", "TimeCreated") if k in obj),
                None,
            )
            epoch, _ = _parse_iso_utc(ts_candidate)
            yield {
                "time": epoch,
                "host": str(obj.get("host") or obj.get("Computer") or default_host or "unknown"),
                "source": str(obj.get("source") or path),
                "sourcetype": str(obj.get("sourcetype") or f"{prefix}:jsonl"),
                "event": obj,
            }


def _zip_has_evtx(zip_path: Path) -> bool:
    try:
        with zipfile.ZipFile(zip_path, "r") as zf:
            return any(not info.is_dir() and info.filename.lower().endswith(".evtx") for info in zf.infolist())
    except (OSError, zipfile.BadZipFile):
        return False


def _scan_directory_sources(source: Path) -> dict[str, list[Path]]:
    files = list(files_under(source))
    return {
        "evtx": [f for f in files if f.suffix.lower() == ".evtx"],
        "zip": [f for f in files if f.suffix.lower() == ".zip" and _zip_has_evtx(f)],
        "tar": [f for f in files if f.name.lower().endswith((".tar.gz", ".tgz", ".tar"))],
        "linux": [f for f in files if _classify_linux_log(f.name) is not None],
        "jsonl": [f for f in files if f.name.lower().endswith((".jsonl", ".jsonl.gz", ".ndjson", ".ndjson.gz"))],
    }


def detect_source_type(source: Path) -> str:
    """Auto-detect the log source type for a file, archive, or directory."""
    source = checked_path(source)
    if not source.exists():
        raise PlatformError(f"Log source path missing: {source}")

    if source.is_file():
        lower = source.name.lower()
        if lower.endswith(".evtx"):
            return "evtx"
        if lower.endswith(".zip"):
            return "kape_zip"
        if lower.endswith((".tar.gz", ".tgz", ".tar")):
            return "linux_tar"
        if lower.endswith((".jsonl", ".jsonl.gz", ".ndjson", ".ndjson.gz")):
            return "jsonl"
        linux_kind = _classify_linux_log(source.name)
        if linux_kind in ("apache_access", "apache_error"):
            return "apache"
        if linux_kind in ("linux_syslog", "linux_audit"):
            return "syslog"
        for line in _open_text_lines(source):
            sample = line.strip()
            if not sample:
                continue
            if sample.startswith("{"):
                return "jsonl"
            if APACHE_ACCESS_RE.match(sample) or APACHE_ERROR_RE.match(sample) or NGINX_ERROR_RE.match(sample):
                return "apache"
            return "syslog"
        return "jsonl"

    found = _scan_directory_sources(source)
    non_empty = [k for k, v in found.items() if v]
    if not non_empty:
        raise PlatformError(f"Could not auto-detect recognizable log files in directory: {source}")
    if non_empty == ["evtx"]:
        return "evtx"
    if non_empty == ["linux"]:
        return "linux_tar"
    if non_empty == ["jsonl"]:
        return "jsonl"
    return "mixed_dir"


def iter_source(
    source: str | Path,
    *,
    cfg: Config | None = None,
    source_type: str = "auto",
    sourcetype_prefix: str = "dfir",
    host: str | None = None,
    default_year: int | None = None,
):
    """Stream normalized Splunk HEC event dictionaries from a host log file, archive, or directory."""
    if source_type not in (*SOURCE_TYPES, "mixed_dir"):
        raise PlatformError(f"Unsupported source_type {source_type!r} (expected one of {', '.join(SOURCE_TYPES)})")
    path = checked_path(source)
    if not path.exists():
        raise PlatformError(f"Log source path missing: {path}")
    resolved_type = detect_source_type(path) if source_type == "auto" else source_type
    default_host = host or "unknown"
    year = default_year or datetime.now(UTC).year

    if resolved_type == "mixed_dir":
        found = _scan_directory_sources(path)
        active_cfg = cfg or Config()
        if found["evtx"]:
            yield from _iter_evtx(
                path,
                cfg=active_cfg,
                source_label=str(path),
                prefix=sourcetype_prefix,
                default_host=default_host,
            )
        for zip_file in found["zip"]:
            yield from _iter_kape_zip(zip_file, cfg=active_cfg, prefix=sourcetype_prefix, default_host=default_host)
        for tar_file in found["tar"]:
            yield from _iter_linux_tar(
                tar_file,
                prefix=sourcetype_prefix,
                default_host=default_host,
                default_year=year,
            )
        if found["linux"]:
            yield from _iter_linux_dir(
                path, mode="all", prefix=sourcetype_prefix, default_host=default_host, default_year=year
            )
        for jsonl_file in found["jsonl"]:
            yield from _iter_jsonl_file(jsonl_file, prefix=sourcetype_prefix, default_host=default_host)
        return

    if resolved_type == "evtx":
        yield from _iter_evtx(
            path,
            cfg=cfg or Config(),
            source_label=str(path),
            prefix=sourcetype_prefix,
            default_host=default_host,
        )
        return

    if resolved_type == "kape_zip":
        if not path.is_file():
            raise PlatformError(f"kape_zip source must be a .zip file: {path}")
        yield from _iter_kape_zip(path, cfg=cfg or Config(), prefix=sourcetype_prefix, default_host=default_host)
        return

    if resolved_type == "linux_tar":
        if path.is_dir():
            yield from _iter_linux_dir(
                path, mode="all", prefix=sourcetype_prefix, default_host=default_host, default_year=year
            )
        else:
            yield from _iter_linux_tar(path, prefix=sourcetype_prefix, default_host=default_host, default_year=year)
        return

    if resolved_type in ("apache", "syslog"):
        if path.is_dir():
            yield from _iter_linux_dir(
                path, mode=resolved_type, prefix=sourcetype_prefix, default_host=default_host, default_year=year
            )
        else:
            kind = _classify_linux_log(path.name)
            if resolved_type == "apache" and kind not in ("apache_access", "apache_error"):
                kind = "apache_auto"
            elif resolved_type == "syslog" and kind not in ("linux_syslog", "linux_audit"):
                kind = "syslog_auto"
            yield from _parse_linux_stream(
                _open_text_lines(path),
                kind=kind,
                source=str(path),
                prefix=sourcetype_prefix,
                default_host=default_host,
                default_year=year,
            )
        return

    if resolved_type == "jsonl":
        targets = (
            [f for f in files_under(path) if f.name.lower().endswith((".jsonl", ".jsonl.gz", ".ndjson", ".ndjson.gz"))]
            if path.is_dir()
            else [path]
        )
        for target in targets:
            yield from _iter_jsonl_file(target, prefix=sourcetype_prefix, default_host=default_host)
        return

    raise PlatformError(f"Unhandled source type: {resolved_type}")


def parse_source(
    source: str | Path,
    *,
    cfg: Config | None = None,
    source_type: str = "auto",
    sourcetype_prefix: str = "dfir",
    host: str | None = None,
    default_year: int | None = None,
) -> list[dict]:
    """Parse all normalized events from a source file, archive, or directory."""
    return list(
        iter_source(
            source,
            cfg=cfg,
            source_type=source_type,
            sourcetype_prefix=sourcetype_prefix,
            host=host,
            default_year=default_year,
        )
    )


def ensure_hec_index(splunk: Splunk, index: str, *, max_size_mb: int = 512) -> dict:
    """Create the Splunk index if absent (ignoring HTTP 409) and add it to dfir_hec allowed indexes."""
    idx = index_name(index)
    created = True
    try:
        with splunk.management(
            "POST",
            INDEXES_ENDPOINT,
            params={"output_mode": "json"},
            data={"name": idx, "maxTotalDataSizeMB": str(max_size_mb)},
        ):
            pass
    except PlatformError as exc:
        if "HTTP 409" in str(exc):
            created = False
        else:
            raise

    with splunk.management("GET", HEC_INPUT_ENDPOINT, params={"output_mode": "json"}) as resp:
        payload = resp.json()
    attrs = payload["entry"][0]["content"]
    raw_allowed = attrs.get("indexes") or []
    if isinstance(raw_allowed, str):
        allowed = [item.strip() for item in raw_allowed.split(",") if item.strip()]
    elif isinstance(raw_allowed, list):
        allowed = [str(item).strip() for item in raw_allowed if str(item).strip()]
    else:
        allowed = []

    hec_updated = False
    if allowed and "*" not in allowed and idx not in allowed:
        updated_allowed = [*allowed, idx]
        default_idx = str(attrs.get("index") or allowed[0])
        # Splunk 10.6 requires both `index` and `indexes` when updating HEC allowed indexes.
        update_data = {
            "index": default_idx,
            "indexes": ",".join(updated_allowed),
        }
        with splunk.management("POST", HEC_INPUT_ENDPOINT, params={"output_mode": "json"}, data=update_data):
            pass
        hec_updated = True
        allowed = updated_allowed

    return {
        "index": idx,
        "created": created,
        "already_exists": not created,
        "hec_updated": hec_updated,
        "hec_allowed_indexes": allowed,
    }


def _hec_payload(event_record: dict, index: str) -> dict:
    body = {
        "index": index,
        "sourcetype": event_record["sourcetype"],
        "source": event_record["source"],
        "host": event_record["host"],
        "event": event_record["event"],
    }
    ts = event_record.get("time")
    if ts is not None and isinstance(ts, (int, float)) and math.isfinite(float(ts)) and 0 < float(ts) < 4102444800:
        body["time"] = ts
    return body


def send_hec_batches(splunk: Splunk, events, *, index: str, batch_size: int = 100) -> dict:
    """Send normalized event dicts to Splunk HEC /services/collector/event in newline-delimited batches."""
    idx = index_name(index)
    if type(batch_size) is not int or batch_size < 1:
        raise PlatformError("batch_size must be a positive integer")
    token = splunk.env.get("SPLUNK_HEC_TOKEN")
    if not token:
        raise PlatformError("Set SPLUNK_HEC_TOKEN in the environment or lab/splunk/.env")

    url = splunk.hec + HEC_COLLECTOR_PATH
    headers = {
        "Authorization": f"Splunk {token}",
        "Content-Type": "application/json; charset=utf-8",
    }

    batch = []
    batches_sent = 0
    events_sent = 0

    def flush():
        nonlocal batches_sent, events_sent
        if not batch:
            return
        body = "\n".join(json.dumps(item, ensure_ascii=False) for item in batch).encode("utf-8")
        with splunk.request("POST", url, headers=headers, data=body) as resp:
            content = getattr(resp, "content", None)
            reply = {"code": 0} if (content is not None and not content.strip()) else resp.json()
        if reply.get("code") != 0:
            raise PlatformError(f"Splunk HEC rejected batch: {reply}")
        batches_sent += 1
        events_sent += len(batch)
        batch.clear()

    for record in events:
        batch.append(_hec_payload(record, idx))
        if len(batch) >= batch_size:
            flush()
    flush()

    return {
        "index": idx,
        "batches_sent": batches_sent,
        "events_sent": events_sent,
    }


def ingest_to_splunk(
    cfg: Config,
    source: str | Path,
    *,
    index: str,
    source_type: str = "auto",
    sourcetype_prefix: str = "dfir",
    host: str | None = None,
    batch_size: int = 100,
    create_index: bool = False,
    dry_run: bool = False,
    sample_limit: int = 5,
    default_year: int | None = None,
) -> dict:
    """Parse a host log source and optionally ingest all events into Splunk HEC."""
    idx = index_name(index)
    if type(batch_size) is not int or batch_size < 1:
        raise PlatformError("batch_size must be a positive integer")
    path = checked_path(source)
    resolved_type = detect_source_type(path) if source_type == "auto" else source_type

    counts: Counter[str] = Counter()
    samples: list[dict] = []
    total = 0

    def tracked_events():
        nonlocal total
        for item in iter_source(
            path,
            cfg=cfg,
            source_type=resolved_type,
            sourcetype_prefix=sourcetype_prefix,
            host=host,
            default_year=default_year,
        ):
            total += 1
            counts[item["sourcetype"]] += 1
            if len(samples) < sample_limit:
                samples.append(item)
            yield item

    if dry_run:
        for _ in tracked_events():
            pass
        return {
            "index": idx,
            "source": str(path),
            "source_type": resolved_type,
            "dry_run": True,
            "total_events": total,
            "by_sourcetype": dict(counts),
            "sample_events": samples,
        }

    splunk = Splunk(cfg)
    index_status = ensure_hec_index(splunk, idx) if create_index else None
    send_result = send_hec_batches(splunk, tracked_events(), index=idx, batch_size=batch_size)
    result = {
        "index": idx,
        "source": str(path),
        "source_type": resolved_type,
        "dry_run": False,
        "total_events": total,
        "batches_sent": send_result["batches_sent"],
        "events_sent": send_result["events_sent"],
        "by_sourcetype": dict(counts),
        "sample_events": samples,
    }
    if index_status is not None:
        result["index_status"] = index_status
    return result


def parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("source", nargs="?", help="Path to .evtx, KAPE .zip, Linux .tar.gz, log file, JSONL, or directory")
    p.add_argument("--source", dest="source_opt", help="Alternative flag for the log source path")
    p.add_argument("--index", required=True, help="Target Splunk index (e.g. case_ir01)")
    p.add_argument("--source-type", choices=SOURCE_TYPES, default="auto", help="Log source type (default: auto)")
    p.add_argument("--sourcetype-prefix", default="dfir", help="Sourcetype prefix (default: dfir)")
    p.add_argument("--host", help="Fallback host name when log lines omit a hostname")
    p.add_argument("--batch-size", type=int, default=100, help="HEC events per HTTP POST batch (default: 100)")
    p.add_argument("--create-index", action="store_true", help="Ensure Splunk index exists and is allowed on dfir_hec")
    p.add_argument("--dry-run", action="store_true", help="Parse inputs and print summary JSON without calling Splunk")
    return p


def main(argv=None):
    p = parser()
    args = p.parse_args(argv)
    source = args.source_opt or args.source
    if not source:
        p.error("Provide a source path (positional argument or --source)")
    cfg = Config()
    result = ingest_to_splunk(
        cfg,
        source,
        index=args.index,
        source_type=args.source_type,
        sourcetype_prefix=args.sourcetype_prefix,
        host=args.host,
        batch_size=args.batch_size,
        create_index=args.create_index,
        dry_run=args.dry_run,
    )
    print(json.dumps(result, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(cli(main))
