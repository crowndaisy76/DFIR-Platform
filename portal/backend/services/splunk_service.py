from collections import Counter
from contextlib import closing, contextmanager
from datetime import UTC, datetime
from itertools import islice
import json
import math
import re
import ssl
from threading import Lock
from time import perf_counter
from urllib.parse import quote, urlsplit

import httpx
import requests

from lab.orchestrator.config_loader import Config, PlatformError
from lab.orchestrator.splunk_client import Splunk
from .spl_guard import scope_search, validate_readonly_spl

RULES = "/servicesNS/nobody/dfir_base/saved/searches"
INDEXES = "/services/data/indexes"
HEC_INPUT = "/servicesNS/nobody/dfir_base/data/inputs/http/dfir_hec"
EXPORT = "POST /services/search/v2/jobs/export"
SUMMARY_FIELDS = ("host", "sourcetype", "source", "EventCode", "EventID", "User", "Image",
                  "ParentImage", "DestinationIp", "event_uid")
FIRST_FIELDS = ("_time", "host", "sourcetype", "EventCode", "EventID", "User", "Image",
                "CommandLine", "ParentImage", "DestinationIp", "event_uid", "source")
hec_lock = Lock()


class SplunkUnavailable(PlatformError):
    pass


def client():
    return Splunk(Config())


def get_health():
    s = client()
    result = dict(reachable=False, version=None, server_name=None, splunkd_health=None,
                  kvstore=None, web_url=s.web, rest_url=s.rest, error=None)
    # The shared streaming client fixes its read timeout at 90 s. A dashboard
    # probe uses the same credentials and CA settings with its own short deadline.
    local = urlsplit(s.rest).hostname in {"localhost", "127.0.0.1", "::1"}
    verify = s.env.get("SPLUNK_VERIFY_TLS", str(not local)).lower() not in ("false", "0", "no")
    user = s.env.get("SPLUNK_USER") or s.env.get("SPLUNK_USERNAME") or "admin"
    password = s.env.get("SPLUNK_PASSWORD") or s.env.get("SPLUNK_ADMIN_PASSWORD")
    try:
        if s.env.get("SPLUNK_CA_BUNDLE"):
            verify = ssl.create_default_context(cafile=s.env["SPLUNK_CA_BUNDLE"])
        if not password:
            raise PlatformError("Splunk 인증 설정을 확인하세요.")
        with httpx.Client(verify=verify, timeout=2.5, trust_env=False) as probe:
            response = probe.get(s.rest + "/services/server/info", params={"output_mode": "json"},
                                 auth=(user, password))
            response.raise_for_status()
            info = response.json()["entry"][0]["content"]
        result.update(reachable=True, version=info.get("version"), server_name=info.get("serverName"),
                      splunkd_health=info.get("health_info"), kvstore=info.get("kvStoreStatus"))
    except (httpx.HTTPError, OSError, ValueError, KeyError, IndexError, PlatformError):
        result["error"] = "Splunk 서버 및 인증 설정을 확인하세요."
    return result


def management(s, method, path, *, data=None, params=None):
    try:
        with s.management(method, path, params={"output_mode": "json", **(params or {})}, data=data) as resp:
            return resp.json() if resp.content.strip() else {}
    except (PlatformError, requests.RequestException, ValueError) as exc:
        raise SplunkUnavailable(f"Splunk {method} {path} 요청 실패 ({exc}).") from exc


def list_indexes():
    entries = management(client(), "GET", INDEXES, params={"count": 0})["entry"]
    result = []
    for entry in entries:
        name, fields = entry["name"], entry["content"]
        if name.startswith("_"):
            continue
        result.append(dict(name=name, total_event_count=int(fields.get("totalEventCount") or 0),
                           current_db_size_mb=float(fields.get("currentDBSizeMB") or 0),
                           max_total_data_size_mb=int(fields.get("maxTotalDataSizeMB") or 0),
                           min_time=fields.get("minTime") or None, max_time=fields.get("maxTime") or None,
                           is_case_index=name.startswith("case_")))
    return {"indexes": result}


def check_index(name):
    if not re.fullmatch(r"[a-z0-9_]+", name):
        raise PlatformError("인덱스 이름에는 영문 소문자, 숫자, 밑줄만 사용할 수 있습니다.")


def create_index(name, max_size_mb):
    check_index(name)
    s = client()
    management(s, "POST", INDEXES, data={"name": name, "maxTotalDataSizeMB": max_size_mb})
    try:
        with hec_lock:
            attrs = management(s, "GET", HEC_INPUT)["entry"][0]["content"]
            allowed = attrs.get("indexes") or []
            if isinstance(allowed, str):
                allowed = [item.strip() for item in allowed.split(",") if item.strip()]
            # An empty list means unrestricted. Preserve the existing permissions.
            if allowed and "*" not in allowed and name not in allowed:
                payload = {"indexes": ",".join([*allowed, name])}
                if attrs.get("index"):
                    payload["index"] = attrs["index"]
                management(s, "POST", HEC_INPUT, data=payload)
    except (SplunkUnavailable, KeyError, IndexError):
        return {"name": name, "created": True, "hec_allowed": False,
                "warning": "인덱스를 만들었습니다. dfir_hec의 허용 목록을 확인하세요."}
    return {"name": name, "created": True, "hec_allowed": True}


@contextmanager
def search_rows(executed_spl, earliest, latest):
    try:
        with closing(client().search(executed_spl, earliest, latest)) as rows:
            yield rows
    except (PlatformError, requests.RequestException, ValueError) as exc:
        if isinstance(exc, PlatformError) and "HTTP 400" in str(exc):
            raise PlatformError("Splunk에서 검색식을 해석할 수 없습니다. SPL과 시간 범위를 확인하세요.") from exc
        raise SplunkUnavailable(f"Splunk 검색을 마치지 못했습니다 ({exc}).") from exc


def timestamp(value):
    try:
        seconds = float(value)
        if not math.isfinite(seconds):
            return None
        return datetime.fromtimestamp(seconds, UTC)
    except (ValueError, TypeError, OverflowError, OSError):
        text = str(value).strip()
        if not text:
            return None
        normalized = re.sub(r"\s+(?:GMT|UTC)$", "+00:00", text, flags=re.I)
        try:
            time = datetime.fromisoformat(normalized)
            return (time if time.tzinfo else time.replace(tzinfo=UTC)).astimezone(UTC)
        except (ValueError, OverflowError):
            return None


def _json_raw(row):
    raw = row.get("_raw")
    if isinstance(raw, str) and raw.startswith("{"):
        try:
            parsed = json.loads(raw)
            if isinstance(parsed, dict):
                return parsed
        except ValueError:
            return None
    return None


def summarize(rows):
    parsed_raws = [_json_raw(row) for row in rows]
    keys = set().union(*(row.keys() for row in rows))
    for parsed in parsed_raws:
        if parsed:
            for key in SUMMARY_FIELDS:
                if key in parsed:
                    keys.add(key)
    fields = [k for k in FIRST_FIELDS if k in keys] + sorted(keys.difference(FIRST_FIELDS, {"_raw"}))
    if "_raw" in keys:
        fields.append("_raw")
    summary = {}
    for key in SUMMARY_FIELDS:
        if key in keys:
            counter = Counter()
            for row, parsed in zip(rows, parsed_raws):
                value = row.get(key)
                if (value is None or value == "") and parsed:
                    value = parsed.get(key)
                values = value if isinstance(value, list) else [value]
                counter.update(str(v) for v in values if v is not None and v != "")
            if counter:
                summary[key] = [dict(value=v, count=n) for v, n in counter.most_common(10)]
    times = [t for row in rows if (t := timestamp(row.get("_time"))) is not None]
    histogram = []
    if times:
        span = (max(times) - min(times)).total_seconds()
        width = 60 if span <= 3600 else 300 if span <= 86400 else 3600
        buckets = Counter(math.floor(t.timestamp() / width) * width for t in times)
        histogram = [dict(bucket=datetime.fromtimestamp(t, UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
                          count=buckets[t]) for t in sorted(buckets)]
    return fields, summary, histogram


def run_search(spl, earliest="0", latest="now", max_rows=200):
    executed = validate_readonly_spl(spl)
    start = perf_counter()
    with search_rows(executed, earliest, latest) as stream:
        rows = list(islice(stream, max_rows + 1))
    truncated = len(rows) > max_rows
    rows = rows[:max_rows]
    fields, summary, histogram = summarize(rows)
    return dict(executed_spl=executed, rest_endpoint=EXPORT, execution_ms=elapsed(start),
                total_rows=len(rows), truncated=truncated, fields=fields, field_summary=summary,
                histogram=histogram, rows=rows)


def elapsed(start):
    return round((perf_counter() - start) * 1000)


def list_rules():
    entries = management(client(), "GET", RULES, params={"count": 0})["entry"]
    rules = []
    for entry in entries:
        if entry["acl"]["app"] == "dfir_base":
            c = entry["content"]
            rules.append(dict(name=entry["name"], description=c.get("description", ""), search=c["search"],
                              disabled=str(c.get("disabled")).lower() in {"1", "true"},
                              is_scheduled=str(c.get("is_scheduled")).lower() in {"1", "true"},
                              app="dfir_base"))
    return {"rules": rules}


def rule_path(name):
    if (not name.strip() or name.strip() != name or name in {".", ".."}
            or any(c in "/\\?#%" or ord(c) < 32 for c in name)):
        raise PlatformError("저장할 탐지 규칙의 이름을 확인하세요.")
    return RULES + "/" + quote(name, safe="")


def run_rule(rule_name, earliest, latest, index_override=None):
    entry = management(client(), "GET", rule_path(rule_name))["entry"][0]
    if entry["acl"]["app"] != "dfir_base":
        raise PlatformError("dfir_base 앱의 탐지 규칙을 선택하세요.")
    executed = validate_readonly_spl(entry["content"]["search"])
    if index_override is not None:
        check_index(index_override)
        executed = scope_search(executed, index_override, override=True)
    rows = []
    count = 0
    start = perf_counter()
    with search_rows(executed, earliest, latest) as stream:
        for count, row in enumerate(stream, 1):
            if count <= 200:
                rows.append(row)
    return dict(rule_name=rule_name, executed_spl=executed, hit_count=count, rows=rows,
                truncated=count > len(rows), execution_ms=elapsed(start))


def create_or_update_rule(name, search, description):
    path = rule_path(name)
    executed = validate_readonly_spl(search)
    s = client()
    # Splunk saved searches store an implicit base search; explicit "search"
    # belongs to the export API. Preserve leading generating commands.
    stored = executed if executed.startswith("|") else executed[6:].lstrip()
    entries = management(s, "GET", RULES, params={"count": 0})["entry"]
    existing = next((e for e in entries if e["name"] == name), None)
    if existing and existing["acl"]["app"] != "dfir_base":
        raise PlatformError("이 이름은 다른 Splunk 앱에서 사용 중입니다.")
    data = {"search": stored, "description": description}
    if not existing:
        data["name"] = name
    management(s, "POST", path if existing else RULES, data=data)
    return dict(name=name, search=stored, description=description, app="dfir_base", created=not existing)
