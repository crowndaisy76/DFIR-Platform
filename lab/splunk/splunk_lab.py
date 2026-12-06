"""Local Splunk administration. All authenticated requests stay on loopback."""
import argparse
import base64
import gzip
import json
import os
import re
import socket
import ssl
import sys
import tempfile
import time
import uuid
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import urlencode
from urllib.request import HTTPSHandler, ProxyHandler, Request, build_opener

ROOT = Path(__file__).resolve().parent
INDEXES = {"dfir_smoke", "windows", "linux", "network", "mobile"}
APP = "/servicesNS/nobody/dfir_base"
INDEX_API = "/services/data/indexes"
INFO = "/services/server/info"
PORTS = (8000, 8088, 8089, 9997)
# The single-node lab uses Splunk's generated TLS certificate on loopback.
LOCAL = build_opener(ProxyHandler({}), HTTPSHandler(context=ssl._create_unverified_context()))


def request(url, headers=None, body=None):
    try:
        return LOCAL.open(Request(url, headers=headers or {}, data=body), timeout=120)
    except HTTPError as exc:
        detail = exc.read(4096).decode(errors="replace")
        # Error bodies from token endpoints can contain input values.
        raise RuntimeError(f"HTTP {exc.code} at {exc.url.split('?')[0]}: {detail[:500]}") from None


class Splunk:
    def __init__(self):
        values = dict(line.split("=", 1) for line in (ROOT / ".env").read_text(
            encoding="utf-8-sig").splitlines() if line and not line.startswith("#"))
        self.token = str(uuid.UUID(values["SPLUNK_HEC_TOKEN"]))
        auth = base64.b64encode(("admin:" + values["SPLUNK_PASSWORD"]).encode()).decode()
        self.headers = {"Authorization": "Basic " + auth}

    def rest(self, path, form=None, **query):
        url = "https://127.0.0.1:8089" + path + "?" + urlencode(dict(query, output_mode="json"))
        body = urlencode(form).encode() if form is not None else None
        return request(url, self.headers, body)

    def entries(self, path):
        with self.rest(path, count=0) as response:
            return {e["name"]: e["content"] for e in json.load(response)["entry"]}

    def search(self, spl, earliest, latest="now"):
        form = {"search": "search " + spl, "earliest_time": earliest, "latest_time": latest,
                "output_mode": "json", "preview": "false"}
        with self.rest(APP + "/search/v2/jobs/export", form) as response:
            for line in response:
                if not line.strip():
                    continue
                record = json.loads(line)
                for message in record.get("messages", []):
                    if message["type"].upper() in {"ERROR", "FATAL"}:
                        raise RuntimeError(message["text"])
                if "result" in record and not record.get("preview", False):
                    yield record["result"]

    def ingest(self, event):
        headers = {"Authorization": "Splunk " + self.token, "Content-Type": "application/json"}
        data = {"index": "dfir_smoke", "sourcetype": "_json", "source": "dfir:smoke",
                "host": "dfir-smoke", "event": event}
        with request("https://127.0.0.1:8088/services/collector/event",
                     headers, json.dumps(data).encode()) as response:
            reply = json.load(response)
            if reply.get("code") != 0:
                raise RuntimeError(str(reply))
            return {"http": response.status, **reply}

    def add_case(self, case_id):
        if not re.fullmatch(r"[A-Za-z0-9]+(?:[-_][A-Za-z0-9]+)*", case_id):
            raise ValueError("Use letters, digits, hyphens or underscores in the case ID")
        index = "case_" + case_id.lower().replace("-", "_")
        if index not in self.entries(INDEX_API):
            form = {"name": index, "maxTotalDataSizeMB": 2048, "maxDataSize": 64,
                    "frozenTimePeriodInSecs": 7776000}
            try:
                with self.rest(INDEX_API, form):
                    pass
            except RuntimeError:
                if index not in self.entries(INDEX_API):
                    raise
        result = self.entries(INDEX_API)[index]
        return {"index": index, "maxTotalDataSizeMB": result["maxTotalDataSizeMB"]}

    def export(self, index, destination):
        if not re.fullmatch(r"[a-z][a-z0-9_]*", index) or index not in self.entries(INDEX_API):
            raise ValueError("Choose an existing index with a simple index name")
        dest = Path(destination).resolve()
        if not dest.name.endswith((".jsonl", ".jsonl.gz")):
            raise ValueError("Use a .jsonl or .jsonl.gz destination")
        if dest.exists():
            raise FileExistsError(str(dest))
        dest.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(dir=dest.parent, delete=False) as f:
            tmp = Path(f.name)
        try:
            opener = gzip.open if dest.name.endswith(".gz") else open
            count = 0
            with opener(tmp, "wt", encoding="utf-8", newline="\n") as out:
                for row in self.search(f"index={index} | fields _time _raw host source sourcetype index", "0"):
                    out.write(json.dumps(row, ensure_ascii=False) + "\n")
                    count += 1
            # Publish only a complete file. An existing archive always wins.
            if os.name == "nt":
                os.rename(tmp, dest)
            else:
                os.link(tmp, dest)
            return {"index": index, "events": count, "archive": str(dest), "bytes": dest.stat().st_size}
        finally:
            tmp.unlink(missing_ok=True)


def connect(host, port):
    with socket.create_connection((host, port), timeout=3) as sock:
        return {"address": f"{host}:{port}", "tcp": "connected", "source": sock.getsockname()[0]}


def smoke(api):
    checks = {}
    marker = "dfir-" + uuid.uuid4().hex
    event = {"EventID": 1, "Image": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
             "CommandLine": "powershell.exe -EncodedCommand DFIR_TEST_MARKER",
             "User": "lab-smoke", "marker": marker}

    def check(name, test):
        try:
            checks[name] = {"pass": True, "result": test()}
        except (OSError, ValueError, RuntimeError, KeyError, StopIteration) as exc:
            checks[name] = {"pass": False, "error": str(exc)}

    def web():
        with request("http://localhost:8000") as response:
            if response.status != 200 or b"splunk" not in response.read().lower():
                raise ValueError("Splunk Web login page was not returned")
            return {"http": response.status, "final_url": response.url}

    def info():
        server = next(iter(api.entries(INFO).values()))
        result = {k: server[k] for k in ("version", "build", "serverName", "server_roles")}
        result["splunkd_health"] = api.entries("/services/server/health/splunkd")["splunkd"]["health"]
        result["kvstore"] = api.entries("/services/kvstore/status")["status"]["current"]["status"]
        return result

    def indexes():
        entries = api.entries(INDEX_API)
        missing = INDEXES.difference(entries)
        if missing:
            raise ValueError("Missing indexes: " + ", ".join(missing))
        return {k: entries[k]["maxTotalDataSizeMB"] for k in sorted(INDEXES)}

    def roundtrip():
        for _ in range(12):
            time.sleep(4)
            rows = list(api.search(f'index=dfir_smoke "{marker}" | fields _raw', "-10m"))
            if any(json.loads(row["_raw"]) == event for row in rows):
                return {"marker": marker, "hits": len(rows), "exact_payload": True}
        raise ValueError("Exact event missing: " + marker)

    check("web", web)
    check("rest", info)
    check("indexes", indexes)
    check("hec", lambda: api.ingest(event))
    if checks["hec"]["pass"]:
        check("roundtrip", roundtrip)
    else:
        checks["roundtrip"] = {"pass": False, "error": "HEC ingestion failed"}

    def rules():
        searches = api.entries(APP + "/saved/searches")
        # Compare the entire installed list with the shipped stanza names.
        text = (ROOT / "apps/dfir_base/default/savedsearches.conf").read_text(encoding="utf-8")
        expected = re.findall(r"^\[(DFIR-.+)\]$", text, re.MULTILINE)
        if len(expected) < 7 or any(name not in searches for name in expected):
            raise ValueError("Saved searches missing: " + str(set(expected) - searches.keys()))
        return {name: searches[name]["search"] for name in expected}

    try:
        installed = rules()
        checks["saved_searches"] = {"pass": True, "result": list(installed)}
        for name, spl in installed.items():
            def run_rule(name=name, spl=spl):
                rows = list(api.search(spl, "-15m"))
                hit = any(row.get("marker") == marker for row in rows)
                if "T1059.001" in name and not hit:
                    raise ValueError("PowerShell detection missed " + marker)
                return {"rows": len(rows), "smoke_hit": hit}
            check(name, run_rule)
    except (OSError, RuntimeError, ValueError, KeyError) as exc:
        checks["saved_searches"] = {"pass": False, "error": str(exc)}

    for port in PORTS:
        check(f"localhost:{port}", lambda port=port: connect("127.0.0.1", port))
    if sys.platform.startswith("linux"):
        def syslog(transport, index):
            tag = marker + "-" + transport
            stamp = time.strftime('%b %d %H:%M:%S', time.gmtime())
            line = f"<14>{stamp} dfir-smoke w2: {tag}\n".encode()
            if transport == "tcp":
                with socket.create_connection(("127.0.0.1", 5140), timeout=3) as sock:
                    sock.sendall(line)
            else:
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                    sock.sendto(line, ("127.0.0.1", 5140))
            for _ in range(10):
                time.sleep(4)
                rows = list(api.search(f'index={index} sourcetype=syslog "{tag}"', "-10m"))
                if any(tag in row.get("_raw", "") for row in rows):
                    return {"marker": tag, "index": index, "hits": len(rows)}
            raise ValueError("Syslog event missing: " + tag)
        check("syslog_tcp_5140", lambda: syslog("tcp", "linux"))
        check("syslog_udp_5140", lambda: syslog("udp", "network"))
    # These are host-adapter probes. A VM-originating probe is recorded separately.
    if os.name == "nt":
        for host, port in (("10.10.10.1", 9997), ("192.168.213.1", 9997), ("10.10.10.1", 8088)):
            check(f"{host}:{port}", lambda host=host, port=port: connect(host, port))
    return {"pass": all(item["pass"] for item in checks.values()),
            "origin": sys.platform, "marker": marker, "checks": checks}


def main():
    parser = argparse.ArgumentParser()
    actions = parser.add_subparsers(dest="action", required=True)
    actions.add_parser("smoke-test")
    actions.add_parser("add-case-index").add_argument("case_id")
    export = actions.add_parser("export-index")
    export.add_argument("index")
    export.add_argument("destination")
    args = parser.parse_args()
    api = Splunk()
    if args.action == "smoke-test":
        result = smoke(api)
    elif args.action == "add-case-index":
        result = api.add_case(args.case_id)
    else:
        result = api.export(args.index, args.destination)
    print(json.dumps(result, ensure_ascii=True, indent=2))
    return 1 if result.get("pass") is False else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (ValueError, KeyError, OSError, RuntimeError) as err:
        sys.exit(str(err))
