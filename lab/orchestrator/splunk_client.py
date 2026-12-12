"""Streaming access to the lab's Splunk management API and event collector."""
import json
import os
import re
from urllib.parse import urlsplit
import warnings

import requests
from urllib3.exceptions import InsecureRequestWarning

from .config_loader import PlatformError


def settings(cfg):
    values = {}
    file = cfg.root / "lab" / "splunk" / ".env"
    if file.exists():
        for line in file.read_text(encoding="utf-8-sig").splitlines():
            line = line.strip().removeprefix("export ")
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, val = line.split("=", 1)
            val = val.strip()
            if val[:1] in ("'", '"') and val.endswith(val[0]):
                val = val[1:-1]
            else:
                val = val.partition(" #")[0].strip()
            values[key.strip()] = val
    return {**values, **os.environ}


def index_name(name):
    if not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_-]*", name):
        raise PlatformError("Invalid Splunk index name")
    return name


class Splunk:
    def __init__(self, cfg):
        self.env = settings(cfg)
        self.rest = self.env.get("SPLUNK_REST_URL", "https://localhost:8089").rstrip("/")
        self.hec = self.env.get("SPLUNK_HEC_URL", "https://localhost:8088").rstrip("/")
        self.web = self.env.get("SPLUNK_WEB_URL", "http://localhost:8000").rstrip("/")

    def request(self, method, url, **kwargs):
        verify = self.env.get("SPLUNK_CA_BUNDLE")
        if not verify:
            default = urlsplit(url).hostname not in ("localhost", "127.0.0.1", "::1")
            verify = self.env.get("SPLUNK_VERIFY_TLS", str(default)).lower() not in ("false", "0", "no")
        with warnings.catch_warnings():
            if not verify:
                warnings.simplefilter("ignore", InsecureRequestWarning)
            response = requests.request(method, url, verify=verify, timeout=(15, 90), allow_redirects=False, **kwargs)
        if not 200 <= response.status_code < 300:
            response.close()
            raise PlatformError(f"{urlsplit(url).path}: HTTP {response.status_code}")
        return response

    def management(self, method, path, **kwargs):
        password = self.env.get("SPLUNK_PASSWORD") or self.env.get("SPLUNK_ADMIN_PASSWORD")
        if not password:
            raise PlatformError("Set SPLUNK_PASSWORD in the environment or lab/splunk/.env")
        user = self.env.get("SPLUNK_USER") or self.env.get("SPLUNK_USERNAME") or "admin"
        return self.request(method, self.rest + path, auth=(user, password), **kwargs)

    def search(self, spl, earliest, latest):
        form = {"search": spl, "earliest_time": earliest, "latest_time": latest,
                "output_mode": "json", "preview": "false"}
        with self.management("POST", "/services/search/v2/jobs/export", data=form, stream=True) as response:
            for line in response.iter_lines():
                if not line.strip():
                    continue
                item = json.loads(line)
                if not isinstance(item, dict):
                    raise PlatformError("Invalid Splunk export response")
                for msg in item.get("messages", []):
                    if msg.get("type", "").upper() in {"WARN", "ERROR", "FATAL"}:
                        raise PlatformError(f"Splunk reported {msg.get('type')} while exporting results")
                if item.get("preview") is True:
                    continue
                if "result" in item:
                    yield item["result"]
                elif "messages" not in item and "lastrow" not in item:
                    raise PlatformError("Unrecognized Splunk export record")
