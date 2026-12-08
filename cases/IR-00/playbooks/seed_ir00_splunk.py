"""Extract REAL Windows Sysmon/Security events from IR00_kape_triage.zip + real HTTP capture,
build canonical IR00_splunk_events.jsonl, seed live Splunk `case_ir_00`, and output verified IR-00 facts.
"""
from __future__ import annotations

import datetime as dt
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
import xml.etree.ElementTree as ET
import zipfile

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT))

from lab.orchestrator.config_loader import Config
from lab.orchestrator.core import fingerprint, run
from lab.orchestrator.splunk_client import Splunk
from portal.backend.services import splunk_service

CASE_ID = "IR-00"
SPLUNK_INDEX = "case_ir_00"
VAULT_DIR = Path(r"D:\DFIR-Platform\evidence-vault\IR-00")
GOLDEN_VMX = Path(r"D:\DFIR-Platform\golden-images\IR-00\ir00-wkstn01\ir00-wkstn01.vmx")
CASE_ARTIFACTS = ROOT / "cases" / "IR-00" / "artifacts"
FACTS_OUT = Path(os.environ.get("TEMP", tempfile.gettempdir())) / "manager" / "ir00-build" / "ir00_facts.json"

XML_NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}


def parse_evtx_xmls(evtx_path: Path, start_iso: str, end_iso: str) -> list[dict]:
    xpath = f"*[System[TimeCreated[@SystemTime>='{start_iso}' and @SystemTime<='{end_iso}']]]"
    proc = subprocess.run(
        ["wevtutil.exe", "qe", str(evtx_path), "/lf:true", f"/q:{xpath}", "/f:xml"],
        capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=60,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"wevtutil failed for {evtx_path}: {proc.stderr}")

    records = []
    # Wrap multiple <Event>...</Event> elements into one root document
    xml_stream = proc.stdout.strip()
    if not xml_stream:
        return records
    wrapped = f"<Events>{xml_stream}</Events>"
    try:
        doc = ET.fromstring(wrapped)
    except ET.ParseError:
        return records
    for root in doc.findall("e:Event", XML_NS):
        sys_el = root.find("e:System", XML_NS)
        if sys_el is None:
            continue
        eid_el = sys_el.find("e:EventID", XML_NS)
        tc_el = sys_el.find("e:TimeCreated", XML_NS)
        comp_el = sys_el.find("e:Computer", XML_NS)
        chan_el = sys_el.find("e:Channel", XML_NS)
        eid = eid_el.text.strip() if eid_el is not None and eid_el.text else ""
        ts = tc_el.attrib.get("SystemTime", "") if tc_el is not None else ""
        comp = comp_el.text.strip() if comp_el is not None and comp_el.text else "WIN10-22H2-BASE"
        chan = chan_el.text.strip() if chan_el is not None and chan_el.text else ""

        data: dict[str, str] = {}
        ed_el = root.find("e:EventData", XML_NS)
        if ed_el is not None:
            for d in ed_el.findall("e:Data", XML_NS):
                name = d.attrib.get("Name")
                if name:
                    data[name] = (d.text or "").strip()

        records.append({
            "EventCode": eid,
            "timestamp_utc": ts,
            "host": comp,
            "channel": chan,
            "data": data,
        })
    return records


def iso_to_epoch(ts: str) -> tuple[float, str]:
    clean = ts.replace("Z", "+00:00")
    # Truncate >6 fractional digits (Windows FILETIME has 7 digits)
    if "." in clean:
        head, rest = clean.split(".", 1)
        tz_idx = max(rest.find("+"), rest.find("-"))
        if tz_idx != -1:
            frac = rest[:tz_idx][:6]
            tz = rest[tz_idx:]
            clean = f"{head}.{frac}{tz}"
        else:
            clean = f"{head}.{rest[:6]}+00:00"
    parsed = dt.datetime.fromisoformat(clean).astimezone(dt.timezone.utc)
    return parsed.timestamp(), parsed.strftime("%Y-%m-%dT%H:%M:%SZ")


def load_existing_http_events(jsonl_path: Path) -> list[dict]:
    http_events = []
    if jsonl_path.is_file():
        for line in jsonl_path.read_text(encoding="utf-8-sig").splitlines():
            if not line.strip():
                continue
            obj = json.loads(line)
            if obj.get("sourcetype") == "ir00:http":
                http_events.append(obj)
    return http_events


def seed_splunk_hec(cfg: Config, events: list[dict]) -> int:
    sp = Splunk(cfg)
    try:
        sp.management("DELETE", f"/services/data/indexes/{SPLUNK_INDEX}")
        time.sleep(2)
    except Exception:
        pass
    with sp.management("POST", "/services/data/indexes", data={"name": SPLUNK_INDEX, "maxTotalDataSizeMB": 1024}):
        pass
    with sp.management("GET", "/servicesNS/-/-/data/inputs/http", params={"output_mode": "json", "count": 0}) as resp:
        tokens = {e["name"]: e for e in resp.json()["entry"]}
    token_entry = tokens["http://dfir_hec"]
    app = token_entry["acl"]["app"]
    token_path = f"/servicesNS/nobody/{app}/data/inputs/http/dfir_hec"
    allowed = token_entry["content"].get("indexes") or []
    if allowed and "*" not in allowed and SPLUNK_INDEX not in allowed:
        form = {"index": token_entry["content"]["index"], "indexes": ",".join([*allowed, SPLUNK_INDEX])}
        with sp.management("POST", token_path, data=form):
            pass
    try:
        sp.management("POST", f"/servicesNS/nobody/{app}/data/inputs/http/_reload")
    except Exception:
        pass
    time.sleep(3)

    hec_token = sp.env.get("SPLUNK_HEC_TOKEN")
    if not hec_token:
        raise RuntimeError("SPLUNK_HEC_TOKEN missing")

    # Send in clean batches of 50 with verbose error reporting
    import requests, urllib3
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
    for i in range(0, len(events), 50):
        batch = events[i:i + 50]
        payload = "\n".join(json.dumps(ev, ensure_ascii=False) for ev in batch)
        resp = requests.post(
            f"{sp.hec}/services/collector/event",
            headers={"Authorization": f"Splunk {hec_token}", "Content-Type": "application/json"},
            data=payload.encode("utf-8"),
            verify=False,
            timeout=30,
        )
        if not (200 <= resp.status_code < 300):
            raise RuntimeError(f"HEC batch {i} failed HTTP {resp.status_code}: {resp.text}")

    indexed = 0
    for _ in range(25):
        rows = list(sp.search(f'search index="{SPLUNK_INDEX}" | stats count', "0", "now"))
        indexed = int(rows[0]["count"]) if rows and "count" in rows[0] else 0
        if indexed >= len(events):
            break
        time.sleep(2)
    return indexed


def main():
    cfg = Config()
    kape_zip = VAULT_DIR / "IR00_kape_triage.zip"
    vault_jsonl = VAULT_DIR / "IR00_splunk_events.jsonl"
    repo_jsonl = CASE_ARTIFACTS / "ir00-splunk-events.jsonl"

    http_events = load_existing_http_events(vault_jsonl)
    if not http_events:
        raise RuntimeError("No existing ir00:http events found in IR00_splunk_events.jsonl!")

    # Derive exact scenario time window from real HTTP timestamps (-2 min to +1 min)
    http_times = sorted(ev["time"] for ev in http_events)
    win_start = dt.datetime.fromtimestamp(http_times[0] - 90, tz=dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    win_end = dt.datetime.fromtimestamp(http_times[-1] + 45, tz=dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    print(f"Parsing real EVTX logs in scenario window: {win_start} .. {win_end}")

    raw_win_events: list[dict] = []
    with tempfile.TemporaryDirectory() as tmp:
        tmp_dir = Path(tmp)
        with zipfile.ZipFile(kape_zip) as zf:
            for member in zf.namelist():
                low = member.lower()
                if low.endswith("microsoft-windows-sysmon%4operational.evtx") or low.endswith("/security.evtx") or low.endswith("\\security.evtx"):
                    extracted = tmp_dir / Path(member).name
                    extracted.write_bytes(zf.read(member))
                    raw_win_events.extend(parse_evtx_xmls(extracted, win_start, win_end))

    print(f"Parsed {len(raw_win_events)} raw real Windows events from KAPE EVTX.")

    # Filter out harness-only commands and build clean Splunk HEC records
    skip_terms = ("pktmon", "diskpart", "ir00_run.ps1", "ir00_net", "finvol.vhd", "kape", "ir00_guest_facts", "ir00_post.ps1", "fsutil", "vdsldr")
    events: list[dict] = []
    seq = 1
    det01_uids: list[str] = []
    det02_uids: list[str] = []
    rh_uids: list[str] = []
    key_events: dict[str, dict] = {}

    raw_win_events.sort(key=lambda r: r["timestamp_utc"])
    for rec in raw_win_events:
        eid = rec["EventCode"]
        if eid not in {"1", "3", "11", "13", "4688", "4698"}:
            continue
        d = rec["data"]
        image = d.get("Image") or d.get("NewProcessName") or ""
        parent = d.get("ParentImage") or d.get("ParentProcessName") or ""
        cmdline = d.get("CommandLine") or ""
        user = d.get("User") or d.get("SubjectUserName") or ""
        target_obj = d.get("TargetObject") or ""
        details = d.get("Details") or ""
        target_file = d.get("TargetFilename") or ""
        dest_ip = d.get("DestinationIp") or ""
        dest_port = d.get("DestinationPort") or ""
        pid = d.get("ProcessId") or d.get("NewProcessId") or ""
        ppid = d.get("ParentProcessId") or ""
        task_name = d.get("TaskName") or ""

        blob = f"{image} {parent} {cmdline} {target_obj} {target_file} {task_name}".lower()
        if any(tok in blob for tok in skip_terms):
            continue
        # Skip noisy Sysmon FileCreate for unrelated Windows temp/prefetch/splunk internals except our scenario paths
        if eid == "11" and not any(k in target_file.lower() for k in ("downloads", "public\\documents", "itops", "e:\\", "thumb_cache", "q4_invoice", "winupdate_sync", "sync_monitor")):
            continue
        # Skip unrelated Sysmon RegistryValueSet except Run keys & our scenario keys
        if eid == "13" and not any(k in target_obj.lower() for k in ("\\run\\", "onedrivehealthsync", "itops")):
            continue

        t_epoch, t_iso = iso_to_epoch(rec["timestamp_utc"])
        uid = f"ir00-ev-{seq:04d}"
        seq += 1

        is_sysmon = "sysmon" in rec["channel"].lower()
        sourcetype = "ir00:sysmon" if is_sysmon else "ir00:security"
        ev_body = {
            "event_uid": uid,
            "timestamp_utc": t_iso,
            "host": rec["host"],
            "EventCode": eid,
            "User": user,
            "ProcessId": pid,
            "ParentProcessId": ppid,
            "Image": image,
            "ParentImage": parent,
            "CommandLine": cmdline,
            "TargetObject": target_obj,
            "Details": details,
            "TargetFilename": target_file,
            "DestinationIp": dest_ip,
            "DestinationPort": dest_port,
            "TaskName": task_name,
        }
        # Strip empty keys to keep Splunk Field Explorer super crisp
        ev_body = {k: v for k, v in ev_body.items() if v != ""}

        # Identify exact malicious & Red Herring UIDs
        if is_sysmon and eid == "1" and "wscript.exe" in image.lower() and "q4_invoice_review_2026.vbs" in cmdline.lower():
            det01_uids.append(uid)
            key_events["initial_wscript"] = ev_body
        elif is_sysmon and eid == "1" and "tar.exe" in image.lower() and "thumb_cache_04" in cmdline.lower():
            det01_uids.append(uid)
            key_events["tar_staging"] = ev_body
        elif is_sysmon and eid == "13" and "onedrivehealthsync" in target_obj.lower():
            det01_uids.append(uid)
            key_events["registry_persistence"] = ev_body
        elif is_sysmon and eid == "1" and "sync_monitor.cmd" in cmdline.lower() and "cmd.exe" in image.lower():
            key_events["monitor_process"] = ev_body
        elif is_sysmon and eid == "1" and "curl.exe" in image.lower() and "/upload/sync" in cmdline.lower():
            det02_uids.append(uid)
            key_events["curl_exfil"] = ev_body
        elif any(rh in blob for rh in ("asset-audit.ps1", "itops-weeklyassetaudit", "q3_audit_backup.zip")):
            rh_uids.append(uid)

        events.append({
            "time": t_epoch,
            "host": rec["host"],
            "source": f"WinEventLog:{rec['channel']}",
            "sourcetype": sourcetype,
            "index": SPLUNK_INDEX,
            "event": ev_body,
        })

    # Merge the 6 real HTTP logs
    for hobj in http_events:
        ev = dict(hobj["event"])
        uid = f"ir00-ev-{seq:04d}"
        seq += 1
        ev["event_uid"] = uid
        if ev.get("uri_path") == "/upload/sync":
            det02_uids.append(uid)
            key_events["http_exfil"] = ev
        elif ev.get("uri_path") == "/telemetry/heartbeat":
            rh_uids.append(uid)
            key_events["http_red_herring"] = ev
        events.append({
            "time": hobj["time"],
            "host": hobj["host"],
            "source": hobj["source"],
            "sourcetype": "ir00:http",
            "index": SPLUNK_INDEX,
            "event": ev,
        })

    events.sort(key=lambda x: x["time"])
    CASE_ARTIFACTS.mkdir(parents=True, exist_ok=True)
    for dest in (vault_jsonl, repo_jsonl):
        with dest.open("w", encoding="utf-8", newline="\n") as fh:
            for ev in events:
                fh.write(json.dumps(ev, ensure_ascii=False) + "\n")

    indexed = seed_splunk_hec(cfg, events)
    print(f"Seeded Splunk `{SPLUNK_INDEX}`: {indexed} / {len(events)} events indexed!")
    print(f"DET-01 malicious UIDs ({len(det01_uids)}): {det01_uids}")
    print(f"DET-02 malicious UIDs ({len(det02_uids)}): {det02_uids}")
    print(f"Red Herring UIDs ({len(rh_uids)}): {rh_uids}")

    # Verify Volatility 3 live cmdline in saved IR00_memory.dmp
    vol_exe = cfg.tool("vol_exe", "volatility3_exe", names=("vol.exe",))
    vol_out = run([vol_exe, "-f", str(VAULT_DIR / "IR00_memory.dmp"), "windows.cmdline"], timeout=600)
    vol_sync = [ln.strip() for ln in vol_out.splitlines() if "sync_monitor.cmd" in ln.lower()]

    # Fingerprint all 5 raw evidence files in Warm Vault
    artifacts = {}
    for key, fname in [
        ("e01", "IR00_finance_vol.E01"),
        ("kape", "IR00_kape_triage.zip"),
        ("memory", "IR00_memory.dmp"),
        ("pcap", "IR00_capture.pcap"),
        ("splunk_jsonl", "IR00_splunk_events.jsonl"),
    ]:
        p = VAULT_DIR / fname
        artifacts[key] = {"filename": fname, "warm_path": str(p), **fingerprint(p)}

    # Check KAPE zip contents for exact artifact paths
    with zipfile.ZipFile(kape_zip) as zf:
        kape_entries = zf.namelist()
    kape_highlights = [
        e for e in kape_entries
        if any(k in e.lower() for k in ("q4_invoice", "wscript", "tar.exe", "curl.exe", "ntuser.dat", "sysmon%4operational"))
    ]

    summary = {
        "case_id": CASE_ID,
        "splunk_index": SPLUNK_INDEX,
        "time_range_utc": {
            "earliest": dt.datetime.fromtimestamp(events[0]["time"], tz=dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "latest": dt.datetime.fromtimestamp(events[-1]["time"], tz=dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        },
        "total_events": len(events),
        "indexed_events": indexed,
        "det01_malicious_uids": det01_uids,
        "det02_malicious_uids": det02_uids,
        "red_herring_uids": rh_uids,
        "key_events": key_events,
        "volatility_sync_lines": vol_sync,
        "kape_highlights": kape_highlights[:30],
        "golden_vm": {"vmx_path": str(GOLDEN_VMX), "snapshot": "post-incident", "exists": GOLDEN_VMX.is_file()},
        "artifacts": artifacts,
    }
    FACTS_OUT.parent.mkdir(parents=True, exist_ok=True)
    FACTS_OUT.write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"Facts written to {FACTS_OUT}")


if __name__ == "__main__":
    main()
