"""Replay the MOCK-01 telemetry fixture, or audit the live case with --verify."""
import argparse
from configparser import ConfigParser
from contextlib import contextmanager
from datetime import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import sys
import time
from urllib.parse import urlsplit

import requests

CASE = Path(__file__).resolve().parents[1]
ROOT = CASE.parents[1]
sys.path.insert(0, str(ROOT))

from lab.orchestrator.config_loader import Config, PlatformError, read_yaml
from lab.orchestrator.splunk_client import Splunk

INDEX = "case_mock_01"
INDEXES = "/services/data/indexes"
APP = "/servicesNS/nobody/dfir_base"
PENDING = CASE / "playbooks" / ".mock01-hec-pending"
METADATA = ("_time", "host", "source", "sourcetype")
EXPECTED_COUNTS = {"NRM": 40, "RH": 4, "ATK": 4}


def require(condition, message):
    if not condition:
        raise PlatformError(message)


@contextmanager
def fixture_lock(path):
    """Serialize local seed writers; closing the handle also releases a crashed writer's lock."""
    with path.open("rb") as handle:
        try:
            if os.name == "nt":
                import msvcrt
                handle.seek(0, os.SEEK_END)
                msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            raise PlatformError("Another local MOCK-01 seed or audit is running") from exc
        handle.seek(0)
        yield handle


def epoch(utc):
    return int(datetime.fromisoformat(utc.replace("Z", "+00:00")).timestamp())


def read_fixture(data, artifact, window):
    require(len(data) == artifact["size_bytes"], "Fixture size differs from the manifest")
    for algorithm in ("md5", "sha256"):
        require(hashlib.new(algorithm, data).hexdigest() == artifact[algorithm],
                f"Fixture {algorithm} differs from the manifest")
    rows = [json.loads(line) for line in data.splitlines()]
    events = {row["event_uid"]: row for row in rows}
    expected = {f"MOCK01-{kind}-{n:02d}" for kind, size in EXPECTED_COUNTS.items()
                for n in range(1, size + 1)}
    require(len(rows) == len(events) and events.keys() == expected, "Unexpected fixture event IDs")
    require(all(window[0] <= epoch(row["_time"]) < window[1] for row in rows),
            "Fixture timestamp outside manifest window")
    return events


def entries(api, path):
    with api.management("GET", path, params={"output_mode": "json", "count": 0}) as response:
        return {entry["name"]: entry for entry in response.json()["entry"]}


def setup(api, verify_only):
    for url in (api.rest, api.hec):
        require(urlsplit(url).hostname in {"127.0.0.1", "::1", "localhost"},
                "MOCK-01 targets the local dfir-splunk endpoints")
    info, = entries(api, "/services/server/info").values()
    require(info["content"]["serverName"] == "dfir-splunk", "Expected server dfir-splunk")
    index = entries(api, INDEXES).get(INDEX)
    if index is None:
        require(not verify_only, f"Missing index {INDEX}")
        with api.management("POST", INDEXES, data={"name": INDEX, "maxTotalDataSizeMB": 256}):
            pass
        index = entries(api, f"{INDEXES}/{INDEX}")[INDEX]
        print(f"Created index {INDEX}")
    require(int(index["content"]["maxTotalDataSizeMB"]) == 256, "Expected a 256 MB index")

    token = entries(api, "/servicesNS/-/-/data/inputs/http")["http://dfir_hec"]
    require(token["content"]["disabled"] in (False, 0, "0"), "dfir_hec is disabled")
    app = token["acl"]["app"]
    require(app in {"dfir_base", "splunk_httpinput"}, "Unexpected dfir_hec namespace")
    path = f"/servicesNS/nobody/{app}/data/inputs/http/dfir_hec"
    allowed = token["content"].get("indexes") or []
    # An empty list on a HEC token means that the token has no index restriction.
    if allowed and "*" not in allowed and INDEX not in allowed:
        require(not verify_only, f"dfir_hec does not allow {INDEX}")
        previous_default = token["content"]["index"]
        form = {"index": previous_default, "indexes": ",".join([*allowed, INDEX])}
        with api.management("POST", path, data=form):
            pass
        updated = entries(api, path)["http://dfir_hec"]["content"]
        require(updated["index"] == previous_default and set(updated["indexes"]) == set(allowed) | {INDEX},
                "HEC default or allowed indexes differ after update")
        print(f"Added {INDEX} to dfir_hec in {app}")
    print(f"dfir-splunk {info['content']['version']} / {INDEX} / 256 MB / dfir_hec")


def inventory(api, events):
    """Match every live row, including its metadata, against the original JSONL."""
    search = f"search index={INDEX} | eval epoch=_time | table epoch host source sourcetype _raw"
    seen = set()
    for row in api.search(search, "0", "+10y"):
        fields = json.loads(row["_raw"])
        uid = fields.get("event_uid")
        require(uid in events and uid not in seen, f"Unexpected or duplicate event_uid: {uid}")
        original = events[uid]
        meta_ok = (float(row["epoch"]) == epoch(original["_time"]) and
                   all(row[key] == original[key] for key in ("host", "source", "sourcetype")))
        require(meta_ok and fields == {k: v for k, v in original.items() if k not in METADATA},
                f"Live row differs from fixture: {uid}")
        seen.add(uid)
    return seen


def await_indexing(api, events):
    deadline = time.monotonic() + 90
    while True:
        seen = inventory(api, events)
        if seen == events.keys() or time.monotonic() >= deadline:
            return seen
        time.sleep(2)


def seed(api, events, force):
    seen = inventory(api, events)
    if PENDING.exists() and seen != events.keys():
        # An interrupted HTTP request may already have been accepted by Splunk.
        seen = await_indexing(api, events)
        require(seen == events.keys() or force,
                "Unconfirmed HEC batch after 90s; --force retries only IDs still missing")
    if seen == events.keys():
        PENDING.unlink(missing_ok=True)
        print(f"Seed skipped: all {len(seen)} event_uid values already indexed")
        return
    batch = []
    for uid, row in events.items():
        if uid not in seen:
            batch.append(json.dumps({
                "index": INDEX, "host": row["host"], "source": row["source"],
                "sourcetype": row["sourcetype"], "time": epoch(row["_time"]),
                "event": {k: v for k, v in row.items() if k not in METADATA},
            }))
    token = api.env.get("SPLUNK_HEC_TOKEN")
    require(token, "Set SPLUNK_HEC_TOKEN in lab/splunk/.env")
    headers = {"Authorization": f"Splunk {token}", "Content-Type": "application/json"}
    PENDING.touch()
    with api.request("POST", api.hec + "/services/collector/event", headers=headers,
                     data="\n".join(batch).encode("utf-8")) as response:
        require(response.json().get("code") == 0, "HEC did not acknowledge the batch")
    print(f"HEC accepted {len(batch)} events; waiting for indexing", flush=True)
    require(await_indexing(api, events) == events.keys(), "Incomplete live batch after 90s")
    PENDING.unlink()
    print(f"Indexed {len(batch)} new events; {len(events)} distinct event_uid values")


def verify_baselines(api, window, upload):
    # Check the installed SPL against the shipped rule before changing only its index scope.
    config = ConfigParser(interpolation=None)
    config.read(ROOT / "lab/splunk/apps/dfir_base/default/savedsearches.conf", encoding="utf-8")
    live = entries(api, f"{APP}/saved/searches")
    for name in config.sections():
        if name == "default":
            continue
        spl = live[name]["content"]["search"]
        require(spl == config[name]["search"], f"Installed baseline differs: {name}")
        head, pipe, stages = spl.partition("|")
        head, count = re.subn(r"\bindex=(?:windows|dfir_smoke|network|linux)\b", f"index={INDEX}", head)
        require(pipe and count and all(i == INDEX for i in re.findall(r"\bindex=(\w+)", head)),
                f"Unexpected baseline scope: {name}")
        scoped = "search " + head + pipe + stages
        rows = list(api.search(scoped, *window))
        rule_id = name.split(" - ")[0]
        scheduled = rule_id == "DFIR-WIN-T1053.005"
        require(len(rows) == int(scheduled), f"{rule_id}: unexpected hits={len(rows)}")
        if scheduled:
            require(rows[0].get("TaskName") == r"\WindowsUpdateSyncCheck",
                    "Scheduled-task baseline found a different task")
        print(f"{rule_id}: hits={len(rows)}")
        if rule_id == "DFIR-NET-T1041":
            # Inspect the same five-minute bucket immediately before the rule's threshold filter.
            bucket = epoch(upload["_time"]) // 300 * 300
            before_threshold = scoped.rsplit("|", 1)[0]
            probe = before_threshold + f'| where src_addr="{upload["src_ip"]}" AND _time={bucket}'
            row, = api.search(probe, *window)
            volume, samples, average = int(row["bytes"]), int(row["samples"]), float(row["baseline"])
            require(samples >= 3 and 4 * average < volume < 100 * 1024**2 and volume == upload["bytes_out"],
                    "The upload bucket does not demonstrate the 100 MiB baseline gap")
            print(f"  upload bucket={volume} bytes, prior buckets={samples}, threshold=104857600 bytes")


def verify(api, events, window):
    seen = inventory(api, events)
    require(seen == events.keys(), f"Only {len(seen)}/{len(events)} matching live records")
    counts = {kind: sum(uid.startswith(f"MOCK01-{kind}-") for uid in seen) for kind in EXPECTED_COUNTS}
    print(f"Live events={len(seen)} unique={len(seen)} normal={counts['NRM']} "
          f"red_herring={counts['RH']} malicious={counts['ATK']}; payloads, UTC and hashes match")
    verify_baselines(api, window, events["MOCK01-ATK-04"])
    truth = json.loads((CASE / "ground_truth.json").read_text(encoding="utf-8"))
    rules = truth["detection_rules"]
    require([r["id"] for r in rules] == ["DET-01", "DET-02"], "Expected both detection rules")
    for rule in rules:
        require(rule["splunk_index"] == INDEX and rule["match_field"] == "event_uid",
                f"Unexpected grading scope for {rule['id']}")
        rows = list(api.search("search " + rule["reference_spl"], *window))
        ids = [row["event_uid"] for row in rows]
        expected = set(rule["expected_malicious_values"])
        require(set(rule["benign_red_herring_values"]) <= seen - expected,
                f"Unknown or overlapping benign ID in {rule['id']}")
        matched = set(ids) & expected
        fp = sum(uid not in expected for uid in ids)
        fn = len(expected - matched)
        red = sum(uid in rule["benign_red_herring_values"] for uid in ids)
        recall = len(matched) / len(expected)
        print(f"{rule['id']}: TP={len(matched)} FP={fp} FN={fn} red_herring_hits={red} "
              f"recall={recall:.1%} ids={','.join(sorted(matched))}")
        require(set(ids) == expected and len(ids) == len(expected)
                and recall >= rule["min_recall"] and fp <= rule["max_false_positives"],
                f"{rule['id']} did not return exactly the expected rows")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--verify", action="store_true", help="read-only live audit of rows and rules")
    mode.add_argument("--force", action="store_true",
                      help="recover an interrupted batch, send only missing IDs and audit all rules")
    args = parser.parse_args()
    manifest = read_yaml(CASE / "case_manifest.yaml")
    artifact, = manifest["evidence_artifacts"]
    environment = manifest["live_environment"]["splunk"]
    require(environment["index"] == INDEX, "Manifest index mismatch")
    window = tuple(epoch(environment["time_range_utc"][key]) for key in ("earliest", "latest"))
    with fixture_lock(CASE / artifact["filename"]) as handle:
        events = read_fixture(handle.read(), artifact, window)
        api = Splunk(Config())
        setup(api, args.verify)
        if not args.verify:
            seed(api, events, args.force)
        if args.verify or args.force:
            verify(api, events, tuple(map(str, window)))
            print("PASS MOCK-01 live verification")


if __name__ == "__main__":
    try:
        main()
    except (PlatformError, OSError, ValueError, KeyError, requests.RequestException) as exc:
        sys.exit(f"MOCK-01: {exc}")
