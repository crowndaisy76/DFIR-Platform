"""Check configured DFIR tools, services and storage. --live-vm-test creates a disposable clone."""
import argparse
from collections import Counter
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import shutil
import socket
import sys
import tempfile
import time
import uuid

import requests

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from lab.orchestrator import acquire, vm_manager as vm
from lab.orchestrator.config_loader import Config, PlatformError, child, leaves
from lab.orchestrator.core import cli, remove_tree, run, storage_lock
from lab.orchestrator.splunk_client import Splunk, index_name
from scripts import storage_sync


@dataclass
class Check:
    section: str
    name: str
    status: str
    detail: str


class Report:
    def __init__(self):
        self.rows = []

    def check(self, section, name, test):
        try:
            detail = test()
            self.rows.append(Check(section, name, "PASS", str(detail or "OK")))
        except (OSError, ValueError, PlatformError, KeyError, TypeError) as exc:
            self.rows.append(Check(section, name, "FAIL", str(exc)))

    def skip(self, section, name, reason):
        self.rows.append(Check(section, name, "SKIP", reason))


def expect(condition, error):
    if not condition:
        raise PlatformError(error)


def wsl(cfg, *args):
    conf = cfg.tooling.get("wsl", {})
    exe = conf.get("wsl_exe") or conf.get("exe") or shutil.which("wsl")
    expect(exe, "WSL executable missing")
    return run([exe, "-d", conf.get("distro", "Ubuntu"), "--exec", *args])


def docker_health(cfg):
    docker = cfg.tooling.get("wsl", {}).get("docker_bin", "docker")
    state = json.loads(wsl(cfg, docker, "inspect", "--format", "{{json .State}}", "dfir-splunk"))
    health = (state.get("Health") or {}).get("Status", "no healthcheck")
    expect(state["Running"] and health == "healthy", f"dfir-splunk: {state['Status']}, {health}")
    return f"dfir-splunk {health}"


# A nonzero help exit is accepted only when the expected help/version banner is present.
SMOKES = [
    ("tshark", ("tshark_exe", "tshark", "wireshark_exe", "wireshark_dir", "wireshark"),
     ("tshark.exe", "tshark"), ["--version"], "TShark"),
    ("Volatility 3", ("vol_exe", "volatility3_exe", "volatility3_dir", "volatility3"),
     ("vol.exe", "vol"), ["-h"], "Volatility"),
    ("KAPE", ("kape_exe", "kape"), ("kape.exe",), ["--help"], "--tsource"),
    ("LECmd", ("lecmd_exe", "zimmerman_dir"), ("LECmd.exe",), ["-h"], "LECmd"),
    ("PECmd", ("pecmd_exe", "pecmd_dir", "pecmd"), ("PECmd.exe",), ["-h"], "PECmd"),
    ("MFTECmd", ("mftecmd_exe", "zimmerman_dir"), ("MFTECmd.exe",), ["-h"], "MFTECmd"),
    ("EvtxECmd", ("evtxecmd_exe",), ("EvtxECmd.exe",), ["-h"], "EvtxECmd"),
    ("Hayabusa", ("hayabusa_exe",), ("hayabusa.exe",), ["help"], "hayabusa"),
    ("Chainsaw", ("chainsaw_exe",), ("chainsaw.exe",), ["--version"], "chainsaw"),
    ("SleuthKit mmls", ("tsk_mmls_exe", "sleuthkit_dir"), ("mmls.exe",), ["-V"], "The Sleuth Kit"),
    ("YARA", ("yara_exe",), ("yara64.exe",), ["--version"], "4."),
    ("ExifTool", ("exiftool_exe",), ("exiftool.exe",), ["-ver"], "."),
    ("SQLite3", ("sqlite3_exe",), ("sqlite3.exe",), ["--version"], "3."),
    ("Sysmon", ("sysmon_exe", "sysmon64_exe", "sysmon64", "sysmon", "sysinternals_dir"),
     ("Sysmon64.exe", "Sysmon.exe"), ["-?"], "System Monitor"),
    ("ADB", ("adb_exe", "adb", "platform_tools"), ("adb.exe", "adb"), ["version"], "Android Debug Bridge"),
    ("Android AVDs", ("emulator_exe", "emulator", "android_emulator"), ("emulator.exe", "emulator"),
     ["-list-avds"], None),
]


def smoke(cfg, aliases, names, args, banner):
    exe = cfg.tool(*aliases, names=names)
    output = run([exe, *args], accepted=(0, 1) if banner else (0,))
    if banner:
        expect(banner.lower() in output.lower(), f"{exe.name}: expected {banner} banner")
    return str(exe) + (" | " + " ".join(output.splitlines()[:1])[:120] if output else "")


def ida_batch(cfg):
    exe = cfg.tool("idat_exe", "idat", "ida_exe", "ida_dir", "ida", "ida_pro", "ida_pro_dir",
                   names=("idat.exe", "idat64.exe"))
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp)
        source = Path(os.environ["SystemRoot"]) / "System32/whoami.exe" if os.name == "nt" else Path(sys.executable)
        target = path / source.name
        shutil.copyfile(source, target)
        # Cold plugin loads on the shared USB disk can take several minutes.
        run([exe, "-A", "-B", target], cwd=path, timeout=600)
        expect(any(f.stat().st_size > 0 for ext in ("*.i64", "*.idb") for f in path.glob(ext)),
               "IDA did not produce an analysis database. Check the license.")
    return f"{exe.name} created a batch database"


def tool_section(cfg, report):
    entries = list(leaves(cfg.tooling))
    for key, value in entries:
        if key == "wsl.distro" or not isinstance(value, str):
            continue
        if not value:
            report.skip("tools", key, "Path is not configured")
        elif key.startswith("wsl.") and value.startswith("/"):
            report.check("tools", key, lambda v=value: wsl(cfg, "test", "-e", v))
        else:
            report.check("tools", key, lambda v=value: cfg.path(v).resolve(strict=True))
    for name, aliases, names, args, banner in SMOKES:
        report.check("tools", name, lambda: smoke(cfg, aliases, names, args, banner))
    if any(re.search(r"(?:^|[.\\/_])ida(?:t|64|_pro)?(?:[._\\/]|$)", f"{k} {v}".lower()) for k, v in entries):
        report.check("tools", "IDA batch/license", lambda: ida_batch(cfg))
    else:
        report.skip("tools", "IDA batch/license", "IDA path is not configured")


def rest_check(client):
    with client.management("GET", "/services/server/info", params={"output_mode": "json"}) as r:
        rows = r.json()["entry"]
        expect(rows, "REST returned no server information")
        return rows[0]["content"]["version"]


def web_check(client):
    with requests.get(client.web, timeout=(5, 10)) as r:
        r.raise_for_status()
        expect("splunk" in r.text.lower(), "Web UI response did not identify Splunk")
        return f"HTTP {r.status_code}"


def port(host):
    with socket.create_connection((host, 9997), timeout=4):
        return "TCP connection established"


def saved_rules(cfg, client):
    file = cfg.root / "lab/splunk/apps/dfir_base/default/savedsearches.conf"
    expected = {s for s in re.findall(r"^\s*\[([^\]]+)\]\s*$", file.read_text(encoding="utf-8-sig"), re.M)
                if s.lower() != "default"}
    expect(expected, f"No detection definitions in {file}")
    with client.management("GET", "/servicesNS/nobody/dfir_base/saved/searches",
                           params={"count": 0, "output_mode": "json"}) as r:
        present = {e["name"] for e in r.json()["entry"] if e.get("acl", {}).get("app") == "dfir_base"
                   and e["content"].get("search")}
    expect(expected <= present, "Missing saved searches: " + ", ".join(sorted(expected - present)))
    return f"{len(expected)} configured searches present"


def hec_roundtrip(client):
    token = client.env.get("SPLUNK_HEC_TOKEN")
    expect(token, "Set SPLUNK_HEC_TOKEN in the environment or lab/splunk/.env")
    idx = index_name(client.env.get("SPLUNK_HEC_INDEX", "dfir_smoke"))
    marker = "dfirverify" + uuid.uuid4().hex
    with client.request("POST", client.hec + "/services/collector/event",
                        headers={"Authorization": f"Splunk {token}"},
                        json={"event": marker, "index": idx, "source": "dfir-platform:verify"}) as r:
        expect(r.json().get("code") == 0, "HEC did not accept the event")
    deadline = time.monotonic() + 90
    while True:
        records = client.search(f'search index="{idx}" "{marker}" | fields _raw', "-5m", "now")
        if any(marker in str(row.get("_raw", "")) for row in records):
            return f"Unique test event retrieved from {idx}"
        if time.monotonic() >= deadline:
            raise PlatformError(f"HEC accepted the event, but search did not return it from {idx}")
        time.sleep(2)


def splunk_section(cfg, report):
    client = Splunk(cfg)
    checks = [("Docker health", lambda: docker_health(cfg)), ("Web UI 8000", lambda: web_check(client)),
              ("REST 8089", lambda: rest_check(client)), ("HEC 8088 to SPL", lambda: hec_roundtrip(client)),
              ("dfir_base saved detections", lambda: saved_rules(cfg, client))]
    for host in ("localhost", client.env.get("VMNET8_HOST", "10.10.10.1")):
        report.check("splunk", host + ":9997", lambda: port(host))
    for name, test in checks:
        report.check("splunk", name, test)


def converter_help(cfg):
    # This build returns ULONG(-1) when printing usage without a checkpoint.
    text = run([cfg.tool("vmss2core_exe", "vmss2core", names=("vmss2core.exe",))],
               accepted=(0, 1, -1, 0xFFFFFFFF))
    for flag in ("-W", "-W8", "-M", "-N", "-l"):
        expect(re.search(r"^\s*" + flag + r"\s+", text, re.M), f"vmss2core help missing {flag}")
    version = next((line for line in text.splitlines() if "vmss2core version" in line), None)
    expect(version, "vmss2core did not identify its version")
    return version


def check_image(cfg, entry):
    if entry["kind"] == "android_avd":
        exe = cfg.tool("emulator_exe", "emulator", "android_emulator", names=("emulator.exe", "emulator"))
        avds = run([exe, "-list-avds"]).splitlines()
        names = {entry["id"], entry.get("avd_name"), entry.get("emulator_avd")}
        if entry.get("path"):
            names.add(Path(entry["path"]).stem)
        expect(bool(names.intersection(avds)), "AVD not reported by emulator")
    else:
        path = cfg.path(entry.get("path"))
        expect(path.is_file(), f"Image missing: {path}")
        if entry["linked_clone_ready"]:
            src, name = vm.template(cfg, entry["id"])
            expect(name in vm.snapshots(cfg, src), f"Missing base snapshot: {name}")
    return f"{entry['os_family']} | {entry['kind']} | linked={entry['linked_clone_ready']}"


def live_test(cfg, image_id):
    image = cfg.catalog().get(image_id)
    expect(image, f"Unknown image {image_id}")
    family = str(image["os_family"]).lower()
    expect(family in ("windows", "linux"), f"No memory converter configured for {family}")
    name = "verify-" + uuid.uuid4().hex
    active = cfg.location("hot", "active_vms")
    stage = cfg.location("hot", "staging")
    instance, evidence = child(active, name), child(stage, name)
    expect(not instance.exists() and not evidence.exists(), "Verification ID collision")
    with storage_lock(cfg):
        try:
            vmx = vm.clone(cfg, image_id, name)
            vm.vmrun(cfg, "start", vmx, "nogui", timeout=300)
            expect(vmx in vm.running(cfg), "Started clone was not in vmrun list")
            if family == "windows":
                # WinDbg conversion needs a booted kernel. Guests without Tools
                # can still be acquired after the bounded boot window.
                deadline = time.monotonic() + 90
                while time.monotonic() < deadline:
                    state = vm.vmrun(cfg, "checkToolsState", vmx, accepted=(0, 1))
                    if state.strip().lower() == "running":
                        break
                    time.sleep(3)
            vm.vmrun(cfg, "suspend", vmx, timeout=900)
            expect(vmx not in vm.running(cfg), "Clone still running after suspend")
            dump = acquire.memory(cfg, vmx, name, family)
        finally:
            try:
                if instance.exists():
                    vm.destroy(cfg, name)
            finally:
                if evidence.exists():
                    remove_tree(stage, evidence)
        expect(not instance.exists() and not evidence.exists(), "Disposable files remain")
    return f"Clone -> start -> suspend -> {dump['flags'][0]} -> destroy, {dump['size_bytes']} bytes, SHA-256 {dump['sha256']}"


def vmware_section(cfg, report, live_id):
    report.check("vmware", "vmrun list", lambda: f"{len(vm.running(cfg))} running")
    report.check("vmware", "vmss2core flags", lambda: converter_help(cfg))

    def catalog():
        entries = cfg.catalog()
        expect(entries, "Image catalog is empty")
        for key, entry in entries.items():
            report.check("vmware", key, lambda: check_image(cfg, entry))
        return f"{len(entries)} images"
    report.check("vmware", "image catalog", catalog)
    if live_id:
        report.check("vmware", "disposable live clone", lambda: live_test(cfg, live_id))
    else:
        report.skip("vmware", "disposable live clone", "Supply --live-vm-test TEMPLATE_ID to run")


def storage_section(cfg, report):
    for tier in ("hot", "warm"):
        for key in cfg.storage[tier]:
            if key == "soft_quota_gb":
                continue
            report.check("storage", f"{tier}.{key}", lambda: expect(cfg.location(tier, key).is_dir(), "Directory missing"))
    def quota():
        summary, over = storage_sync.status(cfg)
        expect(not over, "Hot quota exceeded")
        return next(s.strip() for s in summary.splitlines() if s.strip().startswith("Total "))
    report.check("storage", "Hot quota", quota)
    report.check("storage", "Google Drive folders", lambda: f"{len(storage_sync.drive_folders(cfg))} folders verified")
    report.check("storage", "case template", lambda: storage_sync.validate(cfg, cfg.root / "cases/_template"))


def parser():
    p = argparse.ArgumentParser(description=__doc__)
    group = p.add_mutually_exclusive_group(required=True)
    group.add_argument("--section", action="append", choices=("tools", "splunk", "vmware", "storage"))
    group.add_argument("--full", action="store_true")
    p.add_argument("--live-vm-test", metavar="TEMPLATE_ID")
    p.add_argument("--report", type=Path, metavar="FILE.json")
    return p


def main(argv=None):
    p = parser()
    args = p.parse_args(argv)
    if args.live_vm_test and not (args.full or "vmware" in args.section):
        p.error("--live-vm-test requires --full or --section vmware")
    report = Report()
    try:
        cfg = Config()
    except (PlatformError, OSError) as exc:
        report.rows.append(Check("config", "storage.yaml", "FAIL", str(exc)))
    else:
        sections = {"tools": tool_section, "splunk": splunk_section,
                    "vmware": lambda c, r: vmware_section(c, r, args.live_vm_test), "storage": storage_section}
        for name, execute in sections.items():
            if args.full or name in args.section:
                try:
                    execute(cfg, report)
                except (OSError, PlatformError, ValueError) as exc:
                    report.rows.append(Check(name, "section", "FAIL", str(exc)))
    counts = Counter(row.status for row in report.rows)
    print(f"{'SECTION':<9} {'CHECK':<32} {'STATUS':<5} DETAIL")
    for row in report.rows:
        print(f"{row.section:<9} {row.name:<32} {row.status:<5} {row.detail}")
    print(f"\nPASS {counts['PASS']} | FAIL {counts['FAIL']} | SKIP {counts['SKIP']}")
    if args.report:
        data = {"timestamp_utc": datetime.now(timezone.utc).isoformat(),
                "counts": {k: counts[k] for k in ("PASS", "FAIL", "SKIP")},
                "checks": [asdict(row) for row in report.rows]}
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return int(bool(counts["FAIL"]))


if __name__ == "__main__":
    sys.exit(cli(main))
