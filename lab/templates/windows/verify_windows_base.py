"""Boot a disposable linked clone and optionally inspect its suspended RAM."""

import argparse
import datetime
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import time


KIT = Path(r"C:\Program Files\VMware\VMware Workstation")
HOT = Path(r"C:\dfir-hot")
WARM = Path(r"D:\DFIR-Platform\base-templates")
VOL = Path(r"D:\Tools\volatility3\vol.exe")
NAMES = ("win10-22h2-base", "winserver2022-base", "win11-25h2-base")


def utc():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def run(args, timeout=90, **kwargs):
    completed = subprocess.run(
        args, capture_output=True, text=True, errors="replace", timeout=timeout, **kwargs
    )
    output = (completed.stdout + completed.stderr).strip()
    if completed.returncode:
        raise RuntimeError(f"{Path(args[0]).name} exited {completed.returncode}: {output}")
    return output


def vm(*args, timeout=90):
    return run([KIT / "vmrun.exe", "-T", "ws", *args], timeout)


def folder_bytes(folder):
    return sum(f.stat().st_size for f in folder.rglob("*") if f.is_file())


def require_room(additional):
    if folder_bytes(HOT) + additional > 30 * 1024**3:
        raise RuntimeError("Insufficient room within the Hot quota")


def remove_owned(path, parent, name):
    if not path.exists():
        return
    if path.resolve() != parent / name or parent.resolve() != parent:
        raise RuntimeError(f"Unexpected cleanup path {path}")
    entries = [path, *path.rglob("*")]
    if any(p.lstat().st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT for p in entries):
        raise RuntimeError(f"Unexpected link under {path}")
    shutil.rmtree(path)


def wait_for_guest(clone):
    end = time.monotonic() + 480
    last = ""
    while time.monotonic() < end:
        if str(clone).casefold() not in vm("list").casefold().splitlines():
            raise RuntimeError("Linked clone stopped before guest readiness")
        last = vm("checkToolsState", clone)
        if last.lower() in ("installed", "running"):
            try:
                address = vm("getGuestIPAddress", clone, timeout=20)
                return last, str(ipaddress.ip_address(address))
            except (ValueError, RuntimeError, subprocess.TimeoutExpired) as error:
                last = str(error)
        time.sleep(3)
    raise RuntimeError(f"No guest network response within 480 seconds: {last}")


def verify_memory(clone, scratch, result):
    require_room(6 * 1024**3)
    vm("suspend", clone, "hard", timeout=180)
    result["suspended_utc"] = utc()
    if str(clone).casefold() in vm("list").casefold().splitlines():
        raise RuntimeError("VM still running after suspend")
    states = list(clone.parent.glob("*.vmss"))
    if len(states) != 1:
        raise RuntimeError("Expected one suspend state")
    ram = states[0].with_suffix(".vmem")
    command = [KIT / "vmss2core.exe", "-W8", states[0]]
    if ram.is_file():
        command.append(ram)
    result["vmss2core_command"] = list(map(str, command))
    result["vmss2core_output"] = run(command, timeout=240, cwd=scratch)
    dumps = list(scratch.glob("*.dmp"))
    if len(dumps) != 1:
        raise RuntimeError("No single Windows crash dump produced")
    result["dump_bytes"] = dumps[0].stat().st_size
    symbols = scratch / "symbols"
    cache = scratch / "cache"
    symbols.mkdir()
    cache.mkdir()
    command = [VOL, "-q", "--cache-path", cache, "-s", symbols, "-f", dumps[0], "windows.info"]
    env = dict(os.environ, TEMP=str(scratch), TMP=str(scratch))
    result["volatility_command"] = list(map(str, command))
    output = run(command, timeout=240, cwd=scratch, env=env)
    result["volatility_output"] = output
    if not re.search(r"(?m)^Kernel Base[ \t]+0x[0-9a-fA-F]+", output):
        raise RuntimeError("windows.info did not identify a kernel base")
    if not re.search(r"(?im)^NtBuildLab(?:Ex)?[ \t]+\S+", output):
        raise RuntimeError("windows.info did not identify a Windows build")
    result["verified_utc"] = utc()


def verify(name, memory, result):
    base = WARM / name / (name + ".vmx")
    label = "_w5_smoke_" + name
    folder = HOT / "active-vms" / label
    clone = folder / "smoke.vmx"
    scratch = HOT / "staging" / "_w5_mem"
    if folder.exists() or (memory and scratch.exists()):
        raise FileExistsError("Smoke-test working directory already exists")
    snapshots = vm("listSnapshots", base)
    result.update(archive=str(base), archived_bytes=folder_bytes(base.parent),
                  snapshots_output=snapshots, started_utc=utc())
    if not {"clean-monitored", "clean-unmonitored"} <= set(snapshots.splitlines()):
        raise RuntimeError("Required snapshots missing")
    require_room(12 * 1024**3 if memory else 6 * 1024**3)
    folder.mkdir()
    try:
        if memory:
            scratch.mkdir()
        vm("clone", base, clone, "linked", "-snapshot=clean-monitored", timeout=240)
        result["linked_clone"] = str(clone)
        vm("start", clone, "nogui", timeout=180)
        result["tools"], result["ip_address"] = wait_for_guest(clone)
        result["vmrun_list"] = vm("list")
        result["boot_verified_utc"] = utc()
        if memory:
            result["memory"] = {}
            verify_memory(clone, scratch, result["memory"])
    finally:
        if clone.is_file():
            if list(folder.glob("*.vmss")):
                vm("start", clone, "nogui", timeout=180)
            if str(clone).casefold() in vm("list").casefold().splitlines():
                try:
                    vm("stop", clone, "soft", timeout=120)
                except (RuntimeError, subprocess.TimeoutExpired):
                    vm("stop", clone, "hard", timeout=90)
            vm("deleteVM", clone, timeout=180)
        remove_owned(folder, HOT / "active-vms", label)
        if memory:
            remove_owned(scratch, HOT / "staging", "_w5_mem")
        result["cleanup_utc"] = utc()
        result["archived_bytes"] = folder_bytes(base.parent)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("name", choices=NAMES)
    parser.add_argument("--memory", action="store_true")
    args = parser.parse_args()
    result = {}
    try:
        verify(args.name, args.memory, result)
        result["status"] = "passed"
    except Exception as error:
        result.update(status="failed", error=str(error))
    print(json.dumps(result, ensure_ascii=True, indent=2))
    raise SystemExit(result["status"] != "passed")
