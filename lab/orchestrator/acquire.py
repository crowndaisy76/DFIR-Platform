"""Acquire evidence into case staging and compute portable evidence fingerprints."""
import argparse
import gzip
import json
from pathlib import Path
import re
import sys
import tempfile

import yaml

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from lab.orchestrator.config_loader import Config, PlatformError, checked_path, child, read_yaml
from lab.orchestrator.core import check_space, cli, files_under, fingerprint, run, storage_lock
from lab.orchestrator.splunk_client import Splunk, index_name
from lab.orchestrator.vm_manager import running, vm_settings, vmrun, vmx_path


def hashes(path):
    path = checked_path(path)
    files = files_under(path) if path.is_dir() else [path]
    return [{"filename": f.relative_to(path).as_posix() if path.is_dir() else f.name, **fingerprint(f)}
            for f in files]


def staging(cfg, case):
    dest = child(cfg.location("hot", "staging"), case)
    dest.mkdir(exist_ok=True)
    return dest


def fresh(path):
    path = checked_path(path)
    if path.exists():
        raise PlatformError(f"Evidence already exists: {path}")
    return path


def checkpoint(vmx):
    values = vm_settings(vmx)
    work = (vmx.parent / values.get("workingdir", ".")).resolve()
    hint = values.get("checkpoint.vmstate")
    dirs = dict.fromkeys([work, vmx.parent])
    if hint and Path(hint).suffix.lower() == ".vmss":
        options = [folder / hint for folder in dirs]
    else:
        if any(other.resolve() != vmx for other in vmx.parent.glob("*.vmx")):
            raise PlatformError("Multiple VMs share this directory and checkpoint.vmState is missing")
        options = [file for folder in dirs for file in folder.glob("*.vmss")]
    existing = [file.resolve() for file in options if file.is_file()]
    if not existing:
        raise PlatformError(f"No suspend checkpoint (.vmss) for {vmx}")
    state = max(existing, key=lambda p: p.stat().st_mtime_ns)
    memory = state.with_suffix(".vmem")
    return [state, memory] if memory.is_file() else [state]


def memory(cfg, vmx, case, os_family="windows", verify_vol3=False, linux_offsets=None):
    vmx = vmx_path(cfg, vmx)
    if linux_offsets and (os_family != "linux" or not re.fullmatch(r"0x[\da-fA-F]+(?:,0x[\da-fA-F]+)*", linux_offsets)):
        raise PlatformError("Linux offsets must be a comma-separated list of hexadecimal offsets")
    converter = cfg.tool("vmss2core_exe", "vmss2core", names=("vmss2core.exe", "vmss2core"))
    vol = cfg.tool("vol_exe", "volatility3_exe", "volatility3_dir", "volatility3",
                   names=("vol.exe", "vol")) if verify_vol3 else None
    out = staging(cfg, case)
    win = os_family == "windows"
    final = fresh(out / (vmx.stem + (".dmp" if win else ".core")))
    settings = vm_settings(vmx)
    mem_mb = int(settings.get("memsize", "0"))
    if vmx in running(cfg):
        check_space(cfg, 2 * mem_mb * 1024**2)
        vmrun(cfg, "suspend", vmx, timeout=900)
    inputs = checkpoint(vmx)
    check_space(cfg, max(mem_mb * 1024**2, inputs[-1].stat().st_size))
    flags = ["-M"]
    if win:
        guest = settings.get("guestos", "").lower()
        modern = guest.startswith(("windows8", "windows9", "windows11", "windows201", "windows202"))
        flags = ["-W8" if modern else "-W"]
    if linux_offsets:
        flags = ["-l", linux_offsets, "-N"]
    with tempfile.TemporaryDirectory(dir=out, prefix=".memory-") as tmp:
        run([converter, *flags, *inputs], cwd=tmp, timeout=3600)
        dump = Path(tmp) / ("memory.dmp" if win else "vmss.core")
        if not dump.is_file() or not dump.stat().st_size:
            raise PlatformError(f"vmss2core produced no {dump.name}")
        dump.rename(final)
    result = {"filename": str(final), "vmss": str(inputs[0]), "flags": flags, **fingerprint(final)}
    if vol:
        output = run([vol, "-f", final, "windows.info" if win else "banners.Banners"], timeout=900)
        valid = ("Kernel Base" in output if win else "Linux version" in output)
        if not valid:
            raise PlatformError(f"Dump retained at {final}. Volatility found no expected OS signature")
        result["volatility_verified"] = True
    return result


def collect_kape(cfg, args):
    exe = cfg.tool("kape_exe", "kape", names=("kape.exe",))
    source = Path(args.source).resolve(strict=True)
    out = staging(cfg, args.case)
    final = fresh(out / "kape")
    with tempfile.TemporaryDirectory(dir=out, prefix=".kape-") as tmp:
        target = Path(tmp) / "collection"
        target.mkdir()
        args_list = [exe, "--tsource", source, "--target", args.target, "--tdest", target]
        if args.modules:
            args_list.extend(["--msource", target, "--module", ",".join(args.modules),
                              "--mdest", Path(tmp) / "modules"])
        run(args_list, cwd=exe.parent, timeout=7200)
        if not any(files_under(target)):
            raise PlatformError("KAPE produced no target files")
        # Publish the target and module outputs together.
        Path(tmp).rename(final)
    return {"directory": str(final), "files": hashes(final)}


def export(cfg, args):
    idx = index_name(args.index)
    out = staging(cfg, args.case)
    final = fresh(out / f"{idx}_events.jsonl.gz")
    count = 0
    with tempfile.TemporaryDirectory(dir=out, prefix=".export-") as tmp:
        partial = Path(tmp) / final.name
        with gzip.open(partial, "wt", encoding="utf-8", newline="\n") as stream:
            for row in Splunk(cfg).search(f'search index="{idx}"', args.earliest, args.latest):
                stream.write(json.dumps(row, ensure_ascii=False) + "\n")
                count += 1
        partial.rename(final)
    return {"filename": str(final), "events": count, **fingerprint(final)}


def parser():
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest="command", required=True)
    h = sub.add_parser("hash", help="Fingerprint each file, using relative names for a directory")
    h.add_argument("path")
    h.add_argument("--format", choices=("json", "yaml"), default="json")
    h.add_argument("--type", default="misc", help="Evidence type for YAML output")
    m = sub.add_parser("memory")
    m.add_argument("--vmx", required=True)
    m.add_argument("--case", required=True)
    m.add_argument("--os", choices=("windows", "linux"), default="windows")
    m.add_argument("--verify-vol3", action="store_true")
    m.add_argument("--linux-offsets", help="Use Linux crash format (-N) with kernel offsets; default is physical view (-M)")
    k = sub.add_parser("kape")
    for key in ("target", "source", "case"):
        k.add_argument("--" + key, required=True)
    k.add_argument("--modules", nargs="+")
    s = sub.add_parser("splunk-export")
    s.add_argument("--case", required=True)
    s.add_argument("--index", required=True)
    s.add_argument("--earliest", default="0")
    s.add_argument("--latest", default="now")
    return p


def main(argv=None):
    args = parser().parse_args(argv)
    cfg = Config()
    if args.command == "hash":
        rows = hashes(args.path)
        if args.format == "yaml":
            schema = read_yaml(cfg.root / "schemas" / "case_manifest.schema.yaml")
            if args.type not in schema["properties"]["evidence_artifacts"]["items"]["properties"]["type"]["enum"]:
                raise PlatformError(f"Unknown evidence type: {args.type}")
            items = [dict(id=f"ev-{i:03}", type=args.type, **row, storage={"warm_path": "", "gdrive_file_id": ""})
                     for i, row in enumerate(rows, 1)]
            print(yaml.safe_dump({"evidence_artifacts": items}, sort_keys=False, allow_unicode=True).rstrip())
            return
        result = rows if Path(args.path).is_dir() else rows[0]
    else:
        with storage_lock(cfg):
            if args.command == "memory":
                result = memory(cfg, args.vmx, args.case, args.os, args.verify_vol3, args.linux_offsets)
            elif args.command == "kape":
                result = collect_kape(cfg, args)
            else:
                result = export(cfg, args)
    print(json.dumps(result, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    sys.exit(cli(main))
