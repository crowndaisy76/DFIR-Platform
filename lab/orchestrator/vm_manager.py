"""Manage VMware Workstation instances and inspect mobile devices."""
import argparse
from contextlib import nullcontext
from pathlib import Path
import re
import sys
from tempfile import NamedTemporaryFile

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from lab.orchestrator.config_loader import Config, PlatformError, checked_path, child
from lab.orchestrator.core import check_space, cli, remove_tree, run, storage_lock


def vmrun(cfg, *args, **kwargs):
    exe = cfg.tool("vmrun_exe", "vmrun", names=("vmrun.exe", "vmrun"))
    return run([exe, "-T", "ws", *args], **kwargs)


def running(cfg):
    output = vmrun(cfg, "list")
    lines = output.splitlines()
    header = re.fullmatch(r"Total running VMs:\s*(\d+)", lines[0] if lines else "", re.I)
    paths = [Path(s.strip()) for s in lines[1:] if s.strip()]
    if (not header or int(header[1]) != len(paths)
            or any(not p.is_absolute() or p.suffix.lower() != ".vmx" or not p.is_file() for p in paths)):
        raise PlatformError("Cannot verify VMware's running VM list")
    return {p.resolve() for p in paths}


def vmx_path(cfg, value):
    candidate = Path(value)
    if candidate.suffix.lower() != ".vmx":
        candidate = child(cfg.location("hot", "active_vms"), value) / f"{value}.vmx"
    path = candidate.resolve()
    if not path.is_file():
        raise PlatformError(f"VM configuration missing: {path}")
    return path


VMX_SETTING = re.compile(r'^[ \t]*(?P<key>[\w.:]+)[ \t]*=[ \t]*"(?P<value>[^"\r\n]*)"', re.M)


def read_vmx(vmx):
    raw = vmx.read_bytes()
    encoding = re.search(rb'(?im)^[ \t]*\.encoding\s*=\s*"([\w.-]+)"', raw)
    codec = encoding[1].decode("ascii").lower().replace("windows-", "cp") if encoding else "utf-8"
    if raw.startswith(b"\xef\xbb\xbf"):
        codec = "utf-8-sig"
    try:
        return raw.decode(codec), codec
    except (LookupError, UnicodeError) as exc:
        raise PlatformError(f"Cannot decode {vmx} as {codec}") from exc


def vm_settings(vmx):
    contents, _ = read_vmx(vmx)
    return {key.lower(): value for key, value in VMX_SETTING.findall(contents)}


def detach_missing_optical_media(vmx):
    contents, codec = read_vmx(vmx)
    settings = {key.lower(): value for key, value in VMX_SETTING.findall(contents)}
    flags = {}
    for key, filename in settings.items():
        device, _, field = key.partition(".")
        if (field != "filename" or not re.fullmatch(r"(?:ide|sata)\d+:\d+", device)
                or not filename.lower().endswith(".iso")):
            continue
        if settings.get(device + ".devicetype", "cdrom-image").lower() not in ("cdrom-image", "atapi-cdrom"):
            continue
        # VMX uses |HH escapes for bytes in quoted strings (e.g. |7C for a pipe).
        path_codec = "utf-8" if codec == "utf-8-sig" else codec
        path_bytes = re.sub(rb"\|([0-9a-fA-F]{2})", lambda m: bytes.fromhex(m[1].decode()),
                            filename.encode(path_codec))
        try:
            (vmx.parent / path_bytes.decode(path_codec)).stat()
        except (FileNotFoundError, NotADirectoryError):
            for flag in ("startConnected", "present"):
                flags[f"{device}.{flag}".lower()] = f"{device}.{flag}"
    if not flags:
        return

    def disconnect(match):
        if match["key"].lower() in flags:
            return match[0][:match.start("value") - match.start()] + 'FALSE"'
        return match[0]

    updated = VMX_SETTING.sub(disconnect, contents)
    newline = "\r\n" if "\r\n" in contents else "\n"
    for key, spelling in flags.items():
        if key not in settings:
            if not updated.endswith("\n"):
                updated += newline
            updated += f'{spelling} = "FALSE"{newline}'
    if updated != contents:
        temp = NamedTemporaryFile(dir=vmx.parent, delete=False)
        try:
            with temp:
                temp.write(updated.encode(codec))
            Path(temp.name).replace(vmx)
        finally:
            Path(temp.name).unlink(missing_ok=True)


def ensure_guest_clipboard(vmx):
    """Ensure VMCI and host-guest copy/paste/drag-and-drop flags are enabled in a cloned VMX."""
    contents, codec = read_vmx(vmx)
    settings = {key.lower(): value for key, value in VMX_SETTING.findall(contents)}
    desired = {
        "vmci0.present": ("vmci0.present", "TRUE"),
        "isolation.tools.copy.disable": ("isolation.tools.copy.disable", "FALSE"),
        "isolation.tools.paste.disable": ("isolation.tools.paste.disable", "FALSE"),
        "isolation.tools.dnd.disable": ("isolation.tools.dnd.disable", "FALSE"),
    }

    def replace_flag(match):
        key = match["key"].lower()
        if key in desired:
            return match[0][:match.start("value") - match.start()] + desired[key][1] + '"'
        return match[0]

    updated = VMX_SETTING.sub(replace_flag, contents)
    newline = "\r\n" if "\r\n" in contents else "\n"
    for key, (spelling, value) in desired.items():
        if key not in settings:
            if updated and not updated.endswith("\n"):
                updated += newline
            updated += f'{spelling} = "{value}"{newline}'
    if updated != contents:
        temp = NamedTemporaryFile(dir=vmx.parent, delete=False)
        try:
            with temp:
                temp.write(updated.encode(codec))
            Path(temp.name).replace(vmx)
        finally:
            Path(temp.name).unlink(missing_ok=True)


def template(cfg, value, snapshot=None):
    if Path(value).suffix.lower() == ".vmx":
        return vmx_path(cfg, value), snapshot or "clean-base"
    entry = cfg.catalog().get(value)
    if not entry or entry["kind"] != "vmware_vm" or not entry["linked_clone_ready"]:
        raise PlatformError(f"No linked-clone-ready VMware template: {value}")
    return vmx_path(cfg, cfg.path(entry.get("path"))), snapshot or entry.get("base_snapshot") or "clean-base"


def snapshots(cfg, vmx):
    output = vmrun(cfg, "listSnapshots", vmx)
    lines = output.splitlines()
    header = re.fullmatch(r"Total snapshots:\s*(\d+)", lines[0] if lines else "", re.I)
    names = [s.strip() for s in lines[1:] if s.strip()]
    if not header or int(header[1]) != len(names):
        raise PlatformError(f"Cannot verify snapshots for {vmx}")
    return names


def clone(cfg, source, name, snapshot=None):
    dest = child(cfg.location("hot", "active_vms"), name)
    src, snap = template(cfg, source, snapshot)
    check_space(cfg)
    if snap not in snapshots(cfg, src):
        raise PlatformError(f"Snapshot {snap!r} missing from {src}")
    dest.mkdir(exist_ok=False)
    target = dest / f"{name}.vmx"
    try:
        vmrun(cfg, "clone", src, target, "linked", f"-snapshot={snap}", f"-cloneName={name}", timeout=900)
        if not target.is_file():
            raise PlatformError(f"VMware did not create {target}")
        detach_missing_optical_media(target)
        ensure_guest_clipboard(target)
    except Exception:
        # This directory was exclusively created by us. Preserve a partial VM for diagnosis.
        if not any(dest.iterdir()):
            dest.rmdir()
        raise
    return target


def destroy(cfg, name):
    root = cfg.location("hot", "active_vms")
    directory = child(root, name)
    vmx = checked_path(directory / f"{name}.vmx")
    if not directory.is_dir():
        raise PlatformError(f"Instance directory missing: {directory}")
    active = {path for path in running(cfg) if path.is_relative_to(directory)}
    if active - {vmx}:
        raise PlatformError(f"Another VM is running inside {directory}")
    if vmx in active:
        vmrun(cfg, "stop", vmx, "hard")
    if any(p.is_relative_to(directory) for p in running(cfg)):
        raise PlatformError(f"VM still running in {directory}")
    remove_tree(root, directory)


def parser():
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest="command", required=True)
    sub.add_parser("list-templates")
    sub.add_parser("list-running")
    clone_cmd = sub.add_parser("clone-linked")
    clone_cmd.add_argument("--template", required=True)
    clone_cmd.add_argument("--name", required=True)
    clone_cmd.add_argument("--snapshot", help="Defaults to the catalog snapshot or clean-base")
    for action in ("start", "stop", "suspend", "snapshot", "revert", "list-snapshots", "exec-guest"):
        cmd = sub.add_parser(action)
        cmd.add_argument("vmx", metavar="vmx-or-instance")
        if action == "start":
            cmd.add_argument("--gui", action="store_true")
        elif action == "stop":
            cmd.add_argument("--hard", action="store_true")
        elif action in ("snapshot", "revert"):
            cmd.add_argument("name")
        elif action == "exec-guest":
            cmd.add_argument("--user", required=True)
            cmd.add_argument("--pass", dest="password", required=True)
            cmd.add_argument("--program", required=True)
            cmd.add_argument("--args", nargs=argparse.REMAINDER, default=[])
    sub.add_parser("destroy").add_argument("instance")
    return p


def main(argv=None):
    args = parser().parse_args(argv)
    cfg = Config()
    if args.command == "destroy":
        child(cfg.location("hot", "active_vms"), args.instance)
    with nullcontext() if args.command.startswith("list-") else storage_lock(cfg):
        dispatch(cfg, args)


def dispatch(cfg, args):
    action = args.command
    if action == "list-templates":
        print("ID\tOS\tKIND\tLINKED CLONE READY")
        for image in cfg.catalog().values():
            print(f"{image['id']}\t{image['os_family']}\t{image['kind']}\t{image['linked_clone_ready']}")
    elif action == "list-running":
        errors = []
        for label, get in [("VMware", lambda: "\n".join(str(p) for p in sorted(running(cfg)))),
                           ("ADB", lambda: run([cfg.tool("adb_exe", "adb", "platform_tools",
                                                        names=("adb.exe", "adb")), "devices"]))]:
            try:
                print(f"{label}:\n{get() or '(none)'}")
            except (OSError, PlatformError) as exc:
                errors.append(str(exc))
        if errors:
            raise PlatformError("\n".join(errors))
    elif action == "clone-linked":
        print(clone(cfg, args.template, args.name, args.snapshot))
    elif action == "destroy":
        destroy(cfg, args.instance)
        print(f"Removed {args.instance}")
    else:
        vmx = vmx_path(cfg, args.vmx)
        if action == "list-snapshots":
            print("\n".join(snapshots(cfg, vmx)))
        elif action == "exec-guest":
            print(vmrun(cfg, "-gu", args.user, "-gp", args.password, "runProgramInGuest",
                        vmx, args.program, *args.args, sensitive=True))
        elif action == "start":
            print(vmrun(cfg, "start", vmx, "gui" if args.gui else "nogui"))
        elif action == "stop":
            print(vmrun(cfg, "stop", vmx, "hard" if args.hard else "soft"))
        elif action == "suspend":
            print(vmrun(cfg, "suspend", vmx, timeout=600))
        else:
            print(vmrun(cfg, "snapshot" if action == "snapshot" else "revertToSnapshot", vmx, args.name))


if __name__ == "__main__":
    sys.exit(cli(main))
