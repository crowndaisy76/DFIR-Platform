from collections import Counter
from contextvars import ContextVar
import re
import subprocess
import sys

from lab.orchestrator import acquire, vm_manager as vm
from lab.orchestrator.config_loader import Config, PlatformError, checked_path, child
from lab.orchestrator.core import check_space, is_interactive_desktop, run, storage_lock, tree_bytes
from scripts import storage_sync

# vm_manager.clone/destroy and acquire.memory issue several commands internally.
# Observe the actual argv in this request's thread, without swapping shared functions on a live server.
_command_log = ContextVar("portal_vm_commands", default=None)
_VMRUN_VERBS = {"list", "listSnapshots", "clone", "start", "stop", "suspend", "snapshot"}


def _record_vmrun(event, args):
    if event == "subprocess.Popen" and (capture := _command_log.get()) is not None:
        prefixes, sink = capture
        argv = args[1]
        line = argv if isinstance(argv, str) else subprocess.list2cmdline(argv)
        for prefix, verbs in prefixes:
            if line.startswith(prefix):
                if verbs is None or line[len(prefix):].partition(" ")[0] in verbs:
                    sink.append(line)
                    break


sys.addaudithook(_record_vmrun)


def templates():
    entries = list(Config().catalog().values())
    groups = Counter(e["os_family"] for e in entries)
    return dict(templates=entries, counts=dict(windows=groups["windows"], linux=groups["linux"],
                mobile=groups["android"] + groups["ios"], linked_clone_ready=sum(e["linked_clone_ready"] for e in entries)))


def vms():
    cfg = Config()
    root = cfg.location("hot", "active_vms")
    active = vm.running(cfg)
    instances = []
    for directory in sorted(root.iterdir()):
        if not checked_path(directory).is_dir():
            continue
        vmx = checked_path(directory / (directory.name + ".vmx"))
        if vmx.is_file():
            instances.append(dict(name=directory.name, vmx_path=str(vmx), running=vmx in active,
                                  size_bytes=tree_bytes(directory), snapshots=vm.snapshots(cfg, vmx)))
    return dict(running_vmx=sorted(map(str, active)), active_instances=instances)


def _start_vm(cfg, vmx, *, gui: bool):
    if gui and not is_interactive_desktop():
        raise PlatformError(
            "현재 포털 서버가 백그라운드 비표시 데스크톱에서 실행 중이어서 VMware GUI 창을 자동으로 띄울 수 없습니다. "
            "Windows 시작 메뉴에서 'DFIR Portal'을 실행해 대화형 포털로 전환하면 '시작 (GUI)' 버튼이 VMware 창을 자동으로 엽니다 "
            f"(또는 VMware Workstation에서 '{vmx}' 파일을 직접 여세요)."
        )
    vm.vmrun(cfg, "start", vmx, "gui" if gui else "nogui")


def vm_action(action, instance_name, *, template_id=None, snapshot=None, auto_start=False, gui=False, hard=False):
    cfg = Config()
    directory = child(cfg.location("hot", "active_vms"), instance_name)
    vmx = checked_path(directory / (instance_name + ".vmx"))
    log = []
    exe = cfg.tool("vmrun_exe", names=("vmrun.exe", "vmrun"))
    token = _command_log.set(([(subprocess.list2cmdline([str(exe), "-T", "ws"]) + " ", _VMRUN_VERBS)], log))
    try:
        with storage_lock(cfg):
            if action == "clone":
                if template_id not in cfg.catalog():
                    raise PlatformError("목록에 있는 복제용 VM을 선택하세요.")
                if directory.exists():
                    raise PlatformError("같은 이름의 VM 폴더가 이미 있습니다.")
                vmx = vm.clone(cfg, template_id, instance_name, snapshot)
                if auto_start:
                    try:
                        check_space(cfg)
                        _start_vm(cfg, vmx, gui=gui)
                    except (OSError, PlatformError) as exc:
                        raise PlatformError(f"VM 복제를 마쳤습니다. 시작 단계에서 실패했습니다: {exc}") from exc
            elif action == "destroy":
                vm.destroy(cfg, instance_name)
                log.append(f"vm_manager.destroy: {directory}")
            else:
                vmx = vm.vmx_path(cfg, vmx)
                if action in {"start", "suspend", "snapshot"}:
                    check_space(cfg)
                if action == "start":
                    _start_vm(cfg, vmx, gui=gui)
                elif action == "stop":
                    vm.vmrun(cfg, "stop", vmx, "hard" if hard else "soft")
                elif action == "suspend":
                    vm.vmrun(cfg, "suspend", vmx, timeout=600)
                elif action == "snapshot":
                    vm.vmrun(cfg, "snapshot", vmx, snapshot)
                else:
                    raise PlatformError("알 수 없는 VM 작업입니다.")
            running = action != "destroy" and vmx in vm.running(cfg)
    finally:
        _command_log.reset(token)
    return dict(instance_name=instance_name, vmx_path=str(vmx), running=running, command_log=log)


def acquire_vm_memory(instance_name: str, *, case_id: str, os_family: str = "windows", verify_vol3: bool = False):
    cfg = Config()
    directory = child(cfg.location("hot", "active_vms"), instance_name)
    vmx = checked_path(directory / (instance_name + ".vmx"))
    log: list[str] = []
    prefixes = []
    try:
        vmrun_exe = cfg.tool("vmrun_exe", "vmrun", names=("vmrun.exe", "vmrun"))
        prefixes.append((subprocess.list2cmdline([str(vmrun_exe), "-T", "ws"]) + " ", _VMRUN_VERBS))
    except PlatformError:
        pass
    try:
        conv_exe = cfg.tool("vmss2core_exe", "vmss2core", names=("vmss2core.exe", "vmss2core"))
        prefixes.append((subprocess.list2cmdline([str(conv_exe)]) + " ", None))
    except PlatformError:
        pass
    if verify_vol3:
        try:
            vol_exe = cfg.tool("vol_exe", "volatility3_exe", "volatility3_dir", "volatility3",
                               names=("vol.exe", "vol"))
            prefixes.append((subprocess.list2cmdline([str(vol_exe)]) + " ", None))
        except PlatformError:
            pass
    token = _command_log.set((prefixes, log))
    try:
        with storage_lock(cfg):
            vmx = vm.vmx_path(cfg, vmx)
            result = acquire.memory(cfg, str(vmx), case_id, os_family=os_family, verify_vol3=verify_vol3)
    finally:
        _command_log.reset(token)
    return dict(
        instance_name=instance_name,
        case_id=case_id,
        filename=result["filename"],
        size_bytes=int(result["size_bytes"]),
        md5=result["md5"],
        sha256=result["sha256"],
        flags=list(result.get("flags", [])),
        volatility_verified=bool(result.get("volatility_verified", False)),
        command_log=log,
    )


def hot_usage(cfg):
    return dict(hot_used_bytes=tree_bytes(cfg.location("hot")), hot_quota_bytes=cfg.quota_bytes)


def storage():
    cfg = Config()
    # Phase 0 exposes its verified inventory as a CLI report. Reuse the same
    # scan for both tiers, including folders not explicitly named in the YAML.
    summary, _ = storage_sync.status(cfg)
    result = {}
    tier = None
    for line in summary.splitlines():
        header = re.fullmatch(r"(HOT|WARM) (.+) \| free ([\d,]+) bytes \(.+\)", line)
        if header:
            tier = header[1].lower()
            result[tier] = dict(root=header[2], free_bytes=int(header[3].replace(",", "")), folders={})
        elif entry := re.fullmatch(r"  (.+?)\s+([\d,]+) bytes", line):
            result[tier]["folders"][entry[1].rstrip()] = int(entry[2].replace(",", ""))
    result["hot"].update(used_bytes=sum(result["hot"]["folders"].values()), quota_bytes=cfg.quota_bytes)
    result["gdrive"] = {k: cfg.storage["gdrive"][k] for k in ("account", "root_folder_id", "folders")}
    return result


def tools():
    cfg = Config()
    categories = {}
    for group, entries in cfg.tooling.items():
        category = []
        for key, path in entries.items():
            if group == "wsl" and key in {"distro", "docker_bin"}:
                wsl = entries["wsl_exe"]
                try:
                    if key == "distro":
                        exists = path.casefold() in run([wsl, "--list", "--quiet"]).lower().splitlines()
                    else:
                        run([wsl, "-d", entries["distro"], "--", "test", "-x", path], timeout=8)
                        exists = True
                except (OSError, PlatformError):
                    exists = False
            else:
                exists = cfg.path(path).exists()
            category.append(dict(key=key, path=path, exists=exists))
        categories[group] = category
    return {"categories": categories}
