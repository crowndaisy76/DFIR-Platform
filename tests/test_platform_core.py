"""Run against scratch directories. External services and VMware writes are simulated."""
import gzip
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from types import SimpleNamespace

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from lab.orchestrator import acquire, vm_manager as vm
from lab.orchestrator.config_loader import Config, PlatformError, load_config
from lab.orchestrator.core import fingerprint, run as core_run, storage_lock
from lab.orchestrator.splunk_client import Splunk
from scripts import drive_archive, storage_sync as storage, verify_env as verify

TEMPLATE = ROOT / "cases/_template"


def command(script, *args):
    return subprocess.run([sys.executable, ROOT / script, *args], cwd=ROOT, capture_output=True, text=True,
                          encoding="utf-8", errors="replace", env={**os.environ, "PYTHONIOENCODING": "utf-8"})


def write_yaml(file, data):
    file.write_text(yaml.safe_dump(data, allow_unicode=True), encoding="utf-8")


@pytest.fixture
def cfg(tmp_path):
    config = tmp_path / "config"
    config.mkdir()
    hot = {"root": str(tmp_path / "hot"), "soft_quota_gb": 1}
    warm = {"root": str(tmp_path / "warm")}
    for tier, names in [(hot, ["active_vms", "active_analysis", "staging", "splunk_data"]),
                        (warm, ["evidence_vault"])]:
        for key in names:
            path = Path(tier["root"]) / key
            path.mkdir(parents=True)
            tier[key] = str(path)
    file = config / "storage.yaml"
    write_yaml(file, {"storage": {"hot": hot, "warm": warm}, "tooling": {}})
    return Config(file)


def test_project_config():
    cfg = load_config()
    assert cfg.file == ROOT / "config/storage.yaml"
    assert cfg.location("hot", "active_vms").is_relative_to(cfg.location("hot"))
    assert cfg.quota_bytes == cfg.storage["hot"]["soft_quota_gb"] * 1024**3


def test_dynamic_tool_and_catalog(cfg):
    binary = cfg.root / "migrated/vol.exe"
    binary.parent.mkdir()
    binary.touch()
    cfg.tooling = {"forensics": {"new_layout": {"volatility_path": "migrated/vol.exe"}}}
    assert cfg.tool("volatility3_dir", names=("vol.exe",)) == binary
    with pytest.raises(PlatformError, match="catalog is missing"):
        cfg.catalog()
    entry = {"id": "phone", "kind": "android_avd", "os_family": "android", "path": "Pixel.avd",
             "base_snapshot": None, "linked_clone_ready": False}
    write_yaml(cfg.file.with_name("images_catalog.yaml"), {"mobile": [entry]})
    assert cfg.catalog()["phone"] == entry


def test_hash_cli(tmp_path):
    path = tmp_path / "evidence.bin"
    content = bytes(range(256)) * 8193
    path.write_bytes(content)
    result = command("lab/orchestrator/acquire.py", "hash", str(path))
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout) == {"filename": path.name, "size_bytes": len(content),
                                        "md5": hashlib.md5(content).hexdigest(),
                                        "sha256": hashlib.sha256(content).hexdigest()}
    result = command("lab/orchestrator/acquire.py", "hash", str(tmp_path), "--format", "yaml", "--type", "android_image")
    assert result.returncode == 0, result.stderr
    row, = yaml.safe_load(result.stdout)["evidence_artifacts"]
    assert row["type"] == "android_image" and row["sha256"] == fingerprint(path)["sha256"]


def test_validate_template_cli():
    result = command("scripts/storage_sync.py", "validate", "--case-dir", str(TEMPLATE))
    assert result.returncode == 0, result.stderr


@pytest.mark.parametrize("file,field,value", [
    ("case_manifest.yaml", "status", "deleted"),
    ("case_manifest.yaml", "created_at", "2026-02-31"),
    ("case_manifest.yaml", "evidence_artifacts", [{"type": "made_up"}]),
    ("ground_truth.json", "timeline", [{"step": "not-numeric"}]),
    ("ground_truth.json", "case_id", "WRONG-ID"),
])
def test_invalid_case_cli(tmp_path, file, field, value):
    case = tmp_path / "case"
    shutil.copytree(TEMPLATE, case)
    path = case / file
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    data[field] = value
    if file.endswith(".json"):
        path.write_text(json.dumps(data), encoding="utf-8")
    else:
        write_yaml(path, data)
    result = command("scripts/storage_sync.py", "validate", "--case-dir", str(case))
    assert result.returncode != 0 and ("case_id" in result.stderr or file in result.stderr)


@pytest.mark.parametrize("os_name,kind", [("android", "android_image"), ("android", "apk_package"),
                                         ("ios", "mobile_backup"), ("appliance", "misc"), ("linux", "linux_uac")])
def test_multi_os_manifest(tmp_path, os_name, kind):
    case = tmp_path / "case"
    shutil.copytree(TEMPLATE, case)
    file = case / "case_manifest.yaml"
    data = yaml.safe_load(file.read_text(encoding="utf-8"))
    data["evidence_artifacts"][0]["type"] = kind
    guest = data["live_environment"]["vm_instances"][0]
    guest["os"] = os_name
    if os_name == "android":
        guest.pop("golden_image")
        guest.update(emulator_avd="Pixel_Lab", access={"protocol": "adb"})
    write_yaml(file, data)
    assert storage.validate(Config(), case).startswith("PASS")


@pytest.mark.parametrize("name", [".", "..", "../other", r"..\other", "x:y", "NUL", "x.", "C:\\", "bad/name"])
def test_destroy_refuses_escape(cfg, name):
    with pytest.raises(PlatformError, match="safe name"):
        vm.destroy(cfg, name)


def test_destroy_real_cli_refuses_outside(tmp_path):
    marker = tmp_path / "keep"
    marker.touch()
    result = command("lab/orchestrator/vm_manager.py", "destroy", str(tmp_path))
    assert result.returncode != 0 and "safe name" in result.stderr
    assert marker.exists()


def test_destroy_stops_before_deleting(cfg, monkeypatch):
    folder = cfg.location("hot", "active_vms") / "mine"
    folder.mkdir()
    vmx = folder / "mine.vmx"
    vmx.touch()
    active = {vmx}
    monkeypatch.setattr(vm, "running", lambda c: active)
    def stop(c, *args):
        assert args == ("stop", vmx, "hard") and vmx.exists()
        active.clear()
    monkeypatch.setattr(vm, "vmrun", stop)
    vm.destroy(cfg, "mine")
    assert not folder.exists()


def test_destroy_junction(cfg, tmp_path):
    external = tmp_path / "external"
    external.mkdir()
    link = cfg.location("hot", "active_vms") / "alias"
    if os.name == "nt":
        subprocess.run(["cmd.exe", "/d", "/c", "mklink", "/J", str(link), str(external)],
                       check=True, capture_output=True)
    else:
        link.symlink_to(external, target_is_directory=True)
    with pytest.raises(PlatformError, match="Linked"):
        vm.destroy(cfg, "alias")
    assert external.exists()


def test_clone_requires_quota_and_snapshot(cfg, tmp_path, monkeypatch):
    src = tmp_path / "base.vmx"
    src.write_bytes(b"x")
    (cfg.location("hot", "staging") / "filled").write_bytes(b"12345")
    cfg.quota_bytes = 5
    monkeypatch.setattr(vm, "snapshots", lambda c, path: pytest.fail("Quota must be checked first"))
    with pytest.raises(PlatformError, match="limit"):
        vm.clone(cfg, str(src), "new")
    cfg.quota_bytes = 100000
    monkeypatch.setattr(vm, "snapshots", lambda c, path: ["other"])
    with pytest.raises(PlatformError, match="clean-base"):
        vm.clone(cfg, str(src), "new")
    assert not (cfg.location("hot", "active_vms") / "new").exists()


@pytest.mark.parametrize("declaration,codec,newline", [
    ("windows-949", "cp949", "\r\n"), ("UTF-8", "utf-8-sig", "\n"),
])
def test_detach_missing_optical_media(tmp_path, declaration, codec, newline):
    vmx = tmp_path / "clone.vmx"
    good = tmp_path / "설치.ISO"
    good.touch()
    lines = [
        f'.encoding = "{declaration}"', '# 설치 미디어',
        'ide1:1.fileName = "missing.iso"', ' IDE1:1.Present  =  "TRUE"  # keep',
        'sata0:1.deviceType = "cdrom-image"', 'sata0:1.fileName = "old.ISO"',
        'sata0:1.startConnected = "TRUE"', 'sata0:2.fileName = "설치.ISO"',
        f'sata1:1.fileName = "{good}"', 'sata0:2.present = "TRUE"',
        'sata0:0.deviceType = "disk"', 'sata0:0.fileName = "disk.iso"',
        'ide0:0.fileName = "auto detect"', 'scsi0:0.fileName = "old.iso"',
    ]
    vmx.write_bytes(newline.join(lines).encode(codec))
    expected = lines.copy()
    for index in (3, 6):
        expected[index] = expected[index].replace('"TRUE"', '"FALSE"')
    expected += ['ide1:1.startConnected = "FALSE"', 'sata0:1.present = "FALSE"', '']
    vm.detach_missing_optical_media(vmx)
    assert vmx.read_bytes() == newline.join(expected).encode(codec)
    modified = vmx.stat().st_mtime_ns
    vm.detach_missing_optical_media(vmx)
    assert vmx.stat().st_mtime_ns == modified


def test_ensure_guest_clipboard(tmp_path):
    vmx = tmp_path / "guest.vmx"
    vmx.write_text(
        '.encoding = "UTF-8"\nguestOS = "windows9-64"\nisolation.tools.paste.disable = "TRUE"\n',
        encoding="utf-8",
    )
    vm.ensure_guest_clipboard(vmx)
    settings = vm.vm_settings(vmx)
    assert settings["vmci0.present"] == "TRUE"
    assert settings["isolation.tools.copy.disable"] == "FALSE"
    assert settings["isolation.tools.paste.disable"] == "FALSE"
    assert settings["isolation.tools.dnd.disable"] == "FALSE"
    modified = vmx.stat().st_mtime_ns
    vm.ensure_guest_clipboard(vmx)
    assert vmx.stat().st_mtime_ns == modified


def test_validate_ir01_case_manifest_and_ground_truth():
    assert storage.validate(Config(), ROOT / "cases/IR-01").startswith("PASS")


@pytest.mark.parametrize("family,guestos,offsets,flags,filename", [
    ("windows", "windows7-64", None, ["-W"], "memory.dmp"),
    ("windows", "windows9-64", None, ["-W8"], "memory.dmp"),
    ("windows", "windows11-64", None, ["-W8"], "memory.dmp"),
    ("windows", "windows2019srvNext-64", None, ["-W8"], "memory.dmp"),
    ("linux", "ubuntu-64", None, ["-M"], "vmss.core"),
    ("linux", "ubuntu-64", "0x1,0xa", ["-l", "0x1,0xa", "-N"], "vmss.core"),
])
def test_memory_acquisition(cfg, tmp_path, monkeypatch, family, guestos, offsets, flags, filename):
    vmx = tmp_path / "base.vmx"
    vmx.write_text(f'guestOS = "{guestos}"\ncheckpoint.vmState = "base.vmss"\n', encoding="utf-8")
    state = vmx.with_suffix(".vmss")
    mem = vmx.with_suffix(".vmem")
    state.touch()
    mem.write_bytes(b"x")
    (tmp_path / "unrelated-newer.vmss").touch()
    calls = []
    monkeypatch.setattr(acquire, "running", lambda c: {vmx})
    monkeypatch.setattr(acquire, "vmrun", lambda c, *a, **kw: calls.append(a))
    monkeypatch.setattr(cfg, "tool", lambda *a, **kw: Path("converter"))
    def convert(args, cwd, **kw):
        assert args[1:] == [*flags, state, mem]
        assert calls == [("suspend", vmx)]
        (Path(cwd) / filename).write_bytes(b"memory")
    monkeypatch.setattr(acquire, "run", convert)
    result = acquire.memory(cfg, str(vmx), "case", family, linux_offsets=offsets)
    assert result["sha256"] == hashlib.sha256(b"memory").hexdigest()
    assert Path(result["filename"]).is_file()


def test_archive_retries_and_cleanup(cfg):
    src = acquire.staging(cfg, "IR-01")
    (src / "nested").mkdir()
    (src / "nested/raw").write_bytes(b"original bytes")
    storage.archive(cfg, "IR-01")
    assert src.is_dir()
    dest = cfg.location("warm", "evidence_vault") / "IR-01"
    archive = json.loads((dest / "hashes.json").read_text(encoding="utf-8"))
    assert archive["files"]["nested/raw"] == fingerprint(src / "nested/raw")
    (src / "additional").write_bytes(b"new")
    storage.archive(cfg, "IR-01", clean=True)
    assert not src.exists() and (dest / "additional").read_bytes() == b"new"


def test_archive_failed_verification_retains_source(cfg, monkeypatch):
    src = acquire.staging(cfg, "DF-01")
    (src / "e01").write_bytes(b"original")
    monkeypatch.setattr(shutil, "copy2", lambda source, target: target.write_bytes(b"corrupt"))
    with pytest.raises(PlatformError, match="verify"):
        storage.archive(cfg, "DF-01", clean=True)
    assert (src / "e01").read_bytes() == b"original"
    assert not (cfg.location("warm", "evidence_vault") / "DF-01/hashes.json").exists()


def test_archive_cold_failure_retains_hot(cfg, monkeypatch):
    src = acquire.staging(cfg, "DF-02")
    (src / "file").write_bytes(b"abc")
    def offline(c):
        raise PlatformError("offline")
    monkeypatch.setattr(storage, "drive_folders", offline)
    with pytest.raises(PlatformError, match="offline"):
        storage.archive(cfg, "DF-02", clean=True, cold=True)
    assert (src / "file").exists()


def test_storage_lock_released_on_error(cfg):
    with storage_lock(cfg):
        with pytest.raises(PlatformError, match="in progress"):
            with storage_lock(cfg):
                pytest.fail("Both writers acquired the lock")
    with storage_lock(cfg):
        pass


def test_clean_protects_vm_and_dry_run(cfg, monkeypatch):
    disk = cfg.location("hot", "active_analysis") / "live.vmdk"
    disk.touch()
    evidence = acquire.staging(cfg, "old")
    (evidence / "data").touch()
    vmx = cfg.location("hot", "active_vms") / "running.vmx"
    vmx.write_text(f'scsi0:0.fileName = "{disk}"', encoding="utf-8")
    monkeypatch.setattr(storage, "running", lambda c: {vmx})
    storage.clean_hot(cfg, True)
    assert evidence.exists()
    storage.clean_hot(cfg, False)
    assert disk.exists() and not evidence.exists()
    monkeypatch.setattr(storage, "running", lambda c: set())
    storage.clean_hot(cfg, False)
    assert not disk.exists() and vmx.exists()


def test_splunk_export_is_atomic(cfg, monkeypatch):
    args = SimpleNamespace(index="dfir_smoke", case="example", earliest="-5m", latest="now")
    def interrupted(*a):
        yield {"_raw": "one"}
        raise PlatformError("disconnected")
    monkeypatch.setattr(Splunk, "search", interrupted)
    with pytest.raises(PlatformError, match="disconnected"):
        acquire.export(cfg, args)
    dest = cfg.location("hot", "staging") / "example"
    assert not list(dest.iterdir())
    monkeypatch.setattr(Splunk, "search", lambda *a: iter([{"_raw": "one"}, {"_raw": "two"}]))
    result = acquire.export(cfg, args)
    with gzip.open(result["filename"], "rt") as stream:
        assert [json.loads(line)["_raw"] for line in stream] == ["one", "two"]
    assert result["events"] == 2


def test_kape_modules_publish_together(cfg, tmp_path, monkeypatch):
    exe = tmp_path / "kape.exe"
    monkeypatch.setattr(cfg, "tool", lambda *a, **kw: exe)
    def execute(args, **kw):
        dest = args[args.index("--tdest") + 1]
        (dest / "data").write_bytes(b"target")
        assert args[args.index("--msource") + 1] == dest
        modules = args[args.index("--mdest") + 1]
        modules.mkdir()
        (modules / "parsed").write_bytes(b"module")
    monkeypatch.setattr(acquire, "run", execute)
    result = acquire.collect_kape(cfg, SimpleNamespace(case="DF", source=tmp_path, target="test", modules=["mod"]))
    assert {row["filename"] for row in result["files"]} == {"collection/data", "modules/parsed"}


@pytest.mark.parametrize("script", ["scripts/storage_sync.py", "scripts/verify_env.py",
                                    "lab/orchestrator/acquire.py", "lab/orchestrator/vm_manager.py"])
def test_help_cli(script):
    result = command(script, "--help")
    assert result.returncode == 0 and "usage:" in result.stdout


@pytest.mark.parametrize("module,args", [
    (vm, ["list-templates"]), (vm, ["list-running"]),
    (vm, ["clone-linked", "--template", "base", "--name", "lab", "--snapshot", "clean"]),
    (vm, ["start", "lab", "--gui"]), (vm, ["stop", "lab", "--hard"]), (vm, ["suspend", "lab"]),
    (vm, ["snapshot", "lab", "mark"]), (vm, ["revert", "lab", "mark"]), (vm, ["list-snapshots", "lab"]),
    (vm, ["exec-guest", "lab", "--user", "u", "--pass", "p", "--program", "program", "--args", "-a"]),
    (vm, ["destroy", "lab"]), (acquire, ["hash", "f"]),
    (acquire, ["memory", "--vmx", "x", "--case", "IR-01", "--os", "linux", "--verify-vol3"]),
    (acquire, ["kape", "--source", "source", "--case", "IR", "--target", "target", "--modules", "m"]),
    (acquire, ["splunk-export", "--index", "lab", "--case", "IR", "--earliest", "0", "--latest", "now"]),
    (storage, ["status"]), (storage, ["archive", "--case", "IR", "--clean-hot"]),
    (storage, ["validate", "--case-dir", "case"]), (storage, ["clean-hot", "--dry-run"]),
    (verify, ["--full", "--report", "result.json", "--live-vm-test", "lab"]),
    *[(verify, ["--section", s]) for s in ("tools", "splunk", "vmware", "storage")],
])
def test_all_parsers(module, args):
    assert module.parser().parse_args(args)


def test_verify_report_records_real_failures(cfg, tmp_path, monkeypatch):
    monkeypatch.setattr(verify, "Config", lambda: cfg)
    file = tmp_path / "report.json"
    assert verify.main(["--section", "vmware", "--report", str(file)]) == 1
    data = json.loads(file.read_text(encoding="utf-8"))
    assert data["counts"] == {"PASS": 0, "FAIL": 3, "SKIP": 1}
    assert "catalog is missing" in next(x["detail"] for x in data["checks"] if x["name"] == "image catalog")


def test_verify_repeated_sections(cfg, monkeypatch):
    monkeypatch.setattr(verify, "Config", lambda: cfg)
    calls = []
    for section, function in (("tools", "tool_section"), ("storage", "storage_section"), ("splunk", "splunk_section")):
        monkeypatch.setattr(verify, function, lambda c, r, s=section: calls.append(s))
    assert verify.main(["--section", "tools", "--section", "storage", "--section", "splunk"]) == 0
    assert sorted(calls) == ["splunk", "storage", "tools"]


def test_live_clone_end_to_end(cfg, tmp_path, monkeypatch):
    src = tmp_path / "base.vmx"
    src.write_text("", encoding="utf-8")
    write_yaml(cfg.file.with_name("images_catalog.yaml"), {"linux": [
        {"id": "base", "kind": "vmware_vm", "os_family": "linux", "linked_clone_ready": True,
         "base_snapshot": "clean-base", "path": str(src)}]})
    active = set()
    def fake_vmrun(c, cmd, *args, **kw):
        if cmd == "list":
            return "\n".join([f"Total running VMs: {len(active)}", *map(str, active)])
        if cmd == "listSnapshots":
            return "Total snapshots: 1\nclean-base"
        if cmd == "clone":
            assert args[0] == src and args[2:4] == ("linked", "-snapshot=clean-base")
            args[1].write_text('ide0:0.fileName = "missing.iso"\n', encoding="utf-8")
        elif cmd == "start":
            assert vm.vm_settings(args[0])["ide0:0.present"] == "FALSE"
            active.add(args[0])
        elif cmd == "suspend":
            active.remove(args[0])
            args[0].with_suffix(".vmss").touch()
        return ""
    monkeypatch.setattr(vm, "vmrun", fake_vmrun)
    monkeypatch.setattr(cfg, "tool", lambda *a, **kw: "converter")
    monkeypatch.setattr(acquire, "run", lambda args, cwd, **kw: (Path(cwd) / "vmss.core").write_bytes(b"memory"))
    assert "SHA-256" in verify.live_test(cfg, "base")
    assert not active and not list(cfg.location("hot", "active_vms").iterdir())
    assert not list(cfg.location("hot", "staging").iterdir())


def test_cloud_transfer_reads_back_and_refuses_conflicts(cfg, monkeypatch):
    src = acquire.staging(cfg, "cloud-case")
    (src / "nested").mkdir()
    evidence = src / "nested" / "거래 기록 & 2%.bin"
    evidence.write_bytes(b"original")
    (src / "hashes.json").write_text("{}", encoding="utf-8")
    hashes = {evidence.relative_to(src).as_posix(): fingerprint(evidence)}
    folders = {}
    contents = {}
    uploads = []

    def cloud(args, **kwargs):
        _, namespace, action, *params = args
        if action == "ls":
            return json.dumps(folders.get(params[0], []))
        if action == "download":
            Path(params[2]).write_bytes(contents[params[0]])
            return ""
        assert namespace == "mutate"
        if action == "mkdir":
            parent, name = params[1], params[-1]
            kind = "application/vnd.google-apps.folder"
        else:
            assert action == "upload"
            source, _, parent = params
            name, kind = source.name, "application/octet-stream"
            uploads.append(name)
        key = f"{parent}/{name}"
        folders.setdefault(parent, []).append({"id": key, "name": name, "mimeType": kind})
        if action == "upload":
            contents[key] = source.read_bytes()
        return ""

    monkeypatch.setattr(drive_archive, "run", cloud)
    for _ in range(2):
        drive_archive.sync(["gdrive"], src, "vault", hashes)
    assert uploads == [evidence.name, "hashes.json"]
    contents["vault/cloud-case/nested/" + evidence.name] = b"changed"
    with pytest.raises(PlatformError, match="conflicts"):
        drive_archive.sync(["gdrive"], src, "vault", hashes)
    assert evidence.read_bytes() == b"original"


def test_sync_tree_incremental_skip_and_secret_exclusions(cfg, tmp_path, monkeypatch):
    src = tmp_path / "base-vm"
    src.mkdir()
    (src / "disk.vmdk").write_bytes(b"vmdk-bytes-v1")
    (src / "LOCAL_CREDENTIALS.txt").write_text("Password: secret", encoding="utf-8")
    (src / "vmware.log").write_text("runtime log", encoding="utf-8")
    (src / "disk.vmdk.lck").write_text("lock", encoding="utf-8")

    folders = {}
    contents = {}
    events = []

    def cloud(args, **kwargs):
        _, namespace, action, *params = args
        if action == "ls":
            return json.dumps(folders.get(params[0], []))
        if action == "download":
            Path(params[2]).write_bytes(contents[params[0]])
            return ""
        assert namespace == "mutate"
        if action == "mkdir":
            parent, name = params[1], params[-1]
            key = f"{parent}/{name}"
            folders.setdefault(parent, []).append({"id": key, "name": name, "mimeType": "application/vnd.google-apps.folder"})
            return ""
        if action == "upload":
            source, _, parent = params
            data = source.read_bytes()
            key = f"{parent}/{source.name}"
            events.append(("upload", source.name))
            folders.setdefault(parent, []).append(
                {"id": key, "name": source.name, "mimeType": "application/octet-stream", "size": str(len(data))}
            )
            contents[key] = data
            return ""
        assert action == "update"
        key, source = params
        data = source.read_bytes()
        events.append(("update", source.name))
        contents[key] = data
        for rows in folders.values():
            for row in rows:
                if row["id"] == key:
                    row["size"] = str(len(data))
        return ""

    monkeypatch.setattr(drive_archive, "run", cloud)

    first = drive_archive.sync_tree(["gdrive"], src, "root")
    assert first["uploaded"] == 1 and first["excluded"] == 3 and first["skipped"] == 0
    assert ("upload", "LOCAL_CREDENTIALS.txt") not in events
    assert ("upload", "vmware.log") not in events
    assert ("upload", "disk.vmdk.lck") not in events

    events.clear()
    second = drive_archive.sync_tree(["gdrive"], src, "root")
    assert second["uploaded"] == 0 and second["updated"] == 0 and second["skipped"] == 1
    assert events == []

    (src / "disk.vmdk").write_bytes(b"vmdk-bytes-v2-longer")
    third = drive_archive.sync_tree(["gdrive"], src, "root")
    assert third["updated"] == 1 and third["skipped"] == 0
    assert ("update", "disk.vmdk") in events


def test_hec_roundtrip_requires_exact_event(cfg, monkeypatch):
    from contextlib import nullcontext

    client = Splunk(cfg)
    client.env.update(SPLUNK_HEC_TOKEN="test", SPLUNK_HEC_INDEX="smoke")
    marker = []
    def post(method, url, headers, json):
        assert method == "POST" and url.endswith("/services/collector/event")
        assert headers == {"Authorization": "Splunk test"} and json["index"] == "smoke"
        marker.append(json["event"])
        return nullcontext(SimpleNamespace(json=lambda: {"code": 0}))
    monkeypatch.setattr(client, "request", post)
    def search(query, earliest, latest):
        assert marker[0] in query and 'index="smoke"' in query
        return [{"_raw": marker[0]}]
    monkeypatch.setattr(client, "search", search)
    assert "retrieved" in verify.hec_roundtrip(client)


def test_saved_rules_require_app_ownership(cfg, monkeypatch):
    from contextlib import nullcontext

    client = Splunk(cfg)
    file = cfg.root / "lab/splunk/apps/dfir_base/default/savedsearches.conf"
    file.parent.mkdir(parents=True)
    file.write_text("[default]\n[Rule A]\n[Rule B]\n", encoding="utf-8")
    entries = [{"name": name, "content": {"search": "search index=smoke"}, "acl": {"app": app}}
               for name, app in [("Rule A", "dfir_base"), ("Rule B", "other")]]
    monkeypatch.setattr(client, "management", lambda *a, **kw: nullcontext(SimpleNamespace(json=lambda: {"entry": entries})))
    with pytest.raises(PlatformError, match="Rule B"):
        verify.saved_rules(cfg, client)
    entries[1]["acl"]["app"] = "dfir_base"
    assert "2 configured searches" in verify.saved_rules(cfg, client)


def test_interrupted_validation_keeps_other_sections(cfg, monkeypatch):
    report = verify.Report()
    cfg.tooling["wsl"] = {"distro": "test", "docker_bin": "/bin/docker"}
    def docker(c, *args):
        assert args == ("/bin/docker", "inspect", "--format", "{{json .State}}", "dfir-splunk")
        return '{"Running": true, "Status": "running", "Health": {"Status": "starting"}}'
    monkeypatch.setattr(verify, "wsl", docker)
    report.check("splunk", "health", lambda: verify.docker_health(cfg))
    report.check("splunk", "rest", lambda: "ok")
    assert [r.status for r in report.rows] == ["FAIL", "PASS"]


def test_run_does_not_hang_on_grandchild_inheriting_stdout():
    import signal
    import time

    child_code = (
        "import subprocess, sys; "
        "p = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(20)'], close_fds=False); "
        "print(f'PID={p.pid}', flush=True)"
    )
    started = time.monotonic()
    output = core_run([sys.executable, "-c", child_code], timeout=5)
    elapsed = time.monotonic() - started
    grandchild_pid = int(output.split("PID=")[1].splitlines()[0])
    try:
        assert elapsed < 4.5, f"core.run waited on grandchild handle ({elapsed:.2f}s)"
    finally:
        try:
            os.kill(grandchild_pid, signal.SIGTERM)
        except OSError:
            pass
