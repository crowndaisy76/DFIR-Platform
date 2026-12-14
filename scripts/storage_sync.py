"""Inspect the lab's storage, validate a case and archive verified evidence."""
import argparse
import json
from pathlib import Path
import re
import shutil
import sys
import tempfile

from jsonschema import Draft202012Validator, FormatChecker

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from lab.orchestrator.config_loader import Config, PlatformError, checked_path, child, mapping, read_yaml
from lab.orchestrator.core import cli, files_under, fingerprint, remove_tree, run, storage_lock, tree_bytes
from lab.orchestrator.vm_manager import running, vm_settings
from scripts import drive_archive


def validate(cfg, case_dir):
    errors = []
    cases = {}
    targets = [
        ("case_manifest.yaml", "case_manifest.schema.yaml"),
        ("ground_truth.json", "ground_truth.schema.json"),
    ]
    prov_file = Path(case_dir) / "provenance.json"
    if prov_file.is_file():
        targets.append(("provenance.json", "provenance.schema.json"))
    for filename, schema_name in targets:
        try:
            path = Path(case_dir) / filename
            schema = read_yaml(cfg.root / "schemas" / schema_name)
            Draft202012Validator.check_schema(schema)
            if filename.endswith(".json"):
                data = json.loads(path.read_text(encoding="utf-8-sig"))
            else:
                data = read_yaml(path)
            validator = Draft202012Validator(schema, format_checker=FormatChecker())
            for err in validator.iter_errors(data):
                errors.append(f"{filename}{err.json_path[1:]}: {err.message}")
            if isinstance(data, dict):
                cases[filename] = data.get("case_id")
        except (OSError, ValueError, PlatformError) as exc:
            errors.append(f"{filename}: {exc}")
    if len(set(cases.values())) > 1:
        errors.append("case_id differs across case_manifest.yaml, ground_truth.json, and provenance.json")
    if errors:
        raise PlatformError("\n".join(errors))
    checked_names = ", ".join(name for name, _ in targets)
    return f"PASS {case_dir}: {checked_names}"


def status(cfg):
    lines = []
    over = False
    for tier in ("hot", "warm"):
        root = cfg.location(tier)
        free = shutil.disk_usage(root).free
        lines.append(f"{tier.upper()} {root} | free {free:,} bytes ({free / 1024**3:.2f} GiB)")
        total = 0
        for path in sorted(root.iterdir()):
            checked_path(path)
            size = tree_bytes(path) if path.is_dir() else path.stat().st_size
            total += size
            lines.append(f"  {path.name:<25} {size:>18,} bytes")
        if tier == "hot":
            lines.append(f"  Total {total:,} / {cfg.quota_bytes:,} bytes ({cfg.quota_bytes / 1024**3:g} GiB)")
            over = total > cfg.quota_bytes
    return "\n".join(lines), over


def inventory(root):
    return {f.relative_to(root).as_posix(): fingerprint(f) for f in files_under(root)}


def drive_remote(cfg):
    drive = mapping(cfg.storage.get("gdrive"), "storage.gdrive")
    configured = cfg.tooling.get("rclone_exe") or cfg.tooling.get("rclone")
    if configured:
        exe = cfg.tool("rclone_exe", "rclone", names=("rclone.exe", "rclone"))
    else:
        exe = shutil.which("rclone")
    if not exe:
        raise PlatformError("Install rclone and configure a Google Drive remote")
    remote = drive.get("rclone_remote")
    if not remote:
        remotes = [s.split()[0] for s in run([exe, "listremotes", "--long"]).splitlines()
                   if len(s.split()) >= 2 and s.split()[1] == "drive"]
        if len(remotes) != 1:
            raise PlatformError("Set storage.gdrive.rclone_remote to the intended Google Drive remote")
        remote = remotes[0]
    if not re.fullmatch(r"[\w. -]+:?", remote):
        raise PlatformError("Invalid rclone remote name")
    return exe, remote.rstrip(":") + ":"


def drive_folders(cfg):
    drive = mapping(cfg.storage.get("gdrive"), "storage.gdrive")
    folders = mapping(drive.get("folders"), "storage.gdrive.folders")
    if not drive.get("root_folder_id") or not folders.get("evidence_vault"):
        raise PlatformError("Missing Google Drive root or evidence vault folder ID")
    root_id = drive["root_folder_id"]
    if not re.fullmatch(r"[\w-]+", root_id):
        raise PlatformError("Invalid Google Drive root ID")
    gdrive = None if drive.get("rclone_remote") else drive_archive.command(cfg)
    if gdrive:
        ids = {row.get("id") for row in drive_archive.listing(gdrive, root_id)
               if row.get("mimeType") == "application/vnd.google-apps.folder"}
    else:
        exe, remote = drive_remote(cfg)
        output = run([exe, "lsjson", remote, "--dirs-only", "--drive-root-folder-id", root_id])
        ids = {row.get("ID") for row in json.loads(output) if row.get("IsDir")}
    missing = [k for k, v in folders.items() if not v or v not in ids]
    if missing:
        raise PlatformError("Missing folders below configured Google Drive root: " + ", ".join(missing))
    return folders


def cold_copy(cfg, dest, verified):
    folders = drive_folders(cfg)
    gdrive = None if cfg.storage["gdrive"].get("rclone_remote") else drive_archive.command(cfg)
    if gdrive:
        drive_archive.sync(gdrive, dest, folders["evidence_vault"], verified)
    else:
        exe, remote = drive_remote(cfg)
        target = remote + dest.name
        flags = ["--drive-root-folder-id", folders["evidence_vault"]]
        run([exe, "copy", dest, target, "--immutable", "--exclude", "/hashes.json", *flags], timeout=86400)
        run([exe, "copyto", dest / "hashes.json", target + "/hashes.json", *flags], timeout=120)
        run([exe, "check", dest, target, "--download", *flags], timeout=86400)


COLD_SYNC_SCOPES = ("evidence", "golden", "base", "splunk", "ai", "reports")


def sync_cold(cfg, scope="all", case=None, dry_run=False, strict_verify_mb=50, max_file_mb=None):
    """Incrementally sync Tier-2 Warm vaults and case docs to Tier-3 Google Drive."""
    folders = drive_folders(cfg)
    gdrive = drive_archive.command(cfg)
    if not gdrive:
        raise PlatformError("Google Drive CLI (gdrive) is not available on PATH")
    strict_bytes = max(0, int(strict_verify_mb)) * 1024 * 1024
    max_bytes = (max(1, int(max_file_mb)) * 1024 * 1024) if max_file_mb is not None else None
    scopes = COLD_SYNC_SCOPES if scope == "all" else (scope,)
    results = {}

    for item in scopes:
        if item == "evidence":
            root = cfg.location("warm", "evidence_vault")
            if case:
                src = child(root, case)
                results[f"evidence/{case}"] = drive_archive.sync_tree(
                    gdrive, src, folders["evidence_vault"],
                    strict_verify_max_bytes=strict_bytes, max_file_bytes=max_bytes,
                    dry_run=dry_run, log_fn=print,
                )
            else:
                for sub in sorted(p for p in root.iterdir() if p.is_dir() and not p.name.startswith(".")):
                    results[f"evidence/{sub.name}"] = drive_archive.sync_tree(
                        gdrive, sub, folders["evidence_vault"],
                        strict_verify_max_bytes=strict_bytes, max_file_bytes=max_bytes,
                        dry_run=dry_run, log_fn=print,
                    )
        elif item == "golden":
            root = cfg.location("warm", "golden_images")
            if case:
                src = child(root, case)
                results[f"golden/{case}"] = drive_archive.sync_tree(
                    gdrive, src, folders["golden_images"],
                    strict_verify_max_bytes=strict_bytes, max_file_bytes=max_bytes,
                    dry_run=dry_run, log_fn=print,
                )
            else:
                for sub in sorted(p for p in root.iterdir() if p.is_dir() and not p.name.startswith(".")):
                    results[f"golden/{sub.name}"] = drive_archive.sync_tree(
                        gdrive, sub, folders["golden_images"],
                        strict_verify_max_bytes=strict_bytes, max_file_bytes=max_bytes,
                        dry_run=dry_run, log_fn=print,
                    )
        elif item == "base":
            root = cfg.location("warm", "base_templates")
            for sub in sorted(p for p in root.iterdir() if p.is_dir() and not p.name.startswith(".")):
                results[f"base/{sub.name}"] = drive_archive.sync_tree(
                    gdrive, sub, folders["base_templates"],
                    strict_verify_max_bytes=strict_bytes, max_file_bytes=max_bytes,
                    dry_run=dry_run, log_fn=print,
                )
        elif item == "splunk":
            root = cfg.location("warm", "splunk_exports")
            if any(root.iterdir()):
                results["splunk"] = drive_archive.sync_tree(
                    gdrive, root, folders["splunk_exports"], dest_name="",
                    strict_verify_max_bytes=strict_bytes, max_file_bytes=max_bytes,
                    dry_run=dry_run, log_fn=print,
                )
        elif item == "ai":
            root = cfg.location("warm", "ai_datasets")
            if any(root.iterdir()):
                results["ai"] = drive_archive.sync_tree(
                    gdrive, root, folders["ai_datasets"], dest_name="",
                    strict_verify_max_bytes=strict_bytes, max_file_bytes=max_bytes,
                    dry_run=dry_run, log_fn=print,
                )
        elif item == "reports":
            cases_root = cfg.root / "cases"
            if cases_root.is_dir():
                if case:
                    src = child(cases_root, case)
                    results[f"reports/cases/{case}"] = drive_archive.sync_tree(
                        gdrive, src, folders["reports_archive"], dest_name=f"case-{case}",
                        strict_verify_max_bytes=strict_bytes, max_file_bytes=max_bytes,
                        dry_run=dry_run, log_fn=print,
                    )
                else:
                    results["reports/cases"] = drive_archive.sync_tree(
                        gdrive, cases_root, folders["reports_archive"], dest_name="cases-metadata",
                        strict_verify_max_bytes=strict_bytes, max_file_bytes=max_bytes,
                        dry_run=dry_run, log_fn=print,
                    )
            docs_root = cfg.root / "docs"
            if docs_root.is_dir() and not case:
                results["reports/docs"] = drive_archive.sync_tree(
                    gdrive, docs_root, folders["reports_archive"], dest_name="docs-archive",
                    strict_verify_max_bytes=strict_bytes, max_file_bytes=max_bytes,
                    dry_run=dry_run, log_fn=print,
                )
    return results


def archive(cfg, case, clean=False, cold=False):
    stage = cfg.location("hot", "staging")
    src = child(stage, case)
    vault = cfg.location("warm", "evidence_vault")
    dest = child(vault, case)
    original = inventory(src)
    if not original or any(k.casefold() == "hashes.json" for k in original):
        raise PlatformError("Staging must contain evidence; the root name hashes.json is reserved")
    dest.mkdir(exist_ok=True)
    manifest = checked_path(dest / "hashes.json")
    existing = inventory(dest)
    existing.pop("hashes.json", None)
    if manifest.exists():
        recorded = mapping(json.loads(manifest.read_text(encoding="utf-8")), manifest)
        for key, info in mapping(recorded.get("files"), manifest).items():
            if existing.get(key) != info:
                raise PlatformError(f"Previously archived file changed: {key}")
    with tempfile.TemporaryDirectory(prefix=".archive-", dir=vault) as tmp:
        temp = Path(tmp)
        for name, expected in original.items():
            target = checked_path(dest / name)
            if target.exists():
                if existing.get(name) != expected:
                    raise PlatformError(f"Destination conflict: {name}")
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            part = temp / "evidence.tmp"
            shutil.copy2(src / name, part)
            if fingerprint(part) != expected:
                raise PlatformError(f"Copy did not verify: {name}")
            part.rename(target)
        verified = inventory(dest)
        verified.pop("hashes.json", None)
        if any(verified.get(n) != h for n, h in (existing | original).items()):
            raise PlatformError("Destination verification failed")
        metadata = temp / "hashes.json"
        metadata.write_text(json.dumps({"case_id": case, "files": verified}, indent=2,
                                       ensure_ascii=False) + "\n", encoding="utf-8")
        metadata.replace(manifest)
    if cold:
        cold_copy(cfg, dest, verified)
    if clean:
        if inventory(src) != original:
            raise PlatformError("Staging changed during archive; staging retained")
        # A late arrival must survive cleanup, even from a non-cooperating producer.
        for name in original:
            checked_path(src / name).unlink()
        for directory in sorted((p for p in src.rglob("*") if p.is_dir()), reverse=True):
            checked_path(directory).rmdir()
        src.rmdir()
    return f"{len(original)} staged file(s) verified at {dest}; hashes.json written"


VM_EXTENSIONS = {".vmx", ".vmxf", ".vmdk", ".vmss", ".vmem", ".vmsn", ".lck"}


def clean_hot(cfg, dry_run):
    roots = [cfg.location("hot", key) for key in ("staging", "active_analysis")]
    candidates = [p for root in roots for p in root.iterdir()]
    active = running(cfg) if candidates else set()
    in_use = {p.parent for p in active}
    for vmx in active:
        for key, value in vm_settings(vmx).items():
            if key in {"workingdir", "nvram", "checkpoint.vmstate"} or key.endswith((".filename", ".directory")):
                in_use.add((vmx.parent / value).resolve())
    for root in roots:
        for item in sorted(root.iterdir()):
            path = checked_path(item)
            protected = any(p.is_relative_to(path) or path.is_relative_to(p) for p in in_use)
            if active and not protected and path.is_dir():
                # A running VM may depend on a parent disk through a snapshot descriptor.
                protected = any(f.suffix.lower() in VM_EXTENSIONS for f in files_under(path))
            elif active and path.suffix.lower() in VM_EXTENSIONS:
                protected = True
            if protected:
                print(f"Keep VMware files: {path}")
            elif dry_run:
                print(f"Would remove: {path}")
            else:
                remove_tree(root, path)
                print(f"Removed: {path}")


def parser():
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest="command", required=True)
    sub.add_parser("status")
    a = sub.add_parser("archive")
    a.add_argument("--case", required=True)
    a.add_argument("--clean-hot", action="store_true")
    a.add_argument("--cold", action="store_true", help="Also copy to Google Drive and read back to verify before cleanup")
    sub.add_parser("validate").add_argument("--case-dir", type=Path, required=True)
    sub.add_parser("clean-hot").add_argument("--dry-run", action="store_true")
    sc = sub.add_parser("sync-cold", help="Incrementally back up Warm vaults and case metadata to Google Drive")
    sc.add_argument("--scope", choices=("all", *COLD_SYNC_SCOPES), default="all")
    sc.add_argument("--case", help="Sync only a specific case ID (e.g. IR-01)")
    sc.add_argument("--dry-run", action="store_true")
    sc.add_argument("--strict-verify-mb", type=int, default=50)
    sc.add_argument("--max-file-mb", type=int, help="Skip files larger than this size in MiB (use rclone for multi-GB blobs)")
    return p


def main(argv=None):
    args = parser().parse_args(argv)
    cfg = Config()
    if args.command == "validate":
        print(validate(cfg, args.case_dir))
    elif args.command == "status":
        summary, over = status(cfg)
        print(summary)
        if over:
            raise PlatformError("Hot storage exceeds the soft quota")
    elif args.command == "archive":
        with storage_lock(cfg):
            print(archive(cfg, args.case, args.clean_hot, args.cold))
    elif args.command == "sync-cold":
        summary = sync_cold(cfg, scope=args.scope, case=args.case, dry_run=args.dry_run,
                            strict_verify_mb=args.strict_verify_mb, max_file_mb=args.max_file_mb)
        print(json.dumps(summary, indent=2, ensure_ascii=False))
    elif args.dry_run:
        clean_hot(cfg, True)
    else:
        with storage_lock(cfg):
            clean_hot(cfg, False)


if __name__ == "__main__":
    sys.exit(cli(main))
