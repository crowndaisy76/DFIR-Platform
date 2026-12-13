"""Google Drive CLI transport. Verify remote bytes before allowing local cleanup."""
from fnmatch import fnmatch
import json
from pathlib import Path
import re
import shutil
import tempfile
import time

from lab.orchestrator.config_loader import PlatformError, checked_path, leaves
from lab.orchestrator.core import files_under, fingerprint, run

SYNC_MANIFEST_NAME = ".drive-sync-manifest.json"
DEFAULT_EXCLUDE_NAMES = frozenset({
    "LOCAL_CREDENTIALS.txt",
    ".env",
    "local.yml",
    ".dfir-storage.lock",
    SYNC_MANIFEST_NAME,
    "Thumbs.db",
    "desktop.ini",
})
DEFAULT_EXCLUDE_GLOBS = (
    "*.lck",
    "*.scoreboard",
    "*.tmp",
    "vmware*.log",
    ".archive-*",
    ".drive-verify-*",
)


def command(cfg):
    keys = {key.rsplit(".", 1)[-1] for key, _ in leaves(cfg.tooling)}
    if keys & {"gdrive", "gdrive_exe", "gdrive_path"}:
        path = cfg.tool("gdrive")
    else:
        path = shutil.which("gdrive")
    if not path:
        return None
    path = Path(path)
    if path.suffix.lower() in (".bat", ".cmd"):
        # Invoke the native CLI directly. Arbitrary evidence names must never be
        # interpolated into cmd.exe, including by the vendor's single-line shim.
        shim = path.read_text(encoding="utf-8-sig").strip()
        match = re.fullmatch(r'@?"([^"\r\n]+\.exe)"\s+plugin-cli\s+gdrive\s+%\*', shim, re.I)
        if not match:
            raise PlatformError("Configure tooling.gdrive_exe with a native CLI or configure an rclone remote")
        return [Path(match[1]), "plugin-cli", "gdrive"]
    return [path]


def _run_drive(args, *, timeout=120, retries=3):
    """Run a gdrive CLI command with exponential backoff on Google Drive API rate limits."""
    delay = 5
    for attempt in range(retries + 1):
        try:
            return run(args, timeout=timeout)
        except PlatformError as exc:
            msg = str(exc)
            transient = any(tok in msg for tok in ("rateLimitExceeded", "RATE_LIMIT_EXCEEDED", "userRateLimitExceeded", "HTTP 429", "Error 429"))
            if transient and attempt < retries:
                time.sleep(delay)
                delay *= 2
                continue
            raise


def listing(cmd, parent):
    rows = json.loads(_run_drive([*cmd, "readonly", "ls", parent, "--json"]))
    if rows is None:
        return []
    if not isinstance(rows, list):
        raise PlatformError("Invalid Drive folder listing")
    return rows


def _is_excluded(rel_path: Path, exclude_names: set[str], exclude_globs: tuple[str, ...]) -> bool:
    for part in rel_path.parts:
        if part in exclude_names:
            return True
        if any(fnmatch(part.lower(), pat.lower()) for pat in exclude_globs):
            return True
    return False


def sync_tree(
    cmd,
    source: Path,
    parent_id: str,
    *,
    dest_name: str | None = None,
    exclude_names=DEFAULT_EXCLUDE_NAMES,
    exclude_globs=DEFAULT_EXCLUDE_GLOBS,
    strict_verify_max_bytes: int = 50 * 1024 * 1024,
    max_file_bytes: int | None = None,
    dry_run: bool = False,
    log_fn=None,
) -> dict:
    """Incrementally sync a local directory tree to Google Drive.

    Uses a remote `.drive-sync-manifest.json` + exact remote `size` check so multi-GB
    unchanged artifacts (RAM dumps, VMDKs) are skipped without re-downloading. Files up
    to `strict_verify_max_bytes` undergo full download-back SHA-256 verification.
    """
    source = checked_path(source)
    if not source.is_dir():
        raise PlatformError(f"Cold sync source is not a directory: {source}")

    folder_mime = "application/vnd.google-apps.folder"
    children: dict[str, list[dict]] = {}
    excl_names = set(exclude_names or ())
    excl_globs = tuple(exclude_globs or ())

    def emit(msg: str) -> None:
        if log_fn:
            log_fn(msg)

    def lookup(parent: str, name: str):
        if parent not in children:
            children[parent] = listing(cmd, parent)
        matches = [row for row in children[parent] if row.get("name") == name]
        if len(matches) > 1:
            raise PlatformError(f"Ambiguous Google Drive name: {name}")
        return matches[0] if matches else None

    def refresh(parent: str, name: str):
        children.pop(parent, None)
        item = lookup(parent, name)
        if not item:
            raise PlatformError(f"Google Drive did not return {name} after transfer")
        return item

    def ensure_folder(parent: str, name: str) -> str:
        if parent.startswith("dry:"):
            return f"{parent}/{name}"
        item = lookup(parent, name)
        if item is None:
            if dry_run:
                return f"dry:{parent}/{name}"
            run([*cmd, "mutate", "mkdir", "--parent", parent, "--", name])
            item = refresh(parent, name)
        if item.get("mimeType") != folder_mime:
            raise PlatformError(f"Cloud destination is not a folder: {name}")
        return item["id"]

    target_name = source.name if dest_name is None else dest_name
    root_folder_id = ensure_folder(parent_id, target_name) if target_name else parent_id
    ids: dict[Path, str] = {Path("."): root_folder_id}

    remote_manifest: dict[str, dict] = {}
    manifest_item = None if root_folder_id.startswith("dry:") else lookup(root_folder_id, SYNC_MANIFEST_NAME)
    with tempfile.TemporaryDirectory(prefix="dfir-drive-sync-") as tmp:
        tmp_dir = Path(tmp)
        verify_file = tmp_dir / "verify.bin"
        if manifest_item and manifest_item.get("mimeType") != folder_mime:
            manifest_dl = tmp_dir / "remote_manifest.json"
            run([*cmd, "readonly", "download", manifest_item["id"], "--out", manifest_dl], timeout=120)
            try:
                parsed = json.loads(manifest_dl.read_text(encoding="utf-8-sig"))
                if isinstance(parsed, dict) and isinstance(parsed.get("files"), dict):
                    remote_manifest = parsed["files"]
            except (OSError, ValueError):
                remote_manifest = {}

        updated_manifest = dict(remote_manifest)
        manifest_dirty = False
        stats = {
            "source": str(source),
            "remote_folder_id": root_folder_id,
            "uploaded": 0,
            "updated": 0,
            "skipped": 0,
            "skipped_large": 0,
            "excluded": 0,
            "bytes_uploaded": 0,
            "total_bytes": 0,
            "dry_run": bool(dry_run),
        }

        def remote_size_of(item: dict) -> int | None:
            raw = item.get("size")
            if raw is None:
                return None
            try:
                return int(raw)
            except (TypeError, ValueError):
                return None

        def verify_remote_file(item: dict, local_path: Path, expected_sha: str | None, local_size: int) -> None:
            rsize = remote_size_of(item)
            if rsize is not None and rsize != local_size:
                raise PlatformError(f"Cloud size mismatch for {local_path.name}: local={local_size} remote={rsize}")
            if local_size <= strict_verify_max_bytes:
                run([*cmd, "readonly", "download", item["id"], "--out", verify_file], timeout=86400)
                try:
                    actual = fingerprint(verify_file)
                finally:
                    verify_file.unlink(missing_ok=True)
                exp_sha = expected_sha or fingerprint(local_path)["sha256"]
                if actual["sha256"] != exp_sha or actual["size_bytes"] != local_size:
                    raise PlatformError(f"Cloud SHA-256 verification failed: {local_path.name}")

        for local_file in files_under(source):
            rel = local_file.relative_to(source)
            rel_posix = rel.as_posix()
            if _is_excluded(rel, excl_names, excl_globs):
                stats["excluded"] += 1
                continue

            st = local_file.stat()
            local_size = st.st_size
            local_mtime_ns = st.st_mtime_ns
            if max_file_bytes is not None and local_size > max_file_bytes:
                stats["skipped_large"] += 1
                emit(f"[skip >max_file_mb] {rel_posix} ({local_size / 1024**2:.1f} MiB)")
                continue
            stats["total_bytes"] += local_size

            for part in reversed(rel.parents):
                if part not in ids:
                    ids[part] = ensure_folder(ids[part.parent], part.name)
            parent = ids[rel.parent]
            item = None if parent.startswith("dry:") else lookup(parent, rel.name)
            prev = remote_manifest.get(rel_posix) if isinstance(remote_manifest.get(rel_posix), dict) else None

            if item is not None:
                if item.get("mimeType") == folder_mime:
                    raise PlatformError(f"Cloud file is a directory: {rel_posix}")
                rsize = remote_size_of(item)
                if rsize == local_size:
                    if prev and prev.get("size_bytes") == local_size:
                        if prev.get("mtime_ns") == local_mtime_ns:
                            stats["skipped"] += 1
                            continue
                        local_sha = fingerprint(local_file)["sha256"]
                        if prev.get("sha256") == local_sha:
                            updated_manifest[rel_posix] = {
                                "size_bytes": local_size,
                                "mtime_ns": local_mtime_ns,
                                "sha256": local_sha,
                            }
                            manifest_dirty = True
                            stats["skipped"] += 1
                            continue
                    elif prev is None and not dry_run and local_size <= strict_verify_max_bytes:
                        # Recover from an interrupted prior run where file uploaded before manifest save.
                        local_sha = fingerprint(local_file)["sha256"]
                        try:
                            verify_remote_file(item, local_file, local_sha, local_size)
                            updated_manifest[rel_posix] = {
                                "size_bytes": local_size,
                                "mtime_ns": local_mtime_ns,
                                "sha256": local_sha,
                            }
                            manifest_dirty = True
                            stats["skipped"] += 1
                            continue
                        except PlatformError:
                            pass
                if dry_run:
                    stats["updated"] += 1
                    stats["bytes_uploaded"] += local_size
                    emit(f"[dry-run update] {rel_posix} ({local_size:,} B)")
                    continue
                local_sha = fingerprint(local_file)["sha256"] if local_size <= strict_verify_max_bytes else None
                emit(f"[update] {rel_posix} ({local_size / 1024**2:.1f} MiB)")
                run([*cmd, "mutate", "update", item["id"], local_file], timeout=86400)
                item = refresh(parent, rel.name)
                verify_remote_file(item, local_file, local_sha, local_size)
                updated_manifest[rel_posix] = {
                    "size_bytes": local_size,
                    "mtime_ns": local_mtime_ns,
                    "sha256": local_sha or fingerprint(local_file)["sha256"],
                }
                manifest_dirty = True
                stats["updated"] += 1
                stats["bytes_uploaded"] += local_size
            else:
                if dry_run:
                    stats["uploaded"] += 1
                    stats["bytes_uploaded"] += local_size
                    emit(f"[dry-run upload] {rel_posix} ({local_size:,} B)")
                    continue
                local_sha = fingerprint(local_file)["sha256"] if local_size <= strict_verify_max_bytes else None
                emit(f"[upload] {rel_posix} ({local_size / 1024**2:.1f} MiB)")
                run([*cmd, "mutate", "upload", local_file, "--parent", parent], timeout=86400)
                item = refresh(parent, rel.name)
                verify_remote_file(item, local_file, local_sha, local_size)
                updated_manifest[rel_posix] = {
                    "size_bytes": local_size,
                    "mtime_ns": local_mtime_ns,
                    "sha256": local_sha or fingerprint(local_file)["sha256"],
                }
                manifest_dirty = True
                stats["uploaded"] += 1
                stats["bytes_uploaded"] += local_size

        if not dry_run and manifest_dirty:
            manifest_local = tmp_dir / SYNC_MANIFEST_NAME
            manifest_local.write_text(
                json.dumps({"schema_version": 1, "source_name": target_name or source.name, "files": updated_manifest},
                           indent=2, sort_keys=True, ensure_ascii=False) + "\n",
                encoding="utf-8",
            )
            m_sha = fingerprint(manifest_local)["sha256"]
            m_size = manifest_local.stat().st_size
            if manifest_item:
                run([*cmd, "mutate", "update", manifest_item["id"], manifest_local], timeout=120)
            else:
                run([*cmd, "mutate", "upload", manifest_local, "--parent", root_folder_id], timeout=120)
            refreshed_m = refresh(root_folder_id, SYNC_MANIFEST_NAME)
            verify_remote_file(refreshed_m, manifest_local, m_sha, m_size)

    return stats


def sync(cmd, source, parent_id, hashes):
    """Reuse exact files on retry. Only the generated inventory may receive a new revision."""
    folder_mime = "application/vnd.google-apps.folder"
    children = {}

    def lookup(parent, name):
        if parent not in children:
            children[parent] = listing(cmd, parent)
        matches = [row for row in children[parent] if row["name"] == name]
        if len(matches) > 1:
            raise PlatformError(f"Ambiguous Google Drive name: {name}")
        return matches[0] if matches else None

    def refresh(parent, name):
        children.pop(parent, None)
        item = lookup(parent, name)
        if not item:
            raise PlatformError(f"Google Drive did not return {name} after transfer")
        return item

    def folder(parent, name):
        item = lookup(parent, name)
        if item is None:
            run([*cmd, "mutate", "mkdir", "--parent", parent, "--", name])
            item = refresh(parent, name)
        if item.get("mimeType") != folder_mime:
            raise PlatformError(f"Cloud destination is not a folder: {name}")
        return item["id"]

    ids = {Path("."): folder(parent_id, source.name)}
    manifest_name = "hashes.json"
    expected = {**hashes, manifest_name: fingerprint(source / manifest_name)}
    with tempfile.TemporaryDirectory(dir=source.parent, prefix=".drive-verify-") as tmp:
        local = Path(tmp) / "verify.bin"

        def matches_hash(item, info):
            run([*cmd, "readonly", "download", item["id"], "--out", local], timeout=86400)
            try:
                return fingerprint(local) == info
            finally:
                local.unlink()

        for name, info in expected.items():
            relative = Path(name)
            for part in reversed(relative.parents):
                if part not in ids:
                    ids[part] = folder(ids[part.parent], part.name)
            parent = ids[relative.parent]
            item = lookup(parent, relative.name)
            if item:
                if item.get("mimeType") == folder_mime:
                    raise PlatformError(f"Cloud file is a directory: {name}")
                if matches_hash(item, info):
                    continue
                if name != manifest_name:
                    raise PlatformError(f"Cloud file conflicts with local evidence: {name}")
                run([*cmd, "mutate", "update", item["id"], source / relative], timeout=86400)
            else:
                run([*cmd, "mutate", "upload", source / relative, "--parent", parent], timeout=86400)
                item = refresh(parent, relative.name)
            if not matches_hash(item, info):
                raise PlatformError(f"Cloud SHA-256 verification failed: {name}")
