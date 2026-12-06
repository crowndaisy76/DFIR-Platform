"""Google Drive CLI transport. Verify remote bytes before allowing local cleanup."""
import json
from pathlib import Path
import re
import shutil
import tempfile

from lab.orchestrator.config_loader import PlatformError, leaves
from lab.orchestrator.core import fingerprint, run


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


def listing(cmd, parent):
    rows = json.loads(run([*cmd, "readonly", "ls", parent, "--json"]))
    if rows is None:
        return []
    if not isinstance(rows, list):
        raise PlatformError("Invalid Drive folder listing")
    return rows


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
