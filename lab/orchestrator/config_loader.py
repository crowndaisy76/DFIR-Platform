"""Read the host inventory. Relative inventory paths are relative to the repository."""
from __future__ import annotations

import math
import ntpath
import os
from pathlib import Path
import re
from typing import Iterator

import yaml

ROOT = Path(__file__).resolve().parents[2]
CONFIG = ROOT / "config" / "storage.yaml"
CATALOG = "images_catalog.yaml"


class PlatformError(RuntimeError):
    """A diagnostic suitable for a command-line user."""


def mapping(value, label):
    if not isinstance(value, dict):
        raise PlatformError(f"{label}: expected a mapping")
    return value


class InventoryLoader(yaml.SafeLoader):
    """Keep ISO timestamps as strings for JSON Schema date and date-time checks."""


InventoryLoader.add_constructor("tag:yaml.org,2002:timestamp", yaml.SafeLoader.construct_scalar)


def read_yaml(path):
    try:
        return yaml.load(Path(path).read_text(encoding="utf-8-sig"), Loader=InventoryLoader)
    except (OSError, yaml.YAMLError) as exc:
        raise PlatformError(f"{path}: {exc}") from exc


def leaves(tree, prefix="") -> Iterator[tuple[str, object]]:
    for key, value in tree.items():
        name = f"{prefix}.{key}" if prefix else str(key)
        if isinstance(value, dict):
            yield from leaves(value, name)
        else:
            yield name, value


def checked_path(path):
    """Reject aliases (including Windows junctions) before resolving a managed path."""
    path = Path(path).absolute()
    for part in (*reversed(path.parents), path):
        if part.is_symlink() or part.is_junction():
            raise PlatformError(f"Linked directory or file is not a managed path: {part}")
    return path.resolve()


def child(root, name):
    if (not isinstance(name, str) or not re.fullmatch(r"[\w][\w. -]*", name)
            or name.endswith((".", " ")) or ntpath.isreserved(name)):
        raise PlatformError(f"Expected a single safe name below {root}: {name!r}")
    root = checked_path(root)
    path = checked_path(root / name)
    if path.parent != root:
        raise PlatformError(f"Path outside {root}: {path}")
    return path


class Config:
    def __init__(self, file=CONFIG):
        self.file = Path(file).resolve()
        self.root = self.file.parent.parent
        data = mapping(read_yaml(self.file), self.file)
        self.storage = mapping(data.get("storage"), "storage")
        self.tooling = mapping(data.get("tooling"), "tooling")
        for tier, keys in {"hot": ("active_vms", "active_analysis", "staging", "splunk_data"),
                           "warm": ("evidence_vault",)}.items():
            paths = [self.location(tier, key) for key in keys]
            for i, path in enumerate(paths):
                if any(path.is_relative_to(other) or other.is_relative_to(path) for other in paths[:i]):
                    raise PlatformError(f"Overlapping {tier} directories: {path}")
        hot, warm = self.location("hot"), self.location("warm")
        if hot.is_relative_to(warm) or warm.is_relative_to(hot):
            raise PlatformError("Hot and Warm storage roots must be separate")
        quota = self.storage["hot"].get("soft_quota_gb")
        if type(quota) not in (int, float) or not math.isfinite(quota) or quota <= 0:
            raise PlatformError("storage.hot.soft_quota_gb must be a positive number")
        self.quota_bytes = int(quota * 1024**3)

    def path(self, value):
        if not isinstance(value, (str, os.PathLike)) or not str(value).strip():
            raise PlatformError("Missing file or directory path")
        return self.root / Path(os.path.expandvars(str(value))).expanduser()

    def location(self, tier, key="root"):
        values = mapping(self.storage.get(tier), f"storage.{tier}")
        root = checked_path(self.path(values.get("root")))
        if root == Path(root.anchor):
            raise PlatformError(f"A storage root cannot be a whole drive: {root}")
        if key == "root":
            return root
        path = checked_path(self.path(values.get(key)))
        if path == root or not path.is_relative_to(root):
            raise PlatformError(f"storage.{tier}.{key} must be inside {root}")
        return path

    def tool(self, *aliases, names=()):
        """Match a configured file or find a named executable inside a configured directory."""
        entries = list(leaves(self.tooling))
        basenames = {n.lower() for n in names}
        def normalized(key):
            return re.sub(r"_(?:dir|exe|bin|path)$", "", key.rsplit(".", 1)[-1]).casefold()
        keys = {normalized(alias) for alias in aliases}
        for key, value in entries:
            if not isinstance(value, str) or not value:
                continue
            path = self.path(value)
            if normalized(key) not in keys and path.name.lower() not in basenames:
                continue
            if path.is_file() and (not names or path.name.lower() in basenames):
                return path
            if not path.exists():
                continue
            directory = path if path.is_dir() else path.parent
            for name in names:
                candidate = directory / name
                if candidate.is_file():
                    return candidate
                if path.is_dir():
                    matches = sorted(p for p in path.rglob(name) if p.is_file())
                    if matches:
                        return matches[0]
        raise PlatformError(f"Tool missing in {self.file.name}: {', '.join(aliases)}")

    def catalog(self):
        file = self.file.with_name(CATALOG)
        if not file.is_file():
            raise PlatformError(f"Image catalog is missing: {file}")
        groups = mapping(read_yaml(file), file)
        groups = groups.get("images", groups)
        result = {}
        for group in ("windows", "linux", "mobile", "appliance", "ios", "android"):
            items = mapping(groups, file).get(group, [])
            if not isinstance(items, list):
                raise PlatformError(f"{file}: {group} must be a list")
            for entry in items:
                entry = mapping(entry, group)
                image_id = entry.get("id")
                if not isinstance(image_id, str) or not image_id or image_id in result:
                    raise PlatformError(f"Missing or duplicate image id: {image_id!r}")
                if entry.get("kind") not in {"vmware_vm", "iso", "ova", "android_avd"}:
                    raise PlatformError(f"{image_id}: unsupported image kind")
                if not entry.get("os_family") or type(entry.get("linked_clone_ready")) is not bool:
                    raise PlatformError(f"{image_id}: missing OS family or boolean linked_clone_ready")
                result[image_id] = entry
        return result


def load_config(file=CONFIG):
    return Config(file)
