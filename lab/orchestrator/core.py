"""Shared subprocess and filesystem operations for the local lab."""
from __future__ import annotations

import hashlib
from contextlib import contextmanager
import locale
import os
import shutil
import subprocess
import sys
from pathlib import Path

from .config_loader import PlatformError, checked_path


@contextmanager
def storage_lock(cfg):
    """Serialize staging writers/cleaners. The OS releases this lock if a process exits."""
    lock = checked_path(cfg.location("hot") / ".dfir-storage.lock")
    with lock.open("a+b") as stream:
        stream.seek(0)
        try:
            if os.name == "nt":
                import msvcrt
                msvcrt.locking(stream.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            raise PlatformError("Another storage operation is in progress") from exc
        yield


def run(argv, *, cwd=None, timeout=120, accepted=(0,), sensitive=False):
    command = [str(arg) for arg in argv]
    try:
        result = subprocess.run(command, cwd=cwd, timeout=timeout, stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, shell=False)
    except subprocess.TimeoutExpired:
        raise PlatformError(f"{Path(command[0]).name}: timed out after {timeout}s") from None
    raw = result.stdout
    if b"\x00" in raw[:128]:
        output = raw.decode("utf-16-le").lstrip("\ufeff")
    else:
        try:
            output = raw.decode("utf-8-sig")
        except UnicodeDecodeError:
            output = raw.decode(locale.getencoding())
    output = output.strip()
    if result.returncode not in accepted:
        detail = "" if sensitive else f": {output[-1000:]}"
        raise PlatformError(f"{Path(command[0]).name} exited {result.returncode}{detail}")
    return output


def files_under(root):
    root = checked_path(root)
    if not root.is_dir():
        raise PlatformError(f"Directory missing: {root}")

    directories = [root]
    while directories:
        with os.scandir(directories.pop()) as entries:
            children = sorted(entries, key=lambda e: e.name)
        subdirs = []
        for entry in children:
            if entry.is_symlink() or entry.is_junction():
                raise PlatformError(f"Linked directory or file is not a managed path: {entry.path}")
            if entry.is_dir(follow_symlinks=False):
                subdirs.append(entry.path)
            elif entry.is_file(follow_symlinks=False):
                yield Path(entry.path)
            else:
                raise PlatformError(f"Expected a regular file: {entry.path}")
        directories.extend(reversed(subdirs))


def tree_bytes(root):
    return sum(file.stat().st_size for file in files_under(root))


def fingerprint(file):
    file = checked_path(file)
    md5 = hashlib.md5(usedforsecurity=False)
    sha256 = hashlib.sha256()
    count = 0
    with file.open("rb") as stream:
        before = os.fstat(stream.fileno())
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            md5.update(block)
            sha256.update(block)
            count += len(block)
        after = os.fstat(stream.fileno())
    if (count != before.st_size or count != after.st_size or
            before.st_mtime_ns != after.st_mtime_ns or not os.path.samestat(after, file.stat())):
        raise PlatformError(f"File changed while hashing: {file}")
    return {"size_bytes": count, "md5": md5.hexdigest(), "sha256": sha256.hexdigest()}


def check_space(config, extra=0):
    hot = config.location("hot")
    used = tree_bytes(hot)
    if used + extra >= config.quota_bytes or shutil.disk_usage(hot).free <= extra:
        raise PlatformError(f"Hot storage limit: used={used}, requested={extra}, quota={config.quota_bytes}")
    return used


def remove_tree(root, path):
    root, path = checked_path(root), checked_path(path)
    if path == root or not path.is_relative_to(root):
        raise PlatformError(f"Refusing to delete outside {root}: {path}")
    if path.is_dir():
        for _ in files_under(path):
            pass
        shutil.rmtree(path)
    else:
        path.unlink()


def cli(main):
    try:
        return main() or 0
    except (PlatformError, OSError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
