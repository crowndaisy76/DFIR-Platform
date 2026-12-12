"""Shared subprocess and filesystem operations for the local lab."""
from __future__ import annotations

import ctypes
import hashlib
from contextlib import contextmanager
import locale
import os
import shutil
import subprocess
import sys
import tempfile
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


def current_windows_desktop() -> str | None:
    """Return the current Win32 thread desktop name (e.g. 'Default'), or None outside Windows."""
    if os.name != "nt":
        return None
    try:
        kernel32 = ctypes.windll.kernel32
        user32 = ctypes.windll.user32
        hdesk = user32.GetThreadDesktop(kernel32.GetCurrentThreadId())
        if not hdesk:
            return None
        buf = ctypes.create_unicode_buffer(256)
        needed = ctypes.c_ulong()
        # UOI_NAME = 2
        if not user32.GetUserObjectInformationW(hdesk, 2, buf, ctypes.sizeof(buf), ctypes.byref(needed)):
            return None
        return buf.value or None
    except OSError:
        return None


def is_interactive_desktop() -> bool:
    """Return True when GUI windows spawned by this process are visible on the user's desktop."""
    desktop = current_windows_desktop()
    return desktop is None or desktop.casefold() == "default"


def run(argv, *, cwd=None, timeout=120, accepted=(0,), sensitive=False):
    command = [str(arg) for arg in argv]
    # Redirect stdout/stderr to a temporary file rather than subprocess.PIPE so that
    # long-lived grandchildren (e.g. vmware.exe spawned by `vmrun start ... gui`)
    # inheriting the handle cannot deadlock waiting for pipe EOF after command[0] exits.
    with tempfile.TemporaryFile() as sink:
        proc = subprocess.Popen(
            command,
            cwd=cwd,
            stdin=subprocess.DEVNULL,
            stdout=sink,
            stderr=subprocess.STDOUT,
            shell=False,
        )
        try:
            proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
            raise PlatformError(f"{Path(command[0]).name}: timed out after {timeout}s") from None
        sink.seek(0)
        raw = sink.read()
    if b"\x00" in raw[:128]:
        output = raw.decode("utf-16-le").lstrip("\ufeff")
    else:
        try:
            output = raw.decode("utf-8-sig")
        except UnicodeDecodeError:
            output = raw.decode(locale.getencoding())
    output = output.strip()
    if proc.returncode not in accepted:
        detail = "" if sensitive else f": {output[-1000:]}"
        raise PlatformError(f"{Path(command[0]).name} exited {proc.returncode}{detail}")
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
