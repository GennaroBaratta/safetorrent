"""Private NTFS staging, integrity handles and same-volume publication."""

from __future__ import annotations

import ctypes as c
import hashlib
import importlib
import json
import os
import re
import shutil
import stat
from collections.abc import Iterator
from contextlib import ExitStack, contextmanager
from pathlib import Path
from typing import Any

from host.windows import evidence, policy

MARK = b"[ZoneTransfer]\r\nZoneId=3\r\nReferrerUrl=about:safetorrent\r\n"
ZONE = ":Zone.Identifier"
NO_INDEX = 0x2000
INVALID = c.c_void_p(-1).value


class Stream(c.Structure):
    """WIN32_FIND_STREAM_DATA."""

    _fields_ = (("size", c.c_longlong), ("name", c.c_wchar * 296))


def kernel() -> Any:
    """Load system APIs with pointer-sized handle results."""
    win: Any = c
    lib = win.WinDLL("kernel32", use_last_error=True)
    lib.FindFirstStreamW.restype = lib.CreateFileW.restype = c.c_void_p
    return lib


def streams(path: Path) -> set[str]:
    """Enumerate ADS without parsing shell output. Directories need not have a data stream."""
    win: Any = c
    lib = kernel()
    stream = Stream()
    handle = c.c_void_p(lib.FindFirstStreamW(str(path), 0, c.byref(stream), 0))
    result = set()
    if handle.value != INVALID:
        try:
            while True:
                result.add(stream.name)
                if not lib.FindNextStreamW(handle, c.byref(stream)):
                    break
        finally:
            error = win.get_last_error()
            lib.FindClose(handle)
    else:
        error = win.get_last_error()
    if error != 38:  # ERROR_HANDLE_EOF
        raise OSError(error, "cannot enumerate NTFS streams")
    return result - {"::$DATA"}


def attributes(info: Any) -> int:
    """Windows-only attribute bits on os.stat_result."""
    return int(info.st_file_attributes)


def plain(path: Path) -> os.stat_result:
    """Reject links, reparse points, devices and multiply linked regular files."""
    info = path.lstat()
    if attributes(info) & stat.FILE_ATTRIBUTE_REPARSE_POINT or not (
        stat.S_ISDIR(info.st_mode) or (stat.S_ISREG(info.st_mode) and info.st_nlink == 1)
    ):
        raise ValueError("unsafe_ntfs_object")
    return info


def volume(folder: Path) -> None:
    """Require a local NTFS directory with no reparse ancestors."""
    if not folder.is_absolute() or len(folder.drive) != 2 or folder == Path(folder.anchor):
        raise ValueError("local_directory_required")
    for p in (*reversed(folder.parents), folder):
        if not stat.S_ISDIR(plain(p).st_mode):
            raise ValueError("non_directory")
    fs = c.create_unicode_buffer(32)
    lib = kernel()
    if (
        lib.GetDriveTypeW(folder.anchor) not in (2, 3)
        or not lib.GetVolumeInformationW(folder.anchor, None, 0, None, None, None, fs, len(fs))
        or fs.value != "NTFS"
    ):
        raise ValueError("local_ntfs_required")


def digest(path: Path) -> str:
    """Hash file data without its streams."""
    h = hashlib.sha256()
    with path.open("rb") as src:
        for chunk in iter(lambda: src.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def check(path: Path, row: policy.Row) -> None:
    """Revalidate both data and metadata on the actual copy."""
    info = plain(path)
    if info.st_size != row["size"] or digest(path) != row["sha256"]:
        raise ValueError("identity_changed")
    if (
        streams(path) != {ZONE + ":$DATA"}
        or Path(str(path) + ZONE).read_bytes() != MARK
        or not attributes(info) & NO_INDEX
    ):
        raise ValueError("internet_mark_invalid")


def mark(path: Path) -> None:
    """Set indexing protection and create a fresh, exclusive Zone.Identifier."""
    info = plain(path)
    if streams(path):
        raise ValueError("unexpected_stream")
    if not kernel().SetFileAttributesW(str(path), attributes(info) | NO_INDEX):
        raise OSError("cannot disable indexing")
    if stat.S_ISREG(info.st_mode):
        with Path(str(path) + ZONE).open("xb") as zone:
            zone.write(MARK)


def tree(root: Path, rows: list[policy.Row]) -> None:
    """Check all directories and files. Reject extras before descent into any directory."""
    expected = {f["path"]: f for f in rows}
    dirs = {p.as_posix() for rel in expected for p in Path(rel).parents if p != Path(".")}
    pending = [root]
    while pending:
        path = pending.pop()
        rel = path.relative_to(root.parent).as_posix()
        info = plain(path)
        if rel in dirs and stat.S_ISDIR(info.st_mode):
            if streams(path) or not attributes(info) & NO_INDEX:
                raise ValueError("directory_metadata_changed")
            pending.extend(path.iterdir())
            dirs.remove(rel)
        elif rel in expected and stat.S_ISREG(info.st_mode):
            check(path, expected.pop(rel))
        else:
            raise ValueError("unexpected_file")
    if expected or dirs:
        raise ValueError("missing_file")


def copy(source: Path, stage: Path, rows: list[policy.Row]) -> Path:
    """Copy only unnamed bytes from verified WSL files, never inheriting metadata."""
    policy.paths([row["path"] for row in rows])
    roots = {row["path"].split("/")[0] for row in rows}
    if len(roots) != 1 or any(stage.iterdir()):
        raise ValueError("invalid_stage")
    for row in rows:
        rel = row["path"]
        dest = stage / rel
        for parent in reversed(dest.relative_to(stage).parents):
            if parent != Path(".") and not (stage / parent).exists():
                (stage / parent).mkdir()
                mark(stage / parent)
        with (source / rel).open("rb") as src, dest.open("xb") as dst:
            shutil.copyfileobj(src, dst, 1 << 20)
        mark(dest)
    root = stage / str(roots.pop())
    tree(root, rows)
    return root


@contextmanager
def locked(path: Path) -> Iterator[None]:
    """Keep a read handle denying writers and allowing same-volume rename."""
    lib = kernel()
    handle = c.c_void_p(lib.CreateFileW(str(path), 0x80000000, 5, None, 3, 0x02200000, None))
    if handle.value == INVALID:
        raise OSError("cannot lock staged file")
    try:
        yield
    finally:
        lib.CloseHandle(handle)


def atomic_json(path: Path, data: policy.Row) -> None:
    """Replace only the app's own journal, never a published file."""
    tmp = path.with_suffix(".tmp")
    with tmp.open("w", encoding="ascii") as output:
        json.dump(data, output)
        output.flush()
        os.fsync(output.fileno())
    tmp.replace(path)


def publish(root: Path, folder: Path, rows: list[policy.Row], journal: Path) -> None:
    """Recover a committed rename only with the same NTFS file ID and fresh checks."""
    dest = folder / root.name
    volume(folder)
    if folder.drive != root.drive:
        raise ValueError("different_volume")
    with locked(root), ExitStack() as stack:
        for row in rows:
            stack.enter_context(locked(root.parent / row["path"]))
        tree(root, rows)
        record = {
            "destination": str(dest),
            "inode": root.stat().st_ino,
            "files": [[r["path"], r["sha256"], r["size"]] for r in rows],
        }
        if os.path.lexists(dest):
            if not journal.exists():
                raise FileExistsError("destination_occupied")
            previous = json.loads(journal.read_text())
            if previous != {**record, "inode": plain(dest).st_ino}:
                raise ValueError("destination_occupied")
            tree(dest, rows)
            return
        atomic_json(journal, record)
        # Windows refuses to rename a directory with open child handles.
        # Keep the parent handle and exclusive workspace lock through the move.
        if root.is_dir():
            stack.close()
        root.rename(dest)  # Win32 MoveFileExW without MOVEFILE_REPLACE_EXISTING.
        try:
            tree(dest, rows)
            if plain(dest).st_ino != record["inode"]:
                raise ValueError("identity_changed")
        except (ValueError, OSError):
            if plain(dest).st_ino == record["inode"]:
                dest.rename(root)
            raise


@contextmanager
def workspace(folder: Path, op: str) -> Iterator[Path]:
    """Serialize native operations and recover abandoned private staging directories."""
    msvcrt: Any = importlib.import_module("msvcrt")

    base = Path(os.environ["LOCALAPPDATA"])
    if folder.drive != base.drive:
        base = Path(folder.anchor)
    home = base / "SafeTorrent-private"
    volume(folder)
    evidence.call("private", home)
    volume(home)
    if home == folder or home in folder.parents or folder in home.parents:
        raise ValueError("stage_overlaps_destination")
    with (home / "lock").open("a+b") as lock:
        msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
        for old in home.glob("op-*"):
            plain(old)
            if old.is_dir() and re.fullmatch("op-[a-f0-9]{32}", old.name):
                shutil.rmtree(old)
        stage = home / ("op-" + op)
        stage.mkdir()
        mark(stage)
        try:
            yield stage
        finally:
            shutil.rmtree(stage)
