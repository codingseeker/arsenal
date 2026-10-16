"""File and directory metadata collection for `arsenal fs info`.

Read-only: stats and resolves symlinks without following them for type
detection. Unreadable entries are reported with their error, never fatal.
"""

from __future__ import annotations

import grp
import os
import pwd
from collections.abc import Sequence
from datetime import datetime, timezone
from pathlib import Path

from arsenal.core.errors import InputError


def _owner_group(stat_result: os.stat_result) -> tuple[str | None, str | None]:
    try:
        owner = pwd.getpwuid(stat_result.st_uid).pw_name
    except KeyError:
        owner = None
    try:
        group = grp.getgrgid(stat_result.st_gid).gr_name
    except KeyError:
        group = None
    return owner, group


def _iso(timestamp: float | None) -> str | None:
    if timestamp is None:
        return None
    return datetime.fromtimestamp(timestamp, tz=timezone.utc).isoformat()


def _describe(path: Path) -> dict[str, object]:
    entry: dict[str, object] = {"path": str(path), "error": None}
    try:
        stat_result = path.lstat()
    except OSError as exc:
        entry["error"] = str(exc)
        return entry
    if path.is_symlink():
        entry["type"] = "symlink" if path.exists() else "symlink (broken)"
    elif path.is_dir():
        entry["type"] = "directory"
    elif path.is_file():
        entry["type"] = "file"
    else:
        entry["type"] = "other"
    entry["size"] = stat_result.st_size
    entry["mode"] = oct(stat_result.st_mode & 0o7777)
    owner, group = _owner_group(stat_result)
    entry["owner"] = owner
    entry["group"] = group
    entry["uid"] = stat_result.st_uid
    entry["gid"] = stat_result.st_gid
    entry["inode"] = stat_result.st_ino
    entry["nlink"] = stat_result.st_nlink
    entry["modified"] = _iso(stat_result.st_mtime)
    entry["accessed"] = _iso(stat_result.st_atime)
    entry["changed"] = _iso(stat_result.st_ctime)
    if path.is_symlink():
        entry["symlink_target"] = os.readlink(path)
    return entry


def collect(paths: Sequence[Path]) -> dict[str, object]:
    """Collect metadata for each path, returning a JSON-ready payload."""
    entries = [_describe(path) for path in paths]
    failures = [entry for entry in entries if entry["error"] is not None]
    return {
        "ok": not failures,
        "command": "fs info",
        "entries": entries,
        "count": len(entries),
        "failures": len(failures),
    }
