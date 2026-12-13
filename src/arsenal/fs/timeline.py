"""Bounded recent file-activity timeline for `arsenal fs timeline`."""

from __future__ import annotations

import os
import re
import stat
import time
from datetime import datetime, timezone
from pathlib import Path

from arsenal.core.errors import InputError, UsageError
from arsenal.core.output import human_size

DEFAULT_SINCE = "24h"
DEFAULT_SORT = "mtime"
SUPPORTED_SORTS = ("mtime", "ctime")
DEFAULT_MAX_DEPTH = 10
MAX_DEPTH_HARD_CAP = 50
DEFAULT_MAX_ENTRIES = 10_000
MAX_ENTRIES_HARD_CAP = 100_000

_DURATION_RE = re.compile(r"^(\d+)([smhdw])$")
_UNIT_SECONDS = {
    "s": 1,
    "m": 60,
    "h": 3600,
    "d": 86400,
    "w": 604800,
}


def parse_since(value: str) -> int:
    """Parse a duration string such as ``30m``, ``24h``, or ``7d`` into seconds."""
    text = value.strip().lower()
    match = _DURATION_RE.match(text)
    if match is None:
        raise UsageError(
            f"invalid --since duration {value!r} (expected e.g. 30m, 24h, 7d)"
        )
    amount = int(match.group(1))
    unit = match.group(2)
    if amount <= 0:
        raise UsageError(f"--since duration must be positive, got {value!r}")
    return amount * _UNIT_SECONDS[unit]


def _iso_utc(timestamp: float) -> str:
    return datetime.fromtimestamp(timestamp, tz=timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%SZ"
    )


def _entry_type(st_mode: int) -> str:
    if stat.S_ISLNK(st_mode):
        return "symlink"
    if stat.S_ISDIR(st_mode):
        return "directory"
    if stat.S_ISREG(st_mode):
        return "file"
    return "other"


def collect(
    root: Path,
    *,
    since: str = DEFAULT_SINCE,
    sort_by: str = DEFAULT_SORT,
    max_depth: int = DEFAULT_MAX_DEPTH,
    max_entries: int = DEFAULT_MAX_ENTRIES,
    now: float | None = None,
) -> dict[str, object]:
    """Walk ``root`` within bounds and return entries changed within ``since``."""
    if sort_by not in SUPPORTED_SORTS:
        raise UsageError(
            f"invalid --sort {sort_by!r} (choose from {', '.join(SUPPORTED_SORTS)})"
        )
    if max_depth < 0:
        raise UsageError(f"max-depth must be at least 0, got {max_depth}")
    if max_entries < 1:
        raise UsageError(f"max-entries must be at least 1, got {max_entries}")

    since_seconds = parse_since(since)
    bounded_depth = min(max_depth, MAX_DEPTH_HARD_CAP)
    bounded_entries = min(max_entries, MAX_ENTRIES_HARD_CAP)
    reference_now = time.time() if now is None else float(now)
    cutoff = reference_now - since_seconds

    try:
        root_st = os.lstat(root)
    except OSError as exc:
        raise InputError(f"cannot read path {root}: {exc}") from None
    if stat.S_ISLNK(root_st.st_mode):
        raise InputError(f"target path must not be a symlink: {root}")
    if not stat.S_ISDIR(root_st.st_mode):
        raise InputError(f"target path is not a directory: {root}")

    matched: list[dict[str, object]] = []
    errors: list[str] = []
    scanned = 0
    truncated = False

    def _walk(directory: Path, depth: int) -> None:
        nonlocal scanned, truncated
        if truncated or depth > bounded_depth:
            return
        try:
            with os.scandir(directory) as it:
                children = sorted(it, key=lambda item: item.name)
        except OSError as exc:
            errors.append(f"{directory}: {exc}")
            return
        for item in children:
            if truncated:
                return
            if scanned >= bounded_entries:
                truncated = True
                return
            child_path = Path(item.path)
            try:
                st = os.lstat(child_path)
            except OSError as exc:
                errors.append(f"{child_path}: {exc}")
                continue
            scanned += 1
            ts_value = st.st_mtime if sort_by == "mtime" else st.st_ctime
            if ts_value >= cutoff:
                matched.append(
                    {
                        "path": str(child_path),
                        "type": _entry_type(st.st_mode),
                        "mode": oct(stat.S_IMODE(st.st_mode)),
                        "size": st.st_size,
                        "size_human": human_size(st.st_size),
                        "mtime": _iso_utc(st.st_mtime),
                        "ctime": _iso_utc(st.st_ctime),
                        "mtime_epoch": round(st.st_mtime, 6),
                        "ctime_epoch": round(st.st_ctime, 6),
                    }
                )
            if stat.S_ISDIR(st.st_mode) and not stat.S_ISLNK(st.st_mode) and depth < bounded_depth:
                _walk(child_path, depth + 1)

    _walk(root, 0)
    epoch_key = "mtime_epoch" if sort_by == "mtime" else "ctime_epoch"
    matched.sort(key=lambda entry: (-float(entry[epoch_key]), str(entry["path"])))

    return {
        "command": "fs timeline",
        "ok": True,
        "root": str(root),
        "since": since.strip().lower(),
        "since_seconds": since_seconds,
        "cutoff_utc": _iso_utc(cutoff),
        "sort": sort_by,
        "entries": matched,
        "count": len(matched),
        "scanned_entries": scanned,
        "truncated": truncated,
        "errors": errors,
        "error_count": len(errors),
        "limits": {
            "max_depth": bounded_depth,
            "max_entries": bounded_entries,
        },
        "note": (
            "Symlinks are never followed; entries are filtered by "
            f"{sort_by} >= cutoff and sorted newest-first."
        ),
    }
