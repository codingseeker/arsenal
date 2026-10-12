"""Filesystem usage reporting for `arsenal linux disk`."""

from __future__ import annotations

import re
import shutil
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from arsenal.core.logging import get_logger

MOUNTS_FILE = Path("/proc/self/mounts")
_OCTAL_TRIPLE = re.compile(r"\\([0-7]{3})")

logger = get_logger("linux.disk")


@dataclass(frozen=True)
class Mount:
    """A parsed mount entry with explicit identity fields."""

    source: str | None
    mountpoint: str
    fstype: str | None


def decode_field(field: str) -> str:
    """Decode mount(8) style octal escapes in a mount field."""
    decoded = _OCTAL_TRIPLE.sub(
        lambda match: chr(int(match.group(1), 8)), field
    )
    return decoded.replace("\\\\", "\\")


def parse_mounts(text: str) -> list[Mount]:
    """Parse /proc/self/mounts style lines into Mount entries."""
    mounts: list[Mount] = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        fields = line.split()
        if len(fields) < 4:
            logger.warning("skipping malformed mount line: %r", line)
            continue
        mounts.append(
            Mount(
                source=decode_field(fields[0]),
                mountpoint=decode_field(fields[1]),
                fstype=fields[2],
            )
        )
    return mounts


def read_default_mounts() -> list[Mount]:
    """Read mount entries from /proc/self/mounts with a root fallback."""
    if not MOUNTS_FILE.exists():
        return [Mount(None, "/", None)]
    try:
        contents = MOUNTS_FILE.read_text(encoding="utf-8")
    except OSError:
        return [Mount(None, "/", None)]
    mounts = parse_mounts(contents)
    if not mounts:
        return [Mount(None, "/", None)]
    return mounts


def select_mounts(
    mounts: Sequence[Mount],
    include_all: bool = False,
    requested: Sequence[str] = (),
) -> list[Mount]:
    """Select mounts to report while keeping identity explicit.

    Device-backed mounts (/dev/...) are reported by default; `include_all`
    adds every entry from the mount list. Explicitly requested mount points
    are always appended. An empty selection falls back to the root mount.
    """
    seen: set[str] = set()
    selected: list[Mount] = []
    for mount in mounts:
        if mount.mountpoint in seen:
            continue
        is_device_backed = mount.source is not None and mount.source.startswith("/dev/")
        if include_all or is_device_backed:
            selected.append(mount)
            seen.add(mount.mountpoint)
    for mountpoint in requested:
        if mountpoint in seen:
            continue
        selected.append(Mount(None, mountpoint, None))
        seen.add(mountpoint)
    if not selected:
        root = next((mount for mount in mounts if mount.mountpoint == "/"), None)
        selected.append(root if root is not None else Mount(None, "/", None))
    selected.sort(key=lambda mount: mount.mountpoint)
    return selected


def _usage_entry(mount: Mount) -> dict[str, object]:
    entry: dict[str, object] = {
        "source": mount.source,
        "mountpoint": mount.mountpoint,
        "fstype": mount.fstype,
    }
    try:
        usage = shutil.disk_usage(mount.mountpoint)
    except OSError as exc:
        entry.update(
            {
                "total": None,
                "used": None,
                "available": None,
                "used_percent": None,
                "error": str(exc),
            }
        )
        return entry
    total = usage.total
    used = usage.used
    available = usage.free
    used_percent = round(used / total * 100.0, 1) if total else None
    entry.update(
        {
            "total": total,
            "used": used,
            "available": available,
            "used_percent": used_percent,
            "error": None,
        }
    )
    return entry


def collect(
    mounts: Sequence[Mount] | None = None,
    include_all: bool = False,
    requested: Sequence[str] = (),
) -> list[dict[str, object]]:
    """Collect usage for each selected mount, reporting per-mount errors."""
    sources = list(mounts) if mounts is not None else read_default_mounts()
    selected = select_mounts(sources, include_all=include_all, requested=requested)
    return [_usage_entry(mount) for mount in selected]