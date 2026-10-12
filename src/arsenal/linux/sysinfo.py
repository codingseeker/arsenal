"""System information collection for `arsenal linux sysinfo`."""

from __future__ import annotations

import platform
from pathlib import Path

UPTIME_FILE = Path("/proc/uptime")


def _read_uptime_seconds() -> float | None:
    """Return uptime in seconds from /proc/uptime, or None when unavailable."""
    if not UPTIME_FILE.exists():
        return None
    try:
        contents = UPTIME_FILE.read_text(encoding="ascii")
    except OSError:
        return None
    try:
        return float(contents.split(None, 1)[0])
    except (IndexError, ValueError):
        return None


def format_uptime(uptime_seconds: float | None) -> str:
    """Format uptime as human-friendly text, or \"unavailable\"."""
    if uptime_seconds is None:
        return "unavailable"
    seconds = int(uptime_seconds)
    days, remainder = divmod(seconds, 86400)
    hours, remainder = divmod(remainder, 3600)
    minutes, secs = divmod(remainder, 60)
    if days:
        return f"{days}d {hours:02d}:{minutes:02d}:{secs:02d}"
    if hours:
        return f"{hours}:{minutes:02d}:{secs:02d}"
    return f"{minutes}m {secs}s"


def collect() -> dict[str, object]:
    """Collect read-only system information for the local host."""
    return {
        "hostname": platform.node() or None,
        "os": {
            "system": platform.system() or None,
            "release": platform.release() or None,
            "version": platform.version() or None,
            "machine": platform.machine() or None,
        },
        "python": {"version": platform.python_version()},
        "uptime_seconds": _read_uptime_seconds(),
    }