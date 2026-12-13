"""Shared terminal presentation layer used by every command.

Three output modes are supported consistently:

- ``TERMINAL``: structured sections, tables, and status markers, colored
  when the output stream is interactive.
- ``PLAIN``: the same structure without ANSI escape sequences.
- ``JSON``: deterministic, machine-readable documents with stable field
  names and predictable types. JSON never contains banners, progress
  indicators, or status text mixed into the document.

Diagnostics go to stderr; stdout carries command results only. Color follows
``NO_COLOR`` and ``TERM``, is disabled automatically when stdout is piped,
and can be forced off with ``--no-color``.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import sys
from collections.abc import Sequence

TERMINAL = "terminal"
PLAIN = "plain"
JSON = "json"
SARIF = "sarif"
SUPPORTED_FORMATS = (TERMINAL, PLAIN, JSON)
LEGACY_FORMAT_ALIASES = {"text": TERMINAL}

DEFAULT_TERMINAL_WIDTH = 80
MIN_COLUMN_WIDTH = 8
TABLE_GAP = 2

_ESCAPES = {
    "ok": "\033[32m",
    "fail": "\033[31m",
    "warn": "\033[33m",
    "error": "\033[31m",
    "warning": "\033[33m",
    "info": "\033[36m",
    "heading": "\033[1m",
    "strong": "\033[1m",
    "dim": "\033[2m",
    "accent": "\033[36m",
}
_RESET = "\033[0m"

_color_forced: bool | None = None


def normalize_format(value: str, source: str = "output format") -> str:
    """Map a requested format name to a supported format.

    The legacy ``text`` name is accepted and mapped to ``terminal`` so older
    invocations and configuration files keep working.
    """
    if not isinstance(value, str):
        raise ValueError(f"unsupported {source}: {value!r}")
    candidate = value.strip().lower()
    if candidate in SUPPORTED_FORMATS:
        return candidate
    if candidate in LEGACY_FORMAT_ALIASES:
        return LEGACY_FORMAT_ALIASES[candidate]
    allowed = ", ".join(SUPPORTED_FORMATS)
    raise ValueError(f"unsupported {source}: {value!r} (choose from {allowed})")


def terminal_width() -> int:
    """Return the usable terminal width, falling back to 80 columns."""
    return max(shutil.get_terminal_size((DEFAULT_TERMINAL_WIDTH, 24)).columns, 40)


def color_enabled() -> bool:
    """Report whether ANSI color escapes may be emitted."""
    if _color_forced is not None:
        return _color_forced
    if os.environ.get("NO_COLOR"):
        return False
    if os.environ.get("TERM") == "dumb":
        return False
    return sys.stdout.isatty()


def set_color_enabled(enabled: bool | None) -> None:
    """Force color on or off; ``None`` restores automatic detection."""
    global _color_forced
    _color_forced = enabled


def style(text: str, kind: str) -> str:
    """Style text for the terminal when color is enabled."""
    if not color_enabled() or kind not in _ESCAPES:
        return text
    return f"{_ESCAPES[kind]}{text}{_RESET}"


def status_marker(ok: bool) -> str:
    """Return the fixed-width status marker used in check listings."""
    marker = "ok" if ok else "fail"
    return style(f"{marker:>4}", "ok" if ok else "fail")


def heading(text: str) -> str:
    """Render a section heading."""
    return style(text, "heading")


def dim(text: str) -> str:
    """Render secondary text."""
    return style(text, "dim")


def truncate(text: str, width: int, ellipsis: str = "…") -> str:
    """Truncate text to width, keeping the start and an ellipsis marker."""
    if width <= 0:
        return ""
    if len(text) <= width:
        return text
    if width <= len(ellipsis):
        return text[:width]
    return text[: width - len(ellipsis)] + ellipsis


def format_kv(rows: Sequence[tuple[str, str]], indent: int = 0) -> str:
    """Render aligned ``label  value`` pairs."""
    if not rows:
        return ""
    width = max(len(label) for label, _ in rows)
    prefix = " " * indent
    return "\n".join(f"{prefix}{label:<{width}}  {value}" for label, value in rows)


def format_table(
    headers: Sequence[str],
    rows: Sequence[Sequence[str]],
    max_width: int | None = None,
) -> str:
    """Render aligned columns capped to the terminal width.

    Cells are left-justified to the widest value in their column and joined
    with two spaces. When the natural width exceeds ``max_width`` (the
    terminal width by default), the widest columns are truncated with an
    ellipsis until the table fits. A dash row separates header from data.
    """
    limit = max_width if max_width is not None else terminal_width()
    text_rows = [tuple(str(cell) for cell in row) for row in rows]
    widths = [len(header) for header in headers]
    for row in text_rows:
        for index, cell in enumerate(row):
            if index < len(widths):
                widths[index] = max(widths[index], len(cell))
    overflow = sum(widths) + TABLE_GAP * (len(widths) - 1) - limit
    if overflow > 0:
        widths = _shrink_columns(widths, overflow)
        text_rows = [
            tuple(
                truncate(cell, widths[index]) if len(cell) > widths[index] else cell
                for index, cell in enumerate(row)
                if index < len(widths)
            )
            for row in text_rows
        ]
    separator = " " * TABLE_GAP
    lines = [
        separator.join(cell.ljust(widths[index]) for index, cell in enumerate(headers)),
        separator.join("-" * width for width in widths),
    ]
    for row in text_rows:
        lines.append(
            separator.join(
                cell.ljust(widths[index])
                for index, cell in enumerate(row)
                if index < len(widths)
            )
        )
    return "\n".join(lines)


def _shrink_columns(widths: list[int], overflow: int) -> list[int]:
    """Reduce column widths, widest first, until the overflow is covered."""
    remaining = overflow
    while remaining > 0:
        widest = max(range(len(widths)), key=lambda index: widths[index])
        if widths[widest] <= MIN_COLUMN_WIDTH:
            break
        widths[widest] -= 1
        remaining -= 1
    return widths


_SIZE_UNITS = ("B", "K", "M", "G", "T", "P")


def human_size(value: float | int | None) -> str:
    """Format a byte count as a human-readable string.

    Returns "-" for unknown values.
    """
    if value is None:
        return "-"
    amount = float(value)
    for unit in _SIZE_UNITS:
        if abs(amount) < 1024.0 or unit == _SIZE_UNITS[-1]:
            if unit == "B":
                return f"{int(amount)}B"
            return f"{amount:.1f}{unit}"
        amount /= 1024.0
    return "-"


def human_duration(seconds: float | int | None) -> str:
    """Format a duration in seconds for humans; ``-`` when unknown."""
    if seconds is None:
        return "-"
    amount = float(seconds)
    if amount < 0:
        return "-"
    if amount < 1:
        return f"{round(amount * 1000)}ms"
    if amount < 60:
        return f"{amount:.2f}s"
    if amount < 3600:
        minutes, secs = divmod(int(amount), 60)
        return f"{minutes}m {secs}s"
    hours, remainder = divmod(int(amount), 3600)
    minutes = remainder // 60
    return f"{hours}h {minutes}m"


def render_json(data: object) -> str:
    """Render data as deterministic, human-readable JSON."""
    return json.dumps(data, indent=2, sort_keys=True, ensure_ascii=False)


def emit_json(data: object) -> None:
    """Print a JSON document to stdout."""
    print(render_json(data))


def emit_text(text: str) -> None:
    """Print text output to stdout."""
    print(text)


_ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")


def emit(payload: object, text: str, output_format: str) -> None:
    """Emit a command result in the requested output mode.

    JSON output is a document on stdout; ``plain`` guarantees an ANSI-free
    rendering of the text even when color would otherwise be enabled.
    """
    if output_format == JSON:
        emit_json(payload)
    elif output_format == PLAIN:
        emit_text(_ANSI_RE.sub("", text))
    else:
        emit_text(text)


def emit_bytes(data: bytes) -> None:
    """Write raw bytes to stdout without altering them."""
    stream = sys.stdout.buffer
    stream.write(data)
    stream.flush()


def emit_error(
    message: str,
    output_format: str = PLAIN,
    error_type: str = "error",
) -> None:
    """Emit an expected error through the channel for the output mode.

    JSON mode carries a documented error object on stdout so pipelines can
    parse it; other modes use stderr so stdout stays clean.
    """
    if output_format == JSON:
        emit_json(
            {"ok": False, "error": {"type": error_type, "message": message}}
        )
    else:
        print(f"error: {message}", file=sys.stderr)
