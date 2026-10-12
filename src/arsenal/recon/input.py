"""Bounded input reading for recon commands."""

from __future__ import annotations

from pathlib import Path

from arsenal.core.errors import InputError

MAX_INPUT_BYTES = 1_000_000
MAX_INPUT_LINES = 100_000


def read_file_text(path: Path) -> str:
    """Read a UTF-8 text file within size limits, raising InputError on failure."""
    try:
        size = path.stat().st_size
    except OSError as exc:
        raise InputError(f"cannot read input file {path}: {exc}") from None
    if size > MAX_INPUT_BYTES:
        raise InputError(
            f"input file {path} is {size} bytes (limit {MAX_INPUT_BYTES})"
        )
    try:
        return path.read_text(encoding="utf-8")
    except UnicodeDecodeError as exc:
        raise InputError(f"input file {path} is not valid UTF-8: {exc}") from None
    except OSError as exc:
        raise InputError(f"cannot read input file {path}: {exc}") from None


def read_lines(text: str) -> list[str]:
    """Return non-blank, stripped lines within the line-count limit."""
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    if len(lines) > MAX_INPUT_LINES:
        raise InputError(
            f"input has {len(lines)} non-empty lines (limit {MAX_INPUT_LINES})"
        )
    return lines