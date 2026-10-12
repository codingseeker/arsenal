"""Hexadecimal dumps with configurable offsets and limits.

Read-only and bounded: a dump never reads more than the requested limit (or
the file size). Offsets past the end of the file yield an empty dump with an
explicit note rather than an error.
"""

from __future__ import annotations

from pathlib import Path

from arsenal.core.errors import InputError

DEFAULT_LIMIT = 4096
MAX_LIMIT = 1_048_576
BYTES_PER_LINE = 16


def _ascii_column(data: bytes) -> str:
    return "".join(chr(byte) if 32 <= byte < 127 else "." for byte in data)


def _dump_lines(data: bytes, offset: int) -> list[dict[str, object]]:
    lines = []
    for position in range(0, len(data), BYTES_PER_LINE):
        chunk = data[position : position + BYTES_PER_LINE]
        hex_left = " ".join(f"{byte:02x}" for byte in chunk[:8])
        hex_right = " ".join(f"{byte:02x}" for byte in chunk[8:])
        hex_column = f"{hex_left:<23}  {hex_right}"
        padding = "   " * (BYTES_PER_LINE - len(chunk))
        lines.append(
            {
                "offset": offset + position,
                "hex": hex_column + padding,
                "ascii": _ascii_column(chunk),
            }
        )
    return lines


def collect(
    path: Path,
    offset: int = 0,
    length: int = DEFAULT_LIMIT,
) -> dict[str, object]:
    """Dump a byte range of a file, returning a JSON-ready payload."""
    if offset < 0:
        raise InputError(f"offset must be at least 0, got {offset}")
    if length < 0:
        raise InputError(f"length must be at least 0, got {length}")
    if length > MAX_LIMIT:
        raise InputError(f"length {length} exceeds the limit of {MAX_LIMIT}")
    try:
        size = path.stat().st_size
    except OSError as exc:
        raise InputError(f"cannot read file {path}: {exc}") from None
    if offset >= size:
        return {
            "path": str(path),
            "offset": offset,
            "size": size,
            "dumped_bytes": 0,
            "truncated": False,
            "lines": [],
            "note": f"offset {offset} is at or past the end of the {size}-byte file",
        }
    try:
        with path.open("rb") as handle:
            handle.seek(offset)
            data = handle.read(length)
    except OSError as exc:
        raise InputError(f"cannot read file {path}: {exc}") from None
    lines = _dump_lines(data, offset)
    return {
        "path": str(path),
        "offset": offset,
        "size": size,
        "dumped_bytes": len(data),
        "truncated": len(data) == length and offset + length < size,
        "lines": lines,
    }
