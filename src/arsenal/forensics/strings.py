"""Printable string extraction from local files.

Read-only and bounded: extraction stops after the string-count limit and
reports truncation explicitly, so a large file never produces unbounded
output. Strings crossing read-chunk boundaries are tracked with their
absolute file offsets.
"""

from __future__ import annotations

import re
from pathlib import Path

from arsenal.core.errors import InputError

DEFAULT_MIN_LENGTH = 4
MAX_STRINGS = 1_000
READ_CHUNK = 1_048_576

_PRINTABLE_RUN_RE = re.compile(rb"[\x20-\x7e]+")


def extract(data: bytes, min_length: int, max_strings: int) -> tuple[list[dict[str, object]], bool]:
    """Extract printable runs from bytes; returns (strings, truncated)."""
    strings: list[dict[str, object]] = []
    for match in _PRINTABLE_RUN_RE.finditer(data):
        start, end = match.span()
        if end == len(data):
            break
        if end - start >= min_length:
            strings.append({"offset": start, "value": match.group(0).decode("ascii")})
            if len(strings) >= max_strings:
                return strings, True
    return strings, False


def collect(
    path: Path,
    min_length: int = DEFAULT_MIN_LENGTH,
    max_strings: int = MAX_STRINGS,
) -> dict[str, object]:
    """Extract printable strings from a file within explicit limits."""
    if min_length < 1:
        raise InputError(f"min_length must be at least 1, got {min_length}")
    if max_strings < 1 or max_strings > MAX_STRINGS:
        raise InputError(f"max_strings must be 1-{MAX_STRINGS}, got {max_strings}")
    try:
        size = path.stat().st_size
    except OSError as exc:
        raise InputError(f"cannot read file {path}: {exc}") from None
    strings: list[dict[str, object]] = []
    truncated = False
    pending = b""
    pending_start = 0
    absolute = 0
    try:
        with path.open("rb") as handle:
            while True:
                chunk = handle.read(READ_CHUNK)
                if not chunk:
                    break
                data = pending + chunk if pending else chunk
                data_start = pending_start if pending else absolute
                found, truncated = extract(data, min_length, max_strings - len(strings))
                for entry in found:
                    strings.append(
                        {
                            "offset": data_start + int(entry["offset"]),
                            "value": entry["value"],
                        }
                    )
                pending = b""
                for match in _PRINTABLE_RUN_RE.finditer(data):
                    start, end = match.span()
                    if end == len(data):
                        pending = data[start:]
                        pending_start = data_start + start
                        break
                absolute += len(chunk)
                if truncated or len(strings) >= max_strings:
                    truncated = True
                    break
    except OSError as exc:
        raise InputError(f"cannot read file {path}: {exc}") from None
    if pending and len(pending) >= min_length and not truncated:
        strings.append({"offset": pending_start, "value": pending.decode("ascii")})
    return {
        "path": str(path),
        "min_length": min_length,
        "size": size,
        "strings": strings,
        "count": len(strings),
        "truncated": truncated,
    }
