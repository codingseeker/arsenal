"""HTTP header block parsing for `arsenal recon headers`.

Offline and read-only: parses raw HTTP response dumps (status line plus
header lines) or bare header lines from local input. Nothing is fetched.
"""

from __future__ import annotations

import re

_STATUS_LINE_RE = re.compile(r"^HTTP/\d(?:\.\d)? \d{3}(?: .*)?$")


def parse_header_text(text: str) -> dict[str, object]:
    """Parse a raw header block into a status line and ordered headers."""
    status_line: str | None = None
    headers: list[dict[str, object]] = []
    invalid: list[dict[str, str]] = []
    seen: set[str] = set()
    for lineno, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped:
            continue
        if status_line is None and _STATUS_LINE_RE.match(stripped):
            status_line = stripped
            continue
        name, separator, value = stripped.partition(":")
        if not separator:
            invalid.append({"line": stripped, "reason": "expected 'Name: value'"})
            continue
        key = name.strip().lower()
        if not key:
            invalid.append({"line": stripped, "reason": "empty header name"})
            continue
        headers.append(
            {
                "name": name.strip(),
                "value": value.strip(),
                "duplicate": key in seen,
            }
        )
        seen.add(key)
    return {
        "status_line": status_line,
        "headers": headers,
        "count": len(headers),
        "invalid": invalid,
        "invalid_count": len(invalid),
    }


def collect(text: str, source: str) -> dict[str, object]:
    """Parse header input, returning a JSON-ready payload."""
    payload = parse_header_text(text)
    payload["source"] = source
    return payload
