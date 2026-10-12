"""Candidate extraction from local JavaScript files for `arsenal recon js`.

Extraction is regex-based and never executes JavaScript. Results are labelled
candidates: finding a string does not mean the referenced endpoint exists or
is reachable.
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from pathlib import Path

from arsenal.core.errors import InputError

MAX_JS_BYTES = 10_000_000

_ABS_URL_RE = re.compile(r"(?i)\b(https?://[^\s<>'\"`\\]+)")
_TRAILING = set(".,;:!?)]}'\"`")

_PATH_SEGMENT = r"[A-Za-z0-9._~%+:@&()*\-]"
_PATH_RE = re.compile(
    rf"/{_PATH_SEGMENT}+(?:/{_PATH_SEGMENT}+)+(?:\?[A-Za-z0-9_=%&+\-~.!#]*)?"
)

_TOKEN_RE = re.compile(r"""(['"`])([^'"`\s]{2,})\1""")


def read_js_file(path: Path) -> tuple[str, bool, int]:
    """Read one JavaScript file within size limits.

    Returns (text, encoding_error, size). Encoding errors are reported rather
    than fatal; the text is decoded with replacement characters so extraction
    can still proceed safely.
    """
    try:
        size = path.stat().st_size
    except OSError as exc:
        raise InputError(f"cannot read input file {path}: {exc}") from None
    if size > MAX_JS_BYTES:
        raise InputError(
            f"input file {path} is {size} bytes (limit {MAX_JS_BYTES})"
        )
    try:
        data = path.read_bytes()
    except OSError as exc:
        raise InputError(f"cannot read input file {path}: {exc}") from None
    try:
        return data.decode("utf-8-sig"), False, size
    except UnicodeDecodeError:
        return data.decode("utf-8", errors="replace"), True, size


def _clean_url(raw: str) -> str:
    value = raw
    while value and value[-1] in _TRAILING:
        value = value[:-1]
    return value


def _looks_like_endpoint(token: str) -> bool:
    first = token.lstrip("/").split("/", 1)[0]
    if first == "api":
        return True
    if first == "graphql":
        return True
    return len(first) > 1 and first.startswith("v") and first[1:].isdigit()


def extract_urls(text: str) -> list[str]:
    """Extract absolute HTTP(S) URLs from JavaScript text."""
    urls: set[str] = set()
    for match in _ABS_URL_RE.finditer(text):
        url = _clean_url(match.group(0))
        if url:
            urls.add(url)
    return sorted(urls)


def extract_paths(text: str, exclude: Sequence[tuple[int, int]] = ()) -> list[str]:
    """Extract root-relative paths with at least two segments.

    Matches overlapping the spans of absolute URLs are skipped so a URL such
    as ``https://api.example.com/v1`` does not also yield ``/api.example.com/v1``.
    """
    paths: set[str] = set()
    for match in _PATH_RE.finditer(text):
        start, end = match.span()
        if any(start < stop and end > start_ for start_, stop in exclude):
            continue
        paths.add(match.group(0))
    return sorted(paths)


def extract_endpoints(text: str) -> list[str]:
    """Extract clearly API-looking quoted string tokens."""
    endpoints: set[str] = set()
    for _, token in _TOKEN_RE.findall(text):
        if _looks_like_endpoint(token):
            endpoints.add(token if token.startswith("/") else "/" + token)
    return sorted(endpoints)


def extract(text: str) -> dict[str, list[str]]:
    """Extract all candidate categories from one JavaScript text blob."""
    url_spans = [match.span() for match in _ABS_URL_RE.finditer(text)]
    return {
        "urls": extract_urls(text),
        "paths": extract_paths(text, exclude=url_spans),
        "endpoints": extract_endpoints(text),
    }


def collect(paths: Sequence[Path]) -> dict[str, object]:
    """Analyze local JavaScript files, returning a JSON-ready payload."""
    files: list[dict[str, object]] = []
    all_urls: set[str] = set()
    all_paths: set[str] = set()
    all_endpoints: set[str] = set()
    for path in sorted(Path(item) for item in paths):
        text, encoding_error, size = read_js_file(path)
        found = extract(text)
        for value in found["urls"]:
            all_urls.add(value)
        for value in found["paths"]:
            all_paths.add(value)
        for value in found["endpoints"]:
            all_endpoints.add(value)
        files.append(
            {
                "path": str(path),
                "bytes": size,
                "encoding_error": encoding_error,
                "urls": len(found["urls"]),
                "paths": len(found["paths"]),
                "endpoints": len(found["endpoints"]),
            }
        )
    urls = sorted(all_urls)
    paths = sorted(all_paths)
    endpoints = sorted(all_endpoints)
    return {
        "files": files,
        "urls": urls,
        "paths": paths,
        "endpoints": endpoints,
        "total": {
            "urls": len(urls),
            "paths": len(paths),
            "endpoints": len(endpoints),
        },
        "note": (
            "Candidates are extracted from source text and are not verified "
            "to exist or be reachable."
        ),
    }