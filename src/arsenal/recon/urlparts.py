"""Offline URL and query-string analysis for `arsenal recon urlparts`.

Fully offline: URLs are decomposed into components and query parameters
without any network activity. Input that is not an http(s) URL is reported
as invalid with a reason.
"""

from __future__ import annotations

from collections.abc import Sequence
from urllib.parse import parse_qsl, urlsplit

from arsenal.core.errors import InputError
from arsenal.recon.hostname import parse_hostname


def _analyze(raw: str) -> dict[str, object]:
    entry: dict[str, object] = {"input": raw}
    text = raw.strip()
    try:
        split = urlsplit(text)
    except ValueError as exc:
        entry["valid"] = False
        entry["error"] = f"invalid URL: {exc}"
        return entry
    scheme = split.scheme.lower()
    if scheme not in ("http", "https"):
        label = split.scheme or "(none)"
        entry["valid"] = False
        entry["error"] = f"unsupported scheme {label!r} (only http/https)"
        return entry
    try:
        hostname = parse_hostname(split.hostname or "")
    except InputError as exc:
        entry["valid"] = False
        entry["error"] = exc.message
        return entry
    try:
        port = split.port
    except ValueError as exc:
        entry["valid"] = False
        entry["error"] = f"invalid port: {exc}"
        return entry
    default_port = 443 if scheme == "https" else 80
    effective_port = default_port if port is None else port
    segments = [segment for segment in split.path.split("/") if segment]
    params = parse_qsl(split.query, keep_blank_values=True)
    entry.update(
        {
            "valid": True,
            "scheme": scheme,
            "hostname": hostname.canonical,
            "port": effective_port,
            "default_port": effective_port == default_port,
            "path": split.path,
            "path_segments": segments,
            "path_depth": len(segments),
            "query": split.query,
            "params": [{"name": name, "value": value} for name, value in params],
            "param_count": len(params),
            "fragment": split.fragment or None,
            "error": None,
        }
    )
    return entry


def collect(urls: Sequence[str], source: str) -> dict[str, object]:
    """Analyze each URL, returning a JSON-ready payload."""
    results = [_analyze(url) for url in urls]
    invalid = [entry for entry in results if not entry["valid"]]
    return {
        "source": source,
        "results": results,
        "count": len(results),
        "invalid_count": len(invalid),
    }
