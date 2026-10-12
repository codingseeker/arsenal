"""URL normalization and filtering for `arsenal recon urls`."""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from urllib.parse import urlsplit, urlunsplit

from arsenal.core.errors import InputError
from arsenal.recon.hostname import parse_hostname

SUPPORTED_SCHEMES = ("http", "https")
DEFAULT_PORTS = {"http": 80, "https": 443}


def normalize_url(raw: str) -> str:
    """Normalize one HTTP(S) URL, raising InputError on invalid input.

    Lower-cases the scheme and hostname, strips the default port, removes the
    fragment, and preserves the path and query verbatim (order and content are
    never reordered or discarded).
    """
    text = raw.strip()
    if any(char.isspace() or ord(char) < 32 for char in text):
        raise InputError(
            f"invalid URL {raw!r}: contains whitespace or control characters"
        )
    try:
        split = urlsplit(text)
    except ValueError as exc:
        raise InputError(f"invalid URL {raw!r}: {exc}") from None
    scheme = split.scheme.lower()
    if scheme not in SUPPORTED_SCHEMES:
        label = split.scheme or "(none)"
        raise InputError(
            f"invalid URL {raw!r}: unsupported scheme {label!r} (only http/https)"
        )
    if split.username is not None or split.password is not None:
        raise InputError(
            f"invalid URL {raw!r}: userinfo credentials are not supported"
        )
    try:
        port = split.port
    except ValueError as exc:
        raise InputError(f"invalid URL {raw!r}: {exc}") from None
    try:
        hostname = parse_hostname(split.hostname or "")
    except InputError as exc:
        raise InputError(f"invalid URL {raw!r}: {exc.message}") from None
    host = hostname.canonical
    if port is None or port == DEFAULT_PORTS[scheme]:
        netloc = host
    else:
        netloc = f"{host}:{port}"
    return urlunsplit((scheme, netloc, split.path, split.query, ""))


def hostname_matches(hostname: str, rule: str) -> bool:
    """True when a hostname equals a rule or is a subdomain of one."""
    rule = rule.strip().lower().rstrip(".")
    return hostname == rule or hostname.endswith("." + rule)


def extension_of(url: str) -> str | None:
    """Return the lower-cased extension of the final path segment, if any."""
    path = urlsplit(url).path
    last = path.rstrip("/").rsplit("/", 1)[-1]
    if "." not in last:
        return None
    return last.rsplit(".", 1)[-1].lower()


def apply_filters(
    urls: Sequence[str],
    hosts: Iterable[str] = (),
    extensions: Iterable[str] = (),
    with_query: bool = False,
) -> tuple[list[str], int]:
    """Keep URLs matching every active filter, counting dropped entries."""
    host_rules = tuple(sorted({host.strip().lower().rstrip(".") for host in hosts if host}))
    ext_rules = tuple(
        sorted({ext.strip().lower().lstrip(".") for ext in extensions if ext})
    )
    kept: list[str] = []
    dropped = 0
    for url in urls:
        split = urlsplit(url)
        host = (split.hostname or "").lower()
        if host_rules and not any(hostname_matches(host, rule) for rule in host_rules):
            dropped += 1
            continue
        if ext_rules and extension_of(url) not in ext_rules:
            dropped += 1
            continue
        if with_query and not split.query:
            dropped += 1
            continue
        kept.append(url)
    return kept, dropped


def collect(
    raw_urls: Sequence[str],
    source: str,
    hosts: Iterable[str] = (),
    extensions: Iterable[str] = (),
    with_query: bool = False,
) -> dict[str, object]:
    """Normalize, deduplicate, and filter URL input into a JSON-ready payload."""
    normalized: list[str] = []
    invalid: list[dict[str, str]] = []
    seen: set[str] = set()
    for raw in raw_urls:
        try:
            url = normalize_url(raw)
        except InputError as exc:
            invalid.append({"input": raw, "reason": exc.message})
            continue
        if url in seen:
            continue
        seen.add(url)
        normalized.append(url)
    normalized.sort()
    filtered, dropped = apply_filters(normalized, hosts, extensions, with_query)
    return {
        "source": source,
        "urls": filtered,
        "count": len(filtered),
        "filtered_out": dropped,
        "filters": {
            "host": sorted({h.strip().lower().rstrip(".") for h in hosts if h}),
            "extension": sorted({e.strip().lower().lstrip(".") for e in extensions if e}),
            "with_query": bool(with_query),
        },
        "invalid": invalid,
        "invalid_count": len(invalid),
    }