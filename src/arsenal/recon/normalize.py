"""Hostname canonicalization for `arsenal recon normalize`."""

from __future__ import annotations

from collections.abc import Sequence

from arsenal.core.errors import InputError
from arsenal.recon.hostname import parse_hostname


def collect(hostnames: Sequence[str], source: str) -> dict[str, object]:
    """Canonicalize hostname input, returning a sorted, deduplicated payload."""
    canonical: list[str] = []
    invalid: list[dict[str, str]] = []
    seen: set[str] = set()
    for raw in hostnames:
        try:
            hostname = parse_hostname(raw)
        except InputError as exc:
            invalid.append({"input": raw, "reason": exc.message})
            continue
        if hostname.canonical in seen:
            continue
        seen.add(hostname.canonical)
        canonical.append(hostname.canonical)
    canonical.sort()
    return {
        "source": source,
        "canonical": canonical,
        "invalid": invalid,
        "count": len(canonical),
        "invalid_count": len(invalid),
    }