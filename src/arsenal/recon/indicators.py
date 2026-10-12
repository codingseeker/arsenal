"""Indicator extraction from local text for `arsenal recon indicators`.

Offline and read-only: extracts IPv4 addresses, domains, HTTP(S) URLs, and
email addresses from supplied text. Domains are validated against the
shared hostname grammar; results are sorted and de-duplicated.
"""

from __future__ import annotations

import ipaddress
import re

from arsenal.core.errors import InputError
from arsenal.recon.hostname import parse_hostname

_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_DOMAIN_RE = re.compile(r"\b(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,}\b", re.IGNORECASE)
_URL_RE = re.compile(r"\bhttps?://[^\s<>'\"`\\]+", re.IGNORECASE)
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_TRAILING = set(".,;:!?)]}'\"`")


def _clean(match: str) -> str:
    value = match
    while value and value[-1] in _TRAILING:
        value = value[:-1]
    return value


def extract(text: str) -> dict[str, list[str]]:
    """Extract indicator categories from one text blob."""
    ipv4: set[str] = set()
    for match in _IPV4_RE.findall(text):
        try:
            ipv4.add(ipaddress.IPv4Address(match).compressed)
        except ValueError:
            continue
    domains: set[str] = set()
    for match in _DOMAIN_RE.findall(text):
        try:
            hostname = parse_hostname(match)
        except InputError:
            continue
        domains.add(hostname.canonical)
    urls: set[str] = set()
    for match in _URL_RE.findall(text):
        url = _clean(match)
        if url:
            urls.add(url)
    emails: set[str] = set()
    for match in _EMAIL_RE.findall(text):
        email = _clean(match)
        if email:
            emails.add(email.lower())
    return {
        "ipv4": sorted(ipv4),
        "domains": sorted(domains),
        "urls": sorted(urls),
        "emails": sorted(emails),
    }


def collect(text: str, source: str) -> dict[str, object]:
    """Extract indicators from text, returning a JSON-ready payload."""
    indicators = extract(text)
    counts = {key: len(value) for key, value in indicators.items()}
    return {
        "source": source,
        "indicators": indicators,
        "counts": counts,
        "total": sum(counts.values()),
        "note": (
            "Extracted indicators are observations from the supplied text, "
            "not verified endpoints."
        ),
    }
