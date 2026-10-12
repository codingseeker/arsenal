"""Hostname parsing, validation, and canonicalization for recon commands."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass

from arsenal.core.errors import InputError

MAX_HOSTNAME_LENGTH = 253
MAX_LABEL_LENGTH = 63

_LABEL_RE = re.compile(r"[a-z0-9]([a-z0-9-]*[a-z0-9])?")


@dataclass(frozen=True)
class Hostname:
    """A validated hostname with its original and canonical forms."""

    original: str
    canonical: str
    labels: tuple[str, ...]


def normalize_hostname(raw: str) -> str:
    """Return a lower-cased, trimmed hostname with one trailing dot removed."""
    text = raw.strip().lower()
    if text.endswith("."):
        text = text[:-1]
    return text


def validate_hostname(canonical: str) -> str | None:
    """Return a reason the canonical hostname is invalid, or None."""
    if not canonical:
        return "empty hostname"
    if not canonical.isascii():
        return "hostname contains non-ASCII characters"
    if len(canonical) > MAX_HOSTNAME_LENGTH:
        return f"hostname exceeds {MAX_HOSTNAME_LENGTH} characters"
    try:
        address = ipaddress.ip_address(canonical)
    except ValueError:
        pass
    else:
        return f"hostname is an IP address ({address.compressed})"
    for label in canonical.split("."):
        if not 1 <= len(label) <= MAX_LABEL_LENGTH or not _LABEL_RE.fullmatch(label):
            return f"invalid label {label!r}"
    return None


def parse_hostname(raw: str) -> Hostname:
    """Parse a raw hostname into a validated Hostname or raise InputError."""
    canonical = normalize_hostname(raw)
    reason = validate_hostname(canonical)
    if reason is not None:
        raise InputError(f"invalid hostname {raw!r}: {reason}")
    return Hostname(
        original=raw,
        canonical=canonical,
        labels=tuple(canonical.split(".")),
    )