"""Base64, URL, and hex encoding and decoding for `arsenal ctf encode|decode`.

Input is never silently altered: decoding validates strictly and malformed
data raises an error naming the scheme and the reason.
"""

from __future__ import annotations

import base64
import binascii
import re
from collections.abc import Sequence
from urllib.parse import quote, unquote

from arsenal.core.errors import InputError

SUPPORTED_SCHEMES = ("base64", "url", "hex")

_BAD_PERCENT = re.compile("%(?![0-9A-Fa-f]{2})")


def normalize_scheme(scheme: str) -> str:
    """Validate a scheme name, raising InputError for unknown values."""
    candidate = scheme.strip().lower()
    if candidate not in SUPPORTED_SCHEMES:
        allowed = ", ".join(SUPPORTED_SCHEMES)
        raise InputError(f"unknown encoding scheme {scheme!r} (choose from {allowed})")
    return candidate


def encode_data(scheme: str, data: bytes) -> bytes:
    """Encode bytes with the selected scheme."""
    name = normalize_scheme(scheme)
    if name == "base64":
        return base64.b64encode(data)
    if name == "url":
        return quote(data, safe="").encode("ascii")
    return data.hex().encode("ascii")


def decode_data(scheme: str, text: str) -> bytes:
    """Decode text with the selected scheme, raising InputError when malformed."""
    name = normalize_scheme(scheme)
    if name == "base64":
        stripped = "".join(text.split())
        if not stripped:
            raise InputError("empty base64 input")
        try:
            return base64.b64decode(stripped, validate=True)
        except (binascii.Error, ValueError) as exc:
            raise InputError(f"invalid base64 input: {exc}") from None
    if name == "url":
        bad = _BAD_PERCENT.search(text)
        if bad is not None:
            raise InputError(
                "invalid URL-encoded input: malformed percent escape at "
                f"position {bad.start()}"
            )
        try:
            return unquote(text, errors="strict").encode("utf-8")
        except UnicodeDecodeError as exc:
            raise InputError(f"invalid URL-encoded input: {exc}") from None
    stripped = "".join(text.split())
    if not stripped:
        raise InputError("empty hex input")
    if len(stripped) % 2:
        raise InputError(
            f"invalid hex input: odd number of characters ({len(stripped)})"
        )
    try:
        return bytes.fromhex(stripped)
    except ValueError as exc:
        raise InputError(f"invalid hex input: {exc}") from None


def collect_encode(scheme: str, texts: Sequence[str]) -> dict[str, object]:
    """Encode each input line, returning a JSON-ready payload."""
    name = normalize_scheme(scheme)
    results = []
    for text in texts:
        encoded = encode_data(name, text.encode("utf-8")).decode("ascii")
        results.append({"input": text, "output": encoded})
    return {
        "scheme": name,
        "results": results,
        "count": len(results),
        "note": "Encoding is deterministic; no data is altered on encode.",
    }


def collect_decode(scheme: str, texts: Sequence[str]) -> dict[str, object]:
    """Decode each input line, returning a JSON-ready payload.

    Each result carries ``decoded_bytes`` (raw output for text modes) and
    ``decoded_text`` (UTF-8 with replacement, for JSON consumers).
    """
    name = normalize_scheme(scheme)
    results = []
    errors = []
    for text in texts:
        try:
            raw = decode_data(name, text)
        except InputError as exc:
            errors.append({"input": text, "reason": exc.message})
            continue
        results.append(
            {
                "input": text,
                "decoded_bytes": raw,
                "decoded_length": len(raw),
                "decoded_text": raw.decode("utf-8", errors="replace"),
            }
        )
    return {
        "scheme": name,
        "results": results,
        "count": len(results),
        "errors": errors,
        "error_count": len(errors),
        "note": (
            "decoded_text is UTF-8 with replacement characters; use "
            "decoded_bytes for the exact decoded output."
        ),
    }
