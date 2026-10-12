"""Heuristic identification of hash formats, encodings, and file signatures.

Every guess is labelled as a candidate: a heuristic can suggest likely
formats but can never definitively identify a hash algorithm, encoding, or
file type.
"""

from __future__ import annotations

import base64
import binascii
import re
from collections.abc import Sequence
from pathlib import Path
from urllib.parse import unquote

from arsenal.fs.filetype import detect_content

_HEX_RE = re.compile(r"[0-9a-fA-F]+")
_BASE64_RE = re.compile(r"[A-Za-z0-9+/=]+")
_URL_ENCODED_RE = re.compile(r"%[0-9A-Fa-f]{2}")

HASH_LENGTH_CANDIDATES: dict[int, tuple[str, ...]] = {
    32: ("md4", "md5", "ntlm"),
    40: ("sha1",),
    56: ("sha224",),
    64: ("sha256", "sha3_256", "blake2s"),
    96: ("sha384",),
    128: ("sha512", "sha3_512", "blake2b"),
}


def identify_hash(text: str) -> list[str]:
    """Return candidate hash formats for a hex-looking string."""
    stripped = "".join(text.split())
    if _HEX_RE.fullmatch(stripped):
        candidates = HASH_LENGTH_CANDIDATES.get(len(stripped))
        if candidates is not None:
            return list(candidates)
    return []


def identify_encoding(text: str) -> list[str]:
    """Return candidate encodings that decode cleanly."""
    candidates = []
    stripped = "".join(text.split())
    if not stripped:
        return candidates
    if _HEX_RE.fullmatch(stripped) and len(stripped) % 2 == 0 and len(stripped) >= 2:
        try:
            decoded_hex = bytes.fromhex(stripped)
            if decoded_hex and all(
                32 <= byte < 127 or byte in (9, 10, 13) for byte in decoded_hex
            ):
                candidates.append("hex")
        except ValueError:
            pass
    if len(stripped) >= 4 and len(stripped) % 4 == 0 and _BASE64_RE.fullmatch(stripped):
        try:
            decoded_b64 = base64.b64decode(stripped, validate=True)
            if decoded_b64 and all(
                32 <= byte < 127 or byte in (9, 10, 13) for byte in decoded_b64
            ):
                candidates.append("base64")
        except (binascii.Error, ValueError):
            pass
    if _URL_ENCODED_RE.search(text):
        decoded_url = unquote(text)
        if decoded_url != text:
            candidates.append("url-encoded")
    if not candidates and all(char.isprintable() for char in text):
        candidates.append("plain text")
    return candidates


def identify_file_signature(path: Path) -> dict[str, object]:
    """Return candidate signatures for a local file, never executing it."""
    try:
        size = path.stat().st_size
        with path.open("rb") as handle:
            data = handle.read(1024)
    except OSError as exc:
        return {
            "path": str(path),
            "size": None,
            "magic_hex": None,
            "signature_candidates": [],
            "error": str(exc),
        }
    label, _mime = detect_content(data)
    candidates = [label]
    return {
        "path": str(path),
        "size": size,
        "magic_hex": data[:8].hex() if data else None,
        "signature_candidates": candidates,
        "error": None,
    }


def _identify_one(text: str) -> dict[str, object]:
    entry: dict[str, object] = {"input": text}
    hash_candidates = identify_hash(text)
    encoding_candidates = identify_encoding(text)
    if hash_candidates:
        entry["hash_candidates"] = hash_candidates
    if encoding_candidates:
        entry["encoding_candidates"] = encoding_candidates
    if not entry.get("hash_candidates") and not entry.get("encoding_candidates"):
        entry["note"] = "no confident guesses"
    return entry


def collect(
    items: Sequence[str],
    files: Sequence[Path] = (),
) -> dict[str, object]:
    """Identify each input and local file, returning a JSON-ready payload."""
    results = [_identify_one(text) for text in items]
    identified = sum(
        1
        for entry in results
        if entry.get("hash_candidates") or entry.get("encoding_candidates")
    )
    file_results = [identify_file_signature(path) for path in files]
    return {
        "results": results,
        "count": len(results),
        "identified": identified,
        "files": file_results,
        "file_count": len(file_results),
        "note": (
            "Heuristic guesses only; identical lengths and encodings make "
            "definitive identification impossible."
        ),
    }
