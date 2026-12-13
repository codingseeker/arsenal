"""Repeating-key XOR for `arsenal ctf xor`.

Applies a supplied key repeatedly over the input bytes and reports the
reversible result in hexadecimal (plus a replacement-decoded text preview).

XOR is a symmetric, reversible operation, not encryption: applying the same
key a second time restores the original data.
"""

from __future__ import annotations

from collections.abc import Sequence

from arsenal.core.errors import InputError

MAX_INPUT_BYTES = 1_000_000
MAX_KEY_BYTES = 64
DEFAULT_TOP = 5
MAX_TOP = 256
PREVIEW_LIMIT = 120

_ENGLISH_FREQ = {
    " ": 13.0,
    "e": 12.7,
    "t": 9.1,
    "a": 8.2,
    "o": 7.5,
    "i": 7.0,
    "n": 6.7,
    "s": 6.3,
    "h": 6.1,
    "r": 6.0,
    "d": 4.3,
    "l": 4.0,
    "c": 2.8,
    "u": 2.8,
    "m": 2.4,
    "w": 2.4,
    "f": 2.2,
    "g": 2.0,
    "y": 2.0,
    "p": 1.9,
    "b": 1.5,
    "v": 1.0,
    "k": 0.8,
    "j": 0.15,
    "x": 0.15,
    "q": 0.10,
    "z": 0.07,
}
_COMMON_PUNCT = frozenset(".,;:'\"!?-_/()[]{}\n\r\t0123456789")


def normalize_key(key_text: str, key_hex: bool) -> bytes:
    """Validate and normalize a key, returning its raw bytes."""
    if key_hex:
        stripped = "".join(key_text.split())
        if not stripped:
            raise InputError("key must not be empty")
        if len(stripped) % 2:
            raise InputError(
                f"invalid hex key: odd number of characters ({len(stripped)})"
            )
        try:
            key = bytes.fromhex(stripped)
        except ValueError as exc:
            raise InputError(f"invalid hex key: {exc}") from None
    else:
        key = key_text.encode("utf-8")
    if not key:
        raise InputError("key must not be empty")
    if len(key) > MAX_KEY_BYTES:
        raise InputError(f"key is {len(key)} bytes (limit {MAX_KEY_BYTES})")
    return key


def repeating_xor(data: bytes, key: bytes) -> bytes:
    """Return ``data`` XORed with ``key`` repeated across the input."""
    if not key:
        raise InputError("key must not be empty")
    if not data:
        raise InputError("input is empty; provide data to XOR")
    key_length = len(key)
    return bytes(
        byte ^ key[index % key_length] for index, byte in enumerate(data)
    )


def _decode_hex(text: str, label: str) -> bytes:
    stripped = "".join(text.split())
    if not stripped:
        raise InputError(f"{label} is empty; provide data to XOR")
    if len(stripped) % 2:
        raise InputError(
            f"invalid hex {label}: odd number of characters ({len(stripped)})"
        )
    try:
        return bytes.fromhex(stripped)
    except ValueError as exc:
        raise InputError(f"invalid hex {label}: {exc}") from None


def xor_text(data_text: str, key: bytes, hex_input: bool) -> bytes:
    """XOR a text (or hex) input with a key, returning the result bytes."""
    data = _decode_hex(data_text, "input") if hex_input else data_text.encode("utf-8")
    return repeating_xor(data, key)


def collect(
    data_items: Sequence[str],
    key: bytes,
    hex_input: bool = False,
    source: str = "args",
) -> dict[str, object]:
    """XOR each input with the key, returning a JSON-ready payload.

    Results carry ``output_hex`` (the reversible exact value) and
    ``output_text`` (UTF-8 with replacement, for previews and JSON).
    """
    results = []
    for item in data_items:
        try:
            data = _decode_hex(item, "input") if hex_input else item.encode("utf-8")
            output = repeating_xor(data, key)
        except InputError as exc:
            results.append({"input": item, "error": exc.message})
            continue
        results.append(
            {
                "input": item,
                "input_bytes": len(data),
                "output_bytes": len(output),
                "output_hex": output.hex(),
                "output_text": output.decode("utf-8", errors="replace"),
                "error": None,
            }
        )
    errors = [result for result in results if result.get("error") is not None]
    return {
        "operation": "xor",
        "key_hex": key.hex(),
        "key_bytes": len(key),
        "hex_input": bool(hex_input),
        "source": source,
        "results": results,
        "count": len(results),
        "error_count": len(errors),
        "note": (
            "XOR is reversible, not encryption: applying the same key again "
            "restores the original data."
        ),
    }


def score_plaintext(data: bytes) -> tuple[float, float]:
    """Score candidate bytes using printable ASCII ratio and English letter frequency."""
    if not data:
        return 0.0, 0.0
    total = len(data)
    printable = 0
    freq_total = 0.0
    for byte in data:
        if 0x20 <= byte <= 0x7E or byte in (9, 10, 13):
            printable += 1
            char = chr(byte).lower()
            if char in _ENGLISH_FREQ:
                freq_total += _ENGLISH_FREQ[char]
            elif char in _COMMON_PUNCT:
                freq_total += 1.5
            else:
                freq_total += 0.2
        else:
            freq_total -= 8.0
    printable_ratio = printable / total
    avg_freq = freq_total / total
    score = avg_freq + (printable_ratio * 10.0)
    return score, printable_ratio


def _preview_text(data: bytes) -> str:
    text = data.decode("utf-8", errors="replace")
    collapsed = "".join(ch if ch.isprintable() else " " for ch in text)
    if len(collapsed) > PREVIEW_LIMIT:
        return collapsed[: PREVIEW_LIMIT - 1] + "…"
    return collapsed


def bruteforce_single_byte(
    data: bytes, top: int = DEFAULT_TOP
) -> list[dict[str, object]]:
    """Score all 256 single-byte XOR keys and return the top ``top`` candidates."""
    if not data:
        raise InputError("input is empty; provide data to XOR")
    if len(data) > MAX_INPUT_BYTES:
        raise InputError(
            f"input is {len(data)} bytes (limit {MAX_INPUT_BYTES})"
        )
    if top < 1:
        raise InputError(f"top must be at least 1, got {top}")
    limit = min(top, MAX_TOP)
    candidates: list[tuple[float, float, int, bytes]] = []
    for key in range(256):
        decoded = bytes(byte ^ key for byte in data)
        score, printable_ratio = score_plaintext(decoded)
        candidates.append((score, printable_ratio, key, decoded))
    candidates.sort(key=lambda item: (-item[0], -item[1], item[2]))
    return [
        {
            "key_int": key,
            "key_hex": f"{key:02x}",
            "key_char": chr(key) if 0x20 <= key <= 0x7E else None,
            "score": round(score, 4),
            "printable_ratio": round(printable_ratio, 4),
            "preview": _preview_text(decoded),
            "output_hex": decoded.hex(),
        }
        for score, printable_ratio, key, decoded in candidates[:limit]
    ]


def collect_bruteforce(
    data_items: Sequence[str],
    *,
    hex_input: bool = False,
    top: int = DEFAULT_TOP,
    source: str = "args",
) -> dict[str, object]:
    """Brute-force single-byte XOR keys across each input item."""
    if top < 1:
        raise InputError(f"top must be at least 1, got {top}")
    bounded_top = min(top, MAX_TOP)
    results = []
    for item in data_items:
        try:
            data = _decode_hex(item, "input") if hex_input else item.encode("utf-8")
            candidates = bruteforce_single_byte(data, top=bounded_top)
        except InputError as exc:
            results.append({"input": item, "candidates": [], "error": exc.message})
            continue
        results.append(
            {
                "input": item,
                "input_bytes": len(data),
                "candidates": candidates,
                "error": None,
            }
        )
    errors = [result for result in results if result.get("error") is not None]
    return {
        "operation": "xor-bruteforce",
        "top": bounded_top,
        "hex_input": bool(hex_input),
        "source": source,
        "results": results,
        "count": len(results),
        "error_count": len(errors),
        "note": (
            "Single-byte XOR brute-force ranks candidates heuristically by "
            "printable ASCII ratio and English letter frequency."
        ),
    }
