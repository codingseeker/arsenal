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
