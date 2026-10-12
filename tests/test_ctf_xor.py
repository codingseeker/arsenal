"""Tests for `arsenal ctf xor` (repeating-key XOR)."""

from __future__ import annotations

import json
import unittest

from arsenal.ctf import xor
from arsenal.core.errors import InputError

# Canonical repeating-key XOR example from the classic challenge.
CRYPTOTEXT = (
    "Burning 'em, if you ain't quick and nimble\n"
    "I go crazy when I hear a cymbal"
)
CRYPTO_HEX = (
    "0b3637272a2b2e63622c2e69692a23693a2a3c6324202d623d63343c"
    "2a26226324272765272a282b2f20430a652e2c652a3124333a653e2b"
    "2027630c692b20283165286326302e27282f"
)


def _key(text: str) -> bytes:
    return xor.normalize_key(text, False)


class XorKeyTests(unittest.TestCase):
    def test_text_key(self) -> None:
        self.assertEqual(_key("ICE"), b"ICE")

    def test_hex_key(self) -> None:
        self.assertEqual(xor.normalize_key("494345", True), b"ICE")

    def test_empty_key_rejected(self) -> None:
        with self.assertRaises(InputError):
            xor.normalize_key("", False)
        with self.assertRaises(InputError):
            xor.normalize_key("", True)

    def test_malformed_hex_key_rejected(self) -> None:
        with self.assertRaises(InputError):
            xor.normalize_key("49434", True)
        with self.assertRaises(InputError):
            xor.normalize_key("zzzz", True)

    def test_oversized_key_rejected(self) -> None:
        with self.assertRaises(InputError):
            _key("k" * (xor.MAX_KEY_BYTES + 1))


class RepeatingXorTests(unittest.TestCase):
    def test_known_repeating_key_vector(self) -> None:
        result = xor.repeating_xor(CRYPTOTEXT.encode("utf-8"), b"ICE")
        self.assertEqual(result.hex(), CRYPTO_HEX)

    def test_is_reversible(self) -> None:
        data = b"attack at dawn, then retreat at dusk"
        key = b"secret"
        once = xor.repeating_xor(data, key)
        twice = xor.repeating_xor(once, key)
        self.assertEqual(twice, data)
        self.assertEqual(data, b"attack at dawn, then retreat at dusk")

    def test_key_repeats_across_input(self) -> None:
        result = xor.repeating_xor(b"\x00\x00\x00\x00", b"\x01\x02")
        self.assertEqual(result, b"\x01\x02\x01\x02")

    def test_empty_input_rejected(self) -> None:
        with self.assertRaises(InputError):
            xor.repeating_xor(b"", b"key")

    def test_empty_key_rejected(self) -> None:
        with self.assertRaises(InputError):
            xor.repeating_xor(b"data", b"")

    def test_hex_input_variant(self) -> None:
        output = xor.xor_text("00000000", b"\x01\x02", hex_input=True)
        self.assertEqual(output, b"\x01\x02\x01\x02")

    def test_malformed_hex_input_rejected(self) -> None:
        with self.assertRaises(InputError):
            xor.xor_text("4zzz", b"key", hex_input=True)
        with self.assertRaises(InputError):
            xor.xor_text("414", b"key", hex_input=True)


class XorCollectTests(unittest.TestCase):
    def test_collect_payload_is_json_ready(self) -> None:
        payload = xor.collect(["hello"], _key("ICE"), source="args")
        self.assertEqual(payload["operation"], "xor")
        self.assertEqual(payload["key_hex"], "494345")
        self.assertEqual(payload["error_count"], 0)
        output_hex = payload["results"][0]["output_hex"]
        self.assertEqual(output_hex, xor.repeating_xor(b"hello", b"ICE").hex())
        self.assertIn("reversible", payload["note"])
        json.dumps(payload)

    def test_collect_reports_partial_errors(self) -> None:
        payload = xor.collect(["04", "zz"], _key("ICE"), hex_input=True)
        self.assertEqual(payload["error_count"], 1)
        self.assertIsNotNone(payload["results"][1]["error"])
        self.assertIsNone(payload["results"][0]["error"])

    def test_empty_input_raises(self) -> None:
        with self.assertRaises(InputError):
            xor.repeating_xor(b"", b"ICE")


if __name__ == "__main__":
    unittest.main()
