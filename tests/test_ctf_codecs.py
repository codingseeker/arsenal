"""Tests for `arsenal ctf encode|decode`."""

from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from arsenal.core.errors import EXIT_ERROR, EXIT_OK, EXIT_USAGE
from tests.support import run_cli, run_cli_stdin


class EncodeTests(unittest.TestCase):
    def test_base64_encode_from_stdin(self) -> None:
        code, stdout, _ = run_cli_stdin(
            ["ctf", "encode", "--scheme", "base64"], "hello"
        )
        self.assertEqual(code, EXIT_OK)
        self.assertEqual(stdout.strip(), "aGVsbG8=")

    def test_url_encode(self) -> None:
        code, stdout, _ = run_cli(["ctf", "encode", "--scheme", "url", "a b&c"])
        self.assertEqual(code, EXIT_OK)
        self.assertEqual(stdout.strip(), "a%20b%26c")

    def test_hex_encode(self) -> None:
        code, stdout, _ = run_cli(["ctf", "encode", "--scheme", "hex", "Hi"])
        self.assertEqual(code, EXIT_OK)
        self.assertEqual(stdout.strip(), "4869")

    def test_encode_from_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "in.txt"
            path.write_text("data\n", encoding="utf-8")
            code, stdout, _ = run_cli(
                ["ctf", "encode", "--scheme", "hex", "--input", str(path)]
            )
        self.assertEqual(code, EXIT_OK)
        self.assertEqual(stdout.strip(), "64617461")

    def test_encode_json(self) -> None:
        code, stdout, _ = run_cli(
            ["ctf", "encode", "--scheme", "base64", "hi", "-o", "json"]
        )
        self.assertEqual(code, EXIT_OK)
        payload = json.loads(stdout)
        self.assertEqual(payload["scheme"], "base64")
        self.assertEqual(payload["results"][0]["output"], "aGk=")

    def test_unknown_scheme_is_error(self) -> None:
        code, _, stderr = run_cli(["ctf", "encode", "--scheme", "rot13", "hi"])
        self.assertEqual(code, EXIT_ERROR)
        self.assertIn("rot13", stderr)

    def test_positional_and_input_are_exclusive(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "in.txt"
            path.write_text("data\n", encoding="utf-8")
            code, _, stderr = run_cli(
                ["ctf", "encode", "--scheme", "hex", "--input", str(path), "data"]
            )
        self.assertEqual(code, EXIT_USAGE)
        self.assertIn("not both", stderr)

    def test_missing_input_file_is_error(self) -> None:
        code, _, stderr = run_cli(
            ["ctf", "encode", "--scheme", "hex", "--input", "/no/such/file"]
        )
        self.assertEqual(code, EXIT_ERROR)
        self.assertIn("error", stderr.lower())


class DecodeTests(unittest.TestCase):
    def test_base64_decode_to_raw_bytes(self) -> None:
        code, stdout, _ = run_cli(["ctf", "decode", "--scheme", "base64", "aGVsbG8="])
        self.assertEqual(code, EXIT_OK)
        self.assertIn("hello", stdout)

    def test_hex_decode(self) -> None:
        code, stdout, _ = run_cli(["ctf", "decode", "--scheme", "hex", "48656c6c6f"])
        self.assertEqual(code, EXIT_OK)
        self.assertIn("Hello", stdout)

    def test_url_decode(self) -> None:
        code, stdout, _ = run_cli(["ctf", "decode", "--scheme", "url", "a%20b%26c"])
        self.assertEqual(code, EXIT_OK)
        self.assertIn("a b&c", stdout)

    def test_malformed_percent_escape_is_error(self) -> None:
        code, stdout, stderr = run_cli(["ctf", "decode", "--scheme", "url", "%zz"])
        self.assertEqual(code, EXIT_ERROR)
        self.assertEqual(stdout, "")
        self.assertIn("percent", stderr)

    def test_trailing_percent_escape_is_error(self) -> None:
        code, _, stderr = run_cli(["ctf", "decode", "--scheme", "url", "100%"])
        self.assertEqual(code, EXIT_ERROR)
        self.assertIn("percent", stderr)

    def test_malformed_base64_is_error(self) -> None:
        code, stdout, stderr = run_cli(["ctf", "decode", "--scheme", "base64", "not!b64"])
        self.assertEqual(code, EXIT_ERROR)
        self.assertEqual(stdout, "")
        self.assertIn("not!b64", stderr)

    def test_odd_hex_is_error(self) -> None:
        code, stdout, stderr = run_cli(["ctf", "decode", "--scheme", "hex", "abc"])
        self.assertEqual(code, EXIT_ERROR)
        self.assertEqual(stdout, "")
        self.assertIn("abc", stderr)

    def test_decode_json_carries_decoded_text(self) -> None:
        code, stdout, _ = run_cli(
            ["ctf", "decode", "--scheme", "base64", "aGk=", "-o", "json"]
        )
        self.assertEqual(code, EXIT_OK)
        payload = json.loads(stdout)
        self.assertEqual(payload["results"][0]["decoded_text"], "hi")
        self.assertEqual(payload["results"][0]["decoded_length"], 2)
        self.assertNotIn("decoded_bytes", payload["results"][0])

    def test_decode_error_json_structure(self) -> None:
        code, stdout, _ = run_cli(
            ["ctf", "decode", "--scheme", "hex", "zz", "-o", "json"]
        )
        self.assertEqual(code, EXIT_ERROR)
        payload = json.loads(stdout)
        self.assertEqual(payload["error_count"], 1)
        self.assertEqual(payload["errors"][0]["input"], "zz")

    def test_decode_error_text_uses_stderr(self) -> None:
        code, stdout, stderr = run_cli(["ctf", "decode", "--scheme", "hex", "zz"])
        self.assertEqual(code, EXIT_ERROR)
        self.assertEqual(stdout, "")
        self.assertIn("zz", stderr)
        self.assertNotEqual(stderr, "")


if __name__ == "__main__":
    unittest.main()
