"""Tests for `arsenal ctf hash`."""

from __future__ import annotations

import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from arsenal.core.errors import EXIT_ERROR, EXIT_OK, EXIT_USAGE
from tests.support import run_cli, run_cli_stdin


class HashTextTests(unittest.TestCase):
    def test_sha256_of_text(self) -> None:
        code, stdout, _ = run_cli(["ctf", "hash", "-a", "sha256", "--text", "hello"])
        self.assertEqual(code, EXIT_OK)
        self.assertIn(hashlib.sha256(b"hello").hexdigest(), stdout)
        self.assertIn("hello", stdout)

    def test_md5_of_text_is_labelled_legacy(self) -> None:
        code, stdout, _ = run_cli(["ctf", "hash", "-a", "md5", "--text", "hello", "-o", "json"])
        self.assertEqual(code, EXIT_OK)
        payload = json.loads(stdout)
        self.assertTrue(payload["legacy_algorithm"])
        self.assertIn("not collision-resistant", payload["note"])

    def test_hash_from_stdin(self) -> None:
        code, stdout, _ = run_cli_stdin(["ctf", "hash", "-a", "sha256"], "hello")
        self.assertEqual(code, EXIT_OK)
        self.assertIn(hashlib.sha256(b"hello").hexdigest(), stdout)


class HashFileTests(unittest.TestCase):
    def test_hash_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "data.bin"
            path.write_bytes(b"abc")
            code, stdout, _ = run_cli(["ctf", "hash", "-a", "sha256", str(path)])
        self.assertEqual(code, EXIT_OK)
        self.assertIn(hashlib.sha256(b"abc").hexdigest(), stdout)
        self.assertIn("data.bin", stdout)

    def test_hash_file_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "data.bin"
            path.write_bytes(b"abc")
            code, stdout, _ = run_cli(
                ["ctf", "hash", "-a", "sha1", str(path), "-o", "json"]
            )
        self.assertEqual(code, EXIT_OK)
        payload = json.loads(stdout)
        self.assertEqual(payload["count"], 1)
        self.assertEqual(payload["results"][0]["bytes"], 3)
        self.assertEqual(payload["results"][0]["digest"], hashlib.sha1(b"abc").hexdigest())

    def test_hash_multiple_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            first = Path(tmp) / "a.txt"
            second = Path(tmp) / "b.txt"
            first.write_text("a", encoding="utf-8")
            second.write_text("bb", encoding="utf-8")
            code, stdout, _ = run_cli(
                ["ctf", "hash", "-a", "sha256", str(first), str(second)]
            )
        self.assertEqual(code, EXIT_OK)
        self.assertIn(hashlib.sha256(b"a").hexdigest(), stdout)
        self.assertIn(hashlib.sha256(b"bb").hexdigest(), stdout)

    def test_missing_file_is_error(self) -> None:
        code, _, stderr = run_cli(["ctf", "hash", "-a", "sha256", "/no/such/file.bin"])
        self.assertEqual(code, EXIT_ERROR)
        self.assertIn("error", stderr.lower())

    def test_unknown_algorithm_is_error(self) -> None:
        code, _, stderr = run_cli(["ctf", "hash", "-a", "sha999", "--text", "hi"])
        self.assertEqual(code, EXIT_ERROR)
        self.assertIn("sha999", stderr)

    def test_text_and_files_are_exclusive(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "a.txt"
            path.write_text("a", encoding="utf-8")
            code, _, stderr = run_cli(
                ["ctf", "hash", "-a", "sha256", "--text", "hi", str(path)]
            )
        self.assertEqual(code, EXIT_USAGE)
        self.assertIn("not both", stderr)

    def test_large_file_is_streamed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "big.bin"
            payload = b"x" * (3 * 1024 * 1024)
            path.write_bytes(payload)
            code, stdout, _ = run_cli(
                ["ctf", "hash", "-a", "sha256", str(path), "-o", "json"]
            )
        self.assertEqual(code, EXIT_OK)
        result = json.loads(stdout)["results"][0]
        self.assertEqual(result["bytes"], 3 * 1024 * 1024)
        self.assertEqual(result["digest"], hashlib.sha256(payload).hexdigest())


if __name__ == "__main__":
    unittest.main()
