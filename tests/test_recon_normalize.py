"""Tests for recon hostname normalization and bounded input."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from arsenal.core.errors import InputError
from arsenal.recon.input import read_file_text, read_lines
from arsenal.recon.normalize import collect


class NormalizeCollectTests(unittest.TestCase):
    def test_canonicalizes_sorts_and_dedupes(self) -> None:
        payload = collect(("Z.Example.com", "a.example.com", "a.example.com"), "args")
        self.assertEqual(payload["canonical"], ["a.example.com", "z.example.com"])
        self.assertEqual(payload["count"], 2)
        self.assertEqual(payload["source"], "args")

    def test_reports_invalid_entries(self) -> None:
        payload = collect(("ok.example.com", "bad_host!", ""), "stdin")
        self.assertEqual(payload["invalid_count"], 2)
        self.assertEqual(payload["count"], 1)
        reasons = [entry["reason"] for entry in payload["invalid"]]
        self.assertTrue(any("invalid" in reason for reason in reasons))

    def test_empty_input(self) -> None:
        payload = collect((), "stdin")
        self.assertEqual(payload["canonical"], [])
        self.assertEqual(payload["count"], 0)


class ReadLinesTests(unittest.TestCase):
    def test_strips_and_drops_blank_lines(self) -> None:
        self.assertEqual(read_lines("  a.example.com\n\n b.example.com\n \n"), [
            "a.example.com",
            "b.example.com",
        ])

    def test_empty_text(self) -> None:
        self.assertEqual(read_lines(""), [])


class ReadFileTests(unittest.TestCase):
    def test_reads_valid_utf8(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "hosts.txt"
            path.write_text("example.com\n", encoding="utf-8")
            self.assertEqual(read_file_text(path), "example.com\n")

    def test_missing_file_raises_input_error(self) -> None:
        with self.assertRaises(InputError):
            read_file_text(Path("/does/not/exist.txt"))

    def test_bad_utf8_raises_input_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "hosts.txt"
            path.write_bytes(b"\xff\xfebad")
            with self.assertRaises(InputError):
                read_file_text(path)


if __name__ == "__main__":
    unittest.main()