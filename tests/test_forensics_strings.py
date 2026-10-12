"""Tests for `arsenal forensics strings`."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from arsenal.forensics import strings
from arsenal.core.errors import InputError


class StringsCoreTests(unittest.TestCase):
    def _write(self, data: bytes) -> Path:
        tmp = tempfile.mkdtemp()
        path = Path(tmp) / "bin.dat"
        path.write_bytes(data)
        return path

    def test_extracts_printable_runs(self) -> None:
        path = self._write(b"\x00\x01hello world\x00\x02goodbye\x00")
        payload = strings.collect(path, min_length=4)
        values = [entry["value"] for entry in payload["strings"]]
        self.assertIn("hello world", values)
        self.assertIn("goodbye", values)

    def test_min_length_filters_short_runs(self) -> None:
        path = self._write(b"\x00abc\x00abcdef\x00")
        payload = strings.collect(path, min_length=4)
        values = [entry["value"] for entry in payload["strings"]]
        self.assertNotIn("abc", values)
        self.assertIn("abcdef", values)

    def test_offsets_are_absolute(self) -> None:
        path = self._write(b"\x00\x00\x00target\x00")
        payload = strings.collect(path, min_length=4)
        self.assertEqual(payload["strings"][0]["offset"], 3)

    def test_max_strings_truncates(self) -> None:
        path = self._write(b"\x00aaa\x00bbb\x00ccc\x00")
        payload = strings.collect(path, min_length=3, max_strings=2)
        self.assertTrue(payload["truncated"])
        self.assertEqual(payload["count"], 2)

    def test_string_crossing_chunk_boundary(self) -> None:
        filler = b"\x00" * (strings.READ_CHUNK - 2)
        path = self._write(filler + b"boundary-crossing-string\x00")
        payload = strings.collect(path, min_length=5)
        values = [entry["value"] for entry in payload["strings"]]
        self.assertIn("boundary-crossing-string", values)

    def test_empty_file(self) -> None:
        path = self._write(b"")
        payload = strings.collect(path)
        self.assertEqual(payload["count"], 0)
        self.assertFalse(payload["truncated"])

    def test_invalid_min_length_raises(self) -> None:
        path = self._write(b"abc")
        with self.assertRaises(InputError):
            strings.collect(path, min_length=0)

    def test_missing_file_raises(self) -> None:
        with self.assertRaises(InputError):
            strings.collect(Path("/no/such/file.bin"))


if __name__ == "__main__":
    unittest.main()
