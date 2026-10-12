"""Tests for `arsenal forensics hexdump`."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from arsenal.forensics import hexdump
from arsenal.core.errors import InputError


class HexdumpCoreTests(unittest.TestCase):
    def _write(self, data: bytes) -> Path:
        tmp = tempfile.mkdtemp()
        path = Path(tmp) / "bin.dat"
        path.write_bytes(data)
        return path

    def test_dump_format(self) -> None:
        path = self._write(b"Hello, world!\n")
        payload = hexdump.collect(path, offset=0, length=16)
        line = payload["lines"][0]
        self.assertEqual(line["offset"], 0)
        self.assertIn("48 65 6c 6c 6f", line["hex"])
        self.assertEqual(line["ascii"], "Hello, world!.")

    def test_offset_and_length(self) -> None:
        path = self._write(b"0123456789abcdef")
        payload = hexdump.collect(path, offset=4, length=4)
        self.assertEqual(payload["dumped_bytes"], 4)
        self.assertEqual(payload["lines"][0]["offset"], 4)
        self.assertEqual(payload["lines"][0]["ascii"], "4567")

    def test_truncated_flag_when_more_data(self) -> None:
        path = self._write(b"x" * 100)
        payload = hexdump.collect(path, offset=0, length=16)
        self.assertTrue(payload["truncated"])

    def test_offset_past_end_is_empty_with_note(self) -> None:
        path = self._write(b"abc")
        payload = hexdump.collect(path, offset=100, length=16)
        self.assertEqual(payload["dumped_bytes"], 0)
        self.assertIn("past the end", payload["note"])

    def test_negative_offset_raises(self) -> None:
        path = self._write(b"abc")
        with self.assertRaises(InputError):
            hexdump.collect(path, offset=-1)

    def test_excessive_length_raises(self) -> None:
        path = self._write(b"abc")
        with self.assertRaises(InputError):
            hexdump.collect(path, length=hexdump.MAX_LIMIT + 1)

    def test_missing_file_raises(self) -> None:
        with self.assertRaises(InputError):
            hexdump.collect(Path("/no/such/file.bin"))


if __name__ == "__main__":
    unittest.main()
