"""Tests for `arsenal fs type`."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from arsenal.fs import filetype


class FsFileTypeCoreTests(unittest.TestCase):
    def test_png_signature(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "img.png"
            path.write_bytes(b"\x89PNG\r\n\x1a\n" + b"\x00" * 32)
            payload = filetype.collect([path])
        entry = payload["entries"][0]
        self.assertEqual(entry["detected"], "PNG image")
        self.assertEqual(entry["mime"], "image/png")
        self.assertEqual(entry["magic_hex"], "89504e470d0a1a0a")

    def test_zip_signature(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "doc.zip"
            path.write_bytes(b"PK\x03\x04" + b"\x00" * 28)
            payload = filetype.collect([path])
        self.assertEqual(payload["entries"][0]["detected"], "ZIP archive")

    def test_sqlite_signature(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "db.sqlite"
            path.write_bytes(b"SQLite format 3\x00" + b"\x00" * 16)
            payload = filetype.collect([path])
        self.assertEqual(payload["entries"][0]["detected"], "SQLite database")

    def test_utf8_text_detection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "notes.txt"
            path.write_text("plain readable content\n", encoding="utf-8")
            payload = filetype.collect([path])
        entry = payload["entries"][0]
        self.assertEqual(entry["detected"], "UTF-8 text")
        self.assertEqual(entry["mime"], "text/plain")

    def test_empty_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "empty.bin"
            path.write_bytes(b"")
            payload = filetype.collect([path])
        self.assertEqual(payload["entries"][0]["detected"], "empty")

    def test_unknown_content_is_unknown(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "blob.bin"
            path.write_bytes(bytes(range(256)))
            payload = filetype.collect([path])
        self.assertIn("unknown", payload["entries"][0]["detected"])

    def test_missing_file_reported(self) -> None:
        payload = filetype.collect([Path("/no/such/file.bin")])
        self.assertFalse(payload["ok"])
        self.assertEqual(payload["failures"], 1)


if __name__ == "__main__":
    unittest.main()
