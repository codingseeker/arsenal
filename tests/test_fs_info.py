"""Tests for `arsenal fs info`."""

from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path

from arsenal.fs import info
from arsenal.core.errors import InputError


class FsInfoCoreTests(unittest.TestCase):
    def test_file_metadata(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "f.txt"
            path.write_text("data", encoding="utf-8")
            payload = info.collect([path])
        self.assertTrue(payload["ok"])
        entry = payload["entries"][0]
        self.assertEqual(entry["type"], "file")
        self.assertEqual(entry["size"], 4)
        self.assertEqual(entry["nlink"], 1)

    def test_directory_metadata(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            payload = info.collect([Path(tmp)])
        entry = payload["entries"][0]
        self.assertEqual(entry["type"], "directory")

    def test_symlink_metadata(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "real.txt"
            target.write_text("x", encoding="utf-8")
            link = Path(tmp) / "link.txt"
            link.symlink_to(target)
            payload = info.collect([link])
        entry = payload["entries"][0]
        self.assertEqual(entry["type"], "symlink")
        self.assertEqual(entry["symlink_target"], str(target))

    def test_relative_symlink_target_is_kept_verbatim(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            link = Path(tmp) / "link.txt"
            link.symlink_to("real.txt")
            payload = info.collect([link])
        entry = payload["entries"][0]
        self.assertEqual(entry["symlink_target"], "real.txt")

    def test_missing_path_reported_not_fatal(self) -> None:
        payload = info.collect([Path("/no/such/path/here")])
        self.assertFalse(payload["ok"])
        self.assertEqual(payload["failures"], 1)
        self.assertIn("error", payload["entries"][0])

    def test_payload_is_json_ready(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            payload = info.collect([Path(tmp)])
        json.dumps(payload)


if __name__ == "__main__":
    unittest.main()
