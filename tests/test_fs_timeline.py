"""Tests for `arsenal fs timeline`."""

from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path

from arsenal.core.errors import EXIT_ERROR, EXIT_OK, EXIT_USAGE, InputError, UsageError
from arsenal.fs import timeline as fs_timeline
from tests.support import run_cli


class FsTimelineTests(unittest.TestCase):
    def test_filters_since_and_sorts_newest_first(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            now = 1_700_000_000.0
            old_file = root / "old.txt"
            old_file.write_text("old", encoding="utf-8")
            os.utime(old_file, (now - 10 * 86400, now - 10 * 86400))

            recent_a = root / "recent_a.txt"
            recent_a.write_text("aaa", encoding="utf-8")
            os.utime(recent_a, (now - 3600, now - 3600))

            nested = root / "sub"
            nested.mkdir()
            recent_b = nested / "recent_b.txt"
            recent_b.write_text("bbbbbb", encoding="utf-8")
            os.utime(recent_b, (now - 60, now - 60))
            os.utime(nested, (now - 7200, now - 7200))

            payload = fs_timeline.collect(root, since="24h", sort_by="mtime", now=now)

        self.assertEqual(payload["sort"], "mtime")
        paths = [entry["path"] for entry in payload["entries"]]
        self.assertNotIn(str(old_file), paths)
        self.assertEqual(paths[0], str(recent_b))
        self.assertEqual(paths[1], str(recent_a))
        self.assertEqual(paths[2], str(nested))
        self.assertTrue(payload["entries"][0]["mtime"].endswith("Z"))

    def test_does_not_follow_symlinks_and_respects_bounds(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            outside = root / "outside"
            outside.mkdir()
            target_file = outside / "hidden.txt"
            target_file.write_text("x", encoding="utf-8")

            scan = root / "scan"
            scan.mkdir()
            (scan / "link").symlink_to(outside)
            for i in range(4):
                (scan / f"f{i}.txt").write_text("ok", encoding="utf-8")

            payload = fs_timeline.collect(scan, since="24h", max_entries=3)
            self.assertTrue(payload["truncated"])
            self.assertEqual(payload["scanned_entries"], 3)
            self.assertFalse(
                any(str(target_file) == e["path"] for e in payload["entries"])
            )

    def test_cli_modes_and_validation_errors(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            f = root / "fresh.txt"
            f.write_text("hello", encoding="utf-8")

            code_json, stdout_json, stderr = run_cli(
                ["fs", "timeline", str(root), "--since", "30m", "--sort", "ctime", "--format", "json"]
            )
            self.assertEqual(code_json, EXIT_OK, stderr)
            doc = json.loads(stdout_json)
            self.assertEqual(doc["command"], "fs timeline")
            self.assertEqual(doc["sort"], "ctime")
            self.assertGreaterEqual(doc["count"], 1)

            code_plain, stdout_plain, _ = run_cli(
                ["fs", "timeline", str(root), "--since", "7d", "--format", "plain"]
            )
            self.assertEqual(code_plain, EXIT_OK)
            self.assertIn("fresh.txt", stdout_plain)

            self.assertEqual(
                run_cli(["fs", "timeline", str(root), "--since", "bad"])[0],
                EXIT_USAGE,
            )
            self.assertEqual(
                run_cli(["fs", "timeline", str(root), "--since", "0h"])[0],
                EXIT_USAGE,
            )
            self.assertEqual(
                run_cli(["fs", "timeline", str(f)])[0],
                EXIT_ERROR,
            )
            self.assertEqual(
                run_cli(["fs", "timeline", str(root / "nope")])[0],
                EXIT_ERROR,
            )

        with self.assertRaises(UsageError):
            fs_timeline.parse_since("10x")
        with self.assertRaises(InputError):
            fs_timeline.collect(Path("/definitely-missing-arsenal-path"))


if __name__ == "__main__":
    unittest.main()
