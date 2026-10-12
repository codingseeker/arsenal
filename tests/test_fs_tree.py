"""Tests for `arsenal fs tree`."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from arsenal.fs import tree


def _make_tree(root: Path) -> None:
    (root / "sub").mkdir()
    (root / "a.txt").write_text("a", encoding="utf-8")
    (root / "sub" / "b.txt").write_text("bb", encoding="utf-8")
    (root / "sub" / "c.log").write_text("ccc", encoding="utf-8")


class FsTreeCoreTests(unittest.TestCase):
    def test_tree_lists_entries_and_summary(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _make_tree(root)
            payload = tree.collect(root)
        self.assertIn("a.txt", payload["lines"][1])
        summary = payload["summary"]
        self.assertEqual(summary["files"], 3)
        self.assertEqual(summary["directories"], 1)
        self.assertEqual(summary["total_bytes"], 6)
        self.assertEqual(summary["extensions"]["txt"], 2)
        self.assertEqual(summary["extensions"]["log"], 1)

    def test_depth_limit_is_enforced(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _make_tree(root)
            deep = root / "sub" / "deeper"
            deep.mkdir()
            (deep / "x.txt").write_text("x", encoding="utf-8")
            payload = tree.collect(root, max_depth=1)
        self.assertTrue(any("depth limit" in line for line in payload["lines"]))
        self.assertNotIn("x.txt", "\n".join(payload["lines"]))

    def test_entry_limit_truncates(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for index in range(10):
                (root / f"f{index}.txt").write_text("x", encoding="utf-8")
            payload = tree.collect(root, max_entries=5)
        self.assertTrue(payload["truncated"])
        self.assertEqual(payload["limits"]["traversed_entries"], 5)
        self.assertTrue(any("entry limit" in line for line in payload["lines"]))

    def test_hard_cap_on_entry_limit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "a.txt").write_text("x", encoding="utf-8")
            payload = tree.collect(root, max_entries=tree.MAX_ENTRIES_HARD_CAP + 1)
        self.assertEqual(payload["limits"]["max_entries"], tree.MAX_ENTRIES_HARD_CAP)

    def test_symlinks_are_not_followed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, tempfile.TemporaryDirectory() as other:
            root = Path(tmp)
            _make_tree(root)
            outside = Path(other) / "outside"
            outside.mkdir()
            (outside / "secret.txt").write_text("s", encoding="utf-8")
            (root / "link").symlink_to(outside)
            payload = tree.collect(root)
        text = "\n".join(payload["lines"])
        self.assertIn("link", text)
        self.assertNotIn("secret.txt", text)

    def test_permission_error_is_reported(self) -> None:
        import os

        if hasattr(os, "geteuid") and os.geteuid() == 0:
            self.skipTest("root bypasses permission checks")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            locked = root / "locked"
            locked.mkdir()
            (locked / "hidden.txt").write_text("x", encoding="utf-8")
            locked.chmod(0o000)
            try:
                payload = tree.collect(root)
            finally:
                locked.chmod(0o755)
        self.assertTrue(payload["errors"])


if __name__ == "__main__":
    unittest.main()
