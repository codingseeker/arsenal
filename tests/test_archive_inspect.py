from __future__ import annotations

import io
import json
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path

from arsenal.core.errors import EXIT_ERROR, EXIT_OK, InputError
from arsenal.archive import inspect as archive_inspect
from tests.support import run_cli


class ZipInspectionTests(unittest.TestCase):
    def test_lists_entries_with_counts_and_types(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "sample.zip"
            with zipfile.ZipFile(path, "w") as archive:
                archive.writestr("hello.txt", b"hello world" * 100)
                archive.writestr("data/", b"")
                archive.writestr("nested/readme.md", b"# readme")
            payload = archive_inspect.collect(path)
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["format"], "zip")
        self.assertEqual(payload["entry_count"], 3)
        self.assertEqual(payload["file_count"], 2)
        self.assertEqual(payload["directory_count"], 1)
        self.assertEqual(payload["total_declared_size"], 1108)
        names = [entry["name"] for entry in payload["entries"]]
        self.assertEqual(
            names, ["hello.txt", "data/", "nested/readme.md"]
        )
        for entry in payload["entries"]:
            self.assertIn("size", entry)
            self.assertIn("type", entry)

    def test_json_output_parses_via_cli(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "sample.zip"
            with zipfile.ZipFile(path, "w") as archive:
                archive.writestr("a.txt", b"alpha")
            code, stdout, _ = run_cli(
                ["archive", "inspect", str(path), "--format", "json"]
            )
        self.assertEqual(code, EXIT_OK)
        payload = json.loads(stdout)
        self.assertEqual(payload["format"], "zip")
        self.assertEqual(payload["entry_count"], 1)
        self.assertEqual(payload["entries"][0]["name"], "a.txt")

    def test_traversal_entry_flagged(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "evil.zip"
            with zipfile.ZipFile(path, "w") as archive:
                archive.writestr("../../etc/passwd", b"root:x:0:0::/:/bin/sh")
            payload = archive_inspect.collect(path)
        issues = [issue["issue"] for issue in payload["issues"]]
        self.assertIn("path-traversal", issues)
        entry = payload["entries"][0]
        self.assertIn("path-traversal", entry["flags"])

    def test_absolute_path_flagged(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "abs.zip"
            with zipfile.ZipFile(path, "w") as archive:
                archive.writestr("/etc/passwd", b"x")
            payload = archive_inspect.collect(path)
        issues = [issue["issue"] for issue in payload["issues"]]
        self.assertIn("absolute-path", issues)
        self.assertIn("absolute-path", payload["entries"][0]["flags"])

    def test_windows_style_entries_flagged(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "win.zip"
            with zipfile.ZipFile(path, "w") as archive:
                archive.writestr("..\\..\\windows\\evil.exe", b"x")
                archive.writestr("C:\\secret\\payload.dll", b"y")
            payload = archive_inspect.collect(path)
        keys = {issue["issue"] for issue in payload["issues"]}
        self.assertIn("windows-traversal", keys)
        self.assertIn("path-traversal", keys)
        self.assertIn("absolute-path", keys)
        flags = payload["entries"][0]["flags"]
        self.assertIn("windows-traversal", flags)
        self.assertIn("path-traversal", flags)

    def test_duplicate_names_flagged(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "dup.zip"
            with zipfile.ZipFile(path, "w") as archive:
                archive.writestr("dup.txt", b"first")
                archive.writestr("dup.txt", b"second")
            payload = archive_inspect.collect(path)
        issues = [issue["issue"] for issue in payload["issues"]]
        self.assertIn("duplicate-name", issues)
        self.assertFalse(payload["entries"][0]["duplicate"])
        self.assertTrue(payload["entries"][1]["duplicate"])

    def test_high_ratio_flagged(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "ratio.zip"
            with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
                archive.writestr("zeros.bin", b"\x00" * 1_048_576)
            payload = archive_inspect.collect(path)
        issues = [issue["issue"] for issue in payload["issues"]]
        self.assertIn("high-compression-ratio", issues)
        ratio = payload["entries"][0]["ratio"]
        self.assertIsNotNone(ratio)
        self.assertGreaterEqual(ratio, 100)

    def test_max_entries_limit_truncates(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "many.zip"
            with zipfile.ZipFile(path, "w") as archive:
                for index in range(5):
                    archive.writestr(f"file{index}.txt", b"x" * 10)
            payload = archive_inspect.collect(path, max_entries=2)
        self.assertTrue(payload["truncated"])
        self.assertEqual(payload["entry_count"], 2)

    def test_max_entry_size_flagged(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "big.zip"
            with zipfile.ZipFile(path, "w") as archive:
                archive.writestr("blob.bin", b"x" * 1024)
            payload = archive_inspect.collect(path, max_entry_size=100)
        issues = [issue["issue"] for issue in payload["issues"]]
        self.assertIn("entry-size-limit", issues)
        self.assertIn("entry-size-limit", payload["entries"][0]["flags"])

    def test_max_total_size_limit_truncates(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "large.zip"
            with zipfile.ZipFile(path, "w") as archive:
                archive.writestr("a.txt", b"a" * 60)
                archive.writestr("b.txt", b"b" * 60)
            payload = archive_inspect.collect(path, max_total_size=100)
        self.assertTrue(payload["truncated"])
        self.assertEqual(payload["entry_count"], 1)
        issues = [issue["issue"] for issue in payload["issues"]]
        self.assertIn("total-size-limit", issues)


class TarInspectionTests(unittest.TestCase):
    def test_lists_tar_entries_and_format(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "sample.tar"
            with tarfile.open(path, "w") as archive:
                data = b"payload data"
                info = tarfile.TarInfo("data.txt")
                info.size = len(data)
                archive.addfile(info, io.BytesIO(data))
                dirinfo = tarfile.TarInfo("docs")
                dirinfo.type = tarfile.DIRTYPE
                archive.addfile(dirinfo)
            payload = archive_inspect.collect(path)
        self.assertEqual(payload["format"], "tar")
        self.assertEqual(payload["compression"], "none")
        self.assertEqual(payload["entry_count"], 2)
        self.assertEqual(payload["file_count"], 1)
        self.assertEqual(payload["directory_count"], 1)

    def test_tar_symlink_escape_flagged(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "link.tar"
            with tarfile.open(path, "w") as archive:
                link = tarfile.TarInfo("link.txt")
                link.type = tarfile.SYMTYPE
                link.linkname = "../../etc/passwd"
                archive.addfile(link)
            payload = archive_inspect.collect(path)
        issues = [issue["issue"] for issue in payload["issues"]]
        self.assertIn("link-target-escape", issues)
        self.assertEqual(payload["entries"][0]["type"], "symlink")
        self.assertEqual(
            payload["entries"][0]["link_target"], "../../etc/passwd"
        )
        self.assertIn("link-target-escape", payload["entries"][0]["flags"])

    def test_tar_hardlink_target_recorded(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "hard.tar"
            with tarfile.open(path, "w") as archive:
                hard = tarfile.TarInfo("alias.txt")
                hard.type = tarfile.LNKTYPE
                hard.linkname = "real.txt"
                archive.addfile(hard)
            payload = archive_inspect.collect(path)
        self.assertEqual(payload["entries"][0]["type"], "hardlink")
        self.assertEqual(payload["entries"][0]["link_target"], "real.txt")
        self.assertEqual(payload["issues"], [])

    def test_zip_symlink_relative_escape_flagged(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "link.zip"
            with zipfile.ZipFile(path, "w") as archive:
                info = zipfile.ZipInfo("link.txt")
                info.external_attr = 0o120777 << 16
                archive.writestr(info, "../../etc/passwd")
            payload = archive_inspect.collect(path)
        entry = payload["entries"][0]
        self.assertEqual(entry["type"], "symlink")
        self.assertEqual(entry["link_target"], "../../etc/passwd")
        self.assertIn("link-target-escape", entry["flags"])
        self.assertIn(
            "link-target-escape", [issue["issue"] for issue in payload["issues"]]
        )

    def test_zip_symlink_absolute_target_flagged(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "abs.zip"
            with zipfile.ZipFile(path, "w") as archive:
                info = zipfile.ZipInfo("link.txt")
                info.external_attr = 0o120777 << 16
                archive.writestr(info, "/etc/shadow")
            payload = archive_inspect.collect(path)
        entry = payload["entries"][0]
        self.assertEqual(entry["link_target"], "/etc/shadow")
        self.assertIn("link-target-escape", entry["flags"])

    def test_zip_symlink_safe_target_not_flagged(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "safe.zip"
            with zipfile.ZipFile(path, "w") as archive:
                info = zipfile.ZipInfo("link.txt")
                info.external_attr = 0o120777 << 16
                archive.writestr(info, "sub/file.txt")
            payload = archive_inspect.collect(path)
        entry = payload["entries"][0]
        self.assertEqual(entry["link_target"], "sub/file.txt")
        self.assertIn("link-entry", entry["flags"])
        self.assertNotIn("link-target-escape", entry["flags"])


class ArchiveErrorTests(unittest.TestCase):
    def test_malformed_zip_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "broken.zip"
            path.write_bytes(b"PK\x03\x04" + b"garbage data that is not a zip")
            with self.assertRaises(InputError):
                archive_inspect.collect(path)
            code, stdout, stderr = run_cli(
                ["archive", "inspect", str(path), "--format", "json"]
            )
        self.assertEqual(code, EXIT_ERROR)
        payload = json.loads(stdout)
        self.assertFalse(payload["ok"])
        self.assertEqual(payload["error"]["type"], "input")
        self.assertIn("ZIP", payload["error"]["message"])

    def test_unsupported_format_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "plain.txt"
            path.write_text("just a plain text file")
            with self.assertRaises(InputError):
                archive_inspect.collect(path)
            code, _, stderr = run_cli(["archive", "inspect", str(path)])
        self.assertEqual(code, EXIT_ERROR)
        self.assertIn("unrecognized archive format", stderr)

    def test_missing_archive_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            code, _, _ = run_cli(
                ["archive", "inspect", str(Path(td) / "nope.zip")]
            )
        self.assertEqual(code, EXIT_ERROR)

    def test_inspect_never_extracts_entries(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            path = root / "evil.zip"
            with zipfile.ZipFile(path, "w") as archive:
                archive.writestr("../../etc/passwd", b"root:x")
            before = sorted(p.name for p in root.iterdir())
            archive_inspect.collect(path)
            after = sorted(p.name for p in root.iterdir())
        self.assertEqual(before, after)
        self.assertFalse((root / "etc" / "passwd").exists())


if __name__ == "__main__":
    unittest.main()