from __future__ import annotations

import gzip
import io
import json
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path

from arsenal.core.errors import EXIT_OK
from arsenal.archive import inspect as archive_inspect
from tests.support import run_cli


def _zip_bytes(entries: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, data in entries.items():
            archive.writestr(name, data)
    return buffer.getvalue()


def _tar_bytes(entries: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as archive:
        for name, data in entries.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


class NestedArchiveInspectionTests(unittest.TestCase):
    def test_non_recursive_mode_unchanged(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            outer = Path(td) / "outer.zip"
            inner = _zip_bytes({"deep.txt": b"deep"})
            outer.write_bytes(_zip_bytes({"inner.zip": inner, "readme.txt": b"hello"}))
            payload = archive_inspect.collect(outer)
        self.assertTrue(payload["ok"])
        self.assertFalse(payload["recursive"])
        self.assertFalse(payload["truncated"])
        self.assertIsNone(payload["limit_reached"])
        self.assertEqual(payload["entry_count"], 2)
        self.assertEqual(payload["nested_archives"], [])
        self.assertEqual(payload["nested_errors"], [])
        names = [entry["name"] for entry in payload["entries"]]
        self.assertEqual(names, ["inner.zip", "readme.txt"])
        for entry in payload["entries"]:
            self.assertEqual(entry["depth"], 0)
            self.assertIsNone(entry["container"])

    def test_zip_containing_zip_inspected_recursively(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            outer = Path(td) / "outer.zip"
            inner = _zip_bytes({"folder/file.txt": b"payload data"})
            outer.write_bytes(_zip_bytes({"inner.zip": inner, "readme.txt": b"hi"}))
            payload = archive_inspect.collect(outer, recursive=True)
        names = [entry["name"] for entry in payload["entries"]]
        self.assertEqual(
            names,
            [
                "outer.zip!/inner.zip",
                "outer.zip!/inner.zip!/folder/file.txt",
                "outer.zip!/readme.txt",
            ],
        )
        self.assertEqual(len(payload["nested_archives"]), 1)
        nested = payload["nested_archives"][0]
        self.assertEqual(nested["path"], "outer.zip!/inner.zip")
        self.assertEqual(nested["format"], "zip")
        self.assertEqual(nested["depth"], 1)
        self.assertEqual(nested["size"], len(inner))
        self.assertFalse(payload["truncated"])
        self.assertFalse(payload["nested_errors"])
        by_name = {entry["name"]: entry for entry in payload["entries"]}
        self.assertEqual(by_name["outer.zip!/inner.zip"]["depth"], 0)
        self.assertEqual(
            by_name["outer.zip!/inner.zip!/folder/file.txt"]["depth"], 1
        )
        self.assertEqual(by_name["outer.zip!/inner.zip"]["container"], "outer.zip")
        self.assertEqual(
            by_name["outer.zip!/inner.zip!/folder/file.txt"]["container"],
            "outer.zip!/inner.zip",
        )
        self.assertEqual(
            payload["total_declared_size"],
            sum(entry["size"] for entry in payload["entries"]),
        )
        for entry in payload["entries"]:
            self.assertIn("depth", entry)
            self.assertIn("container", entry)
            self.assertIn("size", entry)
            self.assertIn("type", entry)
            self.assertIn("flags", entry)

    def test_tar_containing_nested_zip_inspected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            outer = Path(td) / "bundle.tar"
            inner_zip = _zip_bytes({"a.txt": b"aaa"})
            outer.write_bytes(_tar_bytes({"inner.zip": inner_zip, "doc.md": b"# d"}))
            payload = archive_inspect.collect(outer, recursive=True)
        names = [entry["name"] for entry in payload["entries"]]
        self.assertEqual(
            names,
            [
                "bundle.tar!/inner.zip",
                "bundle.tar!/inner.zip!/a.txt",
                "bundle.tar!/doc.md",
            ],
        )
        self.assertEqual(payload["nested_archives"][0]["format"], "zip")

    def test_tar_containing_tar_inspected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            outer = Path(td) / "outer.tar"
            inner_tar = _tar_bytes({"deep.txt": b"deep"})
            outer.write_bytes(_tar_bytes({"inner.tar": inner_tar}))
            payload = archive_inspect.collect(outer, recursive=True)
        names = [entry["name"] for entry in payload["entries"]]
        self.assertEqual(
            names, ["outer.tar!/inner.tar", "outer.tar!/inner.tar!/deep.txt"]
        )
        self.assertEqual(payload["nested_archives"][0]["format"], "tar")
        self.assertEqual(payload["nested_archives"][0]["depth"], 1)

    def test_zip_containing_tar_inspected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            outer = Path(td) / "outer.zip"
            inner_tar = _tar_bytes({"docs/readme.md": b"# doc"})
            outer.write_bytes(_zip_bytes({"inner.tar": inner_tar}))
            payload = archive_inspect.collect(outer, recursive=True)
        names = [entry["name"] for entry in payload["entries"]]
        self.assertEqual(
            names,
            [
                "outer.zip!/inner.tar",
                "outer.zip!/inner.tar!/docs/readme.md",
            ],
        )
        self.assertEqual(payload["nested_archives"][0]["format"], "tar")

    def test_multiple_nesting_levels(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            outer = Path(td) / "outer.zip"
            inner = _zip_bytes({"file.txt": b"x"})
            mid = _zip_bytes({"inner.zip": inner})
            outer.write_bytes(_zip_bytes({"mid.zip": mid}))
            payload = archive_inspect.collect(outer, recursive=True, max_depth=3)
        names = [entry["name"] for entry in payload["entries"]]
        deepest = "outer.zip!/mid.zip!/inner.zip!/file.txt"
        self.assertIn(deepest, names)
        self.assertEqual(len(payload["nested_archives"]), 2)
        by_name = {entry["name"]: entry for entry in payload["entries"]}
        self.assertEqual(by_name[deepest]["depth"], 2)
        self.assertFalse(payload["truncated"])

    def test_max_depth_enforced(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            outer = Path(td) / "outer.zip"
            deep = _zip_bytes({"payload.bin": b"z"})
            inner = _zip_bytes({"deep.zip": deep})
            mid = _zip_bytes({"inner.zip": inner})
            outer.write_bytes(_zip_bytes({"mid.zip": mid}))
            payload = archive_inspect.collect(outer, recursive=True, max_depth=2)
        self.assertTrue(payload["truncated"])
        self.assertEqual(payload["limit_reached"], "max-depth")
        self.assertEqual(len(payload["nested_archives"]), 2)
        names = {entry["name"] for entry in payload["entries"]}
        self.assertIn("outer.zip!/mid.zip", names)
        self.assertIn("outer.zip!/mid.zip!/inner.zip", names)
        self.assertNotIn("outer.zip!/mid.zip!/inner.zip!/deep.zip!/payload.bin", names)

    def test_default_max_depth_limits_deep_chains(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            outer = Path(td) / "outer.zip"
            deep = _zip_bytes({"leaf.txt": b"l"})
            inner = _zip_bytes({"deep.zip": deep})
            mid = _zip_bytes({"inner.zip": inner})
            outer.write_bytes(_zip_bytes({"mid.zip": mid}))
            payload = archive_inspect.collect(outer, recursive=True)
        self.assertEqual(payload["limits"]["max_depth"], 2)
        self.assertTrue(payload["truncated"])
        self.assertEqual(payload["limit_reached"], "max-depth")
        self.assertEqual(len(payload["nested_archives"]), 2)

    def test_max_nested_archives_enforced(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            outer = Path(td) / "outer.zip"
            a = _zip_bytes({"a.txt": b"a"})
            b = _zip_bytes({"b.txt": b"b"})
            outer.write_bytes(_zip_bytes({"a.zip": a, "b.zip": b}))
            payload = archive_inspect.collect(outer, recursive=True, max_nested_archives=1)
        self.assertTrue(payload["truncated"])
        self.assertEqual(payload["limit_reached"], "max-nested-archives")
        self.assertEqual(len(payload["nested_archives"]), 1)
        names = {entry["name"] for entry in payload["entries"]}
        self.assertIn("outer.zip!/a.zip!/a.txt", names)
        self.assertNotIn("outer.zip!/b.zip!/b.txt", names)

    def test_total_entry_limit_across_all_levels(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            outer = Path(td) / "outer.zip"
            inner = _zip_bytes({"g2.txt": b"g"})
            outer.write_bytes(
                _zip_bytes({"f1.txt": b"f", "inner.zip": inner, "f2.txt": b"f2"})
            )
            payload = archive_inspect.collect(outer, recursive=True, max_entries=3)
        self.assertTrue(payload["truncated"])
        self.assertEqual(payload["limit_reached"], "max-entries")
        self.assertEqual(payload["entry_count"], 3)
        names = {entry["name"] for entry in payload["entries"]}
        self.assertIn("outer.zip!/f1.txt", names)
        self.assertIn("outer.zip!/inner.zip!/g2.txt", names)
        self.assertNotIn("outer.zip!/f2.txt", names)

    def test_cumulative_size_limit_across_levels(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            outer = Path(td) / "outer.zip"
            inner = _zip_bytes({"g1.txt": b"g" * 60})
            outer.write_bytes(_zip_bytes({"f1.txt": b"f" * 60, "inner.zip": inner}))
            budget = 60 + len(inner) + 1
            payload = archive_inspect.collect(
                outer,
                recursive=True,
                max_total_size=budget,
                max_entry_size=len(inner) + 10,
            )
        self.assertTrue(payload["truncated"])
        self.assertEqual(payload["limit_reached"], "max-total-size")
        self.assertEqual(payload["entry_count"], 2)
        names = {entry["name"] for entry in payload["entries"]}
        self.assertIn("outer.zip!/f1.txt", names)
        self.assertIn("outer.zip!/inner.zip", names)
        self.assertNotIn("outer.zip!/inner.zip!/g1.txt", names)
        issues = [issue["issue"] for issue in payload["issues"]]
        self.assertIn("total-size-limit", issues)

    def test_entry_size_limit_prevents_buffering_nested_archive(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            outer = Path(td) / "outer.zip"
            inner = _zip_bytes({"secret.bin": b"s" * 64})
            outer.write_bytes(_zip_bytes({"inner.zip": inner, "keep.txt": b"k"}))
            payload = archive_inspect.collect(outer, recursive=True, max_entry_size=64)
        self.assertFalse(payload["truncated"])
        self.assertEqual(payload["nested_archives"], [])
        self.assertEqual(payload["entry_count"], 2)
        names = {entry["name"] for entry in payload["entries"]}
        self.assertNotIn("outer.zip!/inner.zip!/secret.bin", names)
        by_name = {entry["name"]: entry for entry in payload["entries"]}
        self.assertIn("entry-size-limit", by_name["outer.zip!/inner.zip"]["flags"])

    def test_entry_size_limit_within_nested_archive(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            outer = Path(td) / "outer.zip"
            inner_buffer = io.BytesIO()
            with zipfile.ZipFile(
                inner_buffer, "w", compression=zipfile.ZIP_DEFLATED
            ) as archive:
                archive.writestr("config.txt", b"\x00" * 512)
            inner = inner_buffer.getvalue()
            outer.write_bytes(_zip_bytes({"inner.zip": inner}))
            payload = archive_inspect.collect(outer, recursive=True, max_entry_size=256)
        self.assertEqual(payload["entry_count"], 2)
        by_name = {entry["name"]: entry for entry in payload["entries"]}
        child = by_name["outer.zip!/inner.zip!/config.txt"]
        self.assertIn("entry-size-limit", child["flags"])
        self.assertFalse(payload["truncated"])

    def test_misleading_extension_detected_by_content(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            outer = Path(td) / "outer.zip"
            inner = _zip_bytes({"x.txt": b"x"})
            outer.write_bytes(_zip_bytes({"notes.txt": inner}))
            payload = archive_inspect.collect(outer, recursive=True)
        self.assertEqual(payload["nested_archives"][0]["path"], "outer.zip!/notes.txt")
        names = {entry["name"] for entry in payload["entries"]}
        self.assertIn("outer.zip!/notes.txt!/x.txt", names)

    def test_archive_like_names_with_plain_content_not_nested(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            outer = Path(td) / "outer.zip"
            outer.write_bytes(
                _zip_bytes(
                    {
                        "fake.zip": b"just ordinary bytes, not a zip",
                        "data.tar": b"definitely not a tar stream",
                        "notes.txt": b"plain notes",
                    }
                )
            )
            payload = archive_inspect.collect(outer, recursive=True)
        self.assertEqual(payload["nested_archives"], [])
        self.assertEqual(payload["entry_count"], 3)
        by_name = {entry["name"]: entry for entry in payload["entries"]}
        self.assertEqual(by_name["outer.zip!/fake.zip"]["type"], "file")
        self.assertFalse(payload["truncated"])

    def test_malformed_nested_archive_reported(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            outer = Path(td) / "outer.zip"
            outer.write_bytes(
                _zip_bytes(
                    {
                        "broken.zip": b"PK\x03\x04" + b"garbage data, not a zip",
                        "ok.txt": b"ok",
                    }
                )
            )
            payload = archive_inspect.collect(outer, recursive=True)
        self.assertEqual(len(payload["nested_errors"]), 1)
        self.assertEqual(payload["nested_errors"][0]["path"], "outer.zip!/broken.zip")
        self.assertFalse(payload["truncated"])
        by_name = {entry["name"]: entry for entry in payload["entries"]}
        self.assertIn("nested-archive-invalid", by_name["outer.zip!/broken.zip"]["flags"])
        self.assertIn("outer.zip!/ok.txt", by_name)
        issues = [issue["issue"] for issue in payload["issues"]]
        self.assertIn("nested-archive-invalid", issues)

    def test_truncated_nested_archive_reported(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            outer = Path(td) / "outer.zip"
            inner = _zip_bytes({"a.txt": b"a"})
            outer.write_bytes(_zip_bytes({"inner.zip": inner[:55], "b.txt": b"b"}))
            payload = archive_inspect.collect(outer, recursive=True)
        self.assertEqual(len(payload["nested_errors"]), 1)
        self.assertEqual(payload["nested_errors"][0]["path"], "outer.zip!/inner.zip")
        self.assertFalse(payload["truncated"])
        names = {entry["name"] for entry in payload["entries"]}
        self.assertIn("outer.zip!/b.txt", names)

    def test_unsupported_nested_content_reported_invalid(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            outer = Path(td) / "outer.zip"
            stream = gzip.compress(b"this is not a tar archive" * 20)
            outer.write_bytes(_zip_bytes({"stream.gz": stream}))
            payload = archive_inspect.collect(outer, recursive=True)
        self.assertEqual(len(payload["nested_errors"]), 1)
        self.assertEqual(payload["nested_errors"][0]["path"], "outer.zip!/stream.gz")
        by_name = {entry["name"]: entry for entry in payload["entries"]}
        self.assertIn("nested-archive-invalid", by_name["outer.zip!/stream.gz"]["flags"])
        self.assertFalse(payload["truncated"])

    def test_nested_path_traversal_flagged(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            outer = Path(td) / "outer.zip"
            inner = _zip_bytes({"../../evil.php": b"<?php"})
            outer.write_bytes(_zip_bytes({"inner.zip": inner}))
            payload = archive_inspect.collect(outer, recursive=True)
        by_name = {entry["name"]: entry for entry in payload["entries"]}
        child = by_name["outer.zip!/inner.zip!/../../evil.php"]
        self.assertIn("path-traversal", child["flags"])
        issue_names = [
            issue["name"]
            for issue in payload["issues"]
            if issue["issue"] == "path-traversal"
        ]
        self.assertIn("outer.zip!/inner.zip!/../../evil.php", issue_names)

    def test_same_name_at_different_levels_not_false_duplicate(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            outer = Path(td) / "outer.zip"
            inner = _zip_bytes({"config.ini": b"a"})
            outer.write_bytes(_zip_bytes({"config.ini": b"b", "inner.zip": inner}))
            payload = archive_inspect.collect(outer, recursive=True)
        by_name = {entry["name"]: entry for entry in payload["entries"]}
        self.assertFalse(by_name["outer.zip!/config.ini"]["duplicate"])
        self.assertFalse(by_name["outer.zip!/inner.zip!/config.ini"]["duplicate"])
        flags = set()
        for entry in payload["entries"]:
            flags.update(entry["flags"])
        self.assertNotIn("duplicate-name", flags)

    def test_duplicate_names_within_nested_archive_flagged(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            outer = Path(td) / "outer.zip"
            inner_buffer = io.BytesIO()
            with zipfile.ZipFile(inner_buffer, "w") as archive:
                archive.writestr("dup.txt", b"first")
                archive.writestr("dup.txt", b"second")
            outer.write_bytes(_zip_bytes({"inner.zip": inner_buffer.getvalue()}))
            payload = archive_inspect.collect(outer, recursive=True)
        children = [
            entry for entry in payload["entries"] if entry["name"].endswith("dup.txt")
        ]
        self.assertEqual(len(children), 2)
        self.assertFalse(children[0]["duplicate"])
        self.assertTrue(children[1]["duplicate"])

    def test_empty_nested_archive_inspected_without_error(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            outer = Path(td) / "outer.zip"
            outer.write_bytes(_zip_bytes({"empty.zip": _zip_bytes({})}))
            payload = archive_inspect.collect(outer, recursive=True)
        self.assertEqual(payload["entry_count"], 1)
        self.assertEqual(len(payload["nested_archives"]), 1)
        self.assertEqual(payload["nested_archives"][0]["format"], "zip")
        self.assertEqual(payload["nested_errors"], [])
        self.assertFalse(payload["truncated"])

    def test_max_depth_and_nested_archive_limits_clamped(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            outer = Path(td) / "outer.zip"
            inner = _zip_bytes({"x.txt": b"x"})
            outer.write_bytes(_zip_bytes({"inner.zip": inner}))
            payload = archive_inspect.collect(
                outer,
                recursive=True,
                max_depth=99,
                max_nested_archives=2_000_000,
            )
        self.assertEqual(payload["limits"]["max_depth"], 5)
        self.assertEqual(payload["limits"]["max_nested_archives"], 100_000)

    def test_nested_json_output_via_cli(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            outer = Path(td) / "outer.zip"
            inner = _zip_bytes({"leaf.txt": b"leaf"})
            outer.write_bytes(_zip_bytes({"inner.zip": inner, "top.txt": b"t"}))
            code, stdout, _ = run_cli(
                ["archive", "inspect", str(outer), "--recursive", "--format", "json"]
            )
        self.assertEqual(code, EXIT_OK)
        payload = json.loads(stdout)
        self.assertTrue(payload["recursive"])
        self.assertEqual(payload["entry_count"], 3)
        self.assertIn("nested_archives", payload)
        self.assertIn("nested_errors", payload)
        self.assertIn("limit_reached", payload)
        self.assertIn("max_depth", payload["limits"])
        self.assertIn("max_nested_archives", payload["limits"])
        names = [entry["name"] for entry in payload["entries"]]
        self.assertIn("outer.zip!/inner.zip!/leaf.txt", names)

    def test_limit_reports_incomplete_inspection_not_success(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            outer = Path(td) / "outer.zip"
            deep = _zip_bytes({"leaf.txt": b"l"})
            inner = _zip_bytes({"deep.zip": deep})
            mid = _zip_bytes({"inner.zip": inner})
            outer.write_bytes(_zip_bytes({"mid.zip": mid}))
            payload = archive_inspect.collect(outer, recursive=True, max_depth=2)
        self.assertTrue(payload["truncated"])
        self.assertEqual(payload["limit_reached"], "max-depth")
        self.assertIsNotNone(payload["limit_reached"])
        full_names = {
            "outer.zip!/mid.zip!/inner.zip!/deep.zip!/leaf.txt"
        }
        present = {entry["name"] for entry in payload["entries"]}
        self.assertFalse(full_names & present)

    def test_recursive_inspection_never_extracts_or_writes_files(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            outer = root / "evil.zip"
            inner = _zip_bytes(
                {"../../../escaped.txt": b"escape", "victim.txt": b"victim"}
            )
            outer.write_bytes(_zip_bytes({"inner.zip": inner, "also.tmp": b"x"}))
            before = sorted(p.name for p in root.iterdir())
            payload = archive_inspect.collect(outer, recursive=True)
            after = sorted(p.name for p in root.iterdir())
        self.assertTrue(payload["ok"])
        self.assertEqual(before, after)
        self.assertFalse((root / "escaped.txt").exists())
        self.assertIn("evil.zip!/inner.zip!/../../../escaped.txt", {
            entry["name"] for entry in payload["entries"]
        })


if __name__ == "__main__":
    unittest.main()