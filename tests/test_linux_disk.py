"""Tests for filesystem usage collection."""

from __future__ import annotations

import tempfile
import unittest
from collections import namedtuple
from pathlib import Path
from unittest import mock

from arsenal.linux import disk as disk_module
from arsenal.linux.disk import Mount

USAGE = namedtuple("usage", "total used free")


class DecodeFieldTests(unittest.TestCase):
    def test_decodes_octal_escapes(self) -> None:
        value = disk_module.decode_field(r"/mount\040with\011space")
        self.assertEqual(value, "/mount with\tspace")

    def test_decodes_literal_backslash(self) -> None:
        self.assertEqual(disk_module.decode_field(r"path\\file"), "path\\file")

    def test_passthrough_plain_text(self) -> None:
        self.assertEqual(disk_module.decode_field("/dev/sda1"), "/dev/sda1")


class ParseMountsTests(unittest.TestCase):
    def test_parses_standard_lines(self) -> None:
        text = "/dev/sda1 / ext4 rw 0 0\ntmpfs /run tmpfs rw 0 0\n"
        mounts = disk_module.parse_mounts(text)
        self.assertEqual(len(mounts), 2)
        self.assertEqual(mounts[0], Mount("/dev/sda1", "/", "ext4"))
        self.assertEqual(mounts[1], Mount("tmpfs", "/run", "tmpfs"))

    def test_decodes_escaped_mountpoint(self) -> None:
        text = r"/dev/sdb1 /mnt\040data ext4 rw 0 0" + "\n"
        mounts = disk_module.parse_mounts(text)
        self.assertEqual(mounts[0].mountpoint, "/mnt data")

    def test_skips_empty_comments_and_malformed_lines(self) -> None:
        text = "  \n# comment\n/dev/sda1 / ext4 rw 0 0\nshort\n"
        mounts = disk_module.parse_mounts(text)
        self.assertEqual(len(mounts), 1)


class ReadDefaultMountsTests(unittest.TestCase):
    def test_falls_back_to_root_when_file_missing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            missing = Path(tmp) / "no-mounts"
            with mock.patch.object(disk_module, "MOUNTS_FILE", missing):
                mounts = disk_module.read_default_mounts()
        self.assertEqual(mounts, [Mount(None, "/", None)])

    def test_falls_back_when_file_malformed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "mounts"
            path.write_text("garbage\n", encoding="utf-8")
            with mock.patch.object(disk_module, "MOUNTS_FILE", path):
                mounts = disk_module.read_default_mounts()
        self.assertEqual(mounts, [Mount(None, "/", None)])

    def test_reads_mounts_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "mounts"
            path.write_text("/dev/sda1 / ext4 rw 0 0\n", encoding="utf-8")
            with mock.patch.object(disk_module, "MOUNTS_FILE", path):
                mounts = disk_module.read_default_mounts()
        self.assertEqual(len(mounts), 1)


class SelectMountsTests(unittest.TestCase):
    def test_default_selects_device_backed_only(self) -> None:
        mounts = [
            Mount("/dev/sda1", "/", "ext4"),
            Mount("tmpfs", "/run", "tmpfs"),
            Mount("proc", "/proc", "proc"),
        ]
        selected = disk_module.select_mounts(mounts)
        self.assertEqual([mount.mountpoint for mount in selected], ["/"])

    def test_include_all_adds_pseudo_filesystems(self) -> None:
        mounts = [
            Mount("/dev/sda1", "/", "ext4"),
            Mount("tmpfs", "/run", "tmpfs"),
        ]
        selected = disk_module.select_mounts(mounts, include_all=True)
        self.assertEqual({mount.mountpoint for mount in selected}, {"/", "/run"})

    def test_requested_mounts_are_appended(self) -> None:
        mounts = [Mount("/dev/sda1", "/", "ext4")]
        selected = disk_module.select_mounts(mounts, requested=("/mnt/data",))
        self.assertEqual(
            [mount.mountpoint for mount in selected],
            ["/", "/mnt/data"],
        )
        self.assertIsNone(selected[1].source)

    def test_deduplicates_by_mountpoint(self) -> None:
        mounts = [
            Mount("/dev/sda1", "/", "ext4"),
            Mount("/dev/mapper/x", "/", "ext4"),
        ]
        selected = disk_module.select_mounts(mounts)
        self.assertEqual(len(selected), 1)
        self.assertEqual(selected[0].source, "/dev/sda1")

    def test_empty_selection_falls_back_to_root(self) -> None:
        mounts = [Mount("none", "/run", "tmpfs")]
        selected = disk_module.select_mounts(mounts)
        self.assertEqual([mount.mountpoint for mount in selected], ["/"])


class CollectTests(unittest.TestCase):
    @mock.patch.object(
        disk_module.shutil,
        "disk_usage",
        return_value=USAGE(total=100, used=40, free=60),
    )
    def test_collect_reports_usage(self, _usage: mock.Mock) -> None:
        mounts = [Mount("/dev/sda1", "/", "ext4")]
        entries = disk_module.collect(mounts=mounts)
        self.assertEqual(len(entries), 1)
        entry = entries[0]
        self.assertEqual(entry["source"], "/dev/sda1")
        self.assertEqual(entry["mountpoint"], "/")
        self.assertEqual(entry["fstype"], "ext4")
        self.assertEqual(entry["total"], 100)
        self.assertEqual(entry["used"], 40)
        self.assertEqual(entry["available"], 60)
        self.assertEqual(entry["used_percent"], 40.0)
        self.assertIsNone(entry["error"])

    def test_collect_records_individual_mount_failure(self) -> None:
        def fail_for_root(path: str) -> USAGE:
            if path == "/private":
                raise OSError("Permission denied")
            return USAGE(total=100, used=40, free=60)

        with mock.patch.object(
            disk_module.shutil, "disk_usage", side_effect=fail_for_root
        ):
            mounts = [
                Mount("/dev/sda1", "/", "ext4"),
                Mount("/dev/sdb1", "/private", "ext4"),
            ]
            entries = disk_module.collect(mounts=mounts, include_all=True)
        self.assertEqual(len(entries), 2)
        failed = next(entry for entry in entries if entry["mountpoint"] == "/private")
        self.assertIn("Permission denied", failed["error"])
        self.assertIsNone(failed["total"])
        self.assertIsNone(failed["used_percent"])
        healthy = next(entry for entry in entries if entry["mountpoint"] == "/")
        self.assertIsNone(healthy["error"])

    def test_used_percent_none_when_total_zero(self) -> None:
        with mock.patch.object(
            disk_module.shutil,
            "disk_usage",
            return_value=USAGE(total=0, used=0, free=0),
        ):
            mounts = [Mount("tmpfs", "/run", "tmpfs")]
            entries = disk_module.collect(mounts=mounts, include_all=True)
        self.assertIsNone(entries[0]["used_percent"])

    def test_collect_sorts_by_mountpoint(self) -> None:
        with mock.patch.object(
            disk_module.shutil,
            "disk_usage",
            return_value=USAGE(total=100, used=40, free=60),
        ):
            mounts = [
                Mount("/dev/sdb1", "/zebra", "ext4"),
                Mount("/dev/sda1", "/alpha", "ext4"),
            ]
            entries = disk_module.collect(mounts=mounts)
        expected = ["/alpha", "/zebra"]
        self.assertEqual(
            [entry["mountpoint"] for entry in entries], expected
        )

    @mock.patch.object(
        disk_module.shutil,
        "disk_usage",
        return_value=USAGE(total=100, used=40, free=60),
    )
    def test_collect_forwarded_options(self, _usage: mock.Mock) -> None:
        mounts = [Mount("tmpfs", "/run", "tmpfs")]
        entries = disk_module.collect(mounts=mounts, include_all=True)
        self.assertEqual(entries[0]["mountpoint"], "/run")


if __name__ == "__main__":
    unittest.main()