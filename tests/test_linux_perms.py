"""Tests for `arsenal linux perms` and its `assess` integration."""

from __future__ import annotations

import json
import os
import stat
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from arsenal.assess import report as assess_report
from arsenal.core.errors import EXIT_FINDINGS, EXIT_OK, EXIT_USAGE, UsageError
from arsenal.linux import perms as linux_perms
from tests.support import run_cli


class LinuxPermsTests(unittest.TestCase):
    def test_detects_world_writable_path_suid_sgid_and_cron_systemd(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            path_bad = root / "path_bad"
            path_bad.mkdir()
            os.chmod(path_bad, 0o777)

            path_sticky = root / "path_sticky"
            path_sticky.mkdir()
            os.chmod(path_sticky, 0o1777)

            path_ok = root / "path_ok"
            path_ok.mkdir()
            os.chmod(path_ok, 0o755)

            bin_root = root / "bins"
            bin_root.mkdir()
            suid_bin = bin_root / "suid_tool"
            suid_bin.write_text("#!/bin/sh\n", encoding="utf-8")
            os.chmod(suid_bin, 0o4755)

            sgid_bin = bin_root / "sgid_tool"
            sgid_bin.write_text("#!/bin/sh\n", encoding="utf-8")
            os.chmod(sgid_bin, 0o2755)

            cron_dir = root / "cron.d"
            cron_dir.mkdir()
            os.chmod(cron_dir, 0o755)
            cron_file = cron_dir / "nightly"
            cron_file.write_text("* * * * * root /bin/true\n", encoding="utf-8")
            os.chmod(cron_file, 0o666)

            systemd_dir = root / "systemd"
            systemd_dir.mkdir()
            os.chmod(systemd_dir, 0o755)
            unit_file = systemd_dir / "demo.service"
            unit_file.write_text("[Unit]\nDescription=Demo\n", encoding="utf-8")
            os.chmod(unit_file, 0o666)

            payload = linux_perms.collect(
                path_dirs=[path_bad, path_sticky, path_ok, root / "missing"],
                roots=[bin_root],
                cron_paths=[cron_dir],
                systemd_paths=[systemd_dir],
            )

        self.assertTrue(payload["ok"])
        by_id = {(f["id"], f["target"]): f for f in payload["findings"]}
        self.assertEqual(by_id[("world-writable-path-dir", str(path_bad))]["severity"], "high")
        self.assertEqual(by_id[("world-writable-path-dir", str(path_sticky))]["severity"], "medium")
        self.assertEqual(by_id[("suid-binary", str(suid_bin))]["severity"], "medium")
        self.assertEqual(by_id[("sgid-binary", str(sgid_bin))]["severity"], "low")
        self.assertEqual(by_id[("world-writable-cron-file", str(cron_file))]["severity"], "high")
        self.assertEqual(by_id[("world-writable-systemd-unit", str(unit_file))]["severity"], "high")
        # Ensure normal path_ok is not flagged.
        self.assertFalse(any(f["target"] == str(path_ok) for f in payload["findings"]))

    def test_symlinks_never_followed_and_bounds_enforced(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            outside = root / "outside"
            outside.mkdir()
            secret_suid = outside / "real_suid"
            secret_suid.write_text("x", encoding="utf-8")
            os.chmod(secret_suid, 0o4755)

            scan_root = root / "scan"
            scan_root.mkdir()
            link = scan_root / "link_to_outside"
            link.symlink_to(outside)

            for idx in range(5):
                f = scan_root / f"file{idx}.txt"
                f.write_text("ok", encoding="utf-8")

            payload = linux_perms.collect(
                path_dirs=[link],
                roots=[scan_root],
                cron_paths=[],
                systemd_paths=[],
                max_entries=3,
            )
        self.assertTrue(payload["truncated"])
        self.assertFalse(any(f["target"] == str(secret_suid) for f in payload["findings"]))

    def test_permission_error_is_recorded_without_aborting(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            bad = root / "locked"
            bad.mkdir()
            real_scandir = os.scandir

            def fake_scandir(path):
                if Path(path) == bad:
                    raise PermissionError("permission denied")
                return real_scandir(path)

            with mock.patch("arsenal.linux.perms.os.scandir", side_effect=fake_scandir):
                payload = linux_perms.collect(
                    path_dirs=[],
                    roots=[bad],
                    cron_paths=[],
                    systemd_paths=[],
                )
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["error_count"], 1)
        self.assertIn("locked", payload["errors"][0]["path"])

    def test_cli_perms_and_assess_integration(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ww = root / "ww_bin"
            ww.mkdir()
            os.chmod(ww, 0o777)

            suid = root / "root_bins"
            suid.mkdir()
            tool = suid / "helper"
            tool.write_text("x", encoding="utf-8")
            os.chmod(tool, 0o4755)

            code, stdout, stderr = run_cli(
                [
                    "linux",
                    "perms",
                    "--path",
                    str(ww),
                    "--roots",
                    str(suid),
                    "--format",
                    "json",
                ]
            )
            self.assertEqual(code, EXIT_OK, stderr)
            payload = json.loads(stdout)
            ids = {f["id"] for f in payload["findings"]}
            self.assertIn("world-writable-path-dir", ids)
            self.assertIn("suid-binary", ids)

            # Assess integration via --perms (mocking linux_perms.collect to temp fixture)
            with mock.patch.object(
                assess_report.linux_perms, "collect", return_value=payload
            ):
                code_a, stdout_a, stderr_a = run_cli(
                    ["assess", "--perms", "--format", "json"]
                )
            self.assertEqual(code_a, EXIT_FINDINGS, stderr_a)
            report_doc = json.loads(stdout_a)
            self.assertEqual(report_doc["checks"][0]["source"], "linux-perms")
            self.assertEqual(report_doc["checks"][0]["status"], "ran")
            self.assertGreaterEqual(report_doc["finding_count"], 2)

            # Verify --from import recognizes linux perms payload too.
            saved = root / "perms.json"
            saved.write_text(stdout, encoding="utf-8")
            checks = assess_report.run_checks(from_paths=[str(saved)])
            self.assertEqual(checks[0].source, "linux-perms")
            self.assertEqual(checks[0].status, assess_report.IMPORTED)

        with self.assertRaises(UsageError):
            linux_perms.collect(max_depth=-1)
        with self.assertRaises(UsageError):
            linux_perms.collect(max_entries=0)
        self.assertEqual(
            run_cli(["linux", "perms", "--max-entries", "0"])[0], EXIT_USAGE
        )


if __name__ == "__main__":
    unittest.main()
