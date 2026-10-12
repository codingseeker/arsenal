"""Tests for the `arsenal linux` command wiring."""

from __future__ import annotations

import json
import unittest
from unittest import mock

from arsenal.core.errors import EXIT_ERROR, EXIT_OK, EXIT_USAGE
from tests.support import run_cli

SYSINFO_PAYLOAD = {
    "hostname": "testbox",
    "os": {
        "system": "Linux",
        "release": "6.8.0",
        "version": "#1 SMP",
        "machine": "x86_64",
    },
    "python": {"version": "3.11.9"},
    "uptime_seconds": 3661.0,
}

DISK_ENTRIES = [
    {
        "source": "/dev/sda1",
        "mountpoint": "/",
        "fstype": "ext4",
        "total": 100,
        "used": 40,
        "available": 60,
        "used_percent": 40.0,
        "error": None,
    },
    {
        "source": None,
        "mountpoint": "/private",
        "fstype": None,
        "total": None,
        "used": None,
        "available": None,
        "used_percent": None,
        "error": "Permission denied",
    },
]


class LinuxHelpTests(unittest.TestCase):
    def test_linux_help_lists_subcommands(self) -> None:
        code, stdout, _ = run_cli(["linux", "--help"])
        self.assertEqual(code, EXIT_OK)
        self.assertIn("sysinfo", stdout)
        self.assertIn("disk", stdout)
        self.assertIn("listening", stdout)


class SysinfoCliTests(unittest.TestCase):
    @mock.patch("arsenal.linux.sysinfo.collect", return_value=SYSINFO_PAYLOAD)
    def test_sysinfo_text(self, _collect: mock.Mock) -> None:
        code, stdout, _ = run_cli(["linux", "sysinfo"])
        self.assertEqual(code, EXIT_OK)
        self.assertIn("hostname", stdout)
        self.assertIn("testbox", stdout)
        self.assertIn("1:01:01", stdout)

    @mock.patch("arsenal.linux.sysinfo.collect", return_value=SYSINFO_PAYLOAD)
    def test_sysinfo_json(self, _collect: mock.Mock) -> None:
        code, stdout, _ = run_cli(["linux", "sysinfo", "-f", "json"])
        self.assertEqual(code, EXIT_OK)
        self.assertEqual(json.loads(stdout), SYSINFO_PAYLOAD)

    @mock.patch(
        "arsenal.linux.sysinfo.collect",
        return_value={**SYSINFO_PAYLOAD, "uptime_seconds": None},
    )
    def test_sysinfo_unavailable_uptime_is_explicit(self, _collect: mock.Mock) -> None:
        _, stdout, _ = run_cli(["linux", "sysinfo"])
        self.assertIn("unavailable", stdout)


class DiskCliTests(unittest.TestCase):
    @mock.patch(
        "arsenal.linux.disk.collect", return_value=DISK_ENTRIES
    )
    def test_disk_text_table(self, _collect: mock.Mock) -> None:
        code, stdout, _ = run_cli(["linux", "disk"])
        self.assertEqual(code, EXIT_OK)
        self.assertIn("Filesystem", stdout)
        self.assertIn("/dev/sda1", stdout)
        self.assertIn("40.0%", stdout)

    @mock.patch(
        "arsenal.linux.disk.collect", return_value=DISK_ENTRIES
    )
    def test_disk_text_reports_failed_mounts(self, _collect: mock.Mock) -> None:
        _, stdout, _ = run_cli(["linux", "disk"])
        self.assertIn("could not be read", stdout)
        self.assertIn("/private", stdout)
        self.assertIn("Permission denied", stdout)

    @mock.patch(
        "arsenal.linux.disk.collect", return_value=DISK_ENTRIES
    )
    def test_disk_json_schema(self, _collect: mock.Mock) -> None:
        code, stdout, _ = run_cli(["linux", "disk", "-f", "json"])
        self.assertEqual(code, EXIT_OK)
        payload = json.loads(stdout)
        self.assertEqual(len(payload["mounts"]), 2)
        entry = payload["mounts"][0]
        self.assertEqual(
            set(entry),
            {
                "source",
                "mountpoint",
                "fstype",
                "total",
                "used",
                "available",
                "used_percent",
                "error",
            },
        )

    def test_disk_forwards_options(self) -> None:
        with mock.patch(
            "arsenal.linux.disk.collect", return_value=[]
        ) as collect:
            code, _, _ = run_cli(
                ["linux", "disk", "--all", "--mount", "/mnt", "-f", "json"]
            )
        self.assertEqual(code, EXIT_OK)
        collect.assert_called_once_with(include_all=True, requested=["/mnt"])


class ListeningCliTests(unittest.TestCase):
    @mock.patch(
        "arsenal.linux.listening.collect",
        return_value={"ok": True, "sockets": []},
    )
    def test_listening_empty_result_text(self, _collect: mock.Mock) -> None:
        code, stdout, _ = run_cli(["linux", "listening"])
        self.assertEqual(code, EXIT_OK)
        self.assertIn("No locally listening", stdout)

    @mock.patch(
        "arsenal.linux.listening.collect",
        return_value={
            "ok": True,
            "sockets": [
                {
                    "protocol": "tcp",
                    "local": {"address": "0.0.0.0", "port": "22"},
                    "process": None,
                }
            ],
        },
    )
    def test_listening_json(self, _collect: mock.Mock) -> None:
        code, stdout, _ = run_cli(["linux", "listening", "-f", "json"])
        self.assertEqual(code, EXIT_OK)
        payload = json.loads(stdout)
        self.assertTrue(payload["ok"])
        self.assertEqual(len(payload["sockets"]), 1)

    @mock.patch(
        "arsenal.linux.listening.collect",
        return_value={"ok": False, "error": "ss executable not found"},
    )
    def test_listening_failure_exit_code_and_json(self, _collect: mock.Mock) -> None:
        code, stdout, _ = run_cli(["linux", "listening", "-f", "json"])
        self.assertEqual(code, EXIT_ERROR)
        payload = json.loads(stdout)
        self.assertFalse(payload["ok"])
        self.assertIn("ss", payload["error"])

    @mock.patch(
        "arsenal.linux.listening.collect",
        return_value={"ok": False, "error": "ss failed: denied"},
    )
    def test_listening_failure_text(self, _collect: mock.Mock) -> None:
        code, stdout, _ = run_cli(["linux", "listening"])
        self.assertEqual(code, EXIT_ERROR)
        self.assertTrue(stdout.startswith("error:"))


class LinuxUsageErrorTests(unittest.TestCase):
    def test_linux_without_subcommand_is_usage_error(self) -> None:
        code, _, _ = run_cli(["linux"])
        self.assertEqual(code, EXIT_USAGE)

    def test_unknown_linux_subcommand_is_usage_error(self) -> None:
        code, _, stderr = run_cli(["linux", "bogus"])
        self.assertEqual(code, EXIT_USAGE)
        self.assertIn("invalid choice", stderr.lower())


if __name__ == "__main__":
    unittest.main()