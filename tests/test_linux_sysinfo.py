"""Tests for system information collection."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest import mock

from arsenal.linux import sysinfo


class CollectTests(unittest.TestCase):
    @mock.patch.object(sysinfo.platform, "node", return_value="testbox")
    @mock.patch.object(sysinfo.platform, "system", return_value="Linux")
    @mock.patch.object(sysinfo.platform, "release", return_value="6.8.0")
    @mock.patch.object(sysinfo.platform, "version", return_value="#1 SMP")
    @mock.patch.object(sysinfo.platform, "machine", return_value="x86_64")
    @mock.patch.object(sysinfo.platform, "python_version", return_value="3.11.9")
    @mock.patch.object(sysinfo, "_read_uptime_seconds", return_value=3600.0)
    def test_collect_reports_expected_fields(self, *_mocks: mock.Mock) -> None:
        payload = sysinfo.collect()
        self.assertEqual(payload["hostname"], "testbox")
        self.assertEqual(
            payload["os"],
            {
                "system": "Linux",
                "release": "6.8.0",
                "version": "#1 SMP",
                "machine": "x86_64",
            },
        )
        self.assertEqual(payload["python"]["version"], "3.11.9")
        self.assertEqual(payload["uptime_seconds"], 3600.0)

    @mock.patch.object(sysinfo.platform, "node", return_value="")
    def test_missing_hostname_becomes_none(self, _mock: mock.Mock) -> None:
        payload = sysinfo.collect()
        self.assertIsNone(payload["hostname"])

    @mock.patch.object(sysinfo.platform, "system", return_value="")
    @mock.patch.object(sysinfo.platform, "release", return_value="")
    @mock.patch.object(sysinfo.platform, "machine", return_value="")
    @mock.patch.object(sysinfo, "_read_uptime_seconds", return_value=None)
    def test_missing_os_fields_become_none(self, *_mocks: mock.Mock) -> None:
        payload = sysinfo.collect()
        for _name, value in payload["os"].items():
            if _name != "version":
                self.assertIsNone(value)
        self.assertIsNone(payload["uptime_seconds"])


class UptimeTests(unittest.TestCase):
    def test_uptime_none_when_file_missing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            missing = Path(tmp) / "no-uptime"
            with mock.patch.object(sysinfo, "UPTIME_FILE", missing):
                self.assertIsNone(sysinfo._read_uptime_seconds())

    def test_uptime_parses_first_field(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "uptime"
            path.write_text("1234.56 90.01\n", encoding="ascii")
            with mock.patch.object(sysinfo, "UPTIME_FILE", path):
                self.assertEqual(sysinfo._read_uptime_seconds(), 1234.56)

    def test_uptime_none_on_unparsable_content(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "uptime"
            path.write_text("not-a-number\n", encoding="ascii")
            with mock.patch.object(sysinfo, "UPTIME_FILE", path):
                self.assertIsNone(sysinfo._read_uptime_seconds())

    def test_uptime_none_on_read_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            with mock.patch.object(sysinfo, "UPTIME_FILE", directory):
                self.assertIsNone(sysinfo._read_uptime_seconds())


class FormatUptimeTests(unittest.TestCase):
    def test_none_is_unavailable(self) -> None:
        self.assertEqual(sysinfo.format_uptime(None), "unavailable")

    def test_short_uptime(self) -> None:
        self.assertEqual(sysinfo.format_uptime(61), "1m 1s")

    def test_hour_uptime(self) -> None:
        self.assertEqual(sysinfo.format_uptime(3661), "1:01:01")

    def test_day_uptime(self) -> None:
        self.assertEqual(sysinfo.format_uptime(90061), "1d 01:01:01")


if __name__ == "__main__":
    unittest.main()