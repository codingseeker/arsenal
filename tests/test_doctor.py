"""Tests for the doctor command."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from arsenal.core.errors import EXIT_ERROR, EXIT_OK
from arsenal.core.logging import configure_logging, level_for_verbosity
from arsenal.version import get_version
from tests.support import run_cli

CHECK_NAMES = {"python_version", "package_version", "configuration", "catalog"}


class DoctorTextTests(unittest.TestCase):
    def test_doctor_passes_in_this_environment(self) -> None:
        code, stdout, _ = run_cli(["doctor"])
        self.assertEqual(code, EXIT_OK)
        self.assertIn("All checks passed.", stdout)
        for name in CHECK_NAMES:
            self.assertIn(name, stdout)

    def test_doctor_reports_python_version(self) -> None:
        _, stdout, _ = run_cli(["doctor"])
        self.assertIn("python_version", stdout)

    def test_doctor_does_not_create_default_config(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            config_path = Path(tmp) / "missing.toml"
            code, _, _ = run_cli(["--config", str(config_path), "doctor"])
            self.assertEqual(code, EXIT_OK)
            self.assertFalse(config_path.exists())


class DoctorJsonTests(unittest.TestCase):
    def test_doctor_json_is_valid_and_ok(self) -> None:
        code, stdout, _ = run_cli(["doctor", "--format", "json"])
        self.assertEqual(code, EXIT_OK)
        payload = json.loads(stdout)
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["version"], get_version())
        self.assertEqual({check["name"] for check in payload["checks"]}, CHECK_NAMES)
        self.assertTrue(all(check["ok"] for check in payload["checks"]))


class DoctorFailureTests(unittest.TestCase):
    def test_invalid_config_is_reported_and_exits_nonzero(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "config.toml"
            path.write_text("not = = valid\n", encoding="utf-8")
            code, stdout, _ = run_cli(
                ["--config", str(path), "doctor", "--format", "json"]
            )
        self.assertEqual(code, EXIT_ERROR)
        payload = json.loads(stdout)
        self.assertFalse(payload["ok"])
        configuration = next(
            check for check in payload["checks"] if check["name"] == "configuration"
        )
        self.assertFalse(configuration["ok"])

    def test_invalid_config_text_marks_failure(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "config.toml"
            path.write_text('output_format = "yaml"\n', encoding="utf-8")
            code, stdout, _ = run_cli(["--config", str(path), "doctor"])
        self.assertEqual(code, EXIT_ERROR)
        self.assertIn("fail", stdout)
        self.assertIn("One or more checks failed.", stdout)


class LoggingTests(unittest.TestCase):
    def test_default_level_is_warning(self) -> None:
        import logging

        self.assertEqual(level_for_verbosity(0), logging.WARNING)

    def test_verbose_levels(self) -> None:
        import logging

        self.assertEqual(level_for_verbosity(1), logging.INFO)
        self.assertEqual(level_for_verbosity(2), logging.DEBUG)
        self.assertEqual(level_for_verbosity(9), logging.DEBUG)

    def test_configure_logging_returns_logger(self) -> None:
        import logging

        logger = configure_logging(0)
        self.assertIsInstance(logger, logging.Logger)
        self.assertFalse(logger.propagate)


if __name__ == "__main__":
    unittest.main()
