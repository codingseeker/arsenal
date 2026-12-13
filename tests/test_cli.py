"""Tests for CLI help, version, list, and argument handling."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from arsenal import catalog
from arsenal.core.errors import EXIT_CONFIG, EXIT_OK, EXIT_USAGE
from arsenal.version import get_version
from tests.support import run_cli


class HelpAndVersionTests(unittest.TestCase):
    def test_help_exits_zero_and_lists_commands(self) -> None:
        code, stdout, _ = run_cli(["--help"])
        self.assertEqual(code, EXIT_OK)
        self.assertIn("usage", stdout.lower())
        for name in (
            "doctor",
            "list",
            "recon",
            "ctf",
            "fs",
            "forensics",
            "linux",
            "surface",
            "assess",
        ):
            self.assertIn(name, stdout)

    def test_version_reports_installed_version(self) -> None:
        code, stdout, _ = run_cli(["--version"])
        self.assertEqual(code, EXIT_OK)
        self.assertIn(get_version(), stdout)
        self.assertIn("arsenal", stdout)


class ArgumentHandlingTests(unittest.TestCase):
    def test_no_command_is_usage_error(self) -> None:
        code, _, stderr = run_cli([])
        self.assertEqual(code, EXIT_USAGE)
        self.assertIn("usage", stderr.lower())

    def test_unknown_command_is_usage_error(self) -> None:
        code, _, stderr = run_cli(["definitely-not-a-command"])
        self.assertEqual(code, EXIT_USAGE)
        self.assertIn("invalid choice", stderr.lower())

    def test_unknown_option_is_usage_error(self) -> None:
        code, _, stderr = run_cli(["list", "--bogus"])
        self.assertEqual(code, EXIT_USAGE)
        self.assertIn("unrecognized arguments", stderr.lower())

    def test_invalid_format_choice_is_usage_error(self) -> None:
        code, _, _ = run_cli(["list", "--format", "yaml"])
        self.assertEqual(code, EXIT_USAGE)

    def test_output_flag_accepts_all_modes(self) -> None:
        for mode in ("terminal", "plain", "json"):
            code, stdout, _ = run_cli(["list", "--output", mode])
            self.assertEqual(code, EXIT_OK)
            if mode == "json":
                json.loads(stdout)

    def test_legacy_text_format_maps_to_terminal(self) -> None:
        code, stdout, _ = run_cli(["list", "-f", "text"])
        self.assertEqual(code, EXIT_OK)
        self.assertIn("Implemented commands", stdout)
        self.assertNotIn("\n{", stdout)

    def test_no_color_flag_is_accepted(self) -> None:
        code, _, _ = run_cli(["--no-color", "list"])
        self.assertEqual(code, EXIT_OK)

    def test_root_output_flag_before_subcommand(self) -> None:
        code, stdout, _ = run_cli(["--output", "json", "list"])
        self.assertEqual(code, EXIT_OK)
        json.loads(stdout)
        code, stdout, _ = run_cli(["--format", "json", "linux", "sysinfo"])
        self.assertEqual(code, EXIT_OK)
        json.loads(stdout)

    def test_root_output_flag_with_plain(self) -> None:
        code, stdout, _ = run_cli(["--output", "plain", "list"])
        self.assertEqual(code, EXIT_OK)
        self.assertIn("Implemented commands", stdout)
        self.assertNotIn("\x1b[", stdout)

    def test_root_output_flag_invalid_mode_is_usage_error(self) -> None:
        code, _, stderr = run_cli(["--output", "yaml", "list"])
        self.assertEqual(code, EXIT_USAGE)
        self.assertIn("yaml", stderr)

    def test_subcommand_output_overrides_root_output(self) -> None:
        code, stdout, _ = run_cli(["--output", "json", "list", "-o", "plain"])
        self.assertEqual(code, EXIT_OK)
        self.assertIn("Implemented commands", stdout)
        self.assertNotIn("\x1b[", stdout)


class NestedHelpTests(unittest.TestCase):
    def test_help_available_at_every_command_level(self) -> None:
        levels = [
            ["--help"],
            ["linux", "--help"],
            ["linux", "sysinfo", "--help"],
            ["linux", "disk", "--help"],
            ["linux", "listening", "--help"],
            ["linux", "perms", "--help"],
            ["recon", "--help"],
            ["recon", "normalize", "--help"],
            ["recon", "scope", "--help"],
            ["recon", "dns", "--help"],
            ["recon", "http", "--help"],
            ["recon", "urls", "--help"],
            ["recon", "js", "--help"],
            ["recon", "urlparts", "--help"],
            ["recon", "headers", "--help"],
            ["recon", "cookies", "--help"],
            ["recon", "indicators", "--help"],
            ["recon", "subdomains", "--help"],
            ["recon", "well-known", "--help"],
            ["ctf", "--help"],
            ["ctf", "encode", "--help"],
            ["ctf", "decode", "--help"],
            ["ctf", "hash", "--help"],
            ["ctf", "xor", "--help"],
            ["ctf", "jwt", "--help"],
            ["ctf", "identify", "--help"],
            ["fs", "--help"],
            ["fs", "info", "--help"],
            ["fs", "type", "--help"],
            ["fs", "tree", "--help"],
            ["fs", "timeline", "--help"],
            ["forensics", "--help"],
            ["forensics", "hexdump", "--help"],
            ["forensics", "strings", "--help"],
            ["forensics", "entropy", "--help"],
            ["forensics", "meta", "--help"],
            ["secrets", "--help"],
            ["secrets", "scan", "--help"],
            ["secrets", "install-hook", "--help"],
            ["archive", "--help"],
            ["archive", "inspect", "--help"],
            ["http", "--help"],
            ["http", "security", "--help"],
            ["tls", "--help"],
            ["tls", "inspect", "--help"],
            ["doctor", "--help"],
            ["list", "--help"],
            ["completions", "--help"],
        ]
        for argv in levels:
            code, stdout, _ = run_cli(argv)
            self.assertEqual(code, EXIT_OK, argv)
            self.assertIn("usage", stdout.lower(), argv)


class ListCommandTests(unittest.TestCase):
    def test_list_text_marks_status(self) -> None:
        code, stdout, _ = run_cli(["list"])
        self.assertEqual(code, EXIT_OK)
        self.assertIn("Implemented commands", stdout)
        self.assertIn("Toolkit categories", stdout)
        self.assertIn("doctor", stdout)
        self.assertIn("list", stdout)
        self.assertIn("implemented", stdout.lower())

    def test_list_reports_ten_categories(self) -> None:
        code, stdout, _ = run_cli(["list", "--format", "json"])
        self.assertEqual(code, EXIT_OK)
        payload = json.loads(stdout)
        self.assertEqual(len(payload["categories"]), 10)
        for name in (
            "recon",
            "ctf",
            "linux",
            "fs",
            "forensics",
            "secrets",
            "archive",
            "http",
            "tls",
        ):
            self.assertIn(name, [category["key"] for category in payload["categories"]])

    def test_list_marks_implemented_flags_match_catalog(self) -> None:
        _, stdout, _ = run_cli(["list", "--format", "json"])
        payload = json.loads(stdout)
        core_pairs = zip(payload["core"], catalog.core_commands())
        self.assertTrue(
            all(
                entry["implemented"] == command.implemented
                for entry, command in core_pairs
            )
        )
        for category, source in zip(payload["categories"], catalog.categories()):
            for entry, command in zip(category["commands"], source.commands):
                self.assertEqual(entry["implemented"], command.implemented)

    def test_list_categories_fully_implemented(self) -> None:
        _, stdout, _ = run_cli(["list", "--format", "json"])
        payload = json.loads(stdout)
        by_key = {category["key"]: category for category in payload["categories"]}
        for key in ("linux", "ctf", "fs", "forensics", "recon", "secrets"):
            self.assertTrue(all(command["implemented"] for command in by_key[key]["commands"]))

    def test_list_json_matches_catalog(self) -> None:
        _, stdout, _ = run_cli(["list", "--format", "json"])
        payload = json.loads(stdout)
        self.assertEqual(len(payload["categories"]), len(catalog.categories()))
        for category, source in zip(payload["categories"], catalog.categories()):
            self.assertEqual(category["key"], source.key)
            self.assertEqual(len(category["commands"]), len(source.commands))


class ConfigDrivenCliTests(unittest.TestCase):
    def test_list_uses_config_output_format(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "config.toml"
            path.write_text('output_format = "json"\n', encoding="utf-8")
            code, stdout, _ = run_cli(["--config", str(path), "list"])
        self.assertEqual(code, EXIT_OK)
        json.loads(stdout)

    def test_list_fails_on_invalid_config(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "config.toml"
            path.write_text('output_format = "yaml"\n', encoding="utf-8")
            code, _, stderr = run_cli(["--config", str(path), "list"])
        self.assertEqual(code, EXIT_CONFIG)
        self.assertIn("output_format", stderr)


if __name__ == "__main__":
    unittest.main()
