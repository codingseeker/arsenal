"""Tests for every supported output mode: terminal, plain, and json."""

from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path

from arsenal.core import output
from arsenal.core.errors import EXIT_ERROR, EXIT_OK, EXIT_USAGE
from tests.support import run_cli, run_cli_stdin

ANSI = "\033["
MODES = ("terminal", "plain", "json")


class FormatFlagTests(unittest.TestCase):
    def test_all_flag_spellings_select_the_mode(self) -> None:
        for flag in ("-o", "--output", "--format"):
            code, stdout, _ = run_cli(["list", flag, "json"])
            self.assertEqual(code, EXIT_OK, flag)
            json.loads(stdout)

    def test_unknown_mode_is_usage_error(self) -> None:
        code, _, stderr = run_cli(["list", "-o", "yaml"])
        self.assertEqual(code, EXIT_USAGE)
        self.assertIn("yaml", stderr)

    def test_legacy_text_mode_is_terminal_mode(self) -> None:
        code, text, _ = run_cli(["list", "-f", "text"])
        code_terminal, terminal, _ = run_cli(["list", "-f", "terminal"])
        self.assertEqual(code, EXIT_OK)
        self.assertEqual(code_terminal, EXIT_OK)
        self.assertEqual(text, terminal)
        with self.assertRaises(json.JSONDecodeError):
            json.loads(text)


class ModeEquivalenceTests(unittest.TestCase):
    """Terminal and plain render the same text when color is off."""

    def setUp(self) -> None:
        self.original = output._color_forced
        output.set_color_enabled(None)

    def tearDown(self) -> None:
        output.set_color_enabled(self.original)

    def _assert_modes_agree(self, argv: list[str], stdin: str | None = None) -> str:
        runner = run_cli_stdin if stdin is not None else run_cli
        args = argv if stdin is not None else argv
        _, terminal = runner(args, stdin)[:2] if stdin is not None else runner(args)[:2]
        _, plain = runner(args + ["-o", "plain"], stdin)[:2] if stdin is not None else runner(
            args + ["-o", "plain"]
        )[:2]
        self.assertEqual(terminal, plain)
        return terminal

    def test_core_commands_agree(self) -> None:
        self._assert_modes_agree(["list"])
        self._assert_modes_agree(["doctor"])

    def test_category_commands_agree(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "f.txt"
            path.write_text("hello", encoding="utf-8")
            self._assert_modes_agree(["fs", "info", str(path)])
            self._assert_modes_agree(["ctf", "encode", "--scheme", "base64", "hi"])
            self._assert_modes_agree(["forensics", "strings", str(path)])
            self._assert_modes_agree(["recon", "urlparts", "https://example.com/a"])

    def test_stdin_commands_agree(self) -> None:
        self._assert_modes_agree(["recon", "normalize"], "B.example.com.\n")
        self._assert_modes_agree(["recon", "headers"], "HTTP/1.1 200 OK\r\n")


class ColorAcrossModesTests(unittest.TestCase):
    def setUp(self) -> None:
        self.original = output._color_forced

    def tearDown(self) -> None:
        output.set_color_enabled(self.original)

    def test_terminal_keeps_color_when_enabled(self) -> None:
        output.set_color_enabled(True)
        for argv in (["list"], ["doctor"], ["recon", "urlparts", "https://example.com/"]):
            code, stdout, _ = run_cli(argv)
            self.assertEqual(code, EXIT_OK, argv)
            self.assertIn(ANSI, stdout, argv)

    def test_plain_strips_color_even_when_enabled(self) -> None:
        output.set_color_enabled(True)
        for argv in (["list"], ["doctor"], ["recon", "urlparts", "https://example.com/"]):
            code, stdout, _ = run_cli(argv + ["-o", "plain"])
            self.assertEqual(code, EXIT_OK, argv)
            self.assertNotIn(ANSI, stdout, argv)

    def test_json_never_contains_escape_sequences(self) -> None:
        output.set_color_enabled(True)
        code, stdout, _ = run_cli(["list", "-o", "json"])
        self.assertEqual(code, EXIT_OK)
        self.assertNotIn(ANSI, stdout)
        json.loads(stdout)

    def test_no_color_flag_overrides_enabled_color(self) -> None:
        output.set_color_enabled(True)
        code, stdout, _ = run_cli(["--no-color", "list"])
        self.assertEqual(code, EXIT_OK)
        self.assertNotIn(ANSI, stdout)


class PipedOutputAnsiTests(unittest.TestCase):
    """Piped/non-TTY stdout must never contain ANSI escape sequences."""

    def _run_module(self, argv: list[str]) -> subprocess.CompletedProcess[str]:
        import subprocess
        import sys

        env = {
            **os.environ,
            "PYTHONPATH": str(Path(__file__).resolve().parents[1] / "src"),
        }
        return subprocess.run(
            [sys.executable, "-m", "arsenal", *argv],
            capture_output=True,
            text=True,
            env=env,
        )

    def test_terminal_mode_matches_plain_when_piped(self) -> None:
        terminal = self._run_module(["recon", "urlparts", "https://example.com/a?b=1"])
        plain = self._run_module(
            ["recon", "urlparts", "https://example.com/a?b=1", "-o", "plain"]
        )
        self.assertEqual(terminal.returncode, 0)
        self.assertEqual(plain.returncode, 0)
        self.assertNotIn(ANSI, terminal.stdout)
        self.assertEqual(terminal.stdout, plain.stdout)

    def test_doctor_piped_output_is_ansi_free(self) -> None:
        completed = self._run_module(["doctor"])
        self.assertEqual(completed.returncode, 0)
        self.assertNotIn(ANSI, completed.stdout)

    def test_json_piped_output_is_ansi_free(self) -> None:
        completed = self._run_module(["list", "-o", "json"])
        self.assertEqual(completed.returncode, 0)
        self.assertNotIn(ANSI, completed.stdout)


class JsonModeTests(unittest.TestCase):
    def _json(self, argv: list[str], stdin: str | None = None) -> tuple[int, dict, str]:
        if stdin is None:
            code, stdout, stderr = run_cli(argv + ["-o", "json"])
        else:
            code, stdout, stderr = run_cli_stdin(argv + ["-o", "json"], stdin)
        return code, json.loads(stdout), stderr

    def test_list_json_document(self) -> None:
        code, payload, _ = self._json(["list"])
        self.assertEqual(code, EXIT_OK)
        self.assertIn("core", payload)
        self.assertIn("categories", payload)
        self.assertGreaterEqual(len(payload["categories"]), 5)

    def test_doctor_json_document(self) -> None:
        code, payload, _ = self._json(["doctor"])
        self.assertEqual(code, EXIT_OK)
        self.assertTrue(payload["ok"])
        self.assertIn("checks", payload)

    def test_normalize_json_keeps_stdout_clean(self) -> None:
        code, payload, stderr = self._json(["recon", "normalize"], "B.example.com.\nbad!\n")
        self.assertEqual(code, EXIT_OK)
        self.assertEqual(payload["canonical"], ["b.example.com"])
        self.assertEqual(payload["invalid_count"], 1)
        self.assertEqual(stderr, "")

    def test_warnings_go_to_stderr_not_json_document(self) -> None:
        code, stdout, stderr = run_cli_stdin(["recon", "normalize"], "bad!\n")
        self.assertEqual(code, EXIT_OK)
        self.assertIn("bad!", stderr)
        self.assertNotIn("bad!", stdout)

    def test_expected_error_is_json_document_on_stdout(self) -> None:
        code, stdout, stderr = run_cli(
            ["forensics", "hexdump", "/no/such/file", "-o", "json"]
        )
        self.assertEqual(code, EXIT_ERROR)
        payload = json.loads(stdout)
        self.assertFalse(payload["ok"])
        self.assertEqual(payload["error"]["type"], "input")
        self.assertEqual(stderr, "")

    def test_expected_error_is_stderr_in_terminal_and_plain(self) -> None:
        for mode in ("terminal", "plain"):
            code, stdout, stderr = run_cli(
                ["forensics", "hexdump", "/no/such/file", "-o", mode]
            )
            self.assertEqual(code, EXIT_ERROR, mode)
            self.assertEqual(stdout, "", mode)
            self.assertIn("error:", stderr)

    def test_every_category_emits_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "f.bin"
            path.write_bytes(b"hello\x00world")
            cases = [
                (["recon", "urlparts", "https://example.com/"], None),
                (["recon", "indicators"], "192.0.2.1"),
                (["ctf", "hash", "-a", "sha256", "--text", "hi"], None),
                (["fs", "type", str(path)], None),
                (["forensics", "entropy", str(path)], None),
                (["linux", "sysinfo"], None),
            ]
            for argv, stdin in cases:
                if stdin is None:
                    code, stdout, _ = run_cli(argv + ["-o", "json"])
                else:
                    code, stdout, _ = run_cli_stdin(argv + ["-o", "json"], stdin)
                self.assertEqual(code, EXIT_OK, argv)
                json.loads(stdout)


class ConfigDrivenModeTests(unittest.TestCase):
    def _run_with_format(self, value: str) -> tuple[int, str]:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "config.toml"
            path.write_text(f'output_format = "{value}"\n', encoding="utf-8")
            return run_cli(["--config", str(path), "list"])[:2]

    def test_config_json_mode(self) -> None:
        code, stdout = self._run_with_format("json")
        self.assertEqual(code, EXIT_OK)
        json.loads(stdout)

    def test_config_terminal_mode(self) -> None:
        code, stdout = self._run_with_format("terminal")
        self.assertEqual(code, EXIT_OK)
        self.assertIn("Implemented commands", stdout)

    def test_config_plain_mode(self) -> None:
        code, stdout = self._run_with_format("plain")
        self.assertEqual(code, EXIT_OK)
        self.assertIn("Implemented commands", stdout)
        self.assertNotIn(ANSI, stdout)

    def test_config_legacy_text_mode(self) -> None:
        code, stdout = self._run_with_format("text")
        self.assertEqual(code, EXIT_OK)
        self.assertIn("Implemented commands", stdout)

    def test_flag_overrides_configured_mode(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "config.toml"
            path.write_text('output_format = "terminal"\n', encoding="utf-8")
            code, stdout, _ = run_cli(["--config", str(path), "list", "-o", "json"])
        self.assertEqual(code, EXIT_OK)
        json.loads(stdout)


if __name__ == "__main__":
    unittest.main()
