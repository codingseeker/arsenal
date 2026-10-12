"""Tests for Stage 5 command wiring through the CLI."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from arsenal.core.errors import EXIT_ERROR, EXIT_OK, EXIT_USAGE
from tests.support import run_cli, run_cli_stdin


class CtfCliTests(unittest.TestCase):
    def test_encode_text_output(self) -> None:
        code, stdout, _ = run_cli(["ctf", "encode", "--scheme", "base64", "hi"])
        self.assertEqual(code, EXIT_OK)
        self.assertEqual(stdout.strip(), "aGk=")

    def test_decode_text_output(self) -> None:
        code, stdout, _ = run_cli(["ctf", "decode", "--scheme", "base64", "aGk="])
        self.assertEqual(code, EXIT_OK)
        self.assertEqual(stdout, "hi")

    def test_decode_partial_failure_exit_code(self) -> None:
        code, _, _ = run_cli(["ctf", "decode", "--scheme", "base64", "aGk=", "!!"])
        self.assertEqual(code, EXIT_ERROR)

    def test_hash_cli(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "f.txt"
            path.write_text("abc", encoding="utf-8")
            code, stdout, _ = run_cli(["ctf", "hash", "-a", "sha256", str(path)])
        self.assertEqual(code, EXIT_OK)
        self.assertIn("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", stdout)
        self.assertIn(str(path), stdout)
        self.assertIn("sha256", stdout)

    def test_hash_requires_algorithm(self) -> None:
        code, _, _ = run_cli(["ctf", "hash", "--text", "hi"])
        self.assertEqual(code, EXIT_USAGE)

    def test_xor_cli(self) -> None:
        code, stdout, _ = run_cli(["ctf", "xor", "--key", "ICE", "hello"])
        self.assertEqual(code, EXIT_OK)
        expected = bytes(byte ^ key_byte for byte, key_byte in zip(
            b"hello", bytes(b"ICE") * (len(b"hello") // 3 + 1)
        )).hex()
        self.assertIn(expected, stdout)

    def test_xor_cli_hex_input_and_key(self) -> None:
        code, stdout, _ = run_cli(
            ["ctf", "xor", "--key", "494345", "--key-hex", "--hex", "68656c6c6f"]
        )
        self.assertEqual(code, EXIT_OK)
        expected = bytes(byte ^ key_byte for byte, key_byte in zip(
            b"hello", bytes(b"ICE") * (len(b"hello") // 3 + 1)
        )).hex()
        self.assertIn(expected, stdout)

    def test_xor_empty_stdin(self) -> None:
        code, _, stderr = run_cli_stdin(["ctf", "xor", "--key", "ICE"], "")
        self.assertEqual(code, EXIT_ERROR)
        self.assertIn("error", stderr.lower())

    def test_xor_empty_key_is_error(self) -> None:
        code, _, stderr = run_cli(["ctf", "xor", "--key", "", "hi"])
        self.assertEqual(code, EXIT_ERROR)
        self.assertIn("error", stderr.lower())

    def test_xor_malformed_hex_is_error(self) -> None:
        code, _, stderr = run_cli(["ctf", "xor", "--key", "zz", "--key-hex", "hi"])
        self.assertEqual(code, EXIT_ERROR)
        self.assertIn("error", stderr.lower())

    def test_identify_cli(self) -> None:
        code, stdout, _ = run_cli(["ctf", "identify", "098f6bcd4621d373cade4e832627b4f6"])
        self.assertEqual(code, EXIT_OK)
        self.assertIn("md5", stdout)

    def test_identify_cli_json(self) -> None:
        code, stdout, _ = run_cli(["ctf", "identify", "hello", "-o", "json"])
        self.assertEqual(code, EXIT_OK)
        payload = json.loads(stdout)
        self.assertEqual(payload["count"], 1)
        self.assertIn("encoding_candidates", payload["results"][0])

    def test_ctf_help_lists_subcommands(self) -> None:
        code, stdout, _ = run_cli(["ctf", "--help"])
        self.assertEqual(code, EXIT_OK)
        for name in ("encode", "decode", "hash", "xor", "identify"):
            self.assertIn(name, stdout)


class FsCliTests(unittest.TestCase):
    def test_fs_info_cli(self) -> None:
        code, stdout, _ = run_cli(["fs", "info", "/tmp"])
        self.assertEqual(code, EXIT_OK)
        self.assertIn("type", stdout)
        self.assertIn("directory", stdout)

    def test_fs_info_missing_path_exit_code(self) -> None:
        code, stdout, _ = run_cli(["fs", "info", "/no/such/path"])
        self.assertEqual(code, EXIT_ERROR)
        self.assertIn("error", stdout)

    def test_fs_type_cli(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "x.png"
            path.write_bytes(b"\x89PNG\r\n\x1a\n" + b"\x00" * 16)
            code, stdout, _ = run_cli(["fs", "type", str(path)])
        self.assertEqual(code, EXIT_OK)
        self.assertIn("PNG image", stdout)

    def test_fs_type_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "x.txt"
            path.write_text("hello", encoding="utf-8")
            code, stdout, _ = run_cli(["fs", "type", str(path), "-o", "json"])
        self.assertEqual(code, EXIT_OK)
        payload = json.loads(stdout)
        self.assertEqual(payload["entries"][0]["detected"], "UTF-8 text")

    def test_fs_tree_cli(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "sub").mkdir()
            (root / "sub" / "f.txt").write_text("x", encoding="utf-8")
            code, stdout, _ = run_cli(["fs", "tree", str(root)])
        self.assertEqual(code, EXIT_OK)
        self.assertIn("f.txt", stdout)
        self.assertIn("Summary:", stdout)
        self.assertIn("1 file(s)", stdout)

    def test_fs_tree_limits_in_help(self) -> None:
        code, stdout, _ = run_cli(["fs", "tree", "--help"])
        self.assertEqual(code, EXIT_OK)
        self.assertIn("max-depth", stdout)
        self.assertIn("max-entries", stdout)

    def test_fs_help_lists_subcommands(self) -> None:
        code, stdout, _ = run_cli(["fs", "--help"])
        self.assertEqual(code, EXIT_OK)
        for name in ("info", "type", "tree"):
            self.assertIn(name, stdout)


class ForensicsCliTests(unittest.TestCase):
    def test_hexdump_cli(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "d.bin"
            path.write_bytes(b"ABCD")
            code, stdout, _ = run_cli(["forensics", "hexdump", str(path), "--length", "4"])
        self.assertEqual(code, EXIT_OK)
        self.assertIn("00000000", stdout)
        self.assertIn("|ABCD|", stdout)

    def test_hexdump_offset_past_end(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "d.bin"
            path.write_bytes(b"ABCD")
            code, stdout, _ = run_cli(
                ["forensics", "hexdump", str(path), "--offset", "99"]
            )
        self.assertEqual(code, EXIT_OK)
        self.assertIn("past the end", stdout)

    def test_hexdump_excessive_length(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "d.bin"
            path.write_bytes(b"ABCD")
            code, _, stderr = run_cli(
                ["forensics", "hexdump", str(path), "--length", "999999999"]
            )
        self.assertEqual(code, EXIT_ERROR)
        self.assertIn("error", stderr.lower())

    def test_strings_cli(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "s.bin"
            path.write_bytes(b"\x00findme\x00")
            code, stdout, _ = run_cli(
                ["forensics", "strings", str(path), "--min-length", "4"]
            )
        self.assertEqual(code, EXIT_OK)
        self.assertIn("findme", stdout)

    def test_strings_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "s.bin"
            path.write_bytes(b"\x00findme\x00")
            code, stdout, _ = run_cli(["forensics", "strings", str(path), "-o", "json"])
        self.assertEqual(code, EXIT_OK)
        payload = json.loads(stdout)
        self.assertEqual(payload["strings"][0]["value"], "findme")

    def test_entropy_cli(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "e.bin"
            path.write_bytes(b"\x00" * 100)
            code, stdout, _ = run_cli(["forensics", "entropy", str(path)])
        self.assertEqual(code, EXIT_OK)
        self.assertIn("0.000", stdout)
        self.assertIn("low", stdout)

    def test_entropy_missing_file(self) -> None:
        code, _, _ = run_cli(["forensics", "entropy", "/no/such/file.bin"])
        self.assertEqual(code, EXIT_ERROR)

    def test_forensics_help_lists_subcommands(self) -> None:
        code, stdout, _ = run_cli(["forensics", "--help"])
        self.assertEqual(code, EXIT_OK)
        for name in ("hexdump", "strings", "entropy"):
            self.assertIn(name, stdout)


class ReconHelpersCliTests(unittest.TestCase):
    def test_urlparts_cli(self) -> None:
        code, stdout, _ = run_cli(
            ["recon", "urlparts", "https://example.com:8443/a?x=1"]
        )
        self.assertEqual(code, EXIT_OK)
        self.assertIn("example.com", stdout)
        self.assertIn("8443", stdout)

    def test_urlparts_invalid_warns_on_stderr(self) -> None:
        code, stdout, stderr = run_cli(["recon", "urlparts", "notaurl"])
        self.assertEqual(code, EXIT_OK)
        self.assertIn("notaurl", stderr)
        self.assertNotEqual(stderr, "")

    def test_headers_cli(self) -> None:
        code, stdout, _ = run_cli_stdin(
            ["recon", "headers"], "HTTP/1.1 404 Not Found\r\nServer: test\r\n"
        )
        self.assertEqual(code, EXIT_OK)
        self.assertIn("HTTP/1.1 404", stdout)
        self.assertIn("Server", stdout)

    def test_cookies_cli(self) -> None:
        code, stdout, _ = run_cli_stdin(["recon", "cookies"], "session=abc; Path=/\r\n")
        self.assertEqual(code, EXIT_OK)
        self.assertIn("session", stdout)

    def test_cookie_values_are_redacted_by_default(self) -> None:
        code, stdout, _ = run_cli_stdin(["recon", "cookies"], "session=supersecret\r\n")
        self.assertEqual(code, EXIT_OK)
        self.assertIn("session", stdout)
        self.assertNotIn("supersecret", stdout)
        self.assertIn("<redacted>", stdout)

    def test_cookie_values_shown_with_flag(self) -> None:
        code, stdout, _ = run_cli_stdin(
            ["recon", "cookies", "--show-values"], "session=supersecret\r\n"
        )
        self.assertEqual(code, EXIT_OK)
        self.assertIn("supersecret", stdout)

    def test_cookie_values_redacted_in_json_by_default(self) -> None:
        code, stdout, _ = run_cli_stdin(
            ["recon", "cookies", "-o", "json"], "session=supersecret\r\n"
        )
        self.assertEqual(code, EXIT_OK)
        payload = json.loads(stdout)
        self.assertEqual(payload["cookies"][0]["value"], "<redacted>")

    def test_json_cookie_values_require_show_values(self) -> None:
        code, stdout, _ = run_cli_stdin(
            ["recon", "cookies", "--show-values", "-o", "json"],
            "session=supersecret\r\n",
        )
        self.assertEqual(code, EXIT_OK)
        payload = json.loads(stdout)
        self.assertEqual(payload["cookies"][0]["value"], "supersecret")

    def test_indicators_cli(self) -> None:
        code, stdout, _ = run_cli_stdin(
            ["recon", "indicators"], "ping 192.0.2.5 admin@example.com"
        )
        self.assertEqual(code, EXIT_OK)
        self.assertIn("192.0.2.5", stdout)
        self.assertIn("admin@example.com", stdout)

    def test_indicators_json(self) -> None:
        code, stdout, _ = run_cli_stdin(
            ["recon", "indicators", "-o", "json"], "192.0.2.5"
        )
        self.assertEqual(code, EXIT_OK)
        payload = json.loads(stdout)
        self.assertEqual(payload["counts"]["ipv4"], 1)


if __name__ == "__main__":
    unittest.main()
