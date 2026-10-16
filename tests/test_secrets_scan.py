from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from arsenal.core.errors import EXIT_ERROR, EXIT_FINDINGS, EXIT_OK, InputError
from arsenal.secrets import scan as secrets_scan
from tests.support import run_cli

ENTROPY_VALUE = ('KfT7q2LmP4rX' + '9vBzN8cW3dJ5' + 'hQ6gS1uAe0Yx' + 'IwZt')
SHA256_DIGEST = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"


def _write(tmp: Path, name: str, content: str) -> Path:
    path = tmp / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path


class RuleDetectionTests(unittest.TestCase):
    def test_detects_aws_access_key(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            path = _write(Path(td), "app.py", ('AKIAIOSFODNN' + '7EXAMPLE\n'))
            payload = secrets_scan.collect(path)
        finding = payload["findings"][0]
        self.assertEqual(finding["rule"], "aws-access-key")
        self.assertEqual(finding["severity"], "high")
        self.assertEqual(finding["category"], "confirmed")
        self.assertEqual(finding["line"], 1)

    def test_reports_and_redacts_every_same_rule_match_on_a_line(self) -> None:
        content = ('a = "AKIAIOS' + 'FODNN7EXAMPL' + 'E" b = "AKIA' + 'IOSFODNN7EXA' + 'MPL2"\n')
        with tempfile.TemporaryDirectory() as td:
            path = _write(Path(td), "two.py", content)
            payload = secrets_scan.collect(path)
        findings = [f for f in payload["findings"] if f["rule"] == "aws-access-key"]
        self.assertEqual(len(findings), 2)
        for finding in findings:
            self.assertIn("<redacted>", finding["snippet"])
            self.assertNotIn(('AKIAIOSFODNN' + '7EXAMPLE'), finding["snippet"])
            self.assertNotIn(('AKIAIOSFODNN' + '7EXAMPL2'), finding["snippet"])

    def test_detects_private_key_block_as_critical(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            path = _write(Path(td), "key.pem", ('-----BEGIN R' + 'SA PRIVATE K' + 'EY-----\n'))
            payload = secrets_scan.collect(path)
        finding = payload["findings"][0]
        self.assertEqual(finding["rule"], "private-key-block")
        self.assertEqual(finding["severity"], "critical")

    def test_detects_github_slack_stripe_tokens(self) -> None:
        content = "\n".join(
            [
                ('ghp_12345678' + '901234567890' + '123456789012' + '3456'),
                ('xoxb-1234567' + '89012-123456' + '789012-abcde' + 'fghijklmnop'),
                ('sk_live_AbCd' + 'EfGhIjKlMnOp' + 'QrStUvWxYz12' + '3456'),
            ]
        )
        with tempfile.TemporaryDirectory() as td:
            path = _write(Path(td), "tokens.env", content)
            payload = secrets_scan.collect(path)
        rules = [f["rule"] for f in payload["findings"]]
        self.assertIn("github-token", rules)
        self.assertIn("slack-token", rules)
        self.assertIn("stripe-secret-key", rules)

    def test_detects_secrets_assignment(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            path = _write(
                Path(td), "config.py", ('api' + '_key = "My.P' + 'roduction.Ap' + 'i.Key.2024.S' + 'uper"\n')
            )
            payload = secrets_scan.collect(path)
        finding = payload["findings"][0]
        self.assertEqual(finding["rule"], "secrets-assignment")
        self.assertEqual(finding["category"], "confirmed")

    def test_detects_password_assignment(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            path = _write(Path(td), "settings.py", ('pass' + 'word = "hunt' + 'er2hunter2"\n'))
            payload = secrets_scan.collect(path)
        finding = payload["findings"][0]
        self.assertEqual(finding["rule"], "password-assignment")

    def test_detects_password_env_assignment_and_redacts(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            path = _write(Path(td), ".env", ("MYSQL_PASSWORD=" + "hunter2" + "hunter2\n"))
            payload = secrets_scan.collect(path)
        finding = payload["findings"][0]
        self.assertEqual(finding["rule"], "password-env")
        self.assertNotIn(('hunter2hunte' + 'r2'), finding["snippet"])
        self.assertIn("<redacted>", finding["snippet"])

    def test_detects_credential_url(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            path = _write(
                Path(td), "config.yaml", ('url = "https' + ':' + '//admin:hunt' + 'er2@example.' + 'com/login"\n')
            )
            payload = secrets_scan.collect(path)
        finding = payload["findings"][0]
        self.assertEqual(finding["rule"], "basic-auth-url")
        self.assertNotIn("hunter2", finding["snippet"])

    def test_detects_telegram_and_jwt(self) -> None:
        content = "\n".join(
            [
                ('bot = "12345' + '67890:AAGhZy' + 'ABcDeFgHiJkL' + 'mNoPqRsTuVwX' + 'yZ01234567"'),
                ("token = \"" + "eyJhbGciOiJI" + "UzI1NiIsInR5" + "cCI6IkpXVCJ9.")
                + ("eyJzdWIiOiIx" + "MjM0NTY3ODkw" + "In0." + "dozjgNryP4J3" + "jVmNHl0w5N_X" + "gL0n3I9PlFUP" + "0THsR8U\""),
            ]
        )
        with tempfile.TemporaryDirectory() as td:
            path = _write(Path(td), "integration.py", content)
            payload = secrets_scan.collect(path)
        rules = [f["rule"] for f in payload["findings"]]
        self.assertIn("telegram-bot-token", rules)
        self.assertIn("jwt", rules)

    def test_findings_include_expected_fields(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            path = _write(Path(td), "app.py", ('AKIAIOSFODNN' + '7EXAMPLE\n'))
            payload = secrets_scan.collect(path)
        finding = payload["findings"][0]
        for key in ("path", "line", "rule", "severity", "category", "description", "snippet"):
            self.assertIn(key, finding)
        self.assertTrue(finding["path"].endswith("app.py"))

    def test_high_entropy_value_marked_candidate(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            path = _write(Path(td), "notes.json", f'settings_note = "{ENTROPY_VALUE}"\n')
            payload = secrets_scan.collect(path)
        self.assertEqual(len(payload["findings"]), 1)
        finding = payload["findings"][0]
        self.assertEqual(finding["rule"], "high-entropy")
        self.assertEqual(finding["category"], "candidate")
        self.assertEqual(finding["severity"], "low")
        self.assertNotIn(ENTROPY_VALUE, finding["snippet"])

    def test_sha256_hex_digest_not_flagged(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            path = _write(Path(td), "build.py", f'checksum = "{SHA256_DIGEST}"\n')
            payload = secrets_scan.collect(path)
        self.assertEqual(payload["finding_count"], 0)

    def test_prose_and_placeholders_not_flagged(self) -> None:
        content = "\n".join(
            [
                "the api key must be kept in a vault and tokens expire quickly",
                'token = "placeholder123"',
                "# password is documented in the onboarding wiki",
                'checksum = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"',
            ]
        )
        with tempfile.TemporaryDirectory() as td:
            path = _write(Path(td), "main.py", content)
            payload = secrets_scan.collect(path)
        self.assertEqual(payload["finding_count"], 0)

    def test_unquoted_short_value_not_flagged(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            path = _write(Path(td), "config.py", "api_key = abcdef12345678\n")
            payload = secrets_scan.collect(path)
        self.assertEqual(payload["finding_count"], 0)


class DirectoryScanTests(unittest.TestCase):
    def test_recursive_directory_scan(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _write(root, "src/deep/main.py", ('AKIAIOSFODNN' + '7EXAMPLE\n'))
            payload = secrets_scan.collect(root)
        self.assertEqual(payload["files_scanned"], 1)
        self.assertEqual(len(payload["findings"]), 1)
        self.assertIn("src", payload["findings"][0]["path"])

    def test_generated_dirs_excluded_by_default(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _write(root, ".git/config", ('pass' + 'word = "hunt' + 'er2hunter2"\n'))
            _write(root, "src/main.py", ('AKIAIOSFODNN' + '7EXAMPLE\n'))
            payload = secrets_scan.collect(root)
        self.assertEqual(len(payload["findings"]), 1)
        self.assertNotIn(".git", payload["findings"][0]["path"])
        self.assertIn("main.py", payload["findings"][0]["path"])

    def test_custom_exclude_pattern(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _write(root, "vendor/bundle.js", ('AKIAIOSFODNN' + '7EXAMPLE\n'))
            _write(root, "main.py", ('AKIAIOSFODNN' + '7EXAMPLE\n'))
            payload = secrets_scan.collect(root, excludes=("vendor",))
        self.assertEqual(len(payload["findings"]), 1)
        self.assertIn("main.py", payload["findings"][0]["path"])

    def test_binary_files_skipped(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            path = root / "blob.bin"
            path.write_bytes((b'A\x00B AKIAIOSF' + b'ODNN7EXAMPLE'))
            payload = secrets_scan.collect(root)
        self.assertEqual(payload["skipped_binary"], 1)
        self.assertEqual(payload["finding_count"], 0)

    def test_oversize_files_skipped(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            big = root / "big.txt"
            big.write_text(('AKIAIOSFODNN' + '7EXAMPLE\n') + "x" * 200)
            payload = secrets_scan.collect(root, max_size=50)
        self.assertEqual(payload["skipped_oversize"], 1)
        self.assertEqual(payload["finding_count"], 0)

    def test_unreadable_file_recorded_not_aborting(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _write(root, "good.txt", ('AKIAIOSFODNN' + '7EXAMPLE\n'))
            _write(root, "locked.txt", ('AKIAIOSFODNN' + '7EXAMPLE\n'))
            original = secrets_scan._read_bytes

            def fake_read(path: Path) -> bytes:
                if Path(path).name == "locked.txt":
                    raise PermissionError("permission denied")
                return original(path)

            with mock.patch.object(secrets_scan, "_read_bytes", side_effect=fake_read):
                payload = secrets_scan.collect(root)
        self.assertEqual(payload["error_count"], 1)
        self.assertIn("locked.txt", payload["errors"][0]["path"])
        self.assertEqual(payload["files_scanned"], 1)
        self.assertEqual(len(payload["findings"]), 1)
        self.assertTrue(payload["findings"][0]["path"].endswith("good.txt"))

    def test_result_limit_truncates(self) -> None:
        content = "\n".join(
            [
                ('AKIA12345678' + '90123456'),
                ('AKIAABCDEFGH' + 'IJKLMNOP'),
                ('AKIAQAZWSXED' + 'CRFVTGBM'),
            ]
        )
        with tempfile.TemporaryDirectory() as td:
            path = _write(Path(td), "app.py", content)
            payload = secrets_scan.collect(path, max_results=2)
        self.assertTrue(payload["truncated"])
        self.assertEqual(payload["finding_count"], 2)

    def test_min_severity_filters_display_only(self) -> None:
        content = "\n".join(
            [('AKIAIOSFODNN' + '7EXAMPLE'), f'settings_note = "{ENTROPY_VALUE}"']
        )
        with tempfile.TemporaryDirectory() as td:
            path = _write(Path(td), "app.py", content)
            payload = secrets_scan.collect(path, min_severity="high")
        self.assertEqual(payload["finding_count"], 2)
        self.assertEqual(payload["filtered_count"], 1)
        self.assertEqual(len(payload["findings"]), 1)
        self.assertEqual(payload["findings"][0]["rule"], "aws-access-key")

    def test_missing_target_raises_input_error(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            with self.assertRaises(InputError):
                secrets_scan.collect(Path(td) / "nope")


class SecretsCliTests(unittest.TestCase):
    def test_json_output_redacts_secret_and_parses(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            path = _write(
                Path(td), "app.py", ('aws_secret_a' + 'ccess_key = ' + '"wJalrXUtnFE' + 'MI/K7MDENG/b' + 'PxRfiCYEXAMP' + 'LEKEY"\n')
            )
            code, stdout, _ = run_cli(
                ["secrets", "scan", str(path), "--format", "json"]
            )
        self.assertEqual(code, EXIT_FINDINGS)
        payload = json.loads(stdout)
        self.assertTrue(payload["ok"])
        self.assertNotIn(('wJalrXUtnFEM' + 'I'), stdout)
        self.assertGreaterEqual(payload["finding_count"], 1)
        for finding in payload["findings"]:
            self.assertNotIn(('wJalrXUtnFEM' + 'I'), finding["snippet"])

    def test_terminal_output_redacts_secret(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            path = _write(
                Path(td), "app.py", ('aws_secret_a' + 'ccess_key = ' + '"wJalrXUtnFE' + 'MI/K7MDENG/b' + 'PxRfiCYEXAMP' + 'LEKEY"\n')
            )
            code, stdout, _ = run_cli(["secrets", "scan", str(path)])
        self.assertEqual(code, EXIT_FINDINGS)
        self.assertNotIn(('wJalrXUtnFEM' + 'I'), stdout)
        self.assertIn("<redacted>", stdout)

    def test_exit_findings_on_high_finding(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            path = _write(Path(td), "app.py", ('AKIAIOSFODNN' + '7EXAMPLE\n'))
            code, _, _ = run_cli(["secrets", "scan", str(path)])
        self.assertEqual(code, EXIT_FINDINGS)

    def test_fail_on_critical_passes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            path = _write(Path(td), "app.py", ('AKIAIOSFODNN' + '7EXAMPLE\n'))
            code, _, _ = run_cli(
                ["secrets", "scan", str(path), "--fail-on", "critical"]
            )
        self.assertEqual(code, EXIT_OK)

    def test_fail_on_none_passes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            path = _write(Path(td), "app.py", ('AKIAIOSFODNN' + '7EXAMPLE\n'))
            code, _, _ = run_cli(
                ["secrets", "scan", str(path), "--fail-on", "none"]
            )
        self.assertEqual(code, EXIT_OK)

    def test_missing_target_json_error(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            code, stdout, _ = run_cli(
                ["secrets", "scan", str(Path(td) / "nope"), "--format", "json"]
            )
        self.assertEqual(code, EXIT_ERROR)
        payload = json.loads(stdout)
        self.assertFalse(payload["ok"])
        self.assertEqual(payload["error"]["type"], "input")


if __name__ == "__main__":
    unittest.main()