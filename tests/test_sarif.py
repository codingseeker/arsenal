"""Tests for SARIF 2.1.0 output (`--format sarif`)."""

from __future__ import annotations

import json
import os
import subprocess
import tempfile
import unittest
import zipfile
from pathlib import Path

from arsenal.core import sarif
from arsenal.core.errors import EXIT_FINDINGS, EXIT_OK, EXIT_USAGE
from arsenal.version import get_version
from tests.support import run_cli


def _join(*parts: str) -> str:
    """Assemble synthetic test fixtures at runtime from harmless fragments."""
    return "".join(parts)


AWS_ACCESS_KEY = _join("AKIA", "IOSF", "ODNN", "7EXA", "MPLE")
AWS_SECRET_KEY = _join("wJalr", "XUtnF", "EMI/", "K7MD", "ENG/", "bPxR", "fiCY", "EXAM", "PLEK", "EY")
GITHUB_TOKEN = _join("ghp_", "123456", "789012", "345678", "901234", "567890", "123456")


def _assert_valid_sarif_envelope(test: unittest.TestCase, doc: dict) -> dict:
    test.assertEqual(doc["$schema"], sarif.SARIF_SCHEMA)
    test.assertEqual(doc["version"], "2.1.0")
    test.assertIsInstance(doc["runs"], list)
    test.assertEqual(len(doc["runs"]), 1)
    run = doc["runs"][0]
    driver = run["tool"]["driver"]
    test.assertEqual(driver["name"], "Arsenal")
    test.assertEqual(driver["version"], get_version())
    test.assertIsInstance(driver["rules"], list)
    test.assertIsInstance(run["results"], list)
    return run


class SarifOutputTests(unittest.TestCase):
    def test_secrets_scan_sarif_file_and_redaction(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            target = root / "creds.py"
            target.write_text(
                f'aws_secret_access_key = "{AWS_SECRET_KEY}"\nkey = "{AWS_ACCESS_KEY}"\n',
                encoding="utf-8",
            )
            code, stdout, stderr = run_cli(
                ["secrets", "scan", str(target), "--format", "sarif"]
            )
            self.assertEqual(code, EXIT_FINDINGS, stderr)
            self.assertNotIn(AWS_SECRET_KEY, stdout)
            self.assertNotIn(AWS_ACCESS_KEY, stdout)

            doc = json.loads(stdout)
            run = _assert_valid_sarif_envelope(self, doc)
            rules_by_id = {r["id"]: r for r in run["tool"]["driver"]["rules"]}
            self.assertIn("aws-secret-access-key", rules_by_id)
            self.assertIn("high-entropy", rules_by_id)
            self.assertIn("aws-access-key", rules_by_id)
            self.assertEqual(len(run["results"]), 3)

            for result in run["results"]:
                self.assertIn(result["ruleId"], rules_by_id)
                expected_level = "note" if result["ruleId"] == "high-entropy" else "error"
                self.assertEqual(result["level"], expected_level)
                self.assertIn("<redacted>", result["message"]["text"])
                phys = result["locations"][0]["physicalLocation"]
                self.assertEqual(phys["artifactLocation"]["uri"], "creds.py")
                self.assertGreaterEqual(phys["region"]["startLine"], 1)
                self.assertIn("arsenal/v1", result["partialFingerprints"])

    def test_secrets_scan_sarif_empty_clean_target(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            clean = Path(td) / "clean.py"
            clean.write_text("value = 42\n", encoding="utf-8")
            code, stdout, _ = run_cli(
                ["secrets", "scan", str(clean), "--format", "sarif"]
            )
            self.assertEqual(code, EXIT_OK)
            doc = json.loads(stdout)
            run = _assert_valid_sarif_envelope(self, doc)
            self.assertEqual(run["tool"]["driver"]["rules"], [])
            self.assertEqual(run["results"], [])

    def test_secrets_scan_staged_sarif(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "repo"
            repo.mkdir()
            env = {
                **os.environ,
                "GIT_AUTHOR_NAME": "Arsenal Test",
                "GIT_AUTHOR_EMAIL": "test@example.com",
                "GIT_COMMITTER_NAME": "Arsenal Test",
                "GIT_COMMITTER_EMAIL": "test@example.com",
                "GIT_CONFIG_GLOBAL": "/dev/null",
                "GIT_CONFIG_SYSTEM": "/dev/null",
            }
            subprocess.run(["git", "init"], cwd=str(repo), env=env, check=True, capture_output=True)
            (repo / "app.py").write_text(
                f"line1 = 1\ntoken = '{GITHUB_TOKEN}'\n", encoding="utf-8"
            )
            subprocess.run(["git", "add", "app.py"], cwd=str(repo), env=env, check=True, capture_output=True)

            old_cwd = Path.cwd()
            try:
                os.chdir(repo)
                code, stdout, stderr = run_cli(
                    ["secrets", "scan", "--staged", "--format", "sarif"]
                )
            finally:
                os.chdir(old_cwd)
            self.assertEqual(code, EXIT_FINDINGS, stderr)
            self.assertNotIn(GITHUB_TOKEN, stdout)
            doc = json.loads(stdout)
            run = _assert_valid_sarif_envelope(self, doc)
            self.assertEqual(len(run["results"]), 1)
            result = run["results"][0]
            self.assertEqual(result["ruleId"], "github-token")
            phys = result["locations"][0]["physicalLocation"]
            self.assertEqual(phys["artifactLocation"]["uri"], "app.py")
            self.assertEqual(phys["region"]["startLine"], 2)

    def test_assess_sarif_combines_sources_and_redacts_secrets(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            creds = root / "creds.py"
            creds.write_text(f"key = '{AWS_ACCESS_KEY}'\n", encoding="utf-8")

            bundle = root / "sample.zip"
            with zipfile.ZipFile(bundle, "w") as zf:
                zf.writestr("../escape.txt", "data")

            code, stdout, stderr = run_cli(
                [
                    "assess",
                    "--secrets",
                    str(creds),
                    "--archive",
                    str(bundle),
                    "--format",
                    "sarif",
                ]
            )
            self.assertEqual(code, EXIT_FINDINGS, stderr)
            self.assertNotIn(AWS_ACCESS_KEY, stdout)

            doc = json.loads(stdout)
            run = _assert_valid_sarif_envelope(self, doc)
            rule_ids = {r["id"] for r in run["tool"]["driver"]["rules"]}
            self.assertIn("secrets/aws-access-key", rule_ids)
            self.assertIn("archive/path-traversal", rule_ids)

            by_rule = {res["ruleId"]: res for res in run["results"]}
            secret_res = by_rule["secrets/aws-access-key"]
            self.assertEqual(secret_res["level"], "error")
            self.assertIn("<redacted>", secret_res["message"]["text"])
            self.assertEqual(
                secret_res["locations"][0]["physicalLocation"]["region"]["startLine"],
                1,
            )

            archive_res = by_rule["archive/path-traversal"]
            self.assertEqual(archive_res["level"], "error")
            self.assertIn(
                "../escape.txt",
                archive_res["locations"][0]["logicalLocations"][0]["name"],
            )

    def test_sarif_rejected_on_unsupported_commands(self) -> None:
        for argv in (
            ["list", "--format", "sarif"],
            ["doctor", "--format", "sarif"],
            ["secrets", "install-hook", "--format", "sarif"],
            ["ctf", "hash", "--algorithm", "sha256", "--text", "hi", "--format", "sarif"],
        ):
            code, _, stderr = run_cli(argv)
            self.assertEqual(code, EXIT_USAGE, f"expected EXIT_USAGE for {argv}")
            self.assertIn("sarif", stderr.lower())


if __name__ == "__main__":
    unittest.main()
