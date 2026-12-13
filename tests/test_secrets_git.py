"""Tests for git-aware secret scanning (--staged and --diff)."""

from __future__ import annotations

import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from arsenal.core.errors import EXIT_ERROR, EXIT_FINDINGS, EXIT_OK, EXIT_USAGE, InputError, UsageError
from arsenal.secrets import scan as secrets_scan
from tests.support import run_cli


def _join(*parts: str) -> str:
    """Assemble synthetic test fixtures at runtime from harmless fragments."""
    return "".join(parts)


AWS_ACCESS_KEY = _join("AKIA", "IOSF", "ODNN", "7EXA", "MPLE")
AWS_ACCESS_KEY_ALT = _join("AKIA", "IOSF", "ODNN", "7EXA", "MPL2")
GITHUB_TOKEN = _join("ghp_", "123456", "789012", "345678", "901234", "567890", "123456")
PASSWORD_ASSIGNMENT = _join("pass", "word", ' = "', "hunter2", "hunter2", '"')


def _git(repo: Path, *args: str) -> str:
    env = {
        **os.environ,
        "GIT_AUTHOR_NAME": "Arsenal Test",
        "GIT_AUTHOR_EMAIL": "test@example.com",
        "GIT_COMMITTER_NAME": "Arsenal Test",
        "GIT_COMMITTER_EMAIL": "test@example.com",
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_CONFIG_SYSTEM": "/dev/null",
    }
    completed = subprocess.run(
        ["git", *args],
        cwd=str(repo),
        env=env,
        capture_output=True,
        text=True,
        check=True,
    )
    return completed.stdout


def _init_repo(tmp: Path) -> Path:
    repo = tmp / "repo"
    repo.mkdir(parents=True, exist_ok=True)
    _git(repo, "init")
    return repo


class UnifiedDiffParserTests(unittest.TestCase):
    def test_parses_multi_file_multi_hunk_line_numbers(self) -> None:
        diff_text = "\n".join(
            [
                "diff --git a/deleted.py b/deleted.py",
                "deleted file mode 100644",
                "index 1111111..0000000",
                "--- a/deleted.py",
                "+++ /dev/null",
                "@@ -1,2 +0,0 @@",
                f"-old_key = '{AWS_ACCESS_KEY}'",
                "-removed = True",
                "diff --git a/src/app.py b/src/app.py",
                "index 2222222..3333333 100644",
                "--- a/src/app.py",
                "+++ b/src/app.py",
                "@@ -3,0 +4,2 @@ def alpha():",
                "+x = 1",
                "++++marker",
                "@@ -10,1 +12,2 @@ def beta():",
                "-old = 0",
                "+new = 1",
                f'+key = "{AWS_ACCESS_KEY}"',
                r"\ No newline at end of file",
                "diff --git a/assets/blob.bin b/assets/blob.bin",
                "new file mode 100644",
                "index 0000000..4444444",
                "Binary files /dev/null and b/assets/blob.bin differ",
                "diff --git a/vendor/lib.js b/vendor/lib.js",
                "new file mode 100644",
                "--- /dev/null",
                "+++ b/vendor/lib.js",
                "@@ -0,0 +1 @@",
                f'+const k = "{GITHUB_TOKEN}";',
            ]
        )
        additions, files_scanned, skipped_binary = secrets_scan.parse_unified_diff(
            diff_text, excludes=("vendor",)
        )
        self.assertEqual(files_scanned, 1)
        self.assertEqual(skipped_binary, 1)
        self.assertEqual(
            additions,
            [
                ("src/app.py", 4, "x = 1"),
                ("src/app.py", 5, "+++marker"),
                ("src/app.py", 12, "new = 1"),
                ("src/app.py", 13, f'key = "{AWS_ACCESS_KEY}"'),
            ],
        )

    def test_unquotes_escaped_git_paths_and_handles_context_lines(self) -> None:
        diff_text = "\n".join(
            [
                r'diff --git "a/dir/my\tfile.py" "b/dir/my\tfile.py"',
                r'--- "a/dir/my\tfile.py"',
                r'+++ "b/dir/my\tfile.py"',
                "@@ -1,3 +1,4 @@",
                " unchanged = 1",
                "+added_first = 2",
                "-removed = 3",
                "+added_second = 4",
                " trailing = 5",
            ]
        )
        additions, files_scanned, skipped_binary = secrets_scan.parse_unified_diff(diff_text)
        self.assertEqual(files_scanned, 1)
        self.assertEqual(skipped_binary, 0)
        self.assertEqual(
            additions,
            [
                ("dir/my\tfile.py", 2, "added_first = 2"),
                ("dir/my\tfile.py", 3, "added_second = 4"),
            ],
        )


class GitRepoScanTests(unittest.TestCase):
    def test_staged_scan_reports_exact_line_numbers_on_unborn_and_committed_repo(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _init_repo(Path(td))
            app = repo / "app.py"
            app.write_text(f"a = 1\nb = 2\ntoken = '{GITHUB_TOKEN}'\n", encoding="utf-8")
            _git(repo, "add", "app.py")

            payload = secrets_scan.collect_git_diff(staged=True, cwd=repo)
            self.assertEqual(payload["target"], "staged")
            self.assertEqual(payload["files_scanned"], 1)
            self.assertEqual(payload["finding_count"], 1)
            finding = payload["findings"][0]
            self.assertEqual(finding["path"], "app.py")
            self.assertEqual(finding["line"], 3)
            self.assertEqual(finding["rule"], "github-token")
            self.assertNotIn(GITHUB_TOKEN, finding["snippet"])

            _git(repo, "commit", "-m", "initial")

            empty_payload = secrets_scan.collect_git_diff(staged=True, cwd=repo)
            self.assertEqual(empty_payload["files_scanned"], 0)
            self.assertEqual(empty_payload["finding_count"], 0)
            self.assertFalse(empty_payload["failed"])

            app.write_text(
                f"a = 1\nb = 2\ntoken = '{GITHUB_TOKEN}'\nc = 3\nkey = '{AWS_ACCESS_KEY}'\n",
                encoding="utf-8",
            )
            _git(repo, "add", "app.py")
            staged_payload = secrets_scan.collect_git_diff(staged=True, cwd=repo)
            self.assertEqual(staged_payload["finding_count"], 1)
            self.assertEqual(staged_payload["findings"][0]["line"], 5)
            self.assertEqual(staged_payload["findings"][0]["rule"], "aws-access-key")

    def test_diff_scan_against_ref_and_range(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _init_repo(Path(td))
            cfg = repo / "cfg.py"
            cfg.write_text("debug = False\n", encoding="utf-8")
            _git(repo, "add", "cfg.py")
            _git(repo, "commit", "-m", "base")
            base_sha = _git(repo, "rev-parse", "HEAD").strip()

            cfg.write_text(f"debug = False\n{PASSWORD_ASSIGNMENT}\n", encoding="utf-8")
            _git(repo, "add", "cfg.py")
            _git(repo, "commit", "-m", "second")

            extra = repo / "extra.py"
            extra.write_text(f"key = '{AWS_ACCESS_KEY_ALT}'\n", encoding="utf-8")
            _git(repo, "add", "extra.py")
            _git(repo, "commit", "-m", "third")

            range_payload = secrets_scan.collect_git_diff(
                diff_ref=f"{base_sha}..HEAD", cwd=repo
            )
            self.assertEqual(range_payload["files_scanned"], 2)
            self.assertEqual(range_payload["finding_count"], 2)
            by_path = {item["path"]: item for item in range_payload["findings"]}
            self.assertEqual(by_path["cfg.py"]["line"], 2)
            self.assertEqual(by_path["cfg.py"]["rule"], "password-assignment")
            self.assertEqual(by_path["extra.py"]["line"], 1)
            self.assertEqual(by_path["extra.py"]["rule"], "aws-access-key")

    def test_staged_cli_execution_and_allowlist_and_json_output(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _init_repo(Path(td))
            (repo / "clean.py").write_text("x = 1\n", encoding="utf-8")
            _git(repo, "add", "clean.py")
            _git(repo, "commit", "-m", "base")

            (repo / "secret.py").write_text(f"k = '{AWS_ACCESS_KEY}'\n", encoding="utf-8")
            _git(repo, "add", "secret.py")

            old_cwd = Path.cwd()
            try:
                os.chdir(repo)
                code, stdout, stderr = run_cli(["secrets", "scan", "--staged", "--format", "json"])
                self.assertEqual(code, EXIT_FINDINGS, stderr)
                payload = json.loads(stdout)
                self.assertEqual(payload["target"], "staged")
                self.assertEqual(payload["finding_count"], 1)
                self.assertEqual(payload["findings"][0]["path"], "secret.py")
                self.assertEqual(payload["findings"][0]["line"], 1)
                self.assertNotIn(AWS_ACCESS_KEY, stdout)

                allowlist = Path(td) / "allowlist.json"
                allowlist.write_text(
                    json.dumps(
                        {
                            "version": 1,
                            "kind": "arsenal-secrets-allowlist",
                            "rules": [
                                {
                                    "rule": "aws-access-key",
                                    "path": "secret.py",
                                    "line": 1,
                                    "reason": "synthetic fixture",
                                }
                            ],
                        }
                    ),
                    encoding="utf-8",
                )
                code_ok, stdout_ok, _ = run_cli(
                    ["secrets", "scan", "--staged", "--allowlist", str(allowlist)]
                )
                self.assertEqual(code_ok, EXIT_OK)
                self.assertIn("Allowlisted (suppressed): 1", stdout_ok)
            finally:
                os.chdir(old_cwd)


class GitScanValidationAndErrorTests(unittest.TestCase):
    def test_cli_rejects_conflicting_and_missing_targets(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            code_both, _, stderr_both = run_cli(
                ["secrets", "scan", "--staged", "--diff", "HEAD"]
            )
            self.assertEqual(code_both, EXIT_USAGE)
            self.assertIn("not allowed with", stderr_both)

            code_path_staged, _, stderr_ps = run_cli(
                ["secrets", "scan", td, "--staged"]
            )
            self.assertEqual(code_path_staged, EXIT_USAGE)
            self.assertIn("cannot combine PATH", stderr_ps)

            code_path_diff, _, stderr_pd = run_cli(
                ["secrets", "scan", td, "--diff", "HEAD"]
            )
            self.assertEqual(code_path_diff, EXIT_USAGE)
            self.assertIn("cannot combine PATH", stderr_pd)

            code_none, _, stderr_none = run_cli(["secrets", "scan"])
            self.assertEqual(code_none, EXIT_USAGE)
            self.assertIn("provide a PATH target", stderr_none)

    def test_rejects_empty_and_option_like_diff_ref(self) -> None:
        with self.assertRaises(UsageError):
            secrets_scan.collect_git_diff(diff_ref="   ")
        with self.assertRaises(UsageError):
            secrets_scan.collect_git_diff(diff_ref="--cached")

    def test_non_git_directory_returns_input_error_and_exit_1(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            non_repo = Path(td)
            with self.assertRaises(InputError):
                secrets_scan.collect_git_diff(staged=True, cwd=non_repo)

            old_cwd = Path.cwd()
            try:
                os.chdir(non_repo)
                code, _, stderr = run_cli(["secrets", "scan", "--staged"])
                self.assertEqual(code, EXIT_ERROR)
                self.assertIn("git diff failed", stderr)
            finally:
                os.chdir(old_cwd)

    def test_invalid_ref_returns_exit_error(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _init_repo(Path(td))
            (repo / "a.txt").write_text("ok\n", encoding="utf-8")
            _git(repo, "add", "a.txt")
            _git(repo, "commit", "-m", "init")

            old_cwd = Path.cwd()
            try:
                os.chdir(repo)
                code, _, stderr = run_cli(
                    ["secrets", "scan", "--diff", "refs/heads/does-not-exist"]
                )
                self.assertEqual(code, EXIT_ERROR)
                self.assertIn("git diff failed", stderr)
            finally:
                os.chdir(old_cwd)

    def test_missing_git_binary_raises_input_error(self) -> None:
        with mock.patch("arsenal.secrets.scan.shutil.which", return_value=None):
            with self.assertRaises(InputError) as ctx:
                secrets_scan.collect_git_diff(staged=True)
        self.assertIn("git executable not found", str(ctx.exception))

    def test_git_timeout_raises_input_error(self) -> None:
        with mock.patch("arsenal.secrets.scan.shutil.which", return_value="/usr/bin/git"):
            with mock.patch(
                "arsenal.secrets.scan.subprocess.run",
                side_effect=subprocess.TimeoutExpired(cmd=["git"], timeout=1.0),
            ):
                with self.assertRaises(InputError) as ctx:
                    secrets_scan.collect_git_diff(staged=True, timeout=1.0)
        self.assertIn("did not respond", str(ctx.exception))

    def test_non_utf8_diff_bytes_and_explicit_arg_list(self) -> None:
        raw_diff = (
            b"diff --git a/app.py b/app.py\n"
            b"--- a/app.py\n"
            b"+++ b/app.py\n"
            b"@@ -0,0 +1,2 @@\n"
            b"+comment = '\xff\xfe\xfd'\n"
            + f'+key = "{AWS_ACCESS_KEY}"\n'.encode("ascii")
        )
        completed = subprocess.CompletedProcess(
            args=["/usr/bin/git", "diff", "--unified=0", "--no-color", "HEAD~1"],
            returncode=0,
            stdout=raw_diff,
            stderr=b"",
        )
        with mock.patch("arsenal.secrets.scan.shutil.which", return_value="/usr/bin/git"):
            with mock.patch(
                "arsenal.secrets.scan.subprocess.run", return_value=completed
            ) as run_mock:
                payload = secrets_scan.collect_git_diff(diff_ref="HEAD~1")
        args_passed = run_mock.call_args.args[0]
        self.assertEqual(
            args_passed,
            ["/usr/bin/git", "diff", "--unified=0", "--no-color", "HEAD~1"],
        )
        self.assertFalse(run_mock.call_args.kwargs.get("shell", False))
        self.assertEqual(payload["finding_count"], 1)
        self.assertEqual(payload["findings"][0]["line"], 2)
        self.assertEqual(payload["findings"][0]["rule"], "aws-access-key")


if __name__ == "__main__":
    unittest.main()
