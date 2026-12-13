"""Tests for `arsenal secrets install-hook`."""

from __future__ import annotations

import json
import os
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from arsenal.core.errors import EXIT_ERROR, EXIT_OK, EXIT_USAGE, InputError, UsageError
from arsenal.secrets import hook as secrets_hook
from tests.support import run_cli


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


class InstallHookTests(unittest.TestCase):
    def test_install_hook_creates_executable_script_and_is_idempotent(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _init_repo(Path(td))
            subdir = repo / "nested" / "dir"
            subdir.mkdir(parents=True)

            old_cwd = Path.cwd()
            try:
                os.chdir(subdir)
                code, stdout, stderr = run_cli(
                    ["secrets", "install-hook", "--format", "json"]
                )
                self.assertEqual(code, EXIT_OK, stderr)
                payload = json.loads(stdout)
                self.assertTrue(payload["ok"])
                self.assertEqual(payload["status"], "installed")
                self.assertTrue(payload["changed"])

                hook_path = Path(payload["path"])
                self.assertEqual(hook_path, (repo / ".git" / "hooks" / "pre-commit").resolve())
                self.assertTrue(hook_path.is_file())
                mode = stat.S_IMODE(hook_path.stat().st_mode)
                self.assertEqual(mode, 0o755)
                content = hook_path.read_text(encoding="utf-8")
                self.assertIn(secrets_hook.HOOK_MARKER, content)
                self.assertIn("arsenal secrets scan --staged", content)

                code2, stdout2, _ = run_cli(
                    ["secrets", "install-hook", "--format", "json"]
                )
                self.assertEqual(code2, EXIT_OK)
                payload2 = json.loads(stdout2)
                self.assertEqual(payload2["status"], "already_installed")
                self.assertFalse(payload2["changed"])
            finally:
                os.chdir(old_cwd)

    def test_refuses_existing_non_arsenal_hook_unless_forced(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _init_repo(Path(td))
            hooks_dir = repo / ".git" / "hooks"
            hooks_dir.mkdir(parents=True, exist_ok=True)
            hook_path = hooks_dir / "pre-commit"
            original = "#!/bin/sh\necho custom hook\n"
            hook_path.write_text(original, encoding="utf-8")
            os.chmod(hook_path, 0o755)

            old_cwd = Path.cwd()
            try:
                os.chdir(repo)
                code, _, stderr = run_cli(["secrets", "install-hook"])
                self.assertEqual(code, EXIT_ERROR)
                self.assertIn("--force", stderr)
                self.assertEqual(hook_path.read_text(encoding="utf-8"), original)

                code_force, stdout_force, _ = run_cli(
                    ["secrets", "install-hook", "--force", "--format", "json"]
                )
                self.assertEqual(code_force, EXIT_OK)
                payload = json.loads(stdout_force)
                self.assertEqual(payload["status"], "overwritten")
                self.assertTrue(payload["changed"])
                self.assertIn(
                    secrets_hook.HOOK_MARKER,
                    hook_path.read_text(encoding="utf-8"),
                )
            finally:
                os.chdir(old_cwd)

    def test_dry_run_makes_no_filesystem_changes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _init_repo(Path(td))
            hook_path = repo / ".git" / "hooks" / "pre-commit"
            if hook_path.exists():
                hook_path.unlink()

            old_cwd = Path.cwd()
            try:
                os.chdir(repo)
                code, stdout, _ = run_cli(
                    ["secrets", "install-hook", "--dry-run", "--format", "json"]
                )
                self.assertEqual(code, EXIT_OK)
                payload = json.loads(stdout)
                self.assertTrue(payload["dry_run"])
                self.assertFalse(payload["changed"])
                self.assertEqual(payload["status"], "would_install")
                self.assertFalse(hook_path.exists())
            finally:
                os.chdir(old_cwd)

    def test_uninstall_only_removes_arsenal_hook(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _init_repo(Path(td))
            hooks_dir = repo / ".git" / "hooks"
            hooks_dir.mkdir(parents=True, exist_ok=True)
            hook_path = hooks_dir / "pre-commit"

            old_cwd = Path.cwd()
            try:
                os.chdir(repo)
                # Absent hook is a clean no-op.
                code_absent, stdout_absent, _ = run_cli(
                    ["secrets", "install-hook", "--uninstall", "--format", "json"]
                )
                self.assertEqual(code_absent, EXIT_OK)
                self.assertEqual(json.loads(stdout_absent)["status"], "not_installed")

                # Non-Arsenal hook is refused.
                custom = "#!/bin/sh\nexit 0\n"
                hook_path.write_text(custom, encoding="utf-8")
                code_refuse, _, stderr_refuse = run_cli(
                    ["secrets", "install-hook", "--uninstall"]
                )
                self.assertEqual(code_refuse, EXIT_ERROR)
                self.assertIn("non-Arsenal", stderr_refuse)
                self.assertTrue(hook_path.exists())

                # Force-install Arsenal hook, dry-run uninstall, then real uninstall.
                run_cli(["secrets", "install-hook", "--force"])
                code_dry, stdout_dry, _ = run_cli(
                    ["secrets", "install-hook", "--uninstall", "--dry-run", "--format", "json"]
                )
                self.assertEqual(code_dry, EXIT_OK)
                self.assertEqual(json.loads(stdout_dry)["status"], "would_remove")
                self.assertTrue(hook_path.exists())

                code_rm, stdout_rm, _ = run_cli(
                    ["secrets", "install-hook", "--uninstall", "--format", "json"]
                )
                self.assertEqual(code_rm, EXIT_OK)
                payload_rm = json.loads(stdout_rm)
                self.assertEqual(payload_rm["status"], "removed")
                self.assertTrue(payload_rm["changed"])
                self.assertFalse(hook_path.exists())
            finally:
                os.chdir(old_cwd)

    def test_validation_and_git_error_handling(self) -> None:
        code_conflict, _, _ = run_cli(
            ["secrets", "install-hook", "--force", "--uninstall"]
        )
        self.assertEqual(code_conflict, EXIT_USAGE)

        with self.assertRaises(UsageError):
            secrets_hook.manage_hook(force=True, uninstall=True)

        with tempfile.TemporaryDirectory() as td:
            non_repo = Path(td)
            with self.assertRaises(InputError):
                secrets_hook.manage_hook(cwd=non_repo)

            old_cwd = Path.cwd()
            try:
                os.chdir(non_repo)
                code, _, stderr = run_cli(["secrets", "install-hook"])
                self.assertEqual(code, EXIT_ERROR)
                self.assertIn("not inside a Git repository", stderr)
            finally:
                os.chdir(old_cwd)

        with mock.patch("arsenal.secrets.hook.shutil.which", return_value=None):
            with self.assertRaises(InputError) as ctx:
                secrets_hook.resolve_hooks_dir()
        self.assertIn("git executable not found", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
