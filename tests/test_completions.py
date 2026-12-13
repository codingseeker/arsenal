"""Tests for dynamic shell completion generation and the release workflow."""

from __future__ import annotations

import shutil
import subprocess
import unittest
from pathlib import Path

from arsenal.cli import build_parser
from arsenal.core import completions
from arsenal.core.errors import EXIT_OK, EXIT_USAGE, UsageError
from tests.support import run_cli

REPO_ROOT = Path(__file__).resolve().parents[1]

TOP_LEVEL_COMMANDS = (
    "doctor",
    "list",
    "assess",
    "completions",
    "recon",
    "ctf",
    "fs",
    "forensics",
    "linux",
    "secrets",
    "archive",
    "http",
    "tls",
    "surface",
)

SUBCOMMANDS = (
    "subdomains",
    "well-known",
    "jwt",
    "meta",
    "perms",
    "timeline",
    "install-hook",
)

KEY_FLAGS = (
    "--staged",
    "--diff",
    "--bruteforce",
    "--perms",
    "--since",
    "--format",
    "--output",
)


class CompletionsTests(unittest.TestCase):
    def test_supported_shells(self) -> None:
        self.assertEqual(completions.SUPPORTED_SHELLS, ("bash", "zsh", "fish"))

    def test_introspect_parser_captures_live_commands(self) -> None:
        spec = completions.introspect_parser(build_parser())
        self.assertEqual(spec.path, ())
        top_names = {sub.path[0] for sub in spec.subcommands}
        for name in TOP_LEVEL_COMMANDS:
            self.assertIn(name, top_names)

        recon_spec = next(sub for sub in spec.subcommands if sub.path == ("recon",))
        recon_subs = {sub.path[-1] for sub in recon_spec.subcommands}
        self.assertIn("subdomains", recon_subs)
        self.assertIn("well-known", recon_subs)

    def test_bash_completions_valid_and_complete(self) -> None:
        code, stdout, stderr = run_cli(["completions", "bash"])
        self.assertEqual(code, EXIT_OK)
        self.assertEqual(stderr, "")
        self.assertIn("complete -F", stdout)
        self.assertIn("_arsenal", stdout)
        for token in (*TOP_LEVEL_COMMANDS, *SUBCOMMANDS, *KEY_FLAGS):
            self.assertIn(token, stdout)

        bash_bin = shutil.which("bash")
        if bash_bin:
            proc = subprocess.run(
                [bash_bin, "-n"],
                input=stdout,
                text=True,
                capture_output=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)

    def test_zsh_completions_complete(self) -> None:
        code, stdout, stderr = run_cli(["completions", "zsh"])
        self.assertEqual(code, EXIT_OK)
        self.assertEqual(stderr, "")
        self.assertTrue(stdout.lstrip().startswith("#compdef arsenal"))
        for token in (*TOP_LEVEL_COMMANDS, *SUBCOMMANDS, *KEY_FLAGS):
            self.assertIn(token, stdout)

        zsh_bin = shutil.which("zsh")
        if zsh_bin:
            proc = subprocess.run(
                [zsh_bin, "-n"],
                input=stdout,
                text=True,
                capture_output=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)

    def test_fish_completions_complete(self) -> None:
        code, stdout, stderr = run_cli(["completions", "fish"])
        self.assertEqual(code, EXIT_OK)
        self.assertEqual(stderr, "")
        self.assertIn("complete -c arsenal", stdout)
        for token in (*TOP_LEVEL_COMMANDS, *SUBCOMMANDS):
            self.assertIn(token, stdout)
        for flag in KEY_FLAGS:
            self.assertIn(f"-l {flag.lstrip('-')}", stdout)

        fish_bin = shutil.which("fish")
        if fish_bin:
            proc = subprocess.run(
                [fish_bin, "--no-execute"],
                input=stdout,
                text=True,
                capture_output=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)

    def test_unsupported_shell_rejected_with_usage_error(self) -> None:
        parser = build_parser()
        with self.assertRaises(UsageError):
            completions.generate(parser, "tcsh")

        code, stdout, stderr = run_cli(["completions", "powershell"])
        self.assertEqual(code, EXIT_USAGE)
        self.assertEqual(stdout, "")
        self.assertIn("unsupported shell", stderr)


class ReleaseWorkflowTests(unittest.TestCase):
    def test_release_workflow_structure(self) -> None:
        workflow_path = REPO_ROOT / ".github" / "workflows" / "release.yml"
        self.assertTrue(workflow_path.is_file(), f"Missing {workflow_path}")
        content = workflow_path.read_text(encoding="utf-8")
        lines = content.splitlines()

        self.assertIn("name: Release", lines)
        self.assertIn("on:", lines)
        self.assertIn("  push:", lines)
        self.assertIn("    tags:", lines)
        self.assertIn('      - "v*"', lines)
        self.assertIn("permissions: {}", lines)
        self.assertIn("jobs:", lines)
        self.assertIn("  release:", lines)
        self.assertIn("    runs-on: ubuntu-latest", lines)
        self.assertIn("    permissions:", lines)
        self.assertIn("      contents: write", lines)

        self.assertIn("uses: actions/checkout@v4", content)
        self.assertIn("uses: actions/setup-python@v5", content)
        self.assertIn('python-version: "3.12"', content)
        self.assertIn("pip install --no-build-isolation -e .", content)
        self.assertIn("TERM: xterm-256color", content)
        self.assertIn("./scripts/check.sh", content)
        self.assertIn("python -m build", content)
        self.assertIn("twine check dist/*", content)
        self.assertIn("docs/release-notes-${TAG_NAME}.md", content)
        self.assertIn("uses: softprops/action-gh-release@v2", content)
        self.assertIn("files: dist/*", content)
        self.assertIn("generate_release_notes:", content)
        self.assertFalse(any("\t" in line for line in lines), "YAML must not use tabs")


if __name__ == "__main__":
    unittest.main()
