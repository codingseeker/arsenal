"""Tests for installation entry points and module execution."""

from __future__ import annotations

import importlib.metadata
import subprocess
import sys
import tomllib
import unittest
from pathlib import Path

from arsenal.version import __version__, get_version

REPO_ROOT = Path(__file__).resolve().parents[1]


class VersionTests(unittest.TestCase):
    def test_source_version_is_0_9_0(self) -> None:
        self.assertEqual(__version__, "0.9.0")
        self.assertEqual(get_version(), "0.9.0")

    def test_pyproject_version_is_0_9_0(self) -> None:
        with (REPO_ROOT / "pyproject.toml").open("rb") as handle:
            data = tomllib.load(handle)
        self.assertEqual(data["project"]["version"], "0.9.0")

    def test_installed_distribution_is_arsenal_0_9_0(self) -> None:
        try:
            installed = importlib.metadata.version("arsenal")
        except importlib.metadata.PackageNotFoundError:
            self.skipTest("arsenal distribution not installed in this interpreter")
        self.assertEqual(installed, "0.9.0")


class ConsoleScriptDeclarationTests(unittest.TestCase):
    def test_pyproject_installs_arsenal_and_not_st(self) -> None:
        with (REPO_ROOT / "pyproject.toml").open("rb") as handle:
            data = tomllib.load(handle)
        scripts = data["project"]["scripts"]
        self.assertEqual(scripts.get("arsenal"), "arsenal.cli:main")
        self.assertNotIn("st", scripts)

    def test_installed_entry_points_have_arsenal_and_not_st(self) -> None:
        try:
            distribution = importlib.metadata.distribution("arsenal")
        except importlib.metadata.PackageNotFoundError:
            self.skipTest("arsenal distribution not installed in this interpreter")
        console = {
            entry.name: entry.value
            for entry in distribution.entry_points
            if entry.group == "console_scripts"
        }
        self.assertEqual(console.get("arsenal"), "arsenal.cli:main")
        self.assertNotIn("st", console)


class ModuleExecutionTests(unittest.TestCase):
    def test_python_m_arsenal_version(self) -> None:
        completed = subprocess.run(
            [sys.executable, "-m", "arsenal", "--version"],
            capture_output=True,
            text=True,
        )
        self.assertEqual(completed.returncode, 0)
        self.assertIn(get_version(), completed.stdout)

    def test_python_m_arsenal_help(self) -> None:
        completed = subprocess.run(
            [sys.executable, "-m", "arsenal", "--help"],
            capture_output=True,
            text=True,
        )
        self.assertEqual(completed.returncode, 0)
        self.assertIn("arsenal", completed.stdout)

    def test_python_m_arsenal_json_is_machine_readable(self) -> None:
        completed = subprocess.run(
            [sys.executable, "-m", "arsenal", "list", "-o", "json"],
            capture_output=True,
            text=True,
        )
        self.assertEqual(completed.returncode, 0)
        import json

        payload = json.loads(completed.stdout)
        self.assertIn("categories", payload)


class ConsoleScriptTests(unittest.TestCase):
    def _console_script(self) -> Path | None:
        for directory in (
            Path(sys.executable).parent,
            Path.home() / ".local" / "bin",
        ):
            candidate = directory / "arsenal"
            if candidate.exists():
                return candidate
        return None

    def test_console_script_exists_and_runs(self) -> None:
        script = self._console_script()
        if script is None:
            self.skipTest("arsenal console script not installed on PATH")
        completed = subprocess.run(
            [str(script), "--version"], capture_output=True, text=True
        )
        self.assertEqual(completed.returncode, 0)
        self.assertIn(get_version(), completed.stdout)


if __name__ == "__main__":
    unittest.main()
