"""Tests for configuration defaults and validation."""

from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from arsenal.core import config as config_module
from arsenal.core.errors import ConfigError


class DefaultConfigTests(unittest.TestCase):
    def test_defaults(self) -> None:
        config = config_module.Config()
        self.assertEqual(config.output_format, "terminal")
        self.assertEqual(config.log_level, "warning")

    def test_missing_file_returns_defaults(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            missing = Path(tmp) / "nope.toml"
            config = config_module.load_config(missing)
            self.assertEqual(config, config_module.Config())
            self.assertFalse(missing.exists())

    def test_env_var_is_used(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "config.toml"
            path.write_text('output_format = "json"\n', encoding="utf-8")
            with mock.patch.dict(os.environ, {config_module.CONFIG_ENV_VAR: str(path)}):
                config = config_module.load_config()
            self.assertEqual(config.output_format, "json")

    def test_default_path_honours_xdg(self) -> None:
        with mock.patch.dict(os.environ, {"XDG_CONFIG_HOME": "/tmp/xdg"}):
            path = config_module.default_config_path()
        self.assertEqual(path, Path("/tmp/xdg/arsenal/config.toml"))


class LegacyConfigTests(unittest.TestCase):
    def test_legacy_env_var_is_used_when_new_one_absent(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "config.toml"
            path.write_text('output_format = "json"\n', encoding="utf-8")
            env = {config_module.LEGACY_CONFIG_ENV_VAR: str(path)}
            with mock.patch.dict(os.environ, env):
                config = config_module.load_config()
            self.assertEqual(config.output_format, "json")

    def test_new_env_var_takes_precedence(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            legacy = Path(tmp) / "legacy.toml"
            legacy.write_text('output_format = "json"\n', encoding="utf-8")
            current = Path(tmp) / "current.toml"
            current.write_text('output_format = "plain"\n', encoding="utf-8")
            env = {
                config_module.LEGACY_CONFIG_ENV_VAR: str(legacy),
                config_module.CONFIG_ENV_VAR: str(current),
            }
            with mock.patch.dict(os.environ, env):
                config = config_module.load_config()
            self.assertEqual(config.output_format, "plain")

    def test_legacy_default_path_is_used_when_new_default_absent(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            legacy = Path(tmp) / "legacy-config.toml"
            legacy.write_text('output_format = "json"\n', encoding="utf-8")
            env = {"XDG_CONFIG_HOME": str(tmp)}
            with mock.patch.dict(os.environ, env, clear=True):
                with mock.patch.object(
                    config_module, "legacy_default_config_path", return_value=legacy
                ):
                    with mock.patch.object(
                        config_module, "default_config_path", return_value=Path(tmp) / "absent.toml"
                    ):
                        config = config_module.load_config()
            self.assertEqual(config.output_format, "json")

    def test_new_default_path_wins_over_legacy(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            current = Path(tmp) / "current-config.toml"
            current.write_text('output_format = "plain"\n', encoding="utf-8")
            env = {"XDG_CONFIG_HOME": str(tmp)}
            with mock.patch.dict(os.environ, env, clear=True):
                with mock.patch.object(
                    config_module, "default_config_path", return_value=current
                ):
                    with mock.patch.object(
                        config_module,
                        "legacy_default_config_path",
                        return_value=Path(tmp) / "legacy.toml",
                    ):
                        config = config_module.load_config()
            self.assertEqual(config.output_format, "plain")

    def test_legacy_text_format_alias_maps_to_terminal(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "config.toml"
            path.write_text('output_format = "text"\n', encoding="utf-8")
            config = config_module.load_config(path)
            self.assertEqual(config.output_format, "terminal")

    def test_config_is_never_created(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            legacy = Path(tmp) / "config.toml"
            legacy.write_text('output_format = "json"\n', encoding="utf-8")
            with mock.patch.dict(os.environ, {"XDG_CONFIG_HOME": str(tmp)}, clear=True):
                with mock.patch.object(
                    config_module, "legacy_default_config_path", return_value=legacy
                ):
                    with mock.patch.object(
                        config_module,
                        "default_config_path",
                        return_value=Path(tmp) / "new.toml",
                    ):
                        config_module.load_config()
            self.assertFalse((Path(tmp) / "new.toml").exists())


class ValidConfigTests(unittest.TestCase):
    def _write(self, contents: str) -> Path:
        handle = tempfile.NamedTemporaryFile(
            mode="w", suffix=".toml", delete=False, encoding="utf-8"
        )
        handle.write(contents)
        handle.close()
        self.addCleanup(os.unlink, handle.name)
        return Path(handle.name)

    def test_valid_values(self) -> None:
        path = self._write('output_format = "json"\nlog_level = "debug"\n')
        config = config_module.load_config(path)
        self.assertEqual(config.output_format, "json")
        self.assertEqual(config.log_level, "debug")

    def test_partial_file_uses_defaults(self) -> None:
        path = self._write('log_level = "info"\n')
        config = config_module.load_config(path)
        self.assertEqual(config.output_format, "terminal")
        self.assertEqual(config.log_level, "info")


class InvalidConfigTests(unittest.TestCase):
    def _write(self, contents: str) -> Path:
        handle = tempfile.NamedTemporaryFile(
            mode="w", suffix=".toml", delete=False, encoding="utf-8"
        )
        handle.write(contents)
        handle.close()
        self.addCleanup(os.unlink, handle.name)
        return Path(handle.name)

    def test_invalid_toml_raises(self) -> None:
        path = self._write("this is not = valid = toml")
        with self.assertRaises(ConfigError):
            config_module.load_config(path)

    def test_invalid_choice_raises(self) -> None:
        path = self._write('output_format = "yaml"\n')
        with self.assertRaises(ConfigError) as ctx:
            config_module.load_config(path)
        self.assertIn("output_format", str(ctx.exception))

    def test_wrong_type_raises(self) -> None:
        path = self._write("output_format = 5\n")
        with self.assertRaises(ConfigError):
            config_module.load_config(path)

    def test_unknown_key_raises(self) -> None:
        path = self._write('mystery = "value"\n')
        with self.assertRaises(ConfigError) as ctx:
            config_module.load_config(path)
        self.assertIn("mystery", str(ctx.exception))

    def test_error_message_includes_path(self) -> None:
        path = self._write('log_level = "loud"\n')
        with self.assertRaises(ConfigError) as ctx:
            config_module.load_config(path)
        self.assertIn(str(path), str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
