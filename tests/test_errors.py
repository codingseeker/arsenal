"""Tests for error definitions and exit codes."""

from __future__ import annotations

import unittest

from arsenal.core import errors


class ExitCodeTests(unittest.TestCase):
    def test_exit_codes_are_distinct(self) -> None:
        codes = {
            errors.EXIT_OK,
            errors.EXIT_ERROR,
            errors.EXIT_USAGE,
            errors.EXIT_CONFIG,
            errors.EXIT_NOT_IMPLEMENTED,
        }
        self.assertEqual(len(codes), 5)

    def test_expected_exit_code_values(self) -> None:
        self.assertEqual(errors.EXIT_OK, 0)
        self.assertEqual(errors.EXIT_USAGE, 2)
        self.assertEqual(errors.EXIT_CONFIG, 3)
        self.assertEqual(errors.EXIT_NOT_IMPLEMENTED, 4)


class ErrorHierarchyTests(unittest.TestCase):
    def test_all_errors_derive_from_base(self) -> None:
        for error_type in (
            errors.UsageError,
            errors.ConfigError,
            errors.NotImplementedCommandError,
        ):
            self.assertTrue(issubclass(error_type, errors.ArsenalError))
            self.assertTrue(issubclass(error_type, errors.SecurityToolkitError))

    def test_legacy_alias_matches_base(self) -> None:
        self.assertIs(errors.SecurityToolkitError, errors.ArsenalError)

    def test_exit_code_attributes(self) -> None:
        self.assertEqual(errors.ArsenalError.exit_code, errors.EXIT_ERROR)
        self.assertEqual(errors.UsageError.exit_code, errors.EXIT_USAGE)
        self.assertEqual(errors.ConfigError.exit_code, errors.EXIT_CONFIG)
        self.assertEqual(
            errors.NotImplementedCommandError.exit_code,
            errors.EXIT_NOT_IMPLEMENTED,
        )

    def test_message_is_preserved(self) -> None:
        error = errors.ConfigError("bad config")
        self.assertEqual(error.message, "bad config")
        self.assertEqual(str(error), "bad config")


if __name__ == "__main__":
    unittest.main()
