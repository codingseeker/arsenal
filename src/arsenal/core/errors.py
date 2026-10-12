"""Error definitions and exit code handling."""

from __future__ import annotations

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_USAGE = 2
EXIT_CONFIG = 3
EXIT_NOT_IMPLEMENTED = 4
EXIT_FINDINGS = 5


class ArsenalError(Exception):
    """Base class for expected, user-facing errors."""

    exit_code = EXIT_ERROR

    def __init__(self, message: str) -> None:
        super().__init__(message)
        self.message = message


SecurityToolkitError = ArsenalError


class UsageError(ArsenalError):
    """Raised for invalid command usage discovered after parsing."""

    exit_code = EXIT_USAGE


class InputError(ArsenalError):
    """Raised when input data is invalid, oversized, or out of limits."""

    exit_code = EXIT_ERROR


class ConfigError(ArsenalError):
    """Raised when a configuration file is missing, unreadable, or invalid."""

    exit_code = EXIT_CONFIG


class NotImplementedCommandError(ArsenalError):
    """Raised when a planned but unimplemented command is invoked."""

    exit_code = EXIT_NOT_IMPLEMENTED
