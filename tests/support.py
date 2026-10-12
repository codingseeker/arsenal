"""Shared helper for running the CLI inside tests."""

from __future__ import annotations

import contextlib
import io
from collections.abc import Sequence
from unittest import mock

from arsenal import cli

EXIT_SUCCESS = 0


class _CapturingText(io.StringIO):
    """StringIO that also exposes a binary ``buffer`` for raw byte writes."""

    def __init__(self) -> None:
        super().__init__()
        self.buffer = io.BytesIO()

    def getvalue(self) -> str:
        raw = self.buffer.getvalue()
        binary = raw.decode("utf-8", errors="replace") if raw else ""
        return super().getvalue() + binary


class _StdinText(io.StringIO):
    """StringIO whose ``buffer`` view serves the same input as bytes."""

    def __init__(self, data: str) -> None:
        super().__init__(data)
        self.buffer = io.BytesIO(data.encode("utf-8"))


def run_cli(argv: Sequence[str]) -> tuple[int, str, str]:
    """Run the CLI in-process and capture exit code, stdout, and stderr."""
    stdout = _CapturingText()
    stderr = io.StringIO()
    try:
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = cli.main(list(argv))
    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) else 0
    return code, stdout.getvalue(), stderr.getvalue()


def run_cli_stdin(argv: Sequence[str], data: str) -> tuple[int, str, str]:
    """Run the CLI in-process with stdin replaced by data."""
    stdout = _CapturingText()
    stderr = io.StringIO()
    try:
        with (
            mock.patch("sys.stdin", _StdinText(data)),
            contextlib.redirect_stdout(stdout),
            contextlib.redirect_stderr(stderr),
        ):
            code = cli.main(list(argv))
    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) else 0
    return code, stdout.getvalue(), stderr.getvalue()
