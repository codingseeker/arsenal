# Development

## Requirements

- Python 3.11 or newer.
- `pip` and the standard-library `venv` module.

There are no third-party runtime dependencies. `setuptools>=77` is needed to
build and install the package.

## Environment setup

```bash
python3 -m venv .venv
. .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e .
```

The editable install exposes the `arsenal` command. Confirm it works:

```bash
arsenal --version
arsenal doctor
arsenal list
```

You can also run without installing by putting `src/` on the import path:

```bash
PYTHONPATH=src python -m arsenal --version
```

## Running the tests

The suite uses the standard-library `unittest` runner. It requires neither
network access nor root privileges: network, platform, filesystem, and
subprocess boundaries are mocked at the module boundary.

```bash
python -m unittest discover -s tests -v
```

Without an install:

```bash
PYTHONPATH=src python -m unittest discover -s tests -v
```

The suite covers every toolkit module (`tests/test_*.py`) plus CLI behavior in
`tests/test_cli.py` and `tests/test_cli_stage5.py`, output modes in
`tests/test_output*.py`, configuration in `tests/test_config.py`, and the
entrypoint in `tests/test_entrypoint.py`. Shared fixtures live in
`tests/support.py`.

## Developer check script

`scripts/check.sh` runs, in order: a `compileall` syntax check over `src` and
`tests`, the packaging-metadata assertions (name, version, `requires-python`,
and the `arsenal` console script), and the full test suite. It removes
`__pycache__` directories afterward and never installs dependencies or modifies
the system outside the working tree.

```bash
./scripts/check.sh
```

The script uses `python3` by default; point it at another interpreter with
`PYTHON_BIN`:

```bash
PYTHON_BIN="$PWD/.venv/bin/python" ./scripts/check.sh
```

`check.sh` does not run a linter or type checker; style is enforced by review
(see conventions below).

## Contribution workflow

1. Create a virtual environment and install the package in editable mode.
2. Make a focused change with type hints and concise docstrings.
3. Add or update `unittest` coverage for the change. Security-relevant behavior
   (limits, scoping, redaction, exit codes) should have a regression test.
4. Run `./scripts/check.sh` and ensure every check passes.
5. Keep the CLI honest: mark anything not yet implemented as `planned` in
   `catalog.py` and document it in the README and `docs/cli.md`.
6. Keep the version at `1.0.0` unless you are deliberately cutting a release;
   the packaging assertions in `check.sh` pin it.
7. Do not add runtime dependencies without a clear, documented justification.

## Project conventions

### Code

- Follow PEP 8; four-space indentation; LF line endings; UTF-8
  (see `.editorconfig`). Markdown files keep trailing whitespace disabled.
- Use type hints on public functions and dataclasses.
- Keep toolkit modules pure: a collection function returns a JSON-serializable
  payload and never prints. Only `cli.py` writes command results to stdout.
- Represent unavailable data as `None` in payloads; render it as
  `unavailable` in text.
- Prefer a clear name or a short docstring over a comment.
- Never hardcode credentials, API keys, or target addresses.
- Never build a shell command from untrusted input; invoke external tools with
  fixed argument lists and no shell.

### Errors and limits

- Raise an `ArsenalError` subclass (`InputError`, `UsageError`, `ConfigError`)
  for expected, user-facing failures; give it an actionable message. The class
  determines the exit code.
- Return an error payload (`ok: false`, `error: ...`) for recoverable
  collection failures that should not abort a run.
- Validate and document a bound for every input, entry, request, or traversal
  you add.

### Output

- Emit JSON through `core.output.emit`; keep field names stable and types
  predictable.
- Put a `command` field in JSON payloads and a `note`/`rules` mapping where the
  result needs interpretation.
- Send diagnostics to stderr via the configured logger; never mix them into
  stdout results.

### Documentation

- Update `docs/cli.md` whenever a command, argument, default, or exit behavior
  changes, and check every example against the real CLI.
- Document only behavior that exists in code or tests. Do not claim that
  Arsenal guarantees security or comprehensively detects vulnerabilities.
- Record user-visible behavior changes in the relevant release notes under
  `docs/`.
