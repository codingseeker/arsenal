# Development

## Requirements

- Python 3.11 or newer.
- `pip` and the `venv` module from the standard library.

No third-party runtime dependencies are required. `setuptools>=77` is needed to
build and install the package.

## Environment setup

```bash
python3 -m venv .venv
. .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e .
```

An editable install exposes the `st` command. Confirm it works:

```bash
st --version
st doctor
st list
```

## Running the tests

The test suite uses `unittest` and requires neither network access nor root
privileges.

```bash
python -m unittest discover -s tests -v
```

Tests can also run without installing the package by putting `src/` on the
import path:

```bash
PYTHONPATH=src python -m unittest discover -s tests -v
```

Linux toolkit tests fully mock their inputs: `platform` and `/proc` paths for
`sysinfo`, mount lists and `shutil.disk_usage` for `disk`, and the `ss`
executable for `listening`. No test reads a live filesystem, socket, or
installed utility.

## Developer check script

`scripts/check.sh` runs syntax checks, validates `pyproject.toml`, and executes
the tests. It never installs dependencies or modifies the system.

```bash
./scripts/check.sh
```

## Contribution workflow

1. Create a virtual environment and install the package in editable mode.
2. Make focused changes with type hints and concise docstrings.
3. Add or update `unittest` coverage for the change.
4. Run `./scripts/check.sh` and ensure every check passes.
5. Keep the CLI honest: mark anything not yet implemented as `planned` in
   `catalog.py` and document it in `README.md`.
6. Do not add runtime dependencies without a clear, documented justification.

## Style guidelines

- Follow PEP 8; four-space indentation, LF line endings (see `.editorconfig`).
- Use type hints on public functions and dataclasses.
- Avoid comments; prefer clear names and short docstrings that explain intent.
- Never hardcode credentials, API keys, or target addresses.
- Never execute shell commands built from untrusted input.
