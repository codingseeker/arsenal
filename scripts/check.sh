#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PYTHON_BIN="${PYTHON_BIN:-python3}"
cd "$ROOT_DIR"

export PYTHONPATH="$ROOT_DIR/src${PYTHONPATH:+:$PYTHONPATH}"

echo "== Python syntax check =="
"$PYTHON_BIN" -m compileall -q src tests
echo "syntax: ok"

echo "== Packaging metadata check =="
"$PYTHON_BIN" - <<'PY'
import tomllib
from pathlib import Path

with Path("pyproject.toml").open("rb") as handle:
    data = tomllib.load(handle)

project = data["project"]
assert project["name"] == "arsenal", project["name"]
assert project["version"] == "0.9.0", project["version"]
assert project["requires-python"] == ">=3.11", project["requires-python"]
assert data["project"]["scripts"]["arsenal"] == "arsenal.cli:main", project["scripts"]
assert "st" not in data["project"]["scripts"], "st console script must be removed"
print("pyproject.toml: ok")
PY

echo "== Test suite =="
"$PYTHON_BIN" -m unittest discover -s tests -v

echo "== Cleanup generated caches =="
find src tests -type d -name __pycache__ -prune -exec rm -rf {} +
echo "cleanup: ok"

echo
echo "All developer checks passed."
