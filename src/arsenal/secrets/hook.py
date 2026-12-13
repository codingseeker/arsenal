"""Git pre-commit hook installer for `arsenal secrets install-hook`."""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
from pathlib import Path

from arsenal.core.errors import InputError, UsageError

GIT_REV_PARSE_TIMEOUT_SECONDS = 10.0
HOOK_FILENAME = "pre-commit"
HOOK_MARKER = "# Managed by arsenal secrets install-hook"
HOOK_MODE = 0o755
HOOK_SCRIPT = (
    "#!/usr/bin/env sh\n"
    f"{HOOK_MARKER}\n"
    "set -eu\n"
    "exec arsenal secrets scan --staged\n"
)


def resolve_hooks_dir(
    cwd: Path | None = None,
    timeout: float = GIT_REV_PARSE_TIMEOUT_SECONDS,
) -> Path:
    """Resolve the repository's Git hooks directory via `git rev-parse`."""
    git_binary = shutil.which("git")
    if git_binary is None:
        raise InputError("git executable not found on PATH")
    try:
        completed = subprocess.run(
            [git_binary, "rev-parse", "--git-path", "hooks"],
            cwd=str(cwd) if cwd is not None else None,
            capture_output=True,
            text=False,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired:
        raise InputError(
            f"git rev-parse did not respond within {timeout:g}s"
        ) from None
    except OSError as exc:
        raise InputError(f"git rev-parse failed: {exc}") from None
    if completed.returncode != 0:
        detail = completed.stderr.decode("utf-8", errors="replace").strip()
        raise InputError(
            "not inside a Git repository or git rev-parse failed: "
            f"{detail or f'exit code {completed.returncode}'}"
        )
    raw_path = completed.stdout.decode("utf-8", errors="replace").strip()
    if not raw_path:
        raise InputError("git rev-parse returned an empty hooks path")
    hooks_path = Path(raw_path)
    if not hooks_path.is_absolute():
        base = cwd if cwd is not None else Path.cwd()
        hooks_path = (base / hooks_path).resolve()
    return hooks_path


def _read_hook_text(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        raise InputError(f"cannot read existing hook {path}: {exc}") from None


def _has_marker(content: str) -> bool:
    return HOOK_MARKER in content.splitlines()


def _write_hook_atomic(path: Path, content: str) -> None:
    parent = path.parent
    try:
        parent.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise InputError(f"cannot create hooks directory {parent}: {exc}") from None
    fd = None
    tmp_path = None
    try:
        fd, tmp_path = tempfile.mkstemp(
            prefix=f".{path.name}.", suffix=".tmp", dir=parent
        )
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            fd = None
            handle.write(content)
        os.chmod(tmp_path, HOOK_MODE)
        os.replace(tmp_path, path)
        tmp_path = None
    except OSError as exc:
        raise InputError(f"cannot write pre-commit hook {path}: {exc}") from None
    finally:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
        if tmp_path is not None:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


def manage_hook(
    *,
    force: bool = False,
    dry_run: bool = False,
    uninstall: bool = False,
    cwd: Path | None = None,
    timeout: float = GIT_REV_PARSE_TIMEOUT_SECONDS,
) -> dict[str, object]:
    """Install, update, or uninstall Arsenal's Git pre-commit hook."""
    if force and uninstall:
        raise UsageError("cannot combine --force with --uninstall")
    hooks_dir = resolve_hooks_dir(cwd=cwd, timeout=timeout)
    hook_path = hooks_dir / HOOK_FILENAME
    exists = hook_path.exists() or hook_path.is_symlink()

    if uninstall:
        if not exists:
            return {
                "ok": True,
                "command": "secrets install-hook",
                "action": "uninstall",
                "status": "not_installed",
                "path": str(hook_path),
                "dry_run": dry_run,
                "changed": False,
                "note": "No pre-commit hook found; nothing to remove.",
            }
        if hook_path.is_symlink() and not hook_path.exists():
            raise InputError(
                f"refusing to remove non-Arsenal pre-commit hook at {hook_path}"
            )
        existing = _read_hook_text(hook_path)
        if not _has_marker(existing):
            raise InputError(
                f"refusing to remove non-Arsenal pre-commit hook at {hook_path}"
            )
        if not dry_run:
            try:
                hook_path.unlink()
            except OSError as exc:
                raise InputError(
                    f"cannot remove pre-commit hook {hook_path}: {exc}"
                ) from None
        return {
            "ok": True,
            "command": "secrets install-hook",
            "action": "uninstall",
            "status": "would_remove" if dry_run else "removed",
            "path": str(hook_path),
            "dry_run": dry_run,
            "changed": not dry_run,
            "note": (
                f"Would remove Arsenal pre-commit hook at {hook_path}."
                if dry_run
                else f"Removed Arsenal pre-commit hook at {hook_path}."
            ),
        }

    if exists:
        if hook_path.is_symlink() and not hook_path.exists():
            if not force:
                raise InputError(
                    f"pre-commit hook already exists at {hook_path}; "
                    "pass --force to overwrite"
                )
            managed = False
        else:
            existing = _read_hook_text(hook_path)
            managed = _has_marker(existing)
            if not managed and not force:
                raise InputError(
                    f"pre-commit hook already exists at {hook_path}; "
                    "pass --force to overwrite"
                )
            if managed and existing == HOOK_SCRIPT:
                mode = hook_path.stat().st_mode & 0o777
                if mode == HOOK_MODE:
                    return {
                        "ok": True,
                        "command": "secrets install-hook",
                        "action": "install",
                        "status": "would_keep" if dry_run else "already_installed",
                        "path": str(hook_path),
                        "dry_run": dry_run,
                        "changed": False,
                        "note": (
                            f"Arsenal pre-commit hook is already installed at {hook_path}."
                        ),
                    }
        if not dry_run:
            _write_hook_atomic(hook_path, HOOK_SCRIPT)
        status = (
            ("would_update" if dry_run else "updated")
            if managed
            else ("would_overwrite" if dry_run else "overwritten")
        )
        return {
            "ok": True,
            "command": "secrets install-hook",
            "action": "install",
            "status": status,
            "path": str(hook_path),
            "dry_run": dry_run,
            "changed": not dry_run,
            "note": (
                f"Would write Arsenal pre-commit hook to {hook_path}."
                if dry_run
                else f"Installed Arsenal pre-commit hook at {hook_path}."
            ),
        }

    if not dry_run:
        _write_hook_atomic(hook_path, HOOK_SCRIPT)
    return {
        "ok": True,
        "command": "secrets install-hook",
        "action": "install",
        "status": "would_install" if dry_run else "installed",
        "path": str(hook_path),
        "dry_run": dry_run,
        "changed": not dry_run,
        "note": (
            f"Would install Arsenal pre-commit hook at {hook_path}."
            if dry_run
            else f"Installed Arsenal pre-commit hook at {hook_path}."
        ),
    }
