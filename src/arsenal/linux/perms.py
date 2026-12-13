"""Bounded local privilege-escalation hygiene checks for `arsenal linux perms`.

Read-only inspection using `os.lstat` and non-following directory traversal
within explicit depth and entry caps. Permission errors are recorded without
aborting the scan.
"""

from __future__ import annotations

import os
import stat
from collections.abc import Sequence
from pathlib import Path

from arsenal.core.errors import UsageError

DEFAULT_SCAN_ROOTS = ("/usr/local/bin", "/usr/local/sbin", "/opt")
DEFAULT_CRON_PATHS = (
    "/etc/crontab",
    "/etc/cron.d",
    "/etc/cron.daily",
    "/etc/cron.hourly",
    "/etc/cron.weekly",
    "/etc/cron.monthly",
)
DEFAULT_SYSTEMD_PATHS = ("/etc/systemd/system",)

DEFAULT_MAX_DEPTH = 4
MAX_DEPTH_HARD_CAP = 20
DEFAULT_MAX_ENTRIES = 5_000
MAX_ENTRIES_HARD_CAP = 50_000

_WORLD_WRITE = stat.S_IWOTH
_STICKY = stat.S_ISVTX
_SUID = stat.S_ISUID
_SGID = stat.S_ISGID
_SEVERITY_RANK = {"high": 0, "medium": 1, "low": 2}


def _clamp(value: int, minimum: int, maximum: int) -> int:
    if value < minimum:
        return minimum
    if value > maximum:
        return maximum
    return value


def _mode_str(st_mode: int) -> str:
    return oct(stat.S_IMODE(st_mode))


def _finding(
    *,
    rule_id: str,
    severity: str,
    title: str,
    detail: str,
    target: Path,
    st_mode: int,
    remediation: str,
) -> dict[str, object]:
    return {
        "id": rule_id,
        "severity": severity,
        "title": title,
        "detail": detail,
        "target": str(target),
        "mode": _mode_str(st_mode),
        "remediation": remediation,
        "confidence": "definite",
    }


def _check_path_dirs(
    path_dirs: Sequence[Path],
    findings: list[dict[str, object]],
    errors: list[dict[str, str]],
) -> int:
    checked = 0
    seen: set[str] = set()
    for directory in path_dirs:
        key = str(directory)
        if not key or key in seen:
            continue
        seen.add(key)
        try:
            st = os.lstat(directory)
        except FileNotFoundError:
            continue
        except OSError as exc:
            errors.append({"path": key, "message": str(exc)})
            continue
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
            continue
        checked += 1
        if st.st_mode & _WORLD_WRITE:
            has_sticky = bool(st.st_mode & _STICKY)
            severity = "medium" if has_sticky else "high"
            note = " (sticky bit set)" if has_sticky else " without sticky bit"
            findings.append(
                _finding(
                    rule_id="world-writable-path-dir",
                    severity=severity,
                    title="World-writable directory in PATH",
                    detail=f"PATH entry {directory} is world-writable{note} ({_mode_str(st.st_mode)}).",
                    target=directory,
                    st_mode=st.st_mode,
                    remediation=(
                        "Remove group/world write bits from PATH directories so "
                        "unprivileged users cannot plant or replace executables."
                    ),
                )
            )
    return checked


def _walk_bounded(
    root: Path,
    *,
    max_depth: int,
    remaining_budget: int,
    errors: list[dict[str, str]],
) -> tuple[list[tuple[Path, os.stat_result]], int, bool]:
    """Walk ``root`` without following symlinks, returning (entries, visited, truncated)."""
    collected: list[tuple[Path, os.stat_result]] = []
    visited = 0
    truncated = False

    def _visit(current: Path, depth: int) -> None:
        nonlocal visited, truncated
        if truncated or depth > max_depth:
            return
        try:
            with os.scandir(current) as it:
                children = sorted(it, key=lambda entry: entry.name)
        except OSError as exc:
            errors.append({"path": str(current), "message": str(exc)})
            return
        for entry in children:
            if truncated:
                return
            if visited >= remaining_budget:
                truncated = True
                return
            child_path = Path(entry.path)
            try:
                st = os.lstat(child_path)
            except OSError as exc:
                errors.append({"path": str(child_path), "message": str(exc)})
                continue
            visited += 1
            if stat.S_ISLNK(st.st_mode):
                continue
            collected.append((child_path, st))
            if stat.S_ISDIR(st.st_mode) and depth < max_depth:
                _visit(child_path, depth + 1)

    try:
        root_st = os.lstat(root)
    except FileNotFoundError:
        return collected, 0, False
    except OSError as exc:
        errors.append({"path": str(root), "message": str(exc)})
        return collected, 0, False
    if stat.S_ISLNK(root_st.st_mode):
        return collected, 0, False
    visited += 1
    collected.append((root, root_st))
    if stat.S_ISDIR(root_st.st_mode) and max_depth > 0:
        _visit(root, 1)
    return collected, visited, truncated


def _check_roots_suid_sgid(
    roots: Sequence[Path],
    *,
    max_depth: int,
    max_entries: int,
    findings: list[dict[str, object]],
    errors: list[dict[str, str]],
) -> tuple[int, bool]:
    visited_total = 0
    any_truncated = False
    for root in roots:
        if visited_total >= max_entries:
            any_truncated = True
            break
        entries, visited, truncated = _walk_bounded(
            root,
            max_depth=max_depth,
            remaining_budget=max_entries - visited_total,
            errors=errors,
        )
        visited_total += visited
        any_truncated = any_truncated or truncated
        for path, st in entries:
            if not stat.S_ISREG(st.st_mode):
                continue
            is_suid = bool(st.st_mode & _SUID)
            is_sgid = bool(st.st_mode & _SGID)
            is_world_writable = bool(st.st_mode & _WORLD_WRITE)
            if is_suid:
                severity = "high" if is_world_writable else "medium"
                findings.append(
                    _finding(
                        rule_id="suid-binary",
                        severity=severity,
                        title="SUID executable present",
                        detail=f"{path} has the SUID bit set ({_mode_str(st.st_mode)}).",
                        target=path,
                        st_mode=st.st_mode,
                        remediation=(
                            "Confirm the SUID bit is strictly required; remove "
                            "unneeded SUID permissions with chmod u-s."
                        ),
                    )
                )
            if is_sgid:
                severity = "high" if is_world_writable else "low"
                findings.append(
                    _finding(
                        rule_id="sgid-binary",
                        severity=severity,
                        title="SGID executable present",
                        detail=f"{path} has the SGID bit set ({_mode_str(st.st_mode)}).",
                        target=path,
                        st_mode=st.st_mode,
                        remediation=(
                            "Confirm the SGID bit is strictly required; remove "
                            "unneeded SGID permissions with chmod g-s."
                        ),
                    )
                )
    return visited_total, any_truncated


def _check_config_locations(
    paths: Sequence[Path],
    *,
    kind: str,
    max_depth: int,
    budget: int,
    findings: list[dict[str, object]],
    errors: list[dict[str, str]],
) -> tuple[int, bool]:
    visited_total = 0
    any_truncated = False
    for path in paths:
        if visited_total >= budget:
            any_truncated = True
            break
        entries, visited, truncated = _walk_bounded(
            path,
            max_depth=max_depth,
            remaining_budget=budget - visited_total,
            errors=errors,
        )
        visited_total += visited
        any_truncated = any_truncated or truncated
        for entry_path, st in entries:
            if not (st.st_mode & _WORLD_WRITE):
                continue
            if stat.S_ISDIR(st.st_mode):
                if st.st_mode & _STICKY:
                    continue
                rule_id = f"world-writable-{kind}-dir"
                title = f"World-writable {kind} directory"
                detail = f"{kind} directory {entry_path} is world-writable ({_mode_str(st.st_mode)})."
            elif stat.S_ISREG(st.st_mode):
                suffix = "unit" if kind == "systemd" else "file"
                rule_id = f"world-writable-{kind}-{suffix}"
                title = f"World-writable {kind} {suffix}"
                detail = f"{kind} {suffix} {entry_path} is world-writable ({_mode_str(st.st_mode)})."
            else:
                continue
            findings.append(
                _finding(
                    rule_id=rule_id,
                    severity="high",
                    title=title,
                    detail=detail,
                    target=entry_path,
                    st_mode=st.st_mode,
                    remediation=(
                        f"Restrict permissions on {entry_path} (e.g., chmod o-w) so "
                        "only root or authorized service owners can modify it."
                    ),
                )
            )
    return visited_total, any_truncated


def collect(
    *,
    path_dirs: Sequence[Path] | None = None,
    roots: Sequence[Path] | None = None,
    cron_paths: Sequence[Path] | None = None,
    systemd_paths: Sequence[Path] | None = None,
    max_depth: int = DEFAULT_MAX_DEPTH,
    max_entries: int = DEFAULT_MAX_ENTRIES,
) -> dict[str, object]:
    """Run bounded local privilege-escalation hygiene checks."""
    if max_depth < 0:
        raise UsageError(f"max-depth must be at least 0, got {max_depth}")
    if max_entries < 1:
        raise UsageError(f"max-entries must be at least 1, got {max_entries}")
    bounded_depth = _clamp(max_depth, 0, MAX_DEPTH_HARD_CAP)
    bounded_entries = _clamp(max_entries, 1, MAX_ENTRIES_HARD_CAP)

    if path_dirs is None:
        raw_env = os.environ.get("PATH", "")
        effective_path_dirs = [Path(p) for p in raw_env.split(os.pathsep) if p]
    else:
        effective_path_dirs = list(path_dirs)

    effective_roots = (
        list(roots) if roots is not None else [Path(p) for p in DEFAULT_SCAN_ROOTS]
    )
    effective_cron = (
        list(cron_paths)
        if cron_paths is not None
        else [Path(p) for p in DEFAULT_CRON_PATHS]
    )
    effective_systemd = (
        list(systemd_paths)
        if systemd_paths is not None
        else [Path(p) for p in DEFAULT_SYSTEMD_PATHS]
    )

    findings: list[dict[str, object]] = []
    errors: list[dict[str, str]] = []

    path_checked = _check_path_dirs(effective_path_dirs, findings, errors)
    roots_visited, roots_truncated = _check_roots_suid_sgid(
        effective_roots,
        max_depth=bounded_depth,
        max_entries=bounded_entries,
        findings=findings,
        errors=errors,
    )
    cron_visited, cron_truncated = _check_config_locations(
        effective_cron,
        kind="cron",
        max_depth=bounded_depth,
        budget=bounded_entries,
        findings=findings,
        errors=errors,
    )
    systemd_visited, systemd_truncated = _check_config_locations(
        effective_systemd,
        kind="systemd",
        max_depth=bounded_depth,
        budget=bounded_entries,
        findings=findings,
        errors=errors,
    )

    findings.sort(
        key=lambda item: (
            _SEVERITY_RANK.get(str(item["severity"]), 9),
            str(item["id"]),
            str(item["target"]),
        )
    )
    severity_counts = {"high": 0, "medium": 0, "low": 0}
    for item in findings:
        sev = str(item["severity"])
        severity_counts[sev] = severity_counts.get(sev, 0) + 1

    truncated = roots_truncated or cron_truncated or systemd_truncated
    return {
        "command": "linux perms",
        "ok": True,
        "findings": findings,
        "finding_count": len(findings),
        "severity_counts": severity_counts,
        "checked": {
            "path_dirs": path_checked,
            "roots_entries": roots_visited,
            "cron_entries": cron_visited,
            "systemd_entries": systemd_visited,
        },
        "errors": errors,
        "error_count": len(errors),
        "truncated": truncated,
        "limits": {
            "max_depth": bounded_depth,
            "max_entries": bounded_entries,
            "roots": [str(p) for p in effective_roots],
        },
        "note": (
            "Read-only privilege-escalation hygiene checks via os.lstat without "
            "following symlinks. SUID/SGID presence is informational unless "
            "paired with unsafe write permissions."
        ),
    }
