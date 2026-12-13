"""Read-only orchestration and aggregation for `arsenal assess`.

Runs the selected checks by delegating to the existing Arsenal modules, then
normalizes, deduplicates, and summarizes their findings. Nothing here mutates
state, extracts archives, executes files, or contacts a target that the user
did not explicitly supply.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path

from arsenal.archive import inspect as archive_inspect
from arsenal.assess import schema, sources
from arsenal.core.errors import ArsenalError
from arsenal.fs import filetype as fs_filetype
from arsenal.fs import info as fs_info
from arsenal.linux import perms as linux_perms
from arsenal.secrets import scan as secrets_scan
from arsenal.surface import inventory as surface_inventory
from arsenal.surface import risks as surface_risks
from arsenal.web import http_security
from arsenal.web import tls as tls_inspect

RAN = "ran"
IMPORTED = "imported"
FAILED = "failed"
UNAVAILABLE = "unavailable"
SKIPPED = "skipped"

SUCCESS_STATUSES = frozenset({RAN, IMPORTED})
CHECK_STATUS_ORDER = (RAN, IMPORTED, FAILED, UNAVAILABLE, SKIPPED)

DEFAULT_TIMEOUT = 5.0
DEFAULT_FAIL_ON = "high"
DEFAULT_MIN_SEVERITY = "info"

NOTE = (
    "Read-only aggregation of the selected checks. A check that was skipped, "
    "failed, or unavailable is reported as such and is never counted as a "
    "success. Absence of findings does not prove that a target is secure."
)

RULES = {
    "overall": (
        "Highest severity among reported findings, or 'none' when there are "
        "no reported findings."
    ),
    "failed": (
        "True when any reported finding is at least as severe as --fail-on; "
        "--fail-on none disables the failure exit code."
    ),
    "complete": (
        "True only when every selected check ran or was imported "
        "successfully; failed, unavailable, and skipped checks make it false."
    ),
    "min_severity": (
        "Findings below --min-severity are excluded from output and counts, "
        "so they neither display nor trigger the failure exit code."
    ),
}

_COMMAND_SOURCE = {
    "secrets scan": sources.SECRETS_SOURCE,
    "archive inspect": sources.ARCHIVE_SOURCE,
    "fs info": sources.FS_INFO_SOURCE,
    "fs type": sources.FS_TYPE_SOURCE,
    "http security": sources.HTTP_SOURCE,
    "tls inspect": sources.TLS_SOURCE,
    "surface scan": sources.SURFACE_SOURCE,
    "linux perms": sources.LINUX_PERMS_SOURCE,
    "assessment": sources.ASSESS_SOURCE,
}


@dataclass
class Check:
    """The outcome of a single selected check."""

    name: str
    source: str
    status: str
    detail: str
    findings: list[dict[str, object]] = field(default_factory=list)


def _message(exc: BaseException) -> str:
    if isinstance(exc, ArsenalError):
        return exc.message
    return str(exc) or type(exc).__name__


def _source_for(command: str) -> str:
    return _COMMAND_SOURCE.get(command, "imported")


def _run_secrets(path: str) -> Check:
    name = f"secrets:{path}"
    try:
        payload = secrets_scan.collect(Path(path))
    except (ArsenalError, OSError, ValueError) as exc:
        return Check(name, sources.SECRETS_SOURCE, FAILED, _message(exc), [])
    findings = sources.from_secrets(payload, name)
    detail = (
        f"{payload.get('finding_count', len(findings))} findings across "
        f"{payload.get('files_scanned', 0)} files"
    )
    errors = payload.get("errors") or []
    if errors:
        detail += f"; {len(errors)} unreadable"
    if payload.get("truncated"):
        detail += "; scan truncated"
    return Check(name, sources.SECRETS_SOURCE, RAN, detail, findings)


def _run_archive(path: str) -> Check:
    name = f"archive:{path}"
    try:
        payload = archive_inspect.collect(Path(path), recursive=True)
    except (ArsenalError, OSError, ValueError) as exc:
        return Check(name, sources.ARCHIVE_SOURCE, FAILED, _message(exc), [])
    findings = sources.from_archive(payload, name)
    detail = (
        f"{payload.get('entry_count', 0)} entries, "
        f"{len(payload.get('issues') or [])} issues, "
        f"{len(payload.get('nested_archives') or [])} nested archives"
    )
    if payload.get("truncated"):
        detail += f"; truncated at {payload.get('limit_reached') or 'limit'}"
    return Check(name, sources.ARCHIVE_SOURCE, RAN, detail, findings)


def _run_fs_info(path: str) -> Check:
    name = f"fs:{path}"
    try:
        payload = fs_info.collect([Path(path)])
    except (ArsenalError, OSError, ValueError) as exc:
        return Check(name, sources.FS_INFO_SOURCE, FAILED, _message(exc), [])
    findings = sources.from_fs_info(payload, name)
    detail = (
        f"{payload.get('count', 0)} paths, "
        f"{payload.get('failures', 0)} unavailable"
    )
    status = RAN if payload.get("ok") else FAILED
    return Check(name, sources.FS_INFO_SOURCE, status, detail, findings)


def _run_fs_type(path: str) -> Check:
    name = f"fs-type:{path}"
    try:
        payload = fs_filetype.collect([Path(path)])
    except (ArsenalError, OSError, ValueError) as exc:
        return Check(name, sources.FS_TYPE_SOURCE, FAILED, _message(exc), [])
    findings = sources.from_fs_type(payload, name)
    detail = (
        f"{payload.get('count', 0)} paths, "
        f"{payload.get('failures', 0)} unavailable"
    )
    status = RAN if payload.get("ok") else FAILED
    return Check(name, sources.FS_TYPE_SOURCE, status, detail, findings)


def _run_http(url: str, timeout: float) -> Check:
    name = f"http:{url}"
    try:
        payload = http_security.analyze(url, timeout=timeout)
    except (ArsenalError, OSError, ValueError) as exc:
        return Check(name, sources.HTTP_SOURCE, FAILED, _message(exc), [])
    findings = sources.from_http(payload, name)
    if not payload.get("ok"):
        detail = f"request failed: {payload.get('error') or payload.get('error_kind')}"
        return Check(name, sources.HTTP_SOURCE, FAILED, detail, findings)
    detail = (
        f"status {payload.get('status')}, "
        f"{len(payload.get('redirects') or [])} redirects, "
        f"{len(findings)} findings"
    )
    return Check(name, sources.HTTP_SOURCE, RAN, detail, findings)


def parse_tls_target(value: str) -> tuple[str, int]:
    """Split a HOST[:PORT] target, defaulting to port 443."""
    text = value.strip()
    host, separator, port = text.rpartition(":")
    if separator and host and port.isdigit():
        return host, int(port)
    return text, tls_inspect.DEFAULT_PORT


def _run_tls(target: str, timeout: float) -> Check:
    name = f"tls:{target}"
    try:
        host, port = parse_tls_target(target)
        payload = tls_inspect.inspect(host, port, timeout=timeout)
    except (ArsenalError, OSError, ValueError) as exc:
        return Check(name, sources.TLS_SOURCE, FAILED, _message(exc), [])
    findings = sources.from_tls(payload, name)
    if not payload.get("ok"):
        detail = f"handshake failed: {payload.get('error') or payload.get('error_kind')}"
        return Check(name, sources.TLS_SOURCE, FAILED, detail, findings)
    verification = "verified" if payload.get("verified") else "UNVERIFIED"
    detail = (
        f"{host}:{port} handshake {verification} "
        f"({len(findings)} findings)"
    )
    return Check(name, sources.TLS_SOURCE, RAN, detail, findings)


def _run_surface(timeout: float) -> Check:
    name = "surface:scan"
    try:
        payload = surface_inventory.collect(timeout=timeout)
    except (ArsenalError, OSError, ValueError) as exc:
        return Check(name, sources.SURFACE_SOURCE, FAILED, _message(exc), [])
    if not payload.get("supported"):
        detail = str(payload.get("error") or "unsupported platform")
        return Check(name, sources.SURFACE_SOURCE, UNAVAILABLE, detail, [])
    if not payload.get("ok"):
        detail = str(payload.get("error") or "collection failed")
        return Check(name, sources.SURFACE_SOURCE, FAILED, detail, [])
    risk = surface_risks.assess(payload)
    combined = {**payload, "risks": risk["findings"]}
    findings = sources.from_surface(combined, name)
    listeners = payload.get("listeners")
    sockets = listeners.get("sockets") if isinstance(listeners, dict) else None
    socket_count = len(sockets) if isinstance(sockets, list) else 0
    detail = (
        f"{len(payload.get('interfaces') or [])} interfaces, "
        f"{socket_count} listeners, {len(findings)} findings"
    )
    return Check(name, sources.SURFACE_SOURCE, RAN, detail, findings)


def _run_linux_perms() -> Check:
    name = "linux:perms"
    try:
        payload = linux_perms.collect()
    except (ArsenalError, OSError, ValueError) as exc:
        return Check(name, sources.LINUX_PERMS_SOURCE, FAILED, _message(exc), [])
    findings = sources.from_linux_perms(payload, name)
    checked = payload.get("checked") or {}
    detail = (
        f"{checked.get('path_dirs', 0)} PATH dirs, "
        f"{checked.get('roots_entries', 0)} root entries, "
        f"{len(findings)} findings"
    )
    if payload.get("truncated"):
        detail += "; truncated"
    return Check(name, sources.LINUX_PERMS_SOURCE, RAN, detail, findings)


def _run_import(path: str) -> list[Check]:
    name = f"import:{path}"
    try:
        document = sources.load_document(Path(path))
        command, findings = sources.from_document(document, name)
    except (ArsenalError, OSError, ValueError) as exc:
        return [Check(name, "imported", FAILED, _message(exc), [])]
    checks = [
        Check(
            name,
            _source_for(command),
            IMPORTED,
            f"imported {command} result",
            findings,
        )
    ]
    for embedded in document.get("checks", []) or []:
        if not isinstance(embedded, dict):
            continue
        status = str(embedded.get("status"))
        if status in SUCCESS_STATUSES:
            continue
        inherited = status if status in CHECK_STATUS_ORDER else FAILED
        checks.append(
            Check(
                f"{name}:{embedded.get('name')}",
                _source_for(str(embedded.get("source") or "")),
                inherited,
                f"inherited from imported assessment: {embedded.get('detail')}",
                [],
            )
        )
    return checks


def run_checks(
    *,
    secrets_paths: Sequence[str] = (),
    archive_paths: Sequence[str] = (),
    fs_paths: Sequence[str] = (),
    file_type_paths: Sequence[str] = (),
    http_urls: Sequence[str] = (),
    tls_targets: Sequence[str] = (),
    surface: bool = False,
    include_perms: bool = False,
    from_paths: Sequence[str] = (),
    timeout: float = DEFAULT_TIMEOUT,
) -> list[Check]:
    """Run every selected check, capturing per-check success or failure."""
    checks: list[Check] = []
    for path in secrets_paths:
        checks.append(_run_secrets(path))
    for path in archive_paths:
        checks.append(_run_archive(path))
    for path in fs_paths:
        checks.append(_run_fs_info(path))
    for path in file_type_paths:
        checks.append(_run_fs_type(path))
    for url in http_urls:
        checks.append(_run_http(url, timeout))
    for target in tls_targets:
        checks.append(_run_tls(target, timeout))
    if surface:
        checks.append(_run_surface(timeout))
    if include_perms:
        checks.append(_run_linux_perms())
    for path in from_paths:
        checks.extend(_run_import(path))
    return checks


def build(
    checks: Sequence[Check],
    *,
    fail_on: str = DEFAULT_FAIL_ON,
    min_severity: str = DEFAULT_MIN_SEVERITY,
) -> dict[str, object]:
    """Deduplicate, filter, and summarize check findings into a report."""
    merged = schema.dedupe(
        [finding for check in checks for finding in check.findings]
    )
    visible, filtered = schema.filter_by_severity(merged, min_severity)
    counts = schema.count_by_severity(visible)
    failed = any(
        schema.at_least(str(finding["severity"]), fail_on) for finding in visible
    )
    check_counts = {status: 0 for status in CHECK_STATUS_ORDER}
    for check in checks:
        check_counts[check.status] = check_counts.get(check.status, 0) + 1
    return {
        "command": "assess",
        "ok": True,
        "complete": all(check.status in SUCCESS_STATUSES for check in checks),
        "checks": [
            {
                "name": check.name,
                "source": check.source,
                "status": check.status,
                "detail": check.detail,
                "finding_count": len(check.findings),
            }
            for check in checks
        ],
        "check_counts": check_counts,
        "findings": visible,
        "finding_count": len(visible),
        "filtered_count": filtered,
        "severity_counts": counts,
        "sources": schema.source_summaries(visible),
        "overall": schema.overall(visible),
        "min_severity": min_severity,
        "fail_on": fail_on,
        "failed": failed,
        "rules": dict(RULES),
        "note": NOTE,
    }
