"""Normalizers that map native Arsenal results into the unified finding schema.

Each source module keeps ownership of its own output shape. This module only
translates, never re-runs analysis, and preserves source-specific detail in the
finding's ``evidence``, ``source_detail``, and ``confidence`` fields.
"""

from __future__ import annotations

import json
from pathlib import Path

from arsenal.assess import schema

SECRETS_SOURCE = "secrets"
ARCHIVE_SOURCE = "archive"
FS_INFO_SOURCE = "fs"
FS_TYPE_SOURCE = "fs"
HTTP_SOURCE = "http-security"
TLS_SOURCE = "tls"
SURFACE_SOURCE = "surface"
LINUX_PERMS_SOURCE = "linux-perms"
ASSESS_SOURCE = "assessment"

ARCHIVE_ISSUE_SEVERITY = {
    "path-traversal": "high",
    "absolute-path": "high",
    "link-target-escape": "high",
    "windows-traversal": "medium",
    "high-compression-ratio": "medium",
    "link-entry": "low",
    "entry-size-limit": "low",
    "total-size-limit": "low",
    "nested-archive-invalid": "low",
    "duplicate-name": "info",
}

ARCHIVE_ISSUE_CONFIDENCE = {
    "path-traversal": "definite",
    "absolute-path": "definite",
    "link-target-escape": "definite",
    "windows-traversal": "definite",
    "link-entry": "definite",
    "duplicate-name": "definite",
    "high-compression-ratio": "heuristic",
    "entry-size-limit": "heuristic",
    "total-size-limit": "heuristic",
    "nested-archive-invalid": "definite",
}

EXECUTABLE_LABELS = frozenset(
    {
        "ELF binary",
        "PE executable",
        "Mach-O executable",
        "Mach-O 64-bit executable",
        "Mach-O universal binary",
    }
)

SETUID_BIT = 0o4000
SETGID_BIT = 0o2000
STICKY_BIT = 0o1000
WORLD_WRITE_BIT = 0o002


def _mode_int(value: object) -> int | None:
    if value is None:
        return None
    try:
        return int(str(value), 8)
    except ValueError:
        return None


def _target_host_port(payload: dict[str, object]) -> str:
    host = str(payload.get("host") or payload.get("server_name") or "")
    port = payload.get("port")
    return f"{host}:{port}" if port is not None else host


def from_secrets(payload: dict[str, object], origin: str) -> list[dict[str, object]]:
    """Normalize a `secrets scan` payload."""
    findings: list[dict[str, object]] = []
    for item in payload.get("findings", []) or []:
        rule = str(item.get("rule") or "unknown")
        scope = str(item.get("category") or "")
        line = item.get("line")
        column = item.get("column")
        location = f"{line}:{column}" if line is not None else None
        evidence: list[str] = []
        if item.get("snippet"):
            evidence.append(str(item["snippet"]))
        findings.append(
            schema.make_finding(
                source=SECRETS_SOURCE,
                category=rule,
                severity=item.get("severity"),
                title=f"Potential secret: {rule}",
                description=str(item.get("description") or rule),
                evidence=evidence,
                remediation=(
                    "Rotate the credential, remove it from the source if "
                    "committed, and use a secret manager."
                ),
                target=str(item.get("path")) if item.get("path") else None,
                location=location,
                confidence="definite" if scope == "confirmed" else "heuristic",
                origins=[origin],
                source_detail={
                    "rule": rule,
                    "scope": scope,
                    "line": line,
                    "column": column,
                    "files_scanned": payload.get("files_scanned"),
                },
            )
        )
    return findings


def from_archive(payload: dict[str, object], origin: str) -> list[dict[str, object]]:
    """Normalize an `archive inspect` payload, including nested findings."""
    archive_path = str(payload.get("path")) if payload.get("path") else None
    findings: list[dict[str, object]] = []
    for item in payload.get("issues", []) or []:
        issue = str(item.get("issue") or "unknown")
        findings.append(
            schema.make_finding(
                source=ARCHIVE_SOURCE,
                category=issue,
                severity=ARCHIVE_ISSUE_SEVERITY.get(issue, "low"),
                title=f"Archive entry issue: {issue}",
                description=str(item.get("detail") or issue),
                evidence=[str(item.get("detail") or issue)],
                remediation=(
                    "Treat the archive as untrusted; extract only in a sandbox "
                    "and validate entry paths and links before use."
                ),
                target=archive_path,
                location=str(item.get("name")) if item.get("name") else None,
                confidence=ARCHIVE_ISSUE_CONFIDENCE.get(issue, "heuristic"),
                origins=[origin],
                source_detail={"issue": issue, "format": payload.get("format")},
            )
        )
    for container in payload.get("nested_archives", []) or []:
        path = str(container.get("path") or "")
        findings.append(
            schema.make_finding(
                source=ARCHIVE_SOURCE,
                category="nested-archive",
                severity="info",
                title="Nested archive present",
                description=(
                    f"Nested {container.get('format')} archive at depth "
                    f"{container.get('depth')}."
                ),
                evidence=[f"path: {path}"],
                remediation=(
                    "Review nested archives with the same care as the outer "
                    "archive; nesting can hide content from simple inspection."
                ),
                target=archive_path,
                location=path or None,
                confidence="definite",
                origins=[origin],
                source_detail=dict(container),
            )
        )
    return findings


def from_fs_info(payload: dict[str, object], origin: str) -> list[dict[str, object]]:
    """Normalize `fs info` metadata into permission-based findings."""
    findings: list[dict[str, object]] = []
    for entry in payload.get("entries", []) or []:
        if entry.get("error"):
            continue
        raw_path = entry.get("path")
        if not raw_path:
            continue
        path = str(raw_path)
        mode = _mode_int(entry.get("mode"))
        if mode is None:
            continue
        entry_type = str(entry.get("type") or "other")
        is_symlink = entry_type.startswith("symlink")
        evidence = [f"mode: {entry.get('mode')}", f"type: {entry_type}"]
        if entry.get("owner"):
            evidence.append(f"owner: {entry['owner']}")
        if entry.get("group"):
            evidence.append(f"group: {entry['group']}")
        source_detail: dict[str, object] = {
            "mode": entry.get("mode"),
            "type": entry_type,
        }
        if entry.get("symlink_target"):
            source_detail["symlink_target"] = entry["symlink_target"]

        if not is_symlink and mode & WORLD_WRITE_BIT:
            if entry_type == "directory" and not mode & STICKY_BIT:
                findings.append(
                    schema.make_finding(
                        source=FS_INFO_SOURCE,
                        category="world-writable-directory",
                        severity="medium",
                        title="World-writable directory",
                        description=(
                            f"{path} is writable by every user and lacks the "
                            "sticky bit."
                        ),
                        evidence=evidence,
                        remediation=(
                            "Remove world-write permission or set the sticky "
                            "bit so only owners can remove entries."
                        ),
                        target=path,
                        confidence="definite",
                        origins=[origin],
                        source_detail=source_detail,
                    )
                )
            elif entry_type != "directory":
                findings.append(
                    schema.make_finding(
                        source=FS_INFO_SOURCE,
                        category="world-writable-file",
                        severity="low",
                        title="World-writable file",
                        description=f"{path} is writable by every user.",
                        evidence=evidence,
                        remediation=(
                            "Remove world-write permission unless it is "
                            "explicitly required."
                        ),
                        target=path,
                        confidence="definite",
                        origins=[origin],
                        source_detail=source_detail,
                    )
                )
        if not is_symlink and mode & SETUID_BIT:
            findings.append(
                schema.make_finding(
                    source=FS_INFO_SOURCE,
                    category="setuid",
                    severity="medium",
                    title="Set-user-ID file",
                    description=f"{path} runs with the file owner's privileges.",
                    evidence=evidence,
                    remediation=(
                        "Confirm the file requires the set-user-ID bit; "
                        "otherwise clear it and tighten ownership."
                    ),
                    target=path,
                    confidence="definite",
                    origins=[origin],
                    source_detail=source_detail,
                )
            )
        if not is_symlink and mode & SETGID_BIT:
            findings.append(
                schema.make_finding(
                    source=FS_INFO_SOURCE,
                    category="setgid",
                    severity="medium",
                    title="Set-group-ID file",
                    description=f"{path} runs with the file group's privileges.",
                    evidence=evidence,
                    remediation=(
                        "Confirm the file requires the set-group-ID bit; "
                        "otherwise clear it and tighten group ownership."
                    ),
                    target=path,
                    confidence="definite",
                    origins=[origin],
                    source_detail=source_detail,
                )
            )
        if entry_type == "symlink (broken)":
            findings.append(
                schema.make_finding(
                    source=FS_INFO_SOURCE,
                    category="broken-symlink",
                    severity="low",
                    title="Broken symbolic link",
                    description=f"{path} points to a missing target.",
                    evidence=evidence,
                    remediation=(
                        "Remove or repoint the dangling link; dangling links "
                        "can be abused if their target path is later created."
                    ),
                    target=path,
                    confidence="definite",
                    origins=[origin],
                    source_detail=source_detail,
                )
            )
    return findings


def from_fs_type(payload: dict[str, object], origin: str) -> list[dict[str, object]]:
    """Normalize an `fs type` payload, flagging executable content."""
    findings: list[dict[str, object]] = []
    for item in payload.get("entries", []) or []:
        detected = item.get("detected")
        if detected not in EXECUTABLE_LABELS:
            continue
        findings.append(
            schema.make_finding(
                source=FS_TYPE_SOURCE,
                category="executable-content",
                severity="info",
                title="Executable content detected",
                description=f"{detected} detected at {item.get('path')}.",
                evidence=[
                    f"detected: {detected}",
                    f"mime: {item.get('mime')}",
                    f"magic_hex: {item.get('magic_hex')}",
                ],
                remediation=(
                    "Review executable content in unexpected locations; ensure "
                    "it is authorized and integrity-checked."
                ),
                target=str(item.get("path")) if item.get("path") else None,
                location=None,
                confidence="definite",
                origins=[origin],
                source_detail={"detected": detected, "mime": item.get("mime")},
            )
        )
    return findings


def from_http(payload: dict[str, object], origin: str) -> list[dict[str, object]]:
    """Normalize an `http security` payload."""
    target = str(payload.get("final_url") or payload.get("url") or payload.get("host") or "")
    findings: list[dict[str, object]] = []
    for item in payload.get("findings", []) or []:
        detail = str(item.get("detail") or item.get("title") or "")
        findings.append(
            schema.make_finding(
                source=HTTP_SOURCE,
                category=str(item.get("id") or "http-finding"),
                severity=item.get("severity"),
                title=str(item.get("title") or "HTTP security finding"),
                description=detail,
                evidence=[detail],
                remediation=item.get("remediation"),
                target=target or None,
                location=None,
                confidence=str(item.get("confidence") or "heuristic"),
                origins=[origin],
                source_detail={
                    "status": payload.get("status"),
                    "final_scheme": payload.get("final_scheme"),
                    "assessment": payload.get("assessment"),
                },
            )
        )
    return findings


def from_tls(payload: dict[str, object], origin: str) -> list[dict[str, object]]:
    """Normalize a `tls inspect` payload."""
    target = _target_host_port(payload)
    certificate = payload.get("certificate") or {}
    findings: list[dict[str, object]] = []
    for item in payload.get("findings", []) or []:
        detail = str(item.get("detail") or item.get("title") or "")
        findings.append(
            schema.make_finding(
                source=TLS_SOURCE,
                category=str(item.get("id") or "tls-finding"),
                severity=item.get("severity"),
                title=str(item.get("title") or "TLS finding"),
                description=detail,
                evidence=[detail],
                remediation=item.get("remediation"),
                target=target or None,
                location=None,
                confidence=str(item.get("confidence") or "heuristic"),
                origins=[origin],
                source_detail={
                    "verified": payload.get("verified"),
                    "days_remaining": payload.get("days_remaining"),
                    "expired": payload.get("expired"),
                    "issuer": certificate.get("issuer"),
                    "subject": certificate.get("subject"),
                },
            )
        )
    return findings


def from_surface(payload: dict[str, object], origin: str) -> list[dict[str, object]]:
    """Normalize a `surface scan` payload's risk findings."""
    findings: list[dict[str, object]] = []
    for item in payload.get("risks", []) or []:
        detail = str(item.get("detail") or item.get("title") or "")
        findings.append(
            schema.make_finding(
                source=SURFACE_SOURCE,
                category=str(item.get("id") or "surface-finding"),
                severity=item.get("severity"),
                title=str(item.get("title") or "Attack-surface finding"),
                description=detail,
                evidence=[detail],
                remediation=item.get("remediation"),
                target=str(item.get("target")) if item.get("target") else None,
                location=None,
                confidence=str(item.get("confidence") or "heuristic"),
                origins=[origin],
                source_detail={
                    "hostname": payload.get("hostname"),
                    "platform": payload.get("platform"),
                },
            )
        )
    return findings


def from_linux_perms(
    payload: dict[str, object], origin: str
) -> list[dict[str, object]]:
    """Normalize a `linux perms` payload."""
    findings: list[dict[str, object]] = []
    for item in payload.get("findings", []) or []:
        detail = str(item.get("detail") or item.get("title") or "")
        evidence = [detail] if detail else []
        if item.get("mode"):
            evidence.append(f"mode: {item['mode']}")
        findings.append(
            schema.make_finding(
                source=LINUX_PERMS_SOURCE,
                category=str(item.get("id") or "linux-perms"),
                severity=item.get("severity"),
                title=str(item.get("title") or "Linux permission finding"),
                description=detail,
                evidence=evidence,
                remediation=item.get("remediation"),
                target=str(item.get("target")) if item.get("target") else None,
                location=None,
                confidence=str(item.get("confidence") or "definite"),
                origins=[origin],
                source_detail={"mode": item.get("mode")},
            )
        )
    return findings


def clone_finding(finding: dict[str, object], origin: str) -> dict[str, object]:
    """Re-emit an already-normalized finding with an additional origin."""
    clone = dict(finding)
    evidence = finding.get("evidence") or []
    origins = finding.get("origins") or []
    source_detail = finding.get("source_detail") or {}
    clone["evidence"] = [str(item) for item in evidence]
    clone["origins"] = sorted({str(item) for item in origins} | {origin})
    clone["source_detail"] = dict(source_detail)
    return clone


def from_assess(payload: dict[str, object], origin: str) -> list[dict[str, object]]:
    """Re-ingest a previously produced `assess` payload."""
    findings: list[dict[str, object]] = []
    for item in payload.get("findings", []) or []:
        if isinstance(item, dict) and "id" in item and "source" in item:
            findings.append(clone_finding(item, origin))
    return findings


def detect_command(payload: dict[str, object]) -> str | None:
    """Best-effort identification of a saved result document."""
    if "checks" in payload and "severity_counts" in payload:
        return "assessment"
    if "issues" in payload:
        return "archive inspect"
    if "certificate" in payload:
        return "tls inspect"
    if "headers" in payload and "findings" in payload:
        return "http security"
    if "listeners" in payload:
        return "surface scan"
    if "checked" in payload and "severity_counts" in payload:
        return "linux perms"
    if "entries" in payload:
        entries = payload.get("entries") or []
        if any(isinstance(entry, dict) and entry.get("detected") for entry in entries):
            return "fs type"
        return "fs info"
    if "findings" in payload and "files_scanned" in payload:
        return "secrets scan"
    return None


HANDLERS = {
    "secrets scan": from_secrets,
    "archive inspect": from_archive,
    "fs info": from_fs_info,
    "fs type": from_fs_type,
    "http security": from_http,
    "tls inspect": from_tls,
    "surface scan": from_surface,
    "linux perms": from_linux_perms,
    "assessment": from_assess,
}


def from_document(
    payload: dict[str, object], origin: str
) -> tuple[str, list[dict[str, object]]]:
    """Normalize a saved document, returning its identified source and findings."""
    command = payload.get("command") or detect_command(payload)
    handler = HANDLERS.get(str(command)) if command is not None else None
    if handler is None:
        raise ValueError(f"unrecognized result document (command={command!r})")
    return str(command), handler(payload, origin)


def load_document(path: Path) -> dict[str, object]:
    """Read and parse a JSON result document."""
    text = path.read_text(encoding="utf-8")
    payload = json.loads(text)
    if not isinstance(payload, dict):
        raise ValueError("document is not a JSON object")
    return payload
