from __future__ import annotations

import fnmatch
import math
import os
import re
from pathlib import Path

from arsenal.core.errors import InputError

DEFAULT_MAX_FILE_SIZE = 1_048_576
MAX_FILE_SIZE_HARD_CAP = 268_435_456
DEFAULT_MAX_RESULTS = 200
MAX_RESULTS_HARD_CAP = 10_000
SNIPPET_LIMIT = 200

SEVERITY_ORDER = ("low", "medium", "high", "critical")
DEFAULT_MIN_SEVERITY = "low"
DEFAULT_FAIL_ON = "high"

REDACTED = "<redacted>"

DEFAULT_EXCLUDED_DIRS = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        ".bzr",
        ".idea",
        ".vscode",
        "__pycache__",
        "node_modules",
        ".venv",
        "venv",
        ".tox",
        ".nox",
        "dist",
        "build",
        ".next",
        ".cache",
    }
)

RULES = (
    {
        "id": "private-key-block",
        "severity": "critical",
        "category": "confirmed",
        "description": "Private key block present in plaintext",
        "pattern": re.compile(r"-----BEGIN [A-Z0-9 ]*?PRIVATE KEY(?: BLOCK)?-----"),
    },
    {
        "id": "aws-access-key",
        "severity": "high",
        "category": "confirmed",
        "description": "AWS access key ID",
        "pattern": re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    },
    {
        "id": "aws-secret-access-key",
        "severity": "high",
        "category": "confirmed",
        "description": "AWS secret access key assignment",
        "pattern": re.compile(
            r"(?i)\baws[_-]?secret[_-]?access[_-]?key\b"
            r"\s*[=:]\s*['\"]?[A-Za-z0-9+/=]{16,}['\"]?"
        ),
    },
    {
        "id": "google-api-key",
        "severity": "high",
        "category": "confirmed",
        "description": "Google API key",
        "pattern": re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b"),
    },
    {
        "id": "google-oauth-client-id",
        "severity": "medium",
        "category": "confirmed",
        "description": "Google OAuth client ID",
        "pattern": re.compile(
            r"\b[0-9]{12,}-[0-9A-Za-z_]{20,}\.apps\.googleusercontent\.com\b"
        ),
    },
    {
        "id": "github-token",
        "severity": "high",
        "category": "confirmed",
        "description": "GitHub access token",
        "pattern": re.compile(r"\bgh[pousr]_[0-9A-Za-z]{36}\b"),
    },
    {
        "id": "slack-token",
        "severity": "high",
        "category": "confirmed",
        "description": "Slack access token",
        "pattern": re.compile(r"\bxox[baprs]-[0-9A-Za-z\-]{10,}\b"),
    },
    {
        "id": "stripe-secret-key",
        "severity": "high",
        "category": "confirmed",
        "description": "Stripe secret or restricted API key",
        "pattern": re.compile(r"\b(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{16,}\b"),
    },
    {
        "id": "telegram-bot-token",
        "severity": "high",
        "category": "confirmed",
        "description": "Telegram bot token",
        "pattern": re.compile(r"\b[0-9]{8,10}:[A-Za-z0-9_\-]{30,}\b"),
    },
    {
        "id": "jwt",
        "severity": "high",
        "category": "confirmed",
        "description": "JSON Web Token",
        "pattern": re.compile(
            r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\b"
        ),
    },
    {
        "id": "basic-auth-url",
        "severity": "high",
        "category": "confirmed",
        "description": "URL contains embedded credentials",
        "pattern": re.compile(r"\b[a-z][a-z0-9+.\-]*://[^\s/?#:@]+:[^\s/?#@]+@"),
    },
    {
        "id": "password-assignment",
        "severity": "medium",
        "category": "confirmed",
        "description": "Password appears in an assignment",
        "pattern": re.compile(
            r"(?i)\b(?:password|passwd)\b\s*[=:]\s*(['\"]).{4,}\1"
        ),
    },
    {
        "id": "password-env",
        "severity": "medium",
        "category": "confirmed",
        "description": "Named password variable set in an environment-style assignment",
        "pattern": re.compile(
            r"(?i)^[ \t]*(?:export[ \t]+)?[A-Za-z0-9_]+password[ \t]*=[ \t]*[^\r\n]+"
        ),
    },
    {
        "id": "secrets-assignment",
        "severity": "medium",
        "category": "confirmed",
        "description": "Candidate secret value assigned to a secret-named variable",
        "pattern": re.compile(
            r"(?i)\b(?:api[_-]?key|apikey|access[_-]?token|auth[_-]?token|"
            r"client[_-]?secret|secret[_-]?key|secret[_-]?access[_-]?key|"
            r"private[_-]?key|refresh[_-]?token|id[_-]?token)\b"
            r"\s*[=:]\s*(['\"]).{8,}\1"
        ),
    },
)

_QUOTED_CANDIDATE = re.compile(r"(['\"])([^'\"]{24,})\1")
_ENV_CANDIDATE = re.compile(
    r"[ \t]*(?:export[ \t]+)?[A-Za-z_][A-Za-z0-9_]*[ \t]*=[ \t]*"
    r"(?P<val>[A-Za-z0-9+/=._:]+)"
)
_ENTROPY_CHARSET = re.compile(r"[A-Za-z0-9+/=_\-]+\Z")


def _clamp(value: int, minimum: int, maximum: int) -> int:
    if value < minimum:
        return minimum
    if value > maximum:
        return maximum
    return value


def _is_high_entropy(value: str) -> bool:
    if len(value) < 32:
        return False
    if not _ENTROPY_CHARSET.match(value):
        return False
    if len(set(value)) < 12:
        return False
    counts: dict[str, int] = {}
    for char in value:
        counts[char] = counts.get(char, 0) + 1
    total = len(value)
    entropy = 0.0
    for count in counts.values():
        probability = count / total
        entropy -= probability * math.log2(probability)
    return entropy >= 4.5


def _candidate_values(line: str) -> list[str]:
    values = []
    for match in _QUOTED_CANDIDATE.finditer(line):
        values.append(match.group(2))
    match = _ENV_CANDIDATE.match(line)
    if match is not None:
        value = match.group("val")
        if len(value) >= 32:
            values.append(value)
    return values


def _redacted_snippet(line: str, values: list[str]) -> str:
    text = line.rstrip("\r\n")
    for value in sorted(set(values), key=len, reverse=True):
        text = text.replace(value, REDACTED)
    if len(text) > SNIPPET_LIMIT:
        text = text[: SNIPPET_LIMIT - 1] + "…"
    return text


def _scan_text(text: str, path_str: str) -> list[dict]:
    findings: list[dict] = []
    for line_number, line in enumerate(text.splitlines(), start=1):
        found: list[dict] = []
        redact_values: list[str] = []
        for rule in RULES:
            match = rule["pattern"].search(line)
            if match is not None:
                redact_values.append(match.group(0))
                found.append(
                    {
                        "path": path_str,
                        "line": line_number,
                        "column": match.start() + 1,
                        "rule": rule["id"],
                        "severity": rule["severity"],
                        "category": rule["category"],
                        "description": rule["description"],
                        "snippet": None,
                    }
                )
        for value in _candidate_values(line):
            if _is_high_entropy(value):
                redact_values.append(value)
                found.append(
                    {
                        "path": path_str,
                        "line": line_number,
                        "column": line.find(value) + 1,
                        "rule": "high-entropy",
                        "severity": "low",
                        "category": "candidate",
                        "description": (
                            "High-entropy value; possible secret "
                            "(not a confirmed pattern)"
                        ),
                        "snippet": None,
                    }
                )
        if found:
            snippet = _redacted_snippet(line, redact_values)
            for entry in found:
                entry["snippet"] = snippet
            findings.extend(found)
    return findings


def _excluded(name: str, extra: tuple[str, ...]) -> bool:
    if name in DEFAULT_EXCLUDED_DIRS:
        return True
    return any(fnmatch.fnmatch(name, pattern) for pattern in extra)


def _iter_targets(target: Path, excludes: tuple[str, ...]):
    if target.is_file():
        yield target
        return
    if target.is_dir():
        for dirpath, dirnames, filenames in os.walk(target, followlinks=False):
            dirnames[:] = sorted(
                name for name in dirnames if not _excluded(name, excludes)
            )
            for name in sorted(filenames):
                yield Path(dirpath) / name
        return
    raise InputError(f"path does not exist: {target}")


def _file_size(path: Path) -> int:
    return path.stat().st_size


def _read_bytes(path: Path) -> bytes:
    with path.open("rb") as handle:
        return handle.read()


def _looks_binary(data: bytes) -> bool:
    return b"\x00" in data[:8192]


def collect(
    target: Path,
    *,
    excludes: tuple[str, ...] = (),
    max_size: int = DEFAULT_MAX_FILE_SIZE,
    max_results: int = DEFAULT_MAX_RESULTS,
    min_severity: str = DEFAULT_MIN_SEVERITY,
    fail_on: str = DEFAULT_FAIL_ON,
) -> dict:
    if min_severity not in SEVERITY_ORDER:
        raise InputError(
            f"invalid minimum severity: {min_severity} "
            f"(expected one of {', '.join(SEVERITY_ORDER)})"
        )
    if fail_on not in SEVERITY_ORDER and fail_on != "none":
        raise InputError(
            f"invalid fail-on severity: {fail_on} "
            f"(expected none or one of {', '.join(SEVERITY_ORDER)})"
        )
    max_size = _clamp(max_size, 1, MAX_FILE_SIZE_HARD_CAP)
    max_results = _clamp(max_results, 1, MAX_RESULTS_HARD_CAP)
    excludes = tuple(excludes)
    all_findings: list[dict] = []
    errors: list[dict] = []
    files_scanned = 0
    skipped_binary = 0
    skipped_oversize = 0
    truncated = False
    for path in _iter_targets(target, excludes):
        if truncated:
            break
        try:
            size = _file_size(path)
        except OSError as exc:
            errors.append({"path": str(path), "message": str(exc)})
            continue
        if size > max_size:
            skipped_oversize += 1
            continue
        try:
            data = _read_bytes(path)
        except OSError as exc:
            errors.append({"path": str(path), "message": str(exc)})
            continue
        if _looks_binary(data):
            skipped_binary += 1
            continue
        files_scanned += 1
        text = data.decode("utf-8", errors="replace")
        for finding in _scan_text(text, str(path)):
            all_findings.append(finding)
            if len(all_findings) >= max_results:
                truncated = True
                break
        if truncated:
            break
    min_rank = SEVERITY_ORDER.index(min_severity)
    filtered = [
        finding
        for finding in all_findings
        if SEVERITY_ORDER.index(finding["severity"]) >= min_rank
    ]
    confirmed = sum(
        1 for finding in filtered if finding["category"] == "confirmed"
    )
    candidates = sum(
        1 for finding in filtered if finding["category"] == "candidate"
    )
    fail_rank = SEVERITY_ORDER.index(fail_on) if fail_on != "none" else None
    failed = fail_rank is not None and any(
        SEVERITY_ORDER.index(finding["severity"]) >= fail_rank
        for finding in all_findings
    )
    return {
        "ok": True,
        "command": "secrets scan",
        "target": str(target),
        "files_scanned": files_scanned,
        "files_skipped": skipped_binary + skipped_oversize,
        "skipped_binary": skipped_binary,
        "skipped_oversize": skipped_oversize,
        "finding_count": len(all_findings),
        "filtered_count": len(all_findings) - len(filtered),
        "confirmed_count": confirmed,
        "candidate_count": candidates,
        "findings": filtered,
        "errors": errors,
        "error_count": len(errors),
        "truncated": truncated,
        "failed": failed,
        "limits": {
            "max_size": max_size,
            "max_results": max_results,
            "min_severity": min_severity,
            "fail_on": fail_on,
            "excludes": list(excludes),
        },
        "note": (
            "Scan completed. Absence of findings does not prove that a file "
            "is free of secrets."
        ),
    }