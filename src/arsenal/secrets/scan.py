from __future__ import annotations

import fnmatch
import hashlib
import json
import math
import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

from arsenal.core.errors import InputError, UsageError

DEFAULT_MAX_FILE_SIZE = 1_048_576
MAX_FILE_SIZE_HARD_CAP = 268_435_456
DEFAULT_MAX_RESULTS = 200
MAX_RESULTS_HARD_CAP = 10_000
SNIPPET_LIMIT = 200
GIT_DIFF_TIMEOUT_SECONDS = 30.0

SEVERITY_ORDER = ("low", "medium", "high", "critical")
DEFAULT_MIN_SEVERITY = "low"
DEFAULT_FAIL_ON = "high"

REDACTED = "<redacted>"

BASELINE_VERSION = 1
BASELINE_KIND = "arsenal-secrets-baseline"
ALLOWLIST_VERSION = 1
ALLOWLIST_KIND = "arsenal-secrets-allowlist"
_FINGERPRINT_PREFIX = "arsenal-secrets-fingerprint-v1"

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


def _scan_line(line: str, line_number: int, path_str: str) -> list[dict]:
    """Scan a single line of text and return redacted finding dicts."""
    found: list[dict] = []
    redact_values: list[str] = []
    for rule in RULES:
        for match in rule["pattern"].finditer(line):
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
    return found


def _scan_text(text: str, path_str: str) -> list[dict]:
    findings: list[dict] = []
    for line_number, line in enumerate(text.splitlines(), start=1):
        findings.extend(_scan_line(line, line_number, path_str))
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


def _normalize_slashes(value: str) -> str:
    return value.replace("\\", "/")


def _relative_path(path: Path, root: Path) -> str:
    try:
        resolved = path.resolve()
        root_resolved = root.resolve()
        return resolved.relative_to(root_resolved).as_posix()
    except (ValueError, OSError):
        return path.as_posix()


def _fingerprint(rule: str, rel_path: str, identity: int) -> str:
    digest = hashlib.sha256()
    digest.update(_FINGERPRINT_PREFIX.encode("utf-8"))
    digest.update(b"\x00")
    digest.update(rule.encode("utf-8"))
    digest.update(b"\x00")
    digest.update(rel_path.encode("utf-8"))
    digest.update(b"\x00")
    digest.update(str(identity).encode("ascii"))
    return digest.hexdigest()


def _valid_fingerprint(value: str) -> bool:
    if len(value) != 64:
        return False
    return all(char in "0123456789abcdef" for char in value)


def _enrich_findings(findings: list[dict]) -> None:
    grouped: dict[str, list[dict]] = {}
    for finding in findings:
        grouped.setdefault(finding["path"], []).append(finding)
    for file_findings in grouped.values():
        ordered = sorted(
            file_findings,
            key=lambda finding: (
                finding["line"],
                finding["column"],
                finding["rule"],
            ),
        )
        counts: dict[tuple[str, str], int] = {}
        for finding in ordered:
            key = (finding["rule"], finding["rel_path"])
            identity = counts.get(key, 0) + 1
            counts[key] = identity
            finding["identity"] = identity
            finding["fingerprint"] = _fingerprint(
                finding["rule"], finding["rel_path"], identity
            )


def _load_json_document(path: Path, what: str) -> dict:
    try:
        with path.open("r", encoding="utf-8") as handle:
            data = json.load(handle)
    except OSError as exc:
        raise InputError(f"cannot read {what} {path}: {exc}") from None
    except json.JSONDecodeError as exc:
        raise InputError(f"malformed {what} {path}: {exc}") from None
    if not isinstance(data, dict):
        raise InputError(f"malformed {what} {path}: expected a JSON object")
    return data


def _load_baseline(path: Path) -> tuple[tuple[str, str, str], ...]:
    data = _load_json_document(path, "baseline")
    version = data.get("version")
    if version != BASELINE_VERSION:
        raise InputError(
            f"unsupported baseline version {version!r} in {path} "
            f"(expected {BASELINE_VERSION})"
        )
    kind = data.get("kind")
    if kind != BASELINE_KIND:
        raise InputError(
            f"invalid baseline kind {kind!r} in {path} "
            f"(expected {BASELINE_KIND!r})"
        )
    findings = data.get("findings")
    if not isinstance(findings, list):
        raise InputError(f"malformed baseline {path}: 'findings' must be a list")
    result: list[tuple[str, str, str]] = []
    for index, entry in enumerate(findings):
        if not isinstance(entry, dict):
            raise InputError(
                f"malformed baseline {path}: findings[{index}] is not an object"
            )
        rule = entry.get("rule")
        rel_path = entry.get("path")
        fingerprint = entry.get("fingerprint")
        if not isinstance(rule, str) or not rule:
            raise InputError(
                f"malformed baseline {path}: findings[{index}] is missing "
                "a non-empty 'rule'"
            )
        if not isinstance(rel_path, str) or not rel_path:
            raise InputError(
                f"malformed baseline {path}: findings[{index}] is missing "
                "a non-empty 'path'"
            )
        if not isinstance(fingerprint, str) or not _valid_fingerprint(fingerprint):
            raise InputError(
                f"malformed baseline {path}: findings[{index}] has an "
                "invalid 'fingerprint'"
            )
        result.append((rule, _normalize_slashes(rel_path), fingerprint))
    return tuple(result)


def _load_allowlist(path: Path) -> tuple[tuple[str, str, int | None, str], ...]:
    data = _load_json_document(path, "allowlist")
    version = data.get("version")
    if version != ALLOWLIST_VERSION:
        raise InputError(
            f"unsupported allowlist version {version!r} in {path} "
            f"(expected {ALLOWLIST_VERSION})"
        )
    kind = data.get("kind")
    if kind != ALLOWLIST_KIND:
        raise InputError(
            f"invalid allowlist kind {kind!r} in {path} "
            f"(expected {ALLOWLIST_KIND!r})"
        )
    rules = data.get("rules")
    if not isinstance(rules, list):
        raise InputError(f"malformed allowlist {path}: 'rules' must be a list")
    result: list[tuple[str, str, int | None, str]] = []
    for index, rule in enumerate(rules):
        if not isinstance(rule, dict):
            raise InputError(
                f"malformed allowlist {path}: rules[{index}] is not an object"
            )
        rule_id = rule.get("rule")
        rule_path = rule.get("path")
        reason = rule.get("reason")
        if not isinstance(rule_id, str) or not rule_id:
            raise InputError(
                f"malformed allowlist {path}: rules[{index}] is missing "
                "a non-empty 'rule'"
            )
        if rule_id == "*":
            raise InputError(
                f"malformed allowlist {path}: rules[{index}] uses a global "
                "rule id '*'"
            )
        if not isinstance(rule_path, str) or not rule_path:
            raise InputError(
                f"malformed allowlist {path}: rules[{index}] is missing "
                "a non-empty 'path'"
            )
        if not isinstance(reason, str) or not reason:
            raise InputError(
                f"malformed allowlist {path}: rules[{index}] is missing "
                "a non-empty 'reason'"
            )
        line = rule.get("line")
        if line is not None and (
            not isinstance(line, int) or isinstance(line, bool) or line <= 0
        ):
            raise InputError(
                f"malformed allowlist {path}: rules[{index}] has an invalid "
                "'line'"
            )
        rule_path = _normalize_slashes(rule_path)
        if line is None and rule_path and all(ch in "*?" for ch in rule_path):
            raise InputError(
                f"malformed allowlist {path}: rules[{index}] would suppress "
                "findings for every path (add a 'line' constraint)"
            )
        result.append((rule_id, rule_path, line, reason))
    return tuple(result)


def _matches_allowlist(
    item: tuple[str, str, int | None, str],
    rule_id: str,
    rel_path: str,
    line: int,
) -> bool:
    allow_rule, allow_path, allow_line, _reason = item
    if rule_id != allow_rule:
        return False
    if allow_line is not None and line != allow_line:
        return False
    return fnmatch.fnmatch(rel_path, allow_path)


def _baseline_document(findings: list[dict]) -> dict:
    entries = [
        {
            "rule": finding["rule"],
            "path": finding["rel_path"],
            "fingerprint": finding["fingerprint"],
        }
        for finding in findings
    ]
    entries.sort(
        key=lambda entry: (entry["path"], entry["rule"], entry["fingerprint"])
    )
    return {
        "version": BASELINE_VERSION,
        "kind": BASELINE_KIND,
        "findings": entries,
    }


def _write_baseline_atomic(path: Path, document: dict) -> None:
    parent = path.parent
    try:
        parent.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise InputError(
            f"cannot create directory for baseline {path}: {exc}"
        ) from None
    fd = None
    tmp_path = None
    try:
        fd, tmp_path = tempfile.mkstemp(
            prefix=f".{path.name}.", suffix=".tmp", dir=parent
        )
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            fd = None
            json.dump(document, handle, indent=2, sort_keys=True)
            handle.write("\n")
        os.replace(tmp_path, path)
        tmp_path = None
    except (OSError, TypeError) as exc:
        raise InputError(f"cannot write baseline {path}: {exc}") from None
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


_HUNK_HEADER_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")
_GIT_SIMPLE_ESCAPES = {
    "a": "\a",
    "b": "\b",
    "f": "\f",
    "n": "\n",
    "r": "\r",
    "t": "\t",
    "v": "\v",
    "\\": "\\",
    '"': '"',
}


def _validate_scan_options(
    *,
    max_size: int,
    max_results: int,
    min_severity: str,
    fail_on: str,
    baseline: Path | None,
    update_baseline: Path | None,
    excludes: tuple[str, ...],
) -> tuple[int, int, tuple[str, ...], tuple[tuple[str, str, str], ...]]:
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
    if baseline is not None and update_baseline is not None:
        raise InputError(
            "use either --baseline or --update-baseline, not both"
        )
    return (
        _clamp(max_size, 1, MAX_FILE_SIZE_HARD_CAP),
        _clamp(max_results, 1, MAX_RESULTS_HARD_CAP),
        tuple(excludes),
        _load_baseline(baseline) if baseline is not None else (),
    )


def _build_scan_payload(
    *,
    target_label: str,
    files_scanned: int,
    skipped_binary: int,
    skipped_oversize: int,
    all_findings: list[dict],
    errors: list[dict],
    truncated: bool,
    excludes: tuple[str, ...],
    max_size: int,
    max_results: int,
    min_severity: str,
    fail_on: str,
    baseline: Path | None,
    update_baseline: Path | None,
    allowlist: Path | None,
    baseline_entries: tuple[tuple[str, str, str], ...],
    allowlist_entries: tuple[tuple[str, str, int | None, str], ...],
) -> dict:
    _enrich_findings(all_findings)
    finding_fingerprints = {finding["fingerprint"] for finding in all_findings}
    known_entries = {
        entry for entry in baseline_entries if entry[2] in finding_fingerprints
    }
    known_fingerprints = {entry[2] for entry in known_entries}
    known = sorted(
        (
            {"rule": rule, "path": path, "fingerprint": fingerprint}
            for rule, path, fingerprint in known_entries
        ),
        key=lambda item: (item["path"], item["rule"], item["fingerprint"]),
    )
    resolved = sorted(
        (
            {"rule": rule, "path": path, "fingerprint": fingerprint}
            for rule, path, fingerprint in baseline_entries
            if fingerprint not in known_fingerprints
        ),
        key=lambda item: (item["path"], item["rule"], item["fingerprint"]),
    )
    remaining = [
        finding
        for finding in all_findings
        if finding["fingerprint"] not in known_fingerprints
    ]
    allowlisted: list[dict] = []
    new_pool: list[dict] = []
    for finding in remaining:
        matched_item = next(
            (
                item
                for item in allowlist_entries
                if _matches_allowlist(
                    item, finding["rule"], finding["rel_path"], finding["line"]
                )
            ),
            None,
        )
        if matched_item is not None:
            allow_rule, _allow_path, _allow_line, reason = matched_item
            allowlisted.append(
                {
                    "rule": allow_rule,
                    "path": finding["rel_path"],
                    "line": finding["line"],
                    "reason": reason,
                }
            )
        else:
            new_pool.append(finding)
    allowlisted.sort(
        key=lambda item: (item["path"], item["rule"], item["line"], item["reason"])
    )
    min_rank = SEVERITY_ORDER.index(min_severity)
    filtered = [
        finding
        for finding in new_pool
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
        for finding in new_pool
    )
    baseline_written: str | None = None
    baseline_entry_count = 0
    if update_baseline is not None:
        document = _baseline_document(all_findings)
        baseline_entry_count = len(document["findings"])
        _write_baseline_atomic(update_baseline, document)
        baseline_written = str(update_baseline)
    note = (
        "Scan completed. Absence of findings does not prove that a file "
        "is free of secrets."
    )
    if baseline is not None:
        note += (
            " Baseline comparison is by deterministic fingerprint; only "
            "new, non-allowlisted findings are reported and drive the "
            "failure exit code."
        )
    if truncated:
        note += " Scan stopped early; baseline comparison is partial."
    return {
        "ok": True,
        "command": "secrets scan",
        "target": target_label,
        "files_scanned": files_scanned,
        "files_skipped": skipped_binary + skipped_oversize,
        "skipped_binary": skipped_binary,
        "skipped_oversize": skipped_oversize,
        "finding_count": len(all_findings),
        "new_count": len(new_pool),
        "known_count": len(known),
        "resolved_count": len(resolved),
        "allowlisted_count": len(allowlisted),
        "filtered_count": len(new_pool) - len(filtered),
        "confirmed_count": confirmed,
        "candidate_count": candidates,
        "findings": filtered,
        "known": known,
        "resolved": resolved,
        "allowlisted": allowlisted,
        "baseline_written": baseline_written,
        "baseline_entry_count": baseline_entry_count,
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
            "baseline": str(baseline) if baseline is not None else None,
            "update_baseline": (
                str(update_baseline) if update_baseline is not None else None
            ),
            "allowlist": str(allowlist) if allowlist is not None else None,
        },
        "note": note,
    }


def _unquote_git_path(quoted: str) -> str:
    """Decode a C-quoted Git diff path into a UTF-8 string."""
    raw = bytearray()
    index = 0
    length = len(quoted)
    while index < length:
        char = quoted[index]
        if char != "\\" or index + 1 >= length:
            raw.extend(char.encode("utf-8"))
            index += 1
            continue
        nxt = quoted[index + 1]
        if nxt in _GIT_SIMPLE_ESCAPES:
            raw.extend(_GIT_SIMPLE_ESCAPES[nxt].encode("utf-8"))
            index += 2
            continue
        octal = quoted[index + 1 : index + 4]
        if len(octal) == 3 and all(ch in "01234567" for ch in octal):
            raw.append(int(octal, 8))
            index += 4
            continue
        raw.extend(nxt.encode("utf-8"))
        index += 2
    return raw.decode("utf-8", errors="replace")


def _parse_diff_target_path(line: str) -> str | None:
    """Extract a normalized target relative path from a `+++ ` diff header."""
    raw = line[4:]
    if raw == "/dev/null":
        return None
    if raw.startswith('"') and raw.endswith('"') and len(raw) >= 2:
        raw = _unquote_git_path(raw[1:-1])
    if raw.startswith("b/"):
        raw = raw[2:]
    return _normalize_slashes(raw)


def _path_excluded(rel_path: str, excludes: tuple[str, ...]) -> bool:
    if not excludes:
        return False
    parts = rel_path.split("/")
    return any(
        fnmatch.fnmatch(rel_path, pattern)
        or any(fnmatch.fnmatch(part, pattern) for part in parts)
        for pattern in excludes
    )


def parse_unified_diff(
    diff_text: str,
    *,
    excludes: tuple[str, ...] = (),
) -> tuple[list[tuple[str, int, str]], int, int]:
    """Parse unified diff text into added `(rel_path, line_number, text)` entries.

    Returns `(additions, files_scanned, skipped_binary)`. Deletions (`/dev/null`)
    and binary diff notices are excluded from `additions`.
    """
    additions: list[tuple[str, int, str]] = []
    scanned_files: set[str] = set()
    skipped_binary = 0
    current_path: str | None = None
    new_line = 0
    remaining_new = 0

    for line in diff_text.splitlines():
        if remaining_new > 0:
            if line.startswith("+"):
                if current_path is not None:
                    additions.append((current_path, new_line, line[1:]))
                new_line += 1
                remaining_new -= 1
                continue
            if line.startswith(" "):
                new_line += 1
                remaining_new -= 1
                continue
            if line.startswith("-") or line.startswith("\\"):
                continue
            remaining_new = 0

        if line.startswith("diff --git "):
            current_path = None
        elif line.startswith("+++ "):
            parsed = _parse_diff_target_path(line)
            if parsed is None or _path_excluded(parsed, excludes):
                current_path = None
            else:
                current_path = parsed
                scanned_files.add(current_path)
        elif line.startswith("Binary files ") and line.endswith(" differ"):
            current_path = None
            if not line.endswith(" and /dev/null differ"):
                skipped_binary += 1
        elif line == "GIT binary patch":
            if current_path is not None:
                scanned_files.discard(current_path)
                current_path = None
            skipped_binary += 1
        elif line.startswith("@@ "):
            match = _HUNK_HEADER_RE.match(line)
            if match is not None:
                new_line = int(match.group(1))
                remaining_new = (
                    int(match.group(2)) if match.group(2) is not None else 1
                )

    return additions, len(scanned_files), skipped_binary


def _run_git_diff(
    *,
    staged: bool,
    diff_ref: str | None,
    cwd: Path | None = None,
    timeout: float = GIT_DIFF_TIMEOUT_SECONDS,
) -> str:
    """Invoke `git diff` safely with explicit arguments and return decoded stdout."""
    git_binary = shutil.which("git")
    if git_binary is None:
        raise InputError("git executable not found on PATH")
    args = [git_binary, "diff"]
    if staged:
        args.append("--cached")
    args.extend(["--unified=0", "--no-color"])
    if diff_ref is not None:
        args.append(diff_ref)
    try:
        completed = subprocess.run(
            args,
            cwd=str(cwd) if cwd is not None else None,
            capture_output=True,
            text=False,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired:
        raise InputError(f"git diff did not respond within {timeout:g}s") from None
    except OSError as exc:
        raise InputError(f"git diff failed: {exc}") from None
    if completed.returncode != 0:
        detail = completed.stderr.decode("utf-8", errors="replace").strip()
        raise InputError(
            f"git diff failed: {detail or f'exit code {completed.returncode}'}"
        )
    return completed.stdout.decode("utf-8", errors="replace")


def collect_git_diff(
    *,
    staged: bool = False,
    diff_ref: str | None = None,
    cwd: Path | None = None,
    timeout: float = GIT_DIFF_TIMEOUT_SECONDS,
    excludes: tuple[str, ...] = (),
    max_size: int = DEFAULT_MAX_FILE_SIZE,
    max_results: int = DEFAULT_MAX_RESULTS,
    min_severity: str = DEFAULT_MIN_SEVERITY,
    fail_on: str = DEFAULT_FAIL_ON,
    baseline: Path | None = None,
    update_baseline: Path | None = None,
    allowlist: Path | None = None,
) -> dict:
    """Scan added lines from staged Git changes or a Git ref/range diff."""
    if staged and diff_ref is not None:
        raise UsageError("use either --staged or --diff, not both")
    if not staged and diff_ref is None:
        raise UsageError("provide either --staged or --diff REF")
    if diff_ref is not None:
        diff_ref = diff_ref.strip()
        if not diff_ref:
            raise UsageError("--diff requires a non-empty Git ref or range")
        if diff_ref.startswith("-"):
            raise UsageError(f"invalid Git ref: {diff_ref!r}")
    max_size, max_results, excludes, baseline_entries = _validate_scan_options(
        max_size=max_size,
        max_results=max_results,
        min_severity=min_severity,
        fail_on=fail_on,
        baseline=baseline,
        update_baseline=update_baseline,
        excludes=excludes,
    )
    allowlist_entries = _load_allowlist(allowlist) if allowlist is not None else ()
    diff_text = _run_git_diff(
        staged=staged, diff_ref=diff_ref, cwd=cwd, timeout=timeout
    )
    additions, files_scanned, skipped_binary = parse_unified_diff(
        diff_text, excludes=excludes
    )
    all_findings: list[dict] = []
    truncated = False
    for rel_path, line_number, line_text in additions:
        for finding in _scan_line(line_text, line_number, rel_path):
            finding["rel_path"] = rel_path
            all_findings.append(finding)
            if len(all_findings) >= max_results:
                truncated = True
                break
        if truncated:
            break
    target_label = "staged" if staged else f"diff:{diff_ref}"
    return _build_scan_payload(
        target_label=target_label,
        files_scanned=files_scanned,
        skipped_binary=skipped_binary,
        skipped_oversize=0,
        all_findings=all_findings,
        errors=[],
        truncated=truncated,
        excludes=excludes,
        max_size=max_size,
        max_results=max_results,
        min_severity=min_severity,
        fail_on=fail_on,
        baseline=baseline,
        update_baseline=update_baseline,
        allowlist=allowlist,
        baseline_entries=baseline_entries,
        allowlist_entries=allowlist_entries,
    )


def collect(
    target: Path,
    *,
    excludes: tuple[str, ...] = (),
    max_size: int = DEFAULT_MAX_FILE_SIZE,
    max_results: int = DEFAULT_MAX_RESULTS,
    min_severity: str = DEFAULT_MIN_SEVERITY,
    fail_on: str = DEFAULT_FAIL_ON,
    baseline: Path | None = None,
    update_baseline: Path | None = None,
    allowlist: Path | None = None,
) -> dict:
    max_size, max_results, excludes, baseline_entries = _validate_scan_options(
        max_size=max_size,
        max_results=max_results,
        min_severity=min_severity,
        fail_on=fail_on,
        baseline=baseline,
        update_baseline=update_baseline,
        excludes=excludes,
    )
    if not target.is_file() and not target.is_dir():
        raise InputError(f"path does not exist: {target}")
    allowlist_entries = _load_allowlist(allowlist) if allowlist is not None else ()
    root = target if target.is_dir() else target.parent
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
    for finding in all_findings:
        finding["rel_path"] = _relative_path(Path(finding["path"]), root)
    return _build_scan_payload(
        target_label=str(target),
        files_scanned=files_scanned,
        skipped_binary=skipped_binary,
        skipped_oversize=skipped_oversize,
        all_findings=all_findings,
        errors=errors,
        truncated=truncated,
        excludes=excludes,
        max_size=max_size,
        max_results=max_results,
        min_severity=min_severity,
        fail_on=fail_on,
        baseline=baseline,
        update_baseline=update_baseline,
        allowlist=allowlist,
        baseline_entries=baseline_entries,
        allowlist_entries=allowlist_entries,
    )