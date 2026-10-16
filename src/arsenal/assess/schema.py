"""Stable, unified finding schema for `arsenal assess`.

Every source module keeps its own native result shape; this module defines the
single normalized finding that assessment consumes and emits. A finding is
identified by a deterministic fingerprint over its identity fields
(``source``, ``category``, ``target``, ``location``), so re-running a check or
importing a previously collected result yields the same identifier and
duplicate findings merge instead of piling up.
"""

from __future__ import annotations

import hashlib
from collections.abc import Iterable

SEVERITY_ORDER = ("critical", "high", "medium", "low", "info")
SEVERITY_RANK = {name: index for index, name in enumerate(SEVERITY_ORDER)}
DEFAULT_SEVERITY = "info"

CONFIDENCE_VALUES = ("definite", "heuristic", "unknown")

_ID_SEPARATOR = "\x1f"


def normalize_severity(value: object) -> str:
    """Map an arbitrary severity value onto the unified severity scale."""
    name = str(value).strip().lower() if value is not None else ""
    if name == "moderate":
        name = "medium"
    return name if name in SEVERITY_ORDER else "info"


def severity_rank(severity: str) -> int:
    """Return the rank of a severity name, most severe first."""
    return SEVERITY_ORDER.index(normalize_severity(severity))


def fingerprint(source: str, category: str, target: object, location: object) -> str:
    """Return the deterministic identity hash for a finding."""
    target_text = "" if target is None else str(target)
    location_text = "" if location is None else str(location)
    parts = (source, category, target_text, location_text)
    joined = "\x1f".join(part.replace("\x1f", " ") for part in parts)
    return hashlib.sha256(joined.encode("utf-8")).hexdigest()[:16]


def _unique_strings(items: Iterable[object]) -> list[str]:
    """Return stringified items with duplicates removed, preserving order."""
    result: list[str] = []
    for item in items:
        text = str(item)
        if text not in result:
            result.append(text)
    return result


def make_finding(
    *,
    source: str,
    category: str,
    severity: str,
    title: str,
    description: str,
    evidence: Iterable[str] | None = None,
    remediation: str | None = None,
    target: str | None = None,
    location: str | None = None,
    confidence: str = "heuristic",
    origins: Iterable[str] = (),
    source_detail: dict[str, object] | None = None,
) -> dict[str, object]:
    """Build a normalized finding with a stable identifier."""
    severity = normalize_severity(severity)
    return {
        "id": fingerprint(source, category, target, location),
        "source": source,
        "category": category,
        "severity": severity,
        "title": title,
        "description": description,
        "evidence": _unique_strings(evidence or ()),
        "remediation": remediation,
        "target": target,
        "location": location,
        "confidence": confidence,
        "origins": sorted({str(origin) for origin in origins}),
        "source_detail": dict(source_detail or {}),
    }


def _merge_evidence(target: dict[str, object], source: dict[str, object]) -> None:
    target_evidence = target["evidence"]
    assert isinstance(target_evidence, list)
    for item in source["evidence"]:
        if item not in target_evidence:
            target_evidence.append(item)


def _merge_origins(target: dict[str, object], source: dict[str, object]) -> None:
    target_origins = target["origins"]
    assert isinstance(target_origins, list)
    for origin in source["origins"]:
        if origin not in target_origins:
            target_origins.append(origin)
    target_origins.sort()


def dedupe(findings: Iterable[dict[str, object]]) -> list[dict[str, object]]:
    """Merge equivalent findings, preserving every evidence string and origin."""
    merged: dict[str, dict[str, object]] = {}
    for finding in findings:
        identifier = str(finding["id"])
        existing = merged.get(identifier)
        if existing is None:
            clone = dict(finding)
            clone["evidence"] = list(finding["evidence"])  # type: ignore[arg-type]
            clone["origins"] = list(finding["origins"])  # type: ignore[arg-type]
            clone["source_detail"] = dict(finding["source_detail"])  # type: ignore[arg-type]
            merged[identifier] = clone
            continue
        _merge_evidence(existing, finding)
        _merge_origins(existing, finding)
        if severity_rank(str(finding["severity"])) < severity_rank(
            str(existing["severity"])
        ):
            existing["severity"] = finding["severity"]
    ordered = sorted(
        merged.values(),
        key=lambda finding: (
            severity_rank(str(finding["severity"])),
            str(finding["id"]),
        ),
    )
    return ordered


def count_by_severity(findings: Iterable[dict[str, object]]) -> dict[str, int]:
    """Count findings per severity, always including every severity level."""
    counts = {severity: 0 for severity in SEVERITY_ORDER}
    for finding in findings:
        counts[str(finding["severity"])] = counts.get(str(finding["severity"]), 0) + 1
    return counts


def overall(findings: Iterable[dict[str, object]]) -> str:
    """Return the highest severity present, or ``"none"`` when there are none."""
    highest = None
    for finding in findings:
        rank = severity_rank(str(finding["severity"]))
        if highest is None or rank < highest:
            highest = rank
    if highest is None:
        return "none"
    return SEVERITY_ORDER[highest]


def source_summaries(
    findings: Iterable[dict[str, object]],
) -> list[dict[str, object]]:
    """Group findings by source module with per-source severity counts."""
    grouped: dict[str, list[dict[str, object]]] = {}
    for finding in findings:
        grouped.setdefault(str(finding["source"]), []).append(finding)
    summaries: list[dict[str, object]] = []
    for source in sorted(grouped):
        items = grouped[source]
        summaries.append(
            {
                "source": source,
                "finding_count": len(items),
                "severity_counts": count_by_severity(items),
            }
        )
    return summaries


def at_least(severity: str, threshold: str) -> bool:
    """Return True when ``severity`` is at least as severe as ``threshold``."""
    if threshold == "none":
        return False
    return severity_rank(severity) <= severity_rank(threshold)


def filter_by_severity(
    findings: Iterable[dict[str, object]], min_severity: str
) -> tuple[list[dict[str, object]], int]:
    """Return findings at or above ``min_severity`` plus the filtered-out count."""
    visible: list[dict[str, object]] = []
    filtered = 0
    for finding in findings:
        if severity_rank(str(finding["severity"])) <= severity_rank(min_severity):
            visible.append(finding)
        else:
            filtered += 1
    return visible, filtered
