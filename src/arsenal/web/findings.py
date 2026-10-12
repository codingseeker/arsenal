from __future__ import annotations

SEVERITY_ORDER = ("high", "medium", "low", "info")
_SEVERITY_RANK = {severity: index for index, severity in enumerate(SEVERITY_ORDER)}


def make_finding(
    identifier: str,
    severity: str,
    title: str,
    detail: str,
    confidence: str,
    remediation: str,
) -> dict[str, str]:
    return {
        "id": identifier,
        "severity": severity,
        "title": title,
        "detail": detail,
        "confidence": confidence,
        "remediation": remediation,
    }


def assemble(
    findings: list[dict[str, str]],
) -> tuple[list[dict[str, str]], dict[str, int], str]:
    findings = sorted(
        findings,
        key=lambda finding: (
            _SEVERITY_RANK.get(finding["severity"], 99),
            finding["id"],
        ),
    )
    counts = {severity: 0 for severity in SEVERITY_ORDER}
    for finding in findings:
        counts[finding["severity"]] = counts.get(finding["severity"], 0) + 1
    assessment = "none"
    for severity in SEVERITY_ORDER:
        if counts[severity]:
            assessment = severity
            break
    return findings, counts, assessment
