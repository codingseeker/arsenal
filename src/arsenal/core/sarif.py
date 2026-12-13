"""SARIF 2.1.0 serialization for Arsenal security findings."""

from __future__ import annotations

from arsenal.core import output

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_VERSION = "2.1.0"
TOOL_NAME = "Arsenal"
TOOL_INFORMATION_URI = "https://github.com/codingseeker/arsenal"

_SEVERITY_TO_LEVEL = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "info": "note",
}


def severity_to_sarif_level(severity: object) -> str:
    """Map an Arsenal severity string to a SARIF 2.1.0 level."""
    key = str(severity or "info").strip().lower()
    return _SEVERITY_TO_LEVEL.get(key, "note")


def _normalize_uri(value: str) -> str:
    return value.replace("\\", "/")


def _positive_int(value: object) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    return value if value > 0 else None


def _parse_line_column(location: object, detail: dict[str, object]) -> tuple[int | None, int | None]:
    line = _positive_int(detail.get("line"))
    column = _positive_int(detail.get("column"))
    if line is not None:
        return line, column
    if isinstance(location, str) and ":" in location:
        left, _, right = location.partition(":")
        if left.isdigit() and int(left) > 0:
            col = int(right) if right.isdigit() and int(right) > 0 else None
            return int(left), col
    return None, None


def _build_sarif_document(
    *,
    tool_version: str,
    rules_by_id: dict[str, dict[str, object]],
    results: list[dict[str, object]],
) -> dict[str, object]:
    ordered_ids = sorted(rules_by_id)
    rule_index = {rule_id: index for index, rule_id in enumerate(ordered_ids)}
    for result in results:
        rid = str(result["ruleId"])
        if rid in rule_index:
            result["ruleIndex"] = rule_index[rid]
    return {
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": TOOL_NAME,
                        "version": tool_version,
                        "informationUri": TOOL_INFORMATION_URI,
                        "rules": [rules_by_id[rid] for rid in ordered_ids],
                    }
                },
                "results": results,
            }
        ],
    }


def from_secrets_scan(
    payload: dict[str, object], tool_version: str
) -> dict[str, object]:
    """Convert a `secrets scan` payload into a SARIF 2.1.0 document."""
    rules_by_id: dict[str, dict[str, object]] = {}
    results: list[dict[str, object]] = []
    findings = payload.get("findings") or []
    for item in findings:
        if not isinstance(item, dict):
            continue
        rule_id = str(item.get("rule") or "unknown")
        severity = str(item.get("severity") or "low")
        level = severity_to_sarif_level(severity)
        description = str(item.get("description") or rule_id)
        if rule_id not in rules_by_id:
            rules_by_id[rule_id] = {
                "id": rule_id,
                "name": rule_id,
                "shortDescription": {"text": description},
                "fullDescription": {"text": description},
                "defaultConfiguration": {"level": level},
                "properties": {
                    "severity": severity,
                    "category": str(item.get("category") or "confirmed"),
                },
            }
        snippet = item.get("snippet")
        message_text = description
        if snippet:
            message_text = f"{description} ({snippet})"
        uri = _normalize_uri(str(item.get("rel_path") or item.get("path") or ""))
        region: dict[str, int] = {}
        line = _positive_int(item.get("line"))
        column = _positive_int(item.get("column"))
        if line is not None:
            region["startLine"] = line
        if column is not None:
            region["startColumn"] = column
        physical_location: dict[str, object] = {
            "artifactLocation": {"uri": uri},
        }
        if region:
            physical_location["region"] = region
        result: dict[str, object] = {
            "ruleId": rule_id,
            "level": level,
            "message": {"text": message_text},
            "locations": [{"physicalLocation": physical_location}],
        }
        fingerprint = item.get("fingerprint")
        if fingerprint:
            result["partialFingerprints"] = {"arsenal/v1": str(fingerprint)}
        results.append(result)
    return _build_sarif_document(
        tool_version=tool_version, rules_by_id=rules_by_id, results=results
    )


def from_assess(
    payload: dict[str, object], tool_version: str
) -> dict[str, object]:
    """Convert an `assess` payload into a SARIF 2.1.0 document."""
    rules_by_id: dict[str, dict[str, object]] = {}
    results: list[dict[str, object]] = []
    findings = payload.get("findings") or []
    for item in findings:
        if not isinstance(item, dict):
            continue
        source = str(item.get("source") or "assess")
        category = str(item.get("category") or "finding")
        rule_id = f"{source}/{category}"
        severity = str(item.get("severity") or "info")
        level = severity_to_sarif_level(severity)
        title = str(item.get("title") or rule_id)
        description = str(item.get("description") or title)
        remediation = item.get("remediation")
        if rule_id not in rules_by_id:
            rule_entry: dict[str, object] = {
                "id": rule_id,
                "name": title,
                "shortDescription": {"text": title},
                "fullDescription": {"text": description},
                "defaultConfiguration": {"level": level},
                "properties": {
                    "source": source,
                    "category": category,
                    "severity": severity,
                },
            }
            if remediation:
                rule_entry["help"] = {"text": str(remediation)}
            rules_by_id[rule_id] = rule_entry

        message_text = f"{title}: {description}"
        evidence = [str(ev) for ev in (item.get("evidence") or []) if ev]
        if evidence:
            message_text += f" [{'; '.join(evidence)}]"

        result: dict[str, object] = {
            "ruleId": rule_id,
            "level": level,
            "message": {"text": message_text},
        }
        target = item.get("target")
        location_value = item.get("location")
        detail = item.get("source_detail")
        detail_dict = detail if isinstance(detail, dict) else {}
        line, column = _parse_line_column(location_value, detail_dict)

        locations: list[dict[str, object]] = []
        if target:
            physical_location: dict[str, object] = {
                "artifactLocation": {"uri": _normalize_uri(str(target))}
            }
            if line is not None:
                region: dict[str, int] = {"startLine": line}
                if column is not None:
                    region["startColumn"] = column
                physical_location["region"] = region
            loc_obj: dict[str, object] = {"physicalLocation": physical_location}
            if location_value and line is None:
                loc_obj["logicalLocations"] = [{"name": str(location_value)}]
            locations.append(loc_obj)
        elif location_value:
            locations.append(
                {"logicalLocations": [{"name": str(location_value)}]}
            )
        if locations:
            result["locations"] = locations

        finding_id = item.get("id")
        if finding_id:
            result["partialFingerprints"] = {"arsenal/v1": str(finding_id)}
        results.append(result)
    return _build_sarif_document(
        tool_version=tool_version, rules_by_id=rules_by_id, results=results
    )


def render(document: dict[str, object]) -> str:
    """Serialize a SARIF 2.1.0 document as deterministic JSON."""
    return output.render_json(document)
