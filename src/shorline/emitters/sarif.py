from __future__ import annotations

import json

from shorline.models import Finding, ScanResult

LEVEL_BY_SEVERITY = {"high": "error", "medium": "warning", "low": "note", "info": "note"}
SECURITY_SEVERITY = {"high": "8.0", "medium": "5.0", "low": "2.0", "info": "0.0"}


def _rule_id(finding: Finding) -> str:
    return f"SHL-{finding.class_name}"


def _rules(findings: list[Finding]) -> list[dict[str, object]]:
    rules = []
    seen = set()
    for finding in findings:
        rule_id = _rule_id(finding)
        if rule_id in seen:
            continue
        seen.add(rule_id)
        rules.append(
            {
                "id": rule_id,
                "name": rule_id,
                "shortDescription": {"text": f"shorline {finding.class_name} finding"},
                "properties": {"security-severity": SECURITY_SEVERITY.get(finding.severity, "0.0")},
            }
        )
    return rules


def _result(finding: Finding) -> dict[str, object]:
    primary = finding.locations[0] if finding.locations else None
    locations = []
    if primary is not None:
        region: dict[str, object] = {}
        if primary.line is not None:
            region["startLine"] = primary.line
        if primary.end_line is not None:
            region["endLine"] = primary.end_line
        if primary.snippet:
            region["snippet"] = {"text": primary.snippet[:500]}
        physical: dict[str, object] = {"artifactLocation": {"uri": primary.path}}
        if region:
            physical["region"] = region
        locations.append({"physicalLocation": physical})
    related = []
    related_id = 1
    for location in finding.locations[1:]:
        region: dict[str, object] = {}
        if location.line is not None:
            region["startLine"] = location.line
        if location.end_line is not None:
            region["endLine"] = location.end_line
        if location.snippet:
            region["snippet"] = {"text": location.snippet[:500]}
        physical_location: dict[str, object] = {"artifactLocation": {"uri": location.path}}
        if region:
            physical_location["region"] = region
        related.append(
            {
                "id": related_id,
                "message": {"text": "additional finding location"},
                "physicalLocation": physical_location,
            }
        )
        related_id += 1
    for evidence in finding.evidence[1:]:
        path, _sep, line_text = evidence.location.rpartition(":")
        physical: dict[str, object] = {"artifactLocation": {"uri": path}}
        if line_text.isdigit():
            physical["region"] = {"startLine": int(line_text)}
        related.append(
            {
                "id": related_id,
                "message": {"text": evidence.note},
                "physicalLocation": physical,
            }
        )
        related_id += 1
    return {
        "ruleId": _rule_id(finding),
        "level": LEVEL_BY_SEVERITY.get(finding.severity, "note"),
        "message": {"text": finding.note},
        "locations": locations,
        "partialFingerprints": {"shorlineFindingId": finding.id},
        **({"relatedLocations": related} if related else {}),
        "properties": {
            "class": finding.class_name,
            "exposure": finding.exposure,
            "confidence": finding.confidence,
            "context": finding.context,
            "agility": ",".join(finding.agility),
            "security-severity": SECURITY_SEVERITY.get(finding.severity, "0.0"),
        },
    }


def render_sarif(result: ScanResult, include_info: bool = False) -> str:
    findings = [
        finding
        for finding in sorted(result.findings, key=lambda item: item.sort_key())
        if include_info or finding.class_name not in {"Q0", "Q4"}
    ]
    document = {
        "$schema": "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "shorline",
                        "version": result.versions.get("tool", "unknown"),
                        "rules": _rules(findings),
                    }
                },
                "results": [_result(finding) for finding in findings],
            }
        ],
    }
    return json.dumps(document, sort_keys=True, indent=2) + "\n"
