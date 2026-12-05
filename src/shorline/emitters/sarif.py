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
        region: dict[str, object] = {"startLine": primary.line}
        if primary.end_line is not None:
            region["endLine"] = primary.end_line
        if primary.snippet:
            region["snippet"] = {"text": primary.snippet[:500]}
        locations.append(
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": primary.path},
                    "region": region,
                }
            }
        )
    related = []
    for index, evidence in enumerate(finding.evidence[1:], start=1):
        path = evidence.location.rsplit(":", 1)[0]
        related.append(
            {
                "id": index,
                "message": {"text": evidence.note},
                "physicalLocation": {"artifactLocation": {"uri": path}},
            }
        )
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
