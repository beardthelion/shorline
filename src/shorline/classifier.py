from __future__ import annotations

from shorline.ids import stable_finding_id
from shorline.models import Evidence, Finding, Location
from shorline.registry import Registry
from shorline.semgrep_runner import SemgrepMatch

DEFAULT_SEVERITY = {
    "Q0": "info",
    "Q1": "low",
    "Q2": "high",
    "Q3": "medium",
    "Q4": "info",
    "Q5": "high",
    "Q6": "medium",
    "Q7": "low",
    "Q8": "low",
    "Q9": "low",
    "Q10": "low",
}

DEFAULT_EXPOSURE = {
    "Q0": "grover-only",
    "Q1": "none",
    "Q2": "hndl",
    "Q3": "hndl",
    "Q4": "mitigated",
    "Q5": "forgery-later",
    "Q6": "forgery-later",
    "Q7": "forgery-later",
    "Q8": "external",
    "Q9": "pq-only",
    "Q10": "undetermined",
}


def _metadata_list(value) -> list[str]:
    if isinstance(value, list):
        return [str(item) for item in value]
    if isinstance(value, str) and value:
        return [item.strip() for item in value.split(",") if item.strip()]
    return []


def finding_from_match(match: SemgrepMatch, registry: Registry) -> Finding:
    metadata = match.metadata
    class_name = str(metadata.get("shl_class", "Q10"))
    algorithm = str(metadata.get("shl_algorithm", "unresolved-crypto"))
    entry = registry.entries.get(algorithm)
    function = str(metadata.get("shl_function", entry.function if entry else "other"))
    severity = str(metadata.get("shl_severity", DEFAULT_SEVERITY.get(class_name, "low")))
    confidence = str(metadata.get("shl_confidence", "high"))
    exposure = str(metadata.get("shl_exposure", DEFAULT_EXPOSURE.get(class_name, "undetermined")))
    note = str(metadata.get("shl_note", match.message or match.rule_id))
    source = str(metadata.get("shl_source", "D3"))
    location = Location(path=match.path, line=match.line, end_line=match.end_line, snippet=match.snippet)
    refs = entry.refs if entry else []
    return Finding(
        id=stable_finding_id(match.rule_id, match.path, algorithm),
        rule_id=match.rule_id,
        class_name=class_name,
        agility=_metadata_list(metadata.get("shl_agility")),
        exposure=exposure,
        severity=severity,
        confidence=confidence,
        algorithm=algorithm,
        function=function,
        locations=[location],
        evidence=[Evidence(source=source, location=f"{match.path}:{match.line}", note=match.message or note)],
        context="undeclared",
        refs=refs,
        note=note,
    )


def attach_dependency_evidence(findings: list[Finding], dependency_evidence) -> None:
    by_crate = {item.crate_name: item for item in dependency_evidence}
    for finding in findings:
        for evidence in finding.evidence:
            note = evidence.note.lower()
            for crate, item in by_crate.items():
                if crate.replace("-", "_") in note or crate in note or crate.replace("-", "_") in finding.rule_id:
                    finding.evidence.append(
                        Evidence(
                            source="D1",
                            location=f"{item.lockfile_path}:{item.line}",
                            note=f"{item.crate_name} {item.crate_version}",
                        )
                    )
                    break


def deduplicate_findings(findings: list[Finding]) -> list[Finding]:
    merged: dict[tuple[str, str, int, str, tuple[str, ...]], Finding] = {}
    for finding in findings:
        key = (
            finding.class_name,
            finding.primary_path(),
            finding.primary_line(),
            finding.algorithm,
            tuple(sorted(finding.agility)),
        )
        if key not in merged:
            merged[key] = finding
            continue
        existing = merged[key]
        seen_evidence = {(item.source, item.location, item.note) for item in existing.evidence}
        for item in finding.evidence:
            evidence_key = (item.source, item.location, item.note)
            if evidence_key not in seen_evidence:
                existing.evidence.append(item)
                seen_evidence.add(evidence_key)
    return list(merged.values())
