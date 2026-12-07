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
    "A1": "low",
    "A2": "low",
    "A3": "low",
    "A4": "low",
    "A5": "low",
    "A6": "low",
    "A7": "low",
    "A8": "low",
}

RULE_ECOSYSTEMS = {"rust": "rust", "go": "go", "js": "npm", "python": "pypi"}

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
    "A1": "none",
    "A2": "none",
    "A3": "none",
    "A4": "none",
    "A5": "none",
    "A6": "none",
    "A7": "none",
    "A8": "none",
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
        crate=str(metadata["shl_crate"]) if isinstance(metadata.get("shl_crate"), str) else None,
        ecosystem=RULE_ECOSYSTEMS.get(match.rule_id.split(".")[1], "rust") if match.rule_id.startswith("shl.") and len(match.rule_id.split(".")) > 2 else "rust",
    )


def attach_dependency_evidence(findings: list[Finding], dependency_evidence) -> None:
    for finding in findings:
        notes = "\n".join(item.note.lower() for item in finding.evidence)
        matched_crate = None
        for item in dependency_evidence:
            if getattr(item, "ecosystem", "rust") != finding.ecosystem:
                continue
            crate = item.crate_name
            normalized = crate.replace("-", "_").lower()
            crate_lower = crate.lower()
            if finding.crate != crate and normalized not in notes and crate_lower not in notes and normalized not in finding.rule_id:
                continue
            if matched_crate is not None and crate != matched_crate:
                continue
            matched_crate = crate
            location = f"{item.lockfile_path}:{item.line}"
            if not any(evidence.source == "D1" and evidence.location == location for evidence in finding.evidence):
                finding.evidence.append(
                    Evidence(
                        source="D1",
                        location=location,
                        note=f"{item.crate_name} {item.crate_version}",
                    )
                )


def deduplicate_findings(findings: list[Finding]) -> list[Finding]:
    merged: dict[tuple[str, str, str, str, tuple[str, ...]], Finding] = {}
    for finding in findings:
        key = (
            finding.rule_id,
            finding.class_name,
            finding.primary_path(),
            finding.algorithm,
            tuple(sorted(finding.agility)),
        )
        if key not in merged:
            merged[key] = finding
            continue
        existing = merged[key]
        seen_locations = {(location.path, location.line, location.end_line) for location in existing.locations}
        for location in finding.locations:
            location_key = (location.path, location.line, location.end_line)
            if location_key not in seen_locations:
                existing.locations.append(location)
                seen_locations.add(location_key)
        existing.locations.sort(key=lambda location: (location.path, location.line or 0, location.end_line or location.line or 0))
        seen_evidence = {(item.source, item.location, item.note) for item in existing.evidence}
        for item in finding.evidence:
            evidence_key = (item.source, item.location, item.note)
            if evidence_key not in seen_evidence:
                existing.evidence.append(item)
                seen_evidence.add(evidence_key)
    return list(merged.values())


def suppress_bounded_signature_overlap(findings: list[Finding]) -> list[Finding]:
    bounded = [finding for finding in findings if finding.class_name == "Q7"]
    retained: list[Finding] = []
    for finding in findings:
        if finding.class_name != "Q6":
            retained.append(finding)
            continue
        suppressed_locations = set()
        for other in bounded:
            if other.primary_path() != finding.primary_path() or other.algorithm != finding.algorithm:
                continue
            for finding_location in finding.locations:
                if finding_location.line is None:
                    continue
                for location in other.locations:
                    if location.line is None:
                        continue
                    end = location.end_line or location.line
                    if location.line <= finding_location.line <= end:
                        suppressed_locations.add((finding_location.path, finding_location.line, finding_location.end_line))
        if not suppressed_locations:
            retained.append(finding)
            continue
        finding.locations = [
            location
            for location in finding.locations
            if (location.path, location.line, location.end_line) not in suppressed_locations
        ]
        suppressed_keys = {(path, line) for path, line, _end_line in suppressed_locations}
        finding.evidence = [
            item
            for item in finding.evidence
            if item.source != "D3" or not any(
                item.location.rpartition(":")[0] == path and item.location.rpartition(":")[2].isdigit() and int(item.location.rpartition(":")[2]) == line
                for path, line in suppressed_keys
            )
        ]
        if finding.locations:
            retained.append(finding)
    return retained
