from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

SEVERITY_RANK = {"high": 0, "medium": 1, "low": 2, "info": 3}
CLASS_RANK = {name: index for index, name in enumerate(["Q0", "Q1", "Q2", "Q3", "Q4", "Q5", "Q6", "Q7", "Q8", "Q9", "Q10", "A1", "A2", "A3", "A4", "A5", "A6", "A7", "A8"])}


@dataclass(frozen=True)
class Location:
    path: str
    line: int | None = None
    end_line: int | None = None
    snippet: str | None = None

    def to_dict(self) -> dict[str, Any]:
        result: dict[str, Any] = {"path": self.path}
        if self.line is not None:
            result["line"] = self.line
        if self.end_line is not None:
            result["end_line"] = self.end_line
        if self.snippet:
            result["snippet"] = self.snippet
        return result


@dataclass(frozen=True)
class Evidence:
    source: str
    location: str
    note: str

    def to_dict(self) -> dict[str, Any]:
        return {"source": self.source, "location": self.location, "note": self.note}


@dataclass
class Finding:
    id: str
    rule_id: str
    class_name: str
    agility: list[str]
    exposure: str
    severity: str
    confidence: str
    algorithm: str
    function: str
    locations: list[Location]
    evidence: list[Evidence]
    context: str
    refs: list[str]
    note: str
    gating: bool = False
    suppressed: bool = False
    crate: str | None = None
    scope: str = "normal"
    ecosystem: str = "rust"
    bom_ref: str | None = None
    cbom_properties: list[dict[str, str]] | None = None
    cbom_asset_type: str | None = None
    cbom_protocol_properties: dict[str, Any] | None = None
    cbom_crypto_functions: list[str] | None = None
    cbom_source_path: str | None = None

    def primary_path(self) -> str:
        return self.locations[0].path if self.locations else ""

    def primary_line(self) -> int:
        if not self.locations or self.locations[0].line is None:
            return 0
        return self.locations[0].line

    def sort_key(self) -> tuple[int, int, str, int, str]:
        return (
            SEVERITY_RANK.get(self.severity, 99),
            CLASS_RANK.get(self.class_name, 99),
            self.primary_path(),
            self.primary_line(),
            self.id,
        )

    def to_dict(self) -> dict[str, Any]:
        result = {
            "id": self.id,
            "rule_id": self.rule_id,
            "class": self.class_name,
            "agility": self.agility,
            "exposure": self.exposure,
            "severity": self.severity,
            "confidence": self.confidence,
            "algorithm": self.algorithm,
            "function": self.function,
            "locations": [location.to_dict() for location in self.locations],
            "evidence": [item.to_dict() for item in self.evidence],
            "context": self.context,
            "refs": self.refs,
            "note": self.note,
            "gating": self.gating,
            "suppressed": self.suppressed,
            "scope": self.scope,
        }
        if self.ecosystem != "rust":
            result["ecosystem"] = self.ecosystem
        if self.bom_ref is not None:
            result["bom_ref"] = self.bom_ref
        if self.cbom_properties is not None:
            result["cbom_properties"] = self.cbom_properties
        if self.cbom_asset_type is not None:
            result["cbom_asset_type"] = self.cbom_asset_type
        if self.cbom_protocol_properties is not None:
            result["cbom_protocol_properties"] = self.cbom_protocol_properties
        if self.cbom_crypto_functions is not None:
            result["cbom_crypto_functions"] = self.cbom_crypto_functions
        if self.cbom_source_path is not None:
            result["cbom_source_path"] = self.cbom_source_path
        return result


@dataclass
class InventoryItem:
    algorithm: str
    function: str
    locations: list[Location] = field(default_factory=list)
    crate: str | None = None
    version: str | None = None
    ecosystem: str = "rust"

    def to_dict(self) -> dict[str, Any]:
        result: dict[str, Any] = {
            "algorithm": self.algorithm,
            "function": self.function,
            "locations": [location.to_dict() for location in self.locations],
        }
        if self.crate is not None:
            result["crate"] = self.crate
        if self.version is not None:
            result["version"] = self.version
        if self.ecosystem != "rust":
            result["ecosystem"] = self.ecosystem
        return result


@dataclass
class ScanResult:
    versions: dict[str, str]
    scan_root: str
    context_declared: bool = False
    findings: list[Finding] = field(default_factory=list)
    inventory: list[InventoryItem] = field(default_factory=list)
    registry_entries: dict[str, Any] = field(default_factory=dict)
    exclusions: list[dict[str, Any]] = field(default_factory=list)
    excluded_errors: list[dict[str, str]] = field(default_factory=list)

    def summary(self) -> dict[str, int]:
        counts = {
            "high": 0,
            "medium": 0,
            "low": 0,
            "info": 0,
            "agility": 0,
            "mitigated": 0,
            "gating": 0,
            "suppressed": 0,
        }
        for finding in self.findings:
            counts[finding.severity] = counts.get(finding.severity, 0) + 1
            if finding.agility:
                counts["agility"] += len(finding.agility)
            if finding.class_name == "Q4":
                counts["mitigated"] += 1
            if finding.gating:
                counts["gating"] += 1
            if finding.suppressed:
                counts["suppressed"] += 1
        return counts

    def to_dict(self) -> dict[str, Any]:
        findings = sorted(self.findings, key=lambda finding: finding.sort_key())
        return {
            "schema": "shorline/result/0",
            "versions": self.versions,
            "scan_root": self.scan_root,
            "context_declared": self.context_declared,
            "findings": [finding.to_dict() for finding in findings],
            "inventory": [item.to_dict() for item in self.inventory],
            "exclusions": self.exclusions,
            "excluded_errors": self.excluded_errors,
            "summary": self.summary(),
        }
