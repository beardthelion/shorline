from __future__ import annotations

import shutil
from pathlib import Path

from shorline import TAXONOMY_VERSION, __version__
from shorline.catalog import Catalog, CatalogValidationError, load_catalog
from shorline.classifier import attach_dependency_evidence, deduplicate_findings, finding_from_match, suppress_bounded_signature_overlap
from shorline.ids import stable_finding_id
from shorline.lockfile import DependencyEvidence, LockfileParseError, scan_lockfiles
from shorline.manifest import ManifestParseError, ProviderEvidence, scan_manifests
from shorline.models import Evidence, Finding, InventoryItem, Location, ScanResult
from shorline.registry import Registry, RegistryValidationError, load_registry
from shorline.semgrep_runner import SemgrepExecutionError, run_semgrep
from shorline.test_scope import is_test_location


class OperationalError(Exception):
    pass


def require_semgrep() -> str:
    semgrep = shutil.which("semgrep")
    if semgrep is None:
        raise OperationalError("semgrep is required on PATH but was not found")
    return semgrep


def repository_root() -> Path:
    return Path(__file__).resolve().parents[2]


def load_scan_data(catalog_override: Path | None = None) -> tuple[Registry, Catalog]:
    root = repository_root()
    try:
        registry = load_registry(root / "data" / "registry.toml")
        catalog = load_catalog(root / "data" / "catalog.toml", catalog_override)
    except (RegistryValidationError, CatalogValidationError) as exc:
        raise OperationalError(str(exc)) from exc
    unknown = sorted({provide for entry in catalog.entries.values() for provide in entry.provides} - set(registry.entries))
    if unknown:
        raise OperationalError(f"catalog provides unknown registry keys: {', '.join(unknown)}")
    return registry, catalog


def dependency_finding(item: DependencyEvidence, catalog: Catalog) -> Finding:
    path = item.lockfile_path
    algorithm = "unresolved-crypto"
    rule_id = f"shl.rust.q10.dependency.{item.crate_name}"
    location = Location(path=path, line=item.line)
    return Finding(
        id=stable_finding_id(rule_id, path, algorithm),
        rule_id=rule_id,
        class_name="Q10",
        agility=[],
        exposure="undetermined",
        severity="low",
        confidence="low",
        algorithm=algorithm,
        function="other",
        locations=[location],
        evidence=[
            Evidence(
                source="D1",
                location=f"{path}:{item.line}",
                note=f"{item.crate_name} {item.crate_version}; capabilities: {', '.join(item.capabilities)}",
            )
        ],
        context="undeclared",
        refs=catalog.entries[item.crate_name].refs,
        note=f"cryptographic crate {item.crate_name} is present in the dependency graph, but no usage was resolved",
    )


def provider_finding(item: ProviderEvidence, registry: Registry, catalog: Catalog) -> Finding:
    path = item.manifest_path
    rule_id = f"shl.rust.{item.class_name.lower()}.provider.{item.crate_name}"
    severity = "info" if item.class_name == "Q4" else "medium"
    exposure = "mitigated" if item.class_name == "Q4" else "hndl"
    location = Location(path=path, line=item.line)
    refs = list(registry.entries[item.algorithm].refs)
    if item.crate_name in catalog.entries:
        refs.extend(ref for ref in catalog.entries[item.crate_name].refs if ref not in refs)
    return Finding(
        id=stable_finding_id(rule_id, path, item.algorithm),
        rule_id=rule_id,
        class_name=item.class_name,
        agility=item.agility,
        exposure=exposure,
        severity=severity,
        confidence=item.confidence,
        algorithm=item.algorithm,
        function="key-establishment",
        locations=[location],
        evidence=[
            Evidence(
                source="D2",
                location=f"{path}:{item.line}",
                note=f"{item.crate_name} feature selection resolves to the {item.provider} TLS provider",
            )
        ],
        context="undeclared",
        refs=refs,
        note=f"{item.crate_name} TLS configuration {'prefers a hybrid key exchange' if item.class_name == 'Q4' else 'selects a classical-only TLS provider'}",
    )


def scan_target(scan_root: Path, catalog_override: Path | None = None, cargo_metadata_path: Path | None = None) -> ScanResult:
    require_semgrep()
    registry, catalog = load_scan_data(catalog_override)
    try:
        dependency_evidence = scan_lockfiles(scan_root.resolve(), registry, catalog)
        provider_evidence = scan_manifests(scan_root.resolve(), cargo_metadata_path=cargo_metadata_path)
        semgrep_matches = run_semgrep(scan_root.resolve(), repository_root() / "rules" / "rust")
    except (LockfileParseError, ManifestParseError, SemgrepExecutionError) as exc:
        raise OperationalError(str(exc)) from exc

    semgrep_matches = [
        match
        for match in semgrep_matches
        if not is_test_location(scan_root.resolve(), match.path, match.line)
    ]
    semgrep_findings = [finding_from_match(match, registry) for match in semgrep_matches]
    attach_dependency_evidence(semgrep_findings, dependency_evidence)

    findings: list[Finding] = []
    inventory: list[InventoryItem] = []
    concrete_dependency_crates = {item.crate_name for item in provider_evidence}
    for match in semgrep_matches:
        crate = match.metadata.get("shl_crate")
        if isinstance(crate, str) and crate:
            concrete_dependency_crates.add(crate)
    for item in dependency_evidence:
        if item.crate_name in concrete_dependency_crates:
            continue
        finding = dependency_finding(item, catalog)
        findings.append(finding)
        for capability in sorted(item.capabilities):
            inventory.append(
                InventoryItem(
                    algorithm=capability,
                    function=registry.entries[capability].function,
                    locations=finding.locations,
                    crate=item.crate_name,
                    version=item.crate_version,
                )
            )

    for item in provider_evidence:
        finding = provider_finding(item, registry, catalog)
        findings.append(finding)
        inventory.append(
            InventoryItem(
                algorithm=finding.algorithm,
                function=finding.function,
                locations=finding.locations,
                crate=item.crate_name,
            )
        )

    for finding in semgrep_findings:
        inventory.append(
            InventoryItem(
                algorithm=finding.algorithm,
                function=finding.function,
                locations=finding.locations,
            )
        )
    findings.extend(semgrep_findings)
    findings = suppress_bounded_signature_overlap(deduplicate_findings(findings))

    return ScanResult(
        versions={
            "tool": __version__,
            "taxonomy": TAXONOMY_VERSION,
            "registry": registry.version,
            "catalog": catalog.version,
        },
        scan_root=str(scan_root),
        findings=findings,
        inventory=inventory,
    )
