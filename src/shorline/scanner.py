from __future__ import annotations

import shutil
from collections.abc import Sequence
from importlib.resources import files
from pathlib import Path

from shorline import TAXONOMY_VERSION, __version__
from shorline.artifacts import ArtifactScanError, scan_artifacts
from shorline.catalog import Catalog, CatalogValidationError, load_catalog
from shorline.cbom_import import CbomImportError, load_external_cbom, merge_external_cbom
from shorline.classifier import attach_dependency_evidence, deduplicate_findings, finding_from_match, suppress_bounded_signature_overlap
from shorline.ids import stable_finding_id
from shorline.lockfile import DependencyEvidence, LockfileParseError, scan_lockfiles
from shorline.lockfile_go import scan_go_lockfiles
from shorline.lockfile_js import scan_js_lockfiles
from shorline.lockfile_python import scan_python_lockfiles
from shorline.manifest import ManifestParseError, ProviderEvidence, scan_manifests
from shorline.models import Evidence, Finding, InventoryItem, Location, ScanResult
from shorline.policy import Exclude
from shorline.registry import Registry, RegistryValidationError, load_registry
from shorline.rust_ast import RustAstError, scan_rust_tree
from shorline.rust_crossfile import RustCrossfileError, run_rust_crossfile
from shorline.semgrep_runner import SemgrepExecutionError, run_semgrep
from shorline.test_scope import is_test_location, is_test_path


class OperationalError(Exception):
    pass


def require_semgrep() -> str:
    semgrep = shutil.which("semgrep")
    if semgrep is None:
        raise OperationalError("semgrep is required on PATH but was not found")
    return semgrep


def repository_root() -> Path:
    package_root = Path(str(files("shorline")))
    if (package_root / "data" / "registry.toml").is_file() and (package_root / "rules" / "rust").is_dir():
        return package_root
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
    entry = catalog.lookup(item.crate_name, item.ecosystem)
    if entry is None:
        raise OperationalError(f"dependency evidence has no catalog entry: {item.ecosystem}/{item.crate_name}")
    path = item.lockfile_path
    algorithm = "unresolved-crypto"
    rule_id = f"shl.{item.ecosystem}.q10.dependency.{item.crate_name}.{item.crate_version}"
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
        refs=entry.refs,
        note=f"cryptographic {'crate' if item.ecosystem == 'rust' else 'package'} {item.crate_name} is present in the dependency graph, but no usage was resolved",
        scope=item.scope,
        ecosystem=item.ecosystem,
    )


def provider_finding(item: ProviderEvidence, registry: Registry, catalog: Catalog) -> Finding:
    path = item.manifest_path
    ecosystem = item.ecosystem
    rule_id = f"shl.{ecosystem}.{item.class_name.lower()}.provider.{item.crate_name}"
    severity = "info" if item.class_name == "Q4" else "medium"
    exposure = "mitigated" if item.class_name == "Q4" else "hndl"
    location = Location(path=path, line=item.line)
    refs = list(registry.entries[item.algorithm].refs)
    catalog_entry = catalog.lookup(item.crate_name, item.ecosystem)
    if catalog_entry is not None:
        refs.extend(ref for ref in catalog_entry.refs if ref not in refs)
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
        scope=item.scope,
        ecosystem=ecosystem,
    )


def cross_check_provider_installations(findings: list[Finding], provider_evidence: list[ProviderEvidence]) -> None:
    """Reconcile explicit aws-lc-rs installation with resolved rustls features."""
    hybrid = next((item for item in provider_evidence if item.crate_name == "rustls" and item.class_name == "Q4" and item.scope == "normal"), None)
    if hybrid is None:
        return
    for finding in findings:
        if finding.rule_id != "shl.rust.q3.aws_lc_provider_without_pq_preference":
            continue
        finding.rule_id = "shl.rust.q4.aws_lc_provider_with_pq_preference"
        finding.class_name = "Q4"
        finding.agility = []
        finding.exposure = "mitigated"
        finding.severity = "info"
        finding.algorithm = "x25519mlkem768"
        finding.note = "aws-lc-rs provider installation is cross-checked against a hybrid-preferring rustls configuration"
        d2 = Evidence(
            source="D2",
            location=f"{hybrid.manifest_path}:{hybrid.line}",
            note="rustls feature selection enables aws-lc-rs and prefer-post-quantum",
        )
        if d2.location not in {item.location for item in finding.evidence}:
            finding.evidence.append(d2)
        finding.id = stable_finding_id(finding.rule_id, finding.primary_path(), finding.algorithm)


def _inventory_key(item: InventoryItem) -> tuple[object, ...]:
    return (
        item.algorithm,
        item.function,
        item.crate,
        item.version,
        item.ecosystem,
        tuple(sorted(
            (location.path, location.line or 0, location.end_line or location.line or 0)
            for location in item.locations
        )),
    )


def _tag_test_scoped_artifacts(findings: list[Finding]) -> None:
    for finding in findings:
        if finding.locations and all(is_test_path(location.path) for location in finding.locations):
            finding.scope = "test"


def _all_locations_excluded(locations: list[Location], excluded) -> bool:
    return bool(locations) and all(excluded(location.path) for location in locations)


def scan_target(
    scan_root: Path,
    catalog_override: Path | None = None,
    cargo_metadata_path: Path | None = None,
    merge_cbom_paths: list[Path] | None = None,
    excludes: Sequence[Exclude] = (),
) -> ScanResult:
    require_semgrep()
    excluded = (lambda path: any(item.matches(path) for item in excludes)) if excludes else None
    tolerated_errors: list[dict[str, str]] = []
    registry, catalog = load_scan_data(catalog_override)
    try:
        imported_cboms = [load_external_cbom(path, registry) for path in (merge_cbom_paths or [])]
    except CbomImportError as exc:
        raise OperationalError(str(exc)) from exc
    try:
        dependency_evidence = scan_lockfiles(scan_root.resolve(), registry, catalog)
        go_dependencies, go_providers = scan_go_lockfiles(scan_root.resolve(), catalog)
        dependency_evidence.extend(go_dependencies)
        dependency_evidence.extend(scan_js_lockfiles(scan_root.resolve(), catalog))
        dependency_evidence.extend(scan_python_lockfiles(scan_root.resolve(), catalog))
        locked_versions: dict[str, set[str]] = {}
        for item in dependency_evidence:
            if item.ecosystem == "rust":
                locked_versions.setdefault(item.crate_name, set()).add(item.crate_version)
        provider_evidence = list(go_providers)
        provider_evidence.extend(scan_manifests(
            scan_root.resolve(),
            cargo_metadata_path=cargo_metadata_path,
            locked_versions=locked_versions,
        ))
        rules_root = repository_root() / "rules"
        rule_dirs = [path for path in sorted(rules_root.iterdir()) if path.is_dir()]
        semgrep_matches = run_semgrep(scan_root.resolve(), rule_dirs, excluded=excluded, tolerated=tolerated_errors)
        artifact_findings, artifact_inventory = scan_artifacts(scan_root.resolve(), registry, excluded)
        _tag_test_scoped_artifacts(artifact_findings)
    except (ArtifactScanError, LockfileParseError, ManifestParseError, SemgrepExecutionError) as exc:
        raise OperationalError(str(exc)) from exc

    semgrep_matches = [
        match
        for match in semgrep_matches
        if not is_test_location(scan_root.resolve(), match.path, match.line)
    ]
    semgrep_findings = [finding_from_match(match, registry) for match in semgrep_matches]
    cross_check_provider_installations(semgrep_findings, provider_evidence)
    attach_dependency_evidence(semgrep_findings, dependency_evidence)
    try:
        rust_files = scan_rust_tree(scan_root.resolve(), excluded=excluded)
    except RustAstError as exc:
        raise OperationalError(str(exc)) from exc
    try:
        crossfile_findings = run_rust_crossfile(rust_files, semgrep_findings)
    except (RustCrossfileError, RecursionError) as exc:
        raise OperationalError(f"cross-file Rust analysis failed: {exc}") from exc

    findings: list[Finding] = []
    inventory: list[InventoryItem] = []
    concrete_dependencies = {(item.crate_name, item.ecosystem) for item in provider_evidence}
    for finding in semgrep_findings:
        if finding.crate:
            concrete_dependencies.add((finding.crate, finding.ecosystem))
    for item in dependency_evidence:
        if (item.crate_name, item.ecosystem) in concrete_dependencies:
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
                    ecosystem=item.ecosystem,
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
                ecosystem=item.ecosystem,
            )
        )

    for finding in semgrep_findings:
        inventory.append(
            InventoryItem(
                algorithm=finding.algorithm,
                function=finding.function,
                locations=finding.locations,
                ecosystem=finding.ecosystem,
            )
        )
    inventory.extend(artifact_inventory)
    inventory_keys = {_inventory_key(item) for item in inventory}
    for finding in crossfile_findings:
        item = InventoryItem(
            algorithm=finding.algorithm,
            function=finding.function,
            locations=list(finding.locations),
            ecosystem=finding.ecosystem,
        )
        key = _inventory_key(item)
        if key not in inventory_keys:
            inventory.append(item)
            inventory_keys.add(key)
    findings.extend(artifact_findings)
    findings.extend(semgrep_findings)
    findings.extend(crossfile_findings)
    findings = suppress_bounded_signature_overlap(deduplicate_findings(findings))

    if excluded is not None:
        findings = [item for item in findings if not _all_locations_excluded(item.locations, excluded)]
        inventory = [item for item in inventory if not _all_locations_excluded(item.locations, excluded)]
    result = ScanResult(
        versions={
            "tool": __version__,
            "taxonomy": TAXONOMY_VERSION,
            "registry": registry.version,
            "catalog": catalog.version,
        },
        scan_root=str(scan_root),
        findings=findings,
        inventory=inventory,
        registry_entries=registry.entries,
        exclusions=[
            {"paths": list(item.paths), "reason": item.reason, "expires": item.expires.isoformat()}
            for item in excludes
        ],
        excluded_errors=sorted(tolerated_errors, key=lambda item: (item["path"], item["type"])),
    )
    for imported in imported_cboms:
        merge_external_cbom(result, imported)
    return result
