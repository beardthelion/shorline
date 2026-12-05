from __future__ import annotations

import shutil
from pathlib import Path

from shorline import TAXONOMY_VERSION, __version__
from shorline.catalog import CatalogValidationError, load_catalog
from shorline.ids import stable_finding_id
from shorline.lockfile import LockfileParseError, scan_lockfiles
from shorline.models import Evidence, Finding, InventoryItem, Location, ScanResult
from shorline.registry import RegistryValidationError, load_registry


class OperationalError(Exception):
    pass


def require_semgrep() -> str:
    semgrep = shutil.which("semgrep")
    if semgrep is None:
        raise OperationalError("semgrep is required on PATH but was not found")
    return semgrep


def repository_root() -> Path:
    return Path(__file__).resolve().parents[2]


def load_scan_data(catalog_override: Path | None = None):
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


def dependency_finding(item) -> Finding:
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
        refs=[],
        note=f"cryptographic crate {item.crate_name} is present in the dependency graph, but no usage was resolved",
    )


def scan_target(scan_root: Path, catalog_override: Path | None = None) -> ScanResult:
    require_semgrep()
    registry, catalog = load_scan_data(catalog_override)
    try:
        dependency_evidence = scan_lockfiles(scan_root.resolve(), registry, catalog)
    except LockfileParseError as exc:
        raise OperationalError(str(exc)) from exc

    findings: list[Finding] = []
    inventory: list[InventoryItem] = []
    for item in dependency_evidence:
        finding = dependency_finding(item)
        finding.refs = catalog.entries[item.crate_name].refs
        findings.append(finding)
        inventory.append(
            InventoryItem(
                algorithm=finding.algorithm,
                function=finding.function,
                locations=finding.locations,
                crate=item.crate_name,
                version=item.crate_version,
            )
        )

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
