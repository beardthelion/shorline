from __future__ import annotations

import shutil
from pathlib import Path

from shorline import TAXONOMY_VERSION, __version__
from shorline.catalog import CatalogValidationError, load_catalog
from shorline.models import ScanResult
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


def scan_target(scan_root: Path, catalog_override: Path | None = None) -> ScanResult:
    require_semgrep()
    registry, catalog = load_scan_data(catalog_override)
    return ScanResult(
        versions={
            "tool": __version__,
            "taxonomy": TAXONOMY_VERSION,
            "registry": registry.version,
            "catalog": catalog.version,
        },
        scan_root=str(scan_root),
    )
