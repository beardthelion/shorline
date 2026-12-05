from __future__ import annotations

import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

ALLOWED_PROVIDER_ROLES = {"tls-backend", "primitive", "protocol", "wrapper", "none"}
ALLOWED_AUDIT_STATUS = {"audited", "unaudited", "unknown"}
ALLOWED_ECOSYSTEMS = {"rust", "go", "npm", "pypi"}


class CatalogValidationError(ValueError):
    pass


@dataclass(frozen=True)
class CatalogEntry:
    crate: str
    versions: str | None
    provides: list[str]
    provider_role: str
    hybrid_capable: bool
    audit_status: str
    refs: list[str]
    hybrid_feature: str | None = None
    hybrid_since: str | None = None
    audit_ref: str | None = None
    notes: str | None = None
    features: dict[str, list[str]] = field(default_factory=dict)
    ecosystem: str = "rust"


class CatalogEntries(dict):
    def _key(self, key):
        if isinstance(key, str):
            return ("rust", key)
        return key

    def __getitem__(self, key):
        return super().__getitem__(self._key(key))

    def get(self, key, default=None):
        return super().get(self._key(key), default)

    def __contains__(self, key):
        return super().__contains__(self._key(key))


@dataclass(frozen=True)
class Catalog:
    version: str
    entries: CatalogEntries

    def lookup(self, name: str, ecosystem: str) -> CatalogEntry | None:
        return self.entries.get((ecosystem, name))


def _load_toml(path: Path) -> dict[str, Any]:
    try:
        return tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise CatalogValidationError(f"cannot load catalog {path}: {exc}") from exc


def _require_string(entry: dict[str, Any], key: str, context: str) -> str:
    value = entry.get(key)
    if not isinstance(value, str) or not value:
        raise CatalogValidationError(f"{context} requires a non-empty {key}")
    return value


def _validate_entry(entry: dict[str, Any], index: int) -> CatalogEntry:
    context = f"catalog entry {index} ({entry.get('crate', '<missing crate>')})"
    crate = _require_string(entry, "crate", context) if "crate" in entry else _require_string(entry, "package", context)
    provides = entry.get("provides")
    if not isinstance(provides, list) or not all(isinstance(item, str) and item for item in provides):
        raise CatalogValidationError(f"{context} provides must be a list of registry keys")
    provider_role = _require_string(entry, "provider_role", context)
    if provider_role not in ALLOWED_PROVIDER_ROLES:
        raise CatalogValidationError(f"{context} has unknown provider_role {provider_role!r}")
    audit_status = _require_string(entry, "audit_status", context)
    if audit_status not in ALLOWED_AUDIT_STATUS:
        raise CatalogValidationError(f"{context} has unknown audit_status {audit_status!r}")
    refs = entry.get("refs")
    if not isinstance(refs, list) or not refs or not all(isinstance(ref, str) and ref for ref in refs):
        raise CatalogValidationError(f"{context} requires non-empty refs")
    versions = entry.get("versions")
    if versions is not None and not isinstance(versions, str):
        raise CatalogValidationError(f"{context} versions must be a semver range string")
    ecosystem = str(entry.get("ecosystem", "rust"))
    if ecosystem not in ALLOWED_ECOSYSTEMS:
        raise CatalogValidationError(f"{context} has unknown ecosystem {ecosystem!r}")
    features = entry.get("features", {})
    if not isinstance(features, dict):
        raise CatalogValidationError(f"{context} features must be a table")
    return CatalogEntry(
        crate=crate,
        versions=versions,
        provides=provides,
        provider_role=provider_role,
        hybrid_capable=bool(entry.get("hybrid_capable", False)),
        audit_status=audit_status,
        refs=refs,
        hybrid_feature=entry.get("hybrid_feature"),
        hybrid_since=entry.get("hybrid_since"),
        audit_ref=entry.get("audit_ref"),
        notes=entry.get("notes"),
        features=features,
        ecosystem=ecosystem,
    )


def _entries_from(raw: dict[str, Any], source: Path) -> list[CatalogEntry]:
    crates = raw.get("crates")
    if not isinstance(crates, list):
        raise CatalogValidationError(f"catalog {source} requires a crates array")
    entries: list[CatalogEntry] = []
    for index, item in enumerate(crates):
        if not isinstance(item, dict):
            raise CatalogValidationError(f"catalog entry {index} in {source} must be a table")
        entries.append(_validate_entry(item, index))
    return entries


def load_catalog(path: Path, override_path: Path | None = None) -> Catalog:
    raw = _load_toml(path)
    version = raw.get("version")
    if not isinstance(version, str) or not version:
        raise CatalogValidationError("catalog requires a non-empty version")
    entries: CatalogEntries = CatalogEntries()
    for entry in _entries_from(raw, path):
        key = (entry.ecosystem, entry.crate)
        if dict.__contains__(entries, key):
            raise CatalogValidationError(f"duplicate catalog package {entry.crate!r} in ecosystem {entry.ecosystem!r}")
        dict.__setitem__(entries, key, entry)
    if override_path is not None:
        override_raw = _load_toml(override_path)
        for entry in _entries_from(override_raw, override_path):
            dict.__setitem__(entries, (entry.ecosystem, entry.crate), entry)
    return Catalog(version=version, entries=entries)
