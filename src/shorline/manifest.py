from __future__ import annotations

import json
import os
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


class ManifestParseError(ValueError):
    pass


@dataclass(frozen=True)
class ManifestDependency:
    name: str
    version_req: str | None
    features: list[str]
    default_features: bool
    scope: str
    line: int
    workspace_inherited: bool = False


@dataclass(frozen=True)
class Manifest:
    path: Path
    package_name: str | None
    dependencies: dict[str, ManifestDependency]
    workspace: bool = False
    workspace_dependencies: dict[str, ManifestDependency] = field(default_factory=dict)


@dataclass(frozen=True)
class ProviderEvidence:
    crate_name: str
    provider: str
    class_name: str
    agility: list[str]
    algorithm: str
    manifest_path: str
    line: int
    scope: str
    confidence: str
    source: str = "D2"


@dataclass(frozen=True)
class CargoMetadata:
    features_by_crate: dict[str, set[str]] = field(default_factory=dict)
    versions_by_crate: dict[str, set[str]] = field(default_factory=dict)


def _dependency_line(path: Path, name: str, section: str) -> int:
    in_section = False
    fallback = 1
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        stripped = line.strip()
        if stripped.startswith("["):
            in_section = stripped == section
        elif in_section and stripped.startswith(f"{name} "):
            return number
        elif in_section and stripped.startswith(f"{name}="):
            return number
        elif in_section and stripped.startswith(f"{name}.workspace"):
            return number
        elif stripped == "[package]":
            fallback = number
    return fallback


def _parse_dependency(name: str, value: Any, scope: str, line: int) -> ManifestDependency:
    if isinstance(value, str):
        return ManifestDependency(name=name, version_req=value, features=[], default_features=True, scope=scope, line=line)
    if not isinstance(value, dict):
        raise ManifestParseError(f"dependency {name} must be a version string or table")
    actual_name = value.get("package", name)
    features = value.get("features", [])
    if not isinstance(features, list) or not all(isinstance(feature, str) for feature in features):
        raise ManifestParseError(f"dependency {name} features must be a list of strings")
    return ManifestDependency(
        name=actual_name,
        version_req=value.get("version"),
        features=sorted(features),
        default_features=bool(value.get("default-features", True)),
        scope=scope,
        line=line,
        workspace_inherited=bool(value.get("workspace", False)),
    )


def parse_manifest(path: Path) -> Manifest:
    try:
        raw = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise ManifestParseError(f"cannot parse {path}: {exc}") from exc
    package = raw.get("package", {})
    package_name = package.get("name") if isinstance(package, dict) else None
    dependencies: dict[str, ManifestDependency] = {}
    sections = (
        ("[dependencies]", "dependencies", "normal"),
        ("[dev-dependencies]", "dev-dependencies", "dev"),
        ("[build-dependencies]", "build-dependencies", "build"),
    )
    for toml_section, key, scope in sections:
        values = raw.get(key, {})
        if not isinstance(values, dict):
            continue
        for name, value in sorted(values.items()):
            dependency = _parse_dependency(name, value, scope, _dependency_line(path, name, toml_section))
            dependencies[dependency.name] = dependency
    workspace = raw.get("workspace", {})
    workspace_dependencies: dict[str, ManifestDependency] = {}
    if isinstance(workspace, dict):
        values = workspace.get("dependencies", {})
        if isinstance(values, dict):
            for name, value in sorted(values.items()):
                dependency = _parse_dependency(name, value, "normal", _dependency_line(path, name, "[workspace.dependencies]"))
                workspace_dependencies[dependency.name] = dependency
    return Manifest(
        path=path,
        package_name=package_name,
        dependencies=dependencies,
        workspace=bool(workspace),
        workspace_dependencies=workspace_dependencies,
    )


def discover_manifests(scan_root: Path) -> list[Path]:
    root = scan_root.resolve()
    found: list[Path] = []
    walk_errors: list[OSError] = []

    def record_walk_error(error: OSError) -> None:
        walk_errors.append(error)

    for directory, dirnames, filenames in os.walk(root, followlinks=False, onerror=record_walk_error):
        dirnames[:] = sorted(
            name
            for name in dirnames
            if name not in {".git", "target"} and not (Path(directory) / name).is_symlink()
        )
        if "Cargo.toml" in filenames:
            candidate = Path(directory) / "Cargo.toml"
            if not candidate.is_symlink() and candidate.resolve().is_relative_to(root):
                found.append(candidate)
    if walk_errors:
        detail = "; ".join(str(error) for error in walk_errors)
        raise ManifestParseError(f"cannot discover manifests under {root}: {detail}")
    return sorted(found, key=lambda path: path.relative_to(root).as_posix())


def load_cargo_metadata(path: Path) -> CargoMetadata:
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ManifestParseError(f"cannot parse cargo metadata {path}: {exc}") from exc
    if not isinstance(raw, dict):
        raise ManifestParseError(f"cargo metadata {path} must contain a JSON object")
    packages = raw.get("packages", [])
    if not isinstance(packages, list):
        raise ManifestParseError(f"cargo metadata {path} packages must be an array")
    names_by_id: dict[str, str] = {}
    versions_by_crate: dict[str, set[str]] = {}
    for package in packages:
        if not isinstance(package, dict):
            raise ManifestParseError(f"cargo metadata {path} package entries must be objects")
        package_id = package.get("id")
        name = package.get("name")
        version = package.get("version")
        if isinstance(package_id, str) and isinstance(name, str):
            names_by_id[package_id] = name
            if isinstance(version, str):
                versions_by_crate.setdefault(name, set()).add(version)
    features_by_crate: dict[str, set[str]] = {}
    resolve = raw.get("resolve") or {}
    if not isinstance(resolve, dict):
        raise ManifestParseError(f"cargo metadata {path} resolve must be an object")
    nodes = resolve.get("nodes", [])
    if not isinstance(nodes, list):
        raise ManifestParseError(f"cargo metadata {path} resolve nodes must be an array")
    for node in nodes:
        if not isinstance(node, dict):
            raise ManifestParseError(f"cargo metadata {path} resolve node entries must be objects")
        package_id = node.get("id")
        name = names_by_id.get(package_id)
        if name is None:
            continue
        features = node.get("features", [])
        if isinstance(features, list):
            features_by_crate.setdefault(name, set()).update(feature for feature in features if isinstance(feature, str))
    return CargoMetadata(features_by_crate=features_by_crate, versions_by_crate=versions_by_crate)


def _parse_version(value: str | None) -> tuple[int, int, int] | None:
    if not value:
        return None
    cleaned = value.strip().lstrip("^~")
    if cleaned.startswith((">=", "<=", ">", "<", "=")):
        cleaned = cleaned.lstrip(">=< ")
    parts = cleaned.split(".")
    try:
        return (
            int(parts[0]),
            int(parts[1]) if len(parts) > 1 else 0,
            int(parts[2].split("-")[0].split("+")[0]) if len(parts) > 2 else 0,
        )
    except (ValueError, IndexError):
        return None


def _known_versions(
    dependency: ManifestDependency,
    metadata: CargoMetadata | None,
    locked_versions: dict[str, set[str]] | None,
) -> set[str]:
    versions: set[str] = set()
    if metadata is not None:
        versions.update(metadata.versions_by_crate.get(dependency.name, set()))
    if locked_versions is not None:
        versions.update(locked_versions.get(dependency.name, set()))
    if not versions and dependency.version_req:
        parsed = _parse_version(dependency.version_req)
        if parsed is not None:
            versions.add(".".join(str(part) for part in parsed))
    return versions


def _rustls_supports_hybrid(
    dependency: ManifestDependency,
    metadata: CargoMetadata | None,
    locked_versions: dict[str, set[str]] | None,
) -> bool:
    for version in _known_versions(dependency, metadata, locked_versions):
        parsed = _parse_version(version)
        if parsed is not None and parsed >= (0, 23, 0):
            return True
    return False


def _features_for(
    dependency: ManifestDependency,
    metadata: CargoMetadata | None,
    locked_versions: dict[str, set[str]] | None = None,
) -> set[str]:
    if metadata is not None and dependency.name in metadata.features_by_crate:
        return set(metadata.features_by_crate[dependency.name])
    features = set(dependency.features)
    if dependency.default_features:
        if dependency.name == "rustls":
            features.add("aws_lc_rs")
            if _rustls_supports_hybrid(dependency, metadata, locked_versions):
                features.add("prefer-post-quantum")
        elif dependency.name in {"tokio-rustls", "hyper-rustls"}:
            features.add("aws-lc-rs")
    return features


def _classify_rustls_like(features: set[str]) -> tuple[str, str, str, list[str]] | None:
    normalized = {feature.replace("_", "-") for feature in features}
    if "ring" in normalized:
        return ("ring", "Q3", "x25519", ["A7"])
    has_aws = "aws-lc-rs" in normalized
    prefers_pq = "prefer-post-quantum" in normalized
    if has_aws and prefers_pq:
        return ("aws-lc-rs", "Q4", "x25519mlkem768", [])
    if has_aws:
        return ("aws-lc-rs", "Q3", "x25519", ["A7"])
    return None


def _version_major_minor(version_req: str | None) -> tuple[int, int] | None:
    parsed = _parse_version(version_req)
    if parsed is None:
        return None
    return parsed[:2]


def classify_provider(
    dependency: ManifestDependency,
    metadata: CargoMetadata | None = None,
    locked_versions: dict[str, set[str]] | None = None,
) -> tuple[str, str, str, list[str], str] | None:
    features = _features_for(dependency, metadata, locked_versions)
    crate = dependency.name

    if crate in {"rustls", "tokio-rustls", "hyper-rustls", "quinn"}:
        classified = _classify_rustls_like(features)
        if classified is None:
            return None
        provider, class_name, algorithm, agility = classified
        confidence = "medium" if metadata or dependency.features or not dependency.default_features else "low"
        return (provider, class_name, algorithm, agility, confidence)

    if crate == "reqwest":
        normalized = {feature.replace("_", "-") for feature in features}
        version = _version_major_minor(dependency.version_req)
        if version is not None and version >= (0, 13) and "rustls" in normalized:
            return ("aws-lc-rs", "Q4", "x25519mlkem768", [], "low")
        no_provider_only = normalized and all(feature.endswith("no-provider") for feature in normalized if feature.startswith("rustls-tls"))
        if no_provider_only:
            return None
        if any(feature.startswith("rustls-tls") for feature in normalized):
            return ("ring", "Q3", "x25519", ["A7"], "medium")
        return None

    if crate == "sqlx":
        normalized = {feature.replace("_", "-") for feature in features}
        if any(feature.startswith("tls-rustls-aws-lc-rs") for feature in normalized):
            return ("aws-lc-rs", "Q3", "x25519", ["A7"], "low")
        if any(
            feature.startswith("tls-rustls-ring") or feature == "tls-rustls" or feature in {"runtime-tokio-rustls", "runtime-async-std-rustls"}
            for feature in normalized
        ):
            return ("ring", "Q3", "x25519", ["A7"], "medium")
        return None

    if crate in {"libp2p-tls", "libp2p-quic"}:
        return ("aws-lc-rs", "Q4", "x25519mlkem768", [], "medium")

    return None


def _nearest_workspace_root(manifest: Manifest, manifests: list[Manifest]) -> Manifest | None:
    candidates = [
        candidate
        for candidate in manifests
        if candidate.workspace and candidate.workspace_dependencies and manifest.path.is_relative_to(candidate.path.parent)
    ]
    if not candidates:
        return None
    return max(candidates, key=lambda candidate: len(candidate.path.parent.parts))


def _resolve_workspace_dependency(dependency: ManifestDependency, root: Manifest | None) -> ManifestDependency | None:
    if not dependency.workspace_inherited:
        return dependency
    if root is None:
        return None
    template = root.workspace_dependencies.get(dependency.name)
    if template is None:
        return None
    return ManifestDependency(
        name=dependency.name,
        version_req=template.version_req,
        features=sorted(set(template.features) | set(dependency.features)),
        default_features=template.default_features,
        scope=dependency.scope,
        line=dependency.line,
    )


def scan_manifests(
    scan_root: Path,
    cargo_metadata_path: Path | None = None,
    locked_versions: dict[str, set[str]] | None = None,
) -> list[ProviderEvidence]:
    metadata = load_cargo_metadata(cargo_metadata_path) if cargo_metadata_path else None
    root = scan_root.resolve()
    evidence: list[ProviderEvidence] = []
    manifests = [parse_manifest(manifest_path) for manifest_path in discover_manifests(root)]
    for manifest in manifests:
        relative = manifest.path.relative_to(root).as_posix()
        workspace_root = _nearest_workspace_root(manifest, manifests)
        for declared in sorted(manifest.dependencies.values(), key=lambda item: item.name):
            dependency = _resolve_workspace_dependency(declared, workspace_root)
            if dependency is None:
                continue
            classified = classify_provider(dependency, metadata, locked_versions)
            if classified is None:
                continue
            provider, class_name, algorithm, agility, confidence = classified
            evidence.append(
                ProviderEvidence(
                    crate_name=dependency.name,
                    provider=provider,
                    class_name=class_name,
                    agility=agility,
                    algorithm=algorithm,
                    manifest_path=relative,
                    line=dependency.line,
                    scope=dependency.scope,
                    confidence=confidence,
                )
            )
    return sorted(evidence, key=lambda item: (item.manifest_path, item.crate_name))
