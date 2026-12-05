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


@dataclass(frozen=True)
class Manifest:
    path: Path
    package_name: str | None
    dependencies: dict[str, ManifestDependency]
    workspace: bool = False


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
    )


def parse_manifest(path: Path) -> Manifest:
    try:
        raw = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as exc:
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
    if isinstance(workspace, dict):
        workspace_dependencies = workspace.get("dependencies", {})
        if isinstance(workspace_dependencies, dict):
            for name, value in sorted(workspace_dependencies.items()):
                dependency = _parse_dependency(name, value, "normal", _dependency_line(path, name, "[workspace.dependencies]"))
                dependencies.setdefault(dependency.name, dependency)
    return Manifest(path=path, package_name=package_name, dependencies=dependencies, workspace=bool(workspace))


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
    except (OSError, json.JSONDecodeError) as exc:
        raise ManifestParseError(f"cannot parse cargo metadata {path}: {exc}") from exc
    names_by_id: dict[str, str] = {}
    versions_by_crate: dict[str, set[str]] = {}
    for package in raw.get("packages", []):
        package_id = package.get("id")
        name = package.get("name")
        version = package.get("version")
        if isinstance(package_id, str) and isinstance(name, str):
            names_by_id[package_id] = name
            if isinstance(version, str):
                versions_by_crate.setdefault(name, set()).add(version)
    features_by_crate: dict[str, set[str]] = {}
    resolve = raw.get("resolve") or {}
    for node in resolve.get("nodes", []):
        package_id = node.get("id")
        name = names_by_id.get(package_id)
        if name is None:
            continue
        features = node.get("features", [])
        if isinstance(features, list):
            features_by_crate.setdefault(name, set()).update(feature for feature in features if isinstance(feature, str))
    return CargoMetadata(features_by_crate=features_by_crate, versions_by_crate=versions_by_crate)


def _features_for(dependency: ManifestDependency, metadata: CargoMetadata | None) -> set[str]:
    if metadata is not None and dependency.name in metadata.features_by_crate:
        return set(metadata.features_by_crate[dependency.name])
    features = set(dependency.features)
    if dependency.default_features:
        if dependency.name == "rustls":
            features.update({"aws_lc_rs", "prefer-post-quantum"})
        elif dependency.name in {"tokio-rustls", "hyper-rustls"}:
            features.add("aws-lc-rs")
    return features


def _classify_rustls_like(crate: str, features: set[str]) -> tuple[str, str, str, list[str]] | None:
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
    if not version_req:
        return None
    cleaned = version_req.strip().lstrip("^~=<>= ")
    parts = cleaned.split(".")
    try:
        return (int(parts[0]), int(parts[1] if len(parts) > 1 else 0))
    except (ValueError, IndexError):
        return None


def classify_provider(dependency: ManifestDependency, metadata: CargoMetadata | None = None) -> tuple[str, str, str, list[str], str] | None:
    features = _features_for(dependency, metadata)
    crate = dependency.name

    if crate in {"rustls", "tokio-rustls", "hyper-rustls", "quinn"}:
        classified = _classify_rustls_like(crate, features)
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


def scan_manifests(scan_root: Path, cargo_metadata_path: Path | None = None) -> list[ProviderEvidence]:
    metadata = load_cargo_metadata(cargo_metadata_path) if cargo_metadata_path else None
    root = scan_root.resolve()
    evidence: list[ProviderEvidence] = []
    for manifest_path in discover_manifests(root):
        manifest = parse_manifest(manifest_path)
        relative = manifest_path.relative_to(root).as_posix()
        for dependency in sorted(manifest.dependencies.values(), key=lambda item: item.name):
            classified = classify_provider(dependency, metadata)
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
