from __future__ import annotations

import os
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

from shorline.catalog import Catalog
from shorline.registry import Registry


class LockfileParseError(ValueError):
    pass


@dataclass(frozen=True)
class LockedPackage:
    name: str
    version: str
    source: str | None
    checksum: str | None
    dependencies: list[str]
    line: int


@dataclass(frozen=True)
class Lockfile:
    path: Path
    version: int | None
    packages: dict[str, LockedPackage]
    graph: dict[str, list[str]] = field(default_factory=dict)


@dataclass(frozen=True)
class DependencyEvidence:
    crate_name: str
    crate_version: str
    lockfile_path: str
    line: int
    capabilities: list[str]
    source: str = "D1"
    class_name: str = "Q10"
    confidence: str = "low"


def _dependency_name(value: str) -> str:
    return value.split()[0]


def parse_lockfile(path: Path) -> Lockfile:
    try:
        text = path.read_text(encoding="utf-8")
        raw = tomllib.loads(text)
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise LockfileParseError(f"cannot parse {path}: {exc}") from exc

    package_lines: list[int] = []
    for number, line in enumerate(text.splitlines(), start=1):
        if line.strip() == "[[package]]":
            package_lines.append(number)

    packages: dict[str, LockedPackage] = {}
    graph: dict[str, list[str]] = {}
    for index, item in enumerate(raw.get("package", [])):
        name = item.get("name")
        version = item.get("version")
        if not isinstance(name, str) or not isinstance(version, str):
            raise LockfileParseError(f"package in {path} is missing a name or version")
        dependencies = item.get("dependencies", [])
        dependency_names = sorted({_dependency_name(dep) for dep in dependencies if isinstance(dep, str)})
        package = LockedPackage(
            name=name,
            version=version,
            source=item.get("source"),
            checksum=item.get("checksum"),
            dependencies=dependency_names,
            line=package_lines[index] if index < len(package_lines) else 1,
        )
        if name in packages:
            key = f"{name} {version}"
            packages[key] = package
        else:
            packages[name] = package
        graph[name] = dependency_names
    return Lockfile(path=path, version=raw.get("version"), packages=packages, graph=graph)


def discover_lockfiles(scan_root: Path) -> list[Path]:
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
        if "Cargo.lock" in filenames:
            candidate = Path(directory) / "Cargo.lock"
            if not candidate.is_symlink() and candidate.resolve().is_relative_to(root):
                found.append(candidate)
    if walk_errors:
        detail = "; ".join(str(error) for error in walk_errors)
        raise LockfileParseError(f"cannot discover lockfiles under {root}: {detail}")
    return sorted(found, key=lambda path: path.relative_to(root).as_posix())


def _version_tuple(version: str) -> tuple[int, int, int] | None:
    parts = version.split(".")
    try:
        return (
            int(parts[0]),
            int(parts[1]) if len(parts) > 1 else 0,
            int(parts[2].split("-")[0].split("+")[0]) if len(parts) > 2 else 0,
        )
    except (ValueError, IndexError):
        return None


def _compare(version: tuple[int, int, int], operator: str, bound: tuple[int, int, int]) -> bool:
    if operator == ">=":
        return version >= bound
    if operator == ">":
        return version > bound
    if operator == "<=":
        return version <= bound
    if operator == "<":
        return version < bound
    if operator in {"=", "=="}:
        return version == bound
    raise ValueError(operator)


def catalog_version_matches(version_range: str | None, version: str) -> bool:
    if not version_range:
        return True
    parsed_version = _version_tuple(version)
    if parsed_version is None:
        return False
    for raw_part in version_range.split(","):
        part = raw_part.strip()
        if not part:
            continue
        operator = "=="
        bound_text = part
        for candidate in (">=", "<=", "==", ">", "<", "="):
            if part.startswith(candidate):
                operator = candidate
                bound_text = part[len(candidate) :].strip()
                break
        bound = _version_tuple(bound_text)
        if bound is None:
            return False
        if part[0].isdigit() and operator == "==":
            major, minor, _patch = bound
            upper = (major, minor + 1, 0) if major == 0 else (major + 1, 0, 0)
            if not (parsed_version >= bound and parsed_version < upper):
                return False
        elif not _compare(parsed_version, operator, bound):
            return False
    return True


def scan_lockfiles(scan_root: Path, registry: Registry, catalog: Catalog) -> list[DependencyEvidence]:
    del registry  # catalog validation against the registry happens at startup
    root = scan_root.resolve()
    evidence: list[DependencyEvidence] = []
    for lockfile_path in discover_lockfiles(root):
        lockfile = parse_lockfile(lockfile_path)
        relative = lockfile_path.relative_to(root).as_posix()
        for package_key in sorted(lockfile.packages):
            package = lockfile.packages[package_key]
            if package.name not in catalog.entries:
                continue
            entry = catalog.entries[package.name]
            if not catalog_version_matches(entry.versions, package.version):
                continue
            evidence.append(
                DependencyEvidence(
                    crate_name=package.name,
                    crate_version=package.version,
                    lockfile_path=relative,
                    line=package.line,
                    capabilities=sorted(entry.provides),
                )
            )
    return sorted(evidence, key=lambda item: (item.lockfile_path, item.crate_name))
