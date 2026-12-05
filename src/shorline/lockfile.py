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
    except (OSError, tomllib.TOMLDecodeError) as exc:
        raise LockfileParseError(f"cannot parse {path}: {exc}") from exc

    line_numbers: dict[str, int] = {}
    current_line: int | None = None
    current_name: str | None = None
    for number, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if stripped == "[[package]]":
            current_line = number
            current_name = None
        elif stripped.startswith("name =") and current_line is not None and current_name is None:
            current_name = stripped.split("=", 1)[1].strip().strip('"')
            line_numbers[current_name] = current_line

    packages: dict[str, LockedPackage] = {}
    graph: dict[str, list[str]] = {}
    for item in raw.get("package", []):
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
            line=line_numbers.get(name, 1),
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


def scan_lockfiles(scan_root: Path, registry: Registry, catalog: Catalog) -> list[DependencyEvidence]:
    del registry  # catalog validation against the registry happens at startup
    root = scan_root.resolve()
    evidence: list[DependencyEvidence] = []
    for lockfile_path in discover_lockfiles(root):
        lockfile = parse_lockfile(lockfile_path)
        relative = lockfile_path.relative_to(root).as_posix()
        seen: set[str] = set()
        for package_key in sorted(lockfile.packages):
            package = lockfile.packages[package_key]
            if package.name in seen or package.name not in catalog.entries:
                continue
            seen.add(package.name)
            entry = catalog.entries[package.name]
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
