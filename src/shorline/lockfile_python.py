from __future__ import annotations

import re
import tomllib
from pathlib import Path

from shorline.catalog import Catalog
from shorline.discovery import discover_named_files
from shorline.lockfile import DependencyEvidence, LockfileParseError, catalog_version_matches


def normalize_name(name: str) -> str:
    name = re.sub(r"\[.*\]", "", name)
    return re.sub(r"[-_.]+", "-", name).lower()


def _toml(path: Path) -> dict:
    try:
        return tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise LockfileParseError(f"cannot parse {path}: {exc}") from exc


def _dev_names(pyproject: Path, scan_root: Path) -> set[str]:
    if not pyproject.is_file() or pyproject.is_symlink():
        return set()
    try:
        if not pyproject.resolve().is_relative_to(scan_root.resolve()):
            return set()
    except OSError:
        return set()
    try:
        raw = tomllib.loads(pyproject.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError):
        return set()
    names: set[str] = set()
    project = raw.get("project", {}) if isinstance(raw.get("project"), dict) else {}
    groups = raw.get("dependency-groups", {}) if isinstance(raw.get("dependency-groups"), dict) else {}
    for values in groups.values():
        if not isinstance(values, list):
            continue
        for value in values:
            if isinstance(value, str):
                match = re.match(r"\s*([A-Za-z0-9_.-]+)", value)
                if match:
                    names.add(normalize_name(match.group(1)))
    return names


def scan_python_lockfiles(scan_root: Path, catalog: Catalog) -> list[DependencyEvidence]:
    root = scan_root.resolve()
    try:
        paths = discover_named_files(root, {"uv.lock", "poetry.lock", "requirements.txt"}, ignored={".git", ".venv", "venv"})
    except ValueError as exc:
        raise LockfileParseError(str(exc)) from exc
    evidence: list[DependencyEvidence] = []
    for path in paths:
        relative = path.relative_to(root).as_posix()
        packages: dict[str, tuple[str, int]] = {}
        if path.suffix == ".lock":
            raw = _toml(path)
            values = raw.get("package", [])
            if not isinstance(values, list):
                raise LockfileParseError(f"cannot parse {path}: package must be a list")
            line_positions = [n for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1) if line.strip() == "[[package]]"]
            for index, item in enumerate(values):
                if isinstance(item, dict) and isinstance(item.get("name"), str) and isinstance(item.get("version"), str):
                    packages[normalize_name(item["name"])] = (item["version"], line_positions[index] if index < len(line_positions) else 1)
        else:
            try:
                lines = path.read_text(encoding="utf-8").splitlines()
            except (OSError, UnicodeDecodeError) as exc:
                raise LockfileParseError(f"cannot parse {path}: {exc}") from exc
            for number, line in enumerate(lines, 1):
                match = re.match(r"^\s*([A-Za-z0-9_.-]+(?:\[[^\]]+\])?)\s*(?:(==)\s*([^\s;#]+))?(?=\s*(?:[#;@<>=!~]|$))", line)
                if match and not line.lstrip().startswith(("-", "#")):
                    pinned = match.group(3) if match.group(2) else "unknown"
                    packages[normalize_name(match.group(1))] = (pinned, number)
        dev_names = _dev_names(path.parent / "pyproject.toml", root)
        for name, (version, line) in sorted(packages.items()):
            entry = next((item for item in catalog.entries.values() if item.ecosystem == "pypi" and normalize_name(item.crate) == name), None)
            if entry is None or entry.ecosystem != "pypi" or not catalog_version_matches(entry.versions, version):
                continue
            evidence.append(DependencyEvidence(
                crate_name=entry.crate,
                crate_version=version,
                lockfile_path=relative,
                line=line,
                capabilities=sorted(entry.provides),
                ecosystem="pypi",
                scope="dev" if name in dev_names else "normal",
            ))
    return sorted(evidence, key=lambda item: (item.lockfile_path, item.crate_name))
