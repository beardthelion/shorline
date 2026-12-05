from __future__ import annotations

import json
from pathlib import Path

import yaml

from shorline.catalog import Catalog
from shorline.discovery import discover_named_files
from shorline.lockfile import DependencyEvidence, LockfileParseError, catalog_version_matches


def _read_json(path: Path) -> dict:
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise LockfileParseError(f"cannot parse {path}: {exc}") from exc
    if not isinstance(raw, dict):
        raise LockfileParseError(f"cannot parse {path}: top-level JSON value must be an object")
    return raw


def _package_dev_scopes(root: Path) -> dict[str, str]:
    scopes: dict[str, str] = {}
    for path in discover_named_files(root, {"package.json"}, ignored={".git", "node_modules"}):
        raw = _read_json(path)
        base = path.parent.relative_to(root).as_posix()
        prefix = "" if base == "." else base + "/"
        for section, scope in (("dependencies", "normal"), ("devDependencies", "dev")):
            values = raw.get(section, {})
            if isinstance(values, dict):
                for name in values:
                    scopes[prefix + str(name)] = scope
    return scopes


def scan_js_lockfiles(scan_root: Path, catalog: Catalog) -> list[DependencyEvidence]:
    root = scan_root.resolve()
    try:
        paths = discover_named_files(root, {"package-lock.json", "pnpm-lock.yaml"}, ignored={".git", "node_modules"})
        dev_scopes = _package_dev_scopes(root)
    except ValueError as exc:
        raise LockfileParseError(str(exc)) from exc
    evidence: list[DependencyEvidence] = []
    for path in paths:
        relative = path.relative_to(root).as_posix()
        packages: dict[str, tuple[str, int]] = {}
        if path.name == "package-lock.json":
            raw = _read_json(path)
            values = raw.get("packages")
            if not isinstance(values, dict):
                raise LockfileParseError(f"cannot parse {path}: packages must be an object")
            for key, item in values.items():
                if not key.startswith("node_modules/") or not isinstance(item, dict):
                    continue
                name = key[len("node_modules/"):]
                if "/node_modules/" in name:
                    name = name.rsplit("/node_modules/", 1)[1]
                version = item.get("version")
                if isinstance(version, str):
                    packages[name] = (version, 1)
        else:
            try:
                raw = yaml.safe_load(path.read_text(encoding="utf-8"))
            except (OSError, UnicodeDecodeError, yaml.YAMLError) as exc:
                raise LockfileParseError(f"cannot parse {path}: {exc}") from exc
            if not isinstance(raw, dict):
                raise LockfileParseError(f"cannot parse {path}: top-level YAML value must be an object")
            lock_packages = raw.get("packages") if isinstance(raw.get("packages"), dict) else raw.get("snapshots")
            if not isinstance(lock_packages, dict):
                raise LockfileParseError(f"cannot parse {path}: packages or snapshots must be an object")
            for key in lock_packages:
                text = str(key)
                if text.startswith("/"):
                    text = text[1:]
                if "@" not in text:
                    continue
                name, _, version = text.rpartition("@")
                if name and version:
                    packages[name] = (version, 1)
        for name, (version, line) in sorted(packages.items()):
            entry = catalog.lookup(name, "npm")
            if entry is None or entry.ecosystem != "npm" or not catalog_version_matches(entry.versions, version):
                continue
            base = str(Path(relative).parent)
            key = ("" if base == "." else base + "/") + name
            evidence.append(DependencyEvidence(
                crate_name=name,
                crate_version=version,
                lockfile_path=relative,
                line=line,
                capabilities=sorted(entry.provides),
                ecosystem="npm",
                scope=dev_scopes.get(key, "normal"),
            ))
    return sorted(evidence, key=lambda item: (item.lockfile_path, item.crate_name))
