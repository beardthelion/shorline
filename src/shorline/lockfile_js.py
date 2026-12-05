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


def _line_for_key(lines: list[str], key: str, *, json_key: bool) -> int:
    needle = json.dumps(key) if json_key else key
    for number, line in enumerate(lines, 1):
        if needle in line:
            return number
    return 1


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
        try:
            lock_lines = path.read_text(encoding="utf-8").splitlines()
        except (OSError, UnicodeDecodeError) as exc:
            raise LockfileParseError(f"cannot parse {path}: {exc}") from exc
        package_instances: dict[str, tuple[str, str, int, str]] = {}
        if path.name == "package-lock.json":
            raw = _read_json(path)
            values = raw.get("packages")
            if not isinstance(values, dict):
                raise LockfileParseError(f"cannot parse {path}: packages must be an object")
            for key, item in values.items():
                if not isinstance(item, dict):
                    continue
                if key.startswith("node_modules/"):
                    name_start = len("node_modules/")
                elif "/node_modules/" in key:
                    name_start = key.rfind("/node_modules/") + len("/node_modules/")
                else:
                    continue
                name = key[name_start:]
                version = item.get("version")
                if isinstance(version, str) and name:
                    line = _line_for_key(lock_lines, key, json_key=True)
                    package_instances[key] = (name, version, line, key)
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
                    line = _line_for_key(lock_lines, str(key), json_key=False)
                    package_instances[str(key)] = (name, version, line, "")
        for _instance_key, (name, version, line, lock_key) in sorted(package_instances.items()):
            entry = catalog.lookup(name, "npm")
            if entry is None or entry.ecosystem != "npm" or not catalog_version_matches(entry.versions, version):
                continue
            base = str(Path(relative).parent)
            workspace = lock_key.split("/node_modules/", 1)[0] if lock_key and "/node_modules/" in lock_key else ""
            if workspace:
                base = str(Path(base) / workspace)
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
