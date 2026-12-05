from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

from shorline.catalog import Catalog
from shorline.discovery import discover_named_files
from shorline.lockfile import DependencyEvidence, LockfileParseError, catalog_version_matches
from shorline.manifest import ProviderEvidence
from shorline.test_scope import is_test_path
from shorline.versions import parse_version


@dataclass(frozen=True)
class GoModule:
    path: Path
    go_version: str | None
    go_line: int
    requires: dict[str, tuple[str, int]]


_REQUIRE = re.compile(r"^\s*([A-Za-z0-9_.~+/\-]+)\s+(v[0-9][^\s]*)\s*(?://.*)?$")


def parse_go_mod(path: Path) -> GoModule:
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeDecodeError) as exc:
        raise LockfileParseError(f"cannot parse {path}: {exc}") from exc
    go_version = None
    go_line = 1
    requires: dict[str, tuple[str, int]] = {}
    in_require = False
    for number, line in enumerate(lines, 1):
        stripped = line.strip()
        if stripped.startswith("go "):
            go_version = stripped.split()[1]
            go_line = number
        elif stripped == "require (":
            in_require = True
        elif in_require and stripped == ")":
            in_require = False
        elif stripped.startswith("require "):
            match = _REQUIRE.match(stripped[len("require "):])
            if not match:
                raise LockfileParseError(f"cannot parse {path}: malformed require at line {number}")
            requires[match.group(1)] = (match.group(2), number)
        elif in_require and stripped and not stripped.startswith("//"):
            match = _REQUIRE.match(stripped)
            if not match:
                raise LockfileParseError(f"cannot parse {path}: malformed require at line {number}")
            requires[match.group(1)] = (match.group(2), number)
    return GoModule(path=path, go_version=go_version, go_line=go_line, requires=requires)


def parse_go_sum(path: Path) -> dict[str, tuple[str, int]]:
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeDecodeError) as exc:
        raise LockfileParseError(f"cannot parse {path}: {exc}") from exc
    versions: dict[str, tuple[str, int]] = {}
    for number, line in enumerate(lines, 1):
        parts = line.split()
        if len(parts) != 3 or not parts[1].startswith("v"):
            raise LockfileParseError(f"cannot parse {path}: malformed module checksum at line {number}")
        name, version = parts[0], parts[1].removesuffix("/go.mod")
        versions.setdefault(name, (version, number))
    return versions


def _go_tls_used(module_root: Path, nested_module_roots: set[Path]) -> bool:
    for path in sorted(module_root.rglob("*.go")):
        if any(part in {".git", "vendor"} for part in path.parts) or path.is_symlink():
            continue
        if any(nested != module_root and nested in path.parents for nested in nested_module_roots):
            continue
        if is_test_path(path.relative_to(module_root).as_posix()):
            continue
        try:
            for line in path.read_text(encoding="utf-8").splitlines():
                if '"crypto/tls"' in line.split("//", 1)[0]:
                    return True
        except (OSError, UnicodeDecodeError):
            continue
    return False


def scan_go_lockfiles(scan_root: Path, catalog: Catalog) -> tuple[list[DependencyEvidence], list[ProviderEvidence]]:
    root = scan_root.resolve()
    evidence: list[DependencyEvidence] = []
    providers: list[ProviderEvidence] = []
    try:
        modules = discover_named_files(root, {"go.mod", "go.sum"}, ignored={".git", "vendor"})
    except ValueError as exc:
        raise LockfileParseError(str(exc)) from exc
    module_roots = {path.parent for path in modules if path.name == "go.mod"}
    seen: set[tuple[str, str]] = set()
    for path in modules:
        if path.name == "go.sum":
            module_requires = parse_go_sum(path)
            go_version = None
            go_line = 1
        else:
            module = parse_go_mod(path)
            module_requires = module.requires
            go_version = module.go_version
            go_line = module.go_line
        relative = path.relative_to(root).as_posix()
        for name, (version, line) in sorted(module_requires.items()):
            module_key = str(Path(relative).parent)
            if (module_key, name) in seen:
                continue
            seen.add((module_key, name))
            entry = catalog.lookup(name, "go")
            if entry is None or entry.ecosystem != "go" or not catalog_version_matches(entry.versions, version):
                continue
            evidence.append(DependencyEvidence(
                crate_name=name,
                crate_version=version,
                lockfile_path=relative,
                line=line,
                capabilities=sorted(entry.provides),
                ecosystem="go",
            ))
        tls_used = path.name == "go.mod" and _go_tls_used(path.parent, module_roots)
        if tls_used and path.name == "go.mod" and go_version:
            parsed = parse_version(go_version)
            if parsed is not None:
                hybrid = parsed >= (1, 24, 0)
                providers.append(ProviderEvidence(
                    crate_name="crypto/tls",
                    provider="go-standard-library",
                    class_name="Q4" if hybrid else "Q3",
                    agility=[] if hybrid else ["A7"],
                    algorithm="x25519mlkem768" if hybrid else "x25519",
                    manifest_path=relative,
                    line=go_line,
                    scope="normal",
                    confidence="medium" if not hybrid else "high",
                    ecosystem="go",
                ))
    return evidence, providers
