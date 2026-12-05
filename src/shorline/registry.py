from __future__ import annotations

import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

ALLOWED_FUNCTIONS = {
    "key-establishment",
    "signature",
    "hash",
    "mac",
    "kdf",
    "aead",
    "block-cipher",
    "stream-cipher",
    "kem",
    "pke",
    "drbg",
    "other",
}
ALLOWED_QUANTUM = {"shor-broken", "grover-only", "pq-standard", "classical-weak", "unknown"}


class RegistryValidationError(ValueError):
    pass


@dataclass(frozen=True)
class RegistryEntry:
    id: str
    family: str
    function: str
    quantum: str
    refs: list[str]
    min_params: dict[str, Any] = field(default_factory=dict)
    sizes: dict[str, int] = field(default_factory=dict)
    classical_security_level: int | None = None
    nist_quantum_security_level: int | None = None
    curve: str | None = None
    parameter_set: str | None = None
    hybrid: bool = False


@dataclass(frozen=True)
class Registry:
    version: str
    entries: dict[str, RegistryEntry]


def _require_string(entry: dict[str, Any], key: str, context: str) -> str:
    value = entry.get(key)
    if not isinstance(value, str) or not value:
        raise RegistryValidationError(f"{context} requires a non-empty {key}")
    return value


def _validate_entry(entry: dict[str, Any], index: int) -> RegistryEntry:
    context = f"registry entry {index} ({entry.get('id', '<missing id>')})"
    entry_id = _require_string(entry, "id", context)
    family = _require_string(entry, "family", context)
    function = _require_string(entry, "function", context)
    quantum = _require_string(entry, "quantum", context)
    if function not in ALLOWED_FUNCTIONS:
        raise RegistryValidationError(f"{context} has unknown function {function!r}")
    if quantum not in ALLOWED_QUANTUM:
        raise RegistryValidationError(f"{context} has unknown quantum value {quantum!r}")
    refs = entry.get("refs")
    if not isinstance(refs, list) or not refs or not all(isinstance(ref, str) and ref for ref in refs):
        raise RegistryValidationError(f"{context} requires non-empty refs")
    sizes = entry.get("sizes", {})
    if not isinstance(sizes, dict) or not all(isinstance(key, str) and isinstance(value, int) for key, value in sizes.items()):
        raise RegistryValidationError(f"{context} sizes must be a string-to-integer table")
    min_params = entry.get("min_params", {})
    if not isinstance(min_params, dict):
        raise RegistryValidationError(f"{context} min_params must be a table")
    return RegistryEntry(
        id=entry_id,
        family=family,
        function=function,
        quantum=quantum,
        refs=refs,
        min_params=min_params,
        sizes=sizes,
        classical_security_level=entry.get("classical_security_level"),
        nist_quantum_security_level=entry.get("nist_quantum_security_level"),
        curve=entry.get("curve"),
        parameter_set=entry.get("parameter_set"),
        hybrid=bool(entry.get("hybrid", False)),
    )


def load_registry(path: Path) -> Registry:
    try:
        raw = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise RegistryValidationError(f"cannot load registry {path}: {exc}") from exc
    version = raw.get("version")
    if not isinstance(version, str) or not version:
        raise RegistryValidationError("registry requires a non-empty version")
    algorithms = raw.get("algorithms")
    if not isinstance(algorithms, list):
        raise RegistryValidationError("registry requires an algorithms array")
    entries: dict[str, RegistryEntry] = {}
    for index, item in enumerate(algorithms):
        if not isinstance(item, dict):
            raise RegistryValidationError(f"registry entry {index} must be a table")
        entry = _validate_entry(item, index)
        if entry.id in entries:
            raise RegistryValidationError(f"duplicate registry id {entry.id!r}")
        entries[entry.id] = entry
    return Registry(version=version, entries=entries)
