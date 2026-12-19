from __future__ import annotations

import datetime as dt
import fnmatch
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

from shorline.models import ScanResult

CONFIDENCE_RANK = {"high": 0, "medium": 1, "low": 2}
SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3}
SEVERITY_BY_ORDER = {value: key for key, value in SEVERITY_ORDER.items()}
DEFAULT_GATE_CLASSES = {"Q2", "Q3", "Q5", "Q6"}


class PolicyError(Exception):
    pass


def _normalized_segments(path: str) -> tuple[str, ...] | None:
    stripped = path.replace("\\", "/").strip()
    if stripped.startswith("/"):
        return None
    segments = tuple(segment for segment in stripped.split("/") if segment not in {"", "."})
    if not segments or any(segment == ".." for segment in segments):
        return None
    return segments


def _match_segments(pattern: tuple[str, ...], path: tuple[str, ...], pattern_index: int = 0, path_index: int = 0) -> bool:
    if pattern_index == len(pattern):
        return path_index == len(path)
    segment = pattern[pattern_index]
    if segment == "**":
        if pattern_index == len(pattern) - 1:
            return True
        return any(
            _match_segments(pattern, path, pattern_index + 1, next_path_index)
            for next_path_index in range(path_index, len(path) + 1)
        )
    if path_index == len(path):
        return False
    return fnmatch.fnmatchcase(path[path_index], segment) and _match_segments(pattern, path, pattern_index + 1, path_index + 1)


def glob_matches(pattern: str, path: str) -> bool:
    """Match a scan-root-relative glob with recursive zero-or-more ``**`` segments."""
    pattern_segments = _normalized_segments(pattern)
    path_segments = _normalized_segments(path)
    if pattern_segments is None or path_segments is None:
        return False
    return _match_segments(pattern_segments, path_segments)


@dataclass(frozen=True)
class Surface:
    name: str
    paths: tuple[str, ...]
    data_lifetime_years: float | None = None
    signature_lifetime_years: float | None = None
    ciphertext_exposure: str | None = None
    identity_rotatable: bool | None = None

    def matches(self, path: str) -> bool:
        return any(glob_matches(pattern, path) for pattern in self.paths)


@dataclass(frozen=True)
class Exclude:
    paths: tuple[str, ...]
    reason: str
    expires: dt.date

    def matches(self, path: str) -> bool:
        return any(glob_matches(pattern, path) for pattern in self.paths)


@dataclass(frozen=True)
class Policy:
    min_severity: str = "high"
    min_confidence: str = "medium"
    classes: frozenset[str] = frozenset(DEFAULT_GATE_CLASSES)
    deadlines: bool = False
    min_symmetric_bits: int = 128
    horizon_years: float = 10.0
    surfaces: tuple[Surface, ...] = field(default_factory=tuple)
    excludes: tuple[Exclude, ...] = field(default_factory=tuple)


@dataclass(frozen=True)
class BaselineEntry:
    id: str
    reason: str
    expires: dt.date


def _parse_date(value: object, field_name: str) -> dt.date:
    if not isinstance(value, str):
        raise PolicyError(f"{field_name} must be an ISO date string")
    try:
        return dt.date.fromisoformat(value)
    except ValueError as exc:
        raise PolicyError(f"{field_name} must be a valid ISO date: {value}") from exc


def _choice(value: object, allowed: set[str], field_name: str, default: str) -> str:
    if value is None:
        return default
    if value not in allowed:
        raise PolicyError(f"{field_name} must be one of {', '.join(sorted(allowed))}")
    return str(value)


def load_policy(path: Path) -> Policy:
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise PolicyError(f"invalid policy file {path}: {exc}") from exc

    gating = data.get("gating", {})
    if not isinstance(gating, dict):
        raise PolicyError("policy [gating] must be a table")
    classes_value = gating.get("classes")
    if classes_value is not None and not (isinstance(classes_value, list) and all(isinstance(item, str) for item in classes_value)):
        raise PolicyError("gating.classes must be a list of class IDs")
    min_symmetric_bits = gating.get("min_symmetric_bits", 128)
    if not isinstance(min_symmetric_bits, int) or min_symmetric_bits <= 0:
        raise PolicyError("gating.min_symmetric_bits must be a positive integer")
    horizon_years = gating.get("horizon_years", 10)
    if not isinstance(horizon_years, (int, float)) or horizon_years <= 0:
        raise PolicyError("gating.horizon_years must be a positive number")

    surfaces = []
    for index, item in enumerate(data.get("surfaces", []), start=1):
        if not isinstance(item, dict):
            raise PolicyError(f"surfaces entry {index} must be a table")
        name = item.get("name")
        paths = item.get("paths")
        exposure = item.get("ciphertext_exposure")
        if not isinstance(name, str) or not name.strip():
            raise PolicyError(f"surfaces entry {index} needs a non-empty name")
        if not isinstance(paths, list) or not paths or not all(isinstance(path, str) and path for path in paths):
            raise PolicyError(f"surface {name} needs a non-empty paths list")
        if exposure is not None and exposure not in {"public", "shared", "private"}:
            raise PolicyError(f"surface {name} ciphertext_exposure must be public, shared or private")
        lifetimes = {}
        for key in ("data_lifetime_years", "signature_lifetime_years"):
            value = item.get(key)
            if value is not None and (not isinstance(value, (int, float)) or value < 0):
                raise PolicyError(f"surface {name} {key} must be a non-negative number")
            lifetimes[key] = float(value) if value is not None else None
        rotatable = item.get("identity_rotatable")
        if rotatable is not None and not isinstance(rotatable, bool):
            raise PolicyError(f"surface {name} identity_rotatable must be true or false")
        surfaces.append(
            Surface(
                name=name.strip(),
                paths=tuple(paths),
                data_lifetime_years=lifetimes["data_lifetime_years"],
                signature_lifetime_years=lifetimes["signature_lifetime_years"],
                ciphertext_exposure=exposure,
                identity_rotatable=rotatable,
            )
        )

    excludes = []
    for index, item in enumerate(data.get("exclude", []), start=1):
        if not isinstance(item, dict):
            raise PolicyError(f"exclude entry {index} must be a table")
        paths = item.get("paths")
        reason = item.get("reason")
        if not isinstance(paths, list) or not paths or not all(isinstance(path, str) and path for path in paths):
            raise PolicyError(f"exclude entry {index} needs a non-empty paths list")
        if any(_normalized_segments(path) is None for path in paths):
            raise PolicyError(f"exclude entry {index} paths must be relative to the scan root without '..'")
        if not isinstance(reason, str) or not reason.strip():
            raise PolicyError(f"exclude entry {index} needs a non-empty reason")
        if "expires" not in item:
            raise PolicyError(f"exclude entry {index} needs an expires date")
        excludes.append(Exclude(
            paths=tuple(paths),
            reason=reason.strip(),
            expires=_parse_date(item.get("expires"), f"exclude entry {index} expires"),
        ))

    return Policy(
        min_severity=_choice(gating.get("min_severity"), {"info", "low", "medium", "high"}, "gating.min_severity", "high"),
        min_confidence=_choice(gating.get("min_confidence"), {"low", "medium", "high"}, "gating.min_confidence", "medium"),
        classes=frozenset(classes_value) if classes_value is not None else frozenset(DEFAULT_GATE_CLASSES),
        deadlines=bool(gating.get("deadlines", False)),
        min_symmetric_bits=min_symmetric_bits,
        horizon_years=float(horizon_years),
        surfaces=tuple(surfaces),
        excludes=tuple(excludes),
    )


def load_baseline(path: Path) -> list[BaselineEntry]:
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise PolicyError(f"invalid baseline file {path}: {exc}") from exc
    entries = []
    for index, item in enumerate(data.get("entries", []), start=1):
        if not isinstance(item, dict):
            raise PolicyError(f"baseline entry {index} must be a table")
        finding_id = item.get("id")
        reason = item.get("reason")
        if not isinstance(finding_id, str) or not finding_id.strip():
            raise PolicyError(f"baseline entry {index} needs a non-empty id")
        if not isinstance(reason, str) or not reason.strip():
            raise PolicyError(f"baseline entry {index} needs a non-empty reason")
        if "expires" not in item:
            raise PolicyError(f"baseline entry {index} needs an expires date")
        entries.append(BaselineEntry(id=finding_id.strip(), reason=reason.strip(), expires=_parse_date(item.get("expires"), f"baseline entry {index} expires")))
    return entries


def _surface_for(finding, surfaces: tuple[Surface, ...]) -> Surface | None:
    for surface in surfaces:
        if any(surface.matches(location.path) for location in finding.locations):
            return surface
    return None


def _raise_severity(severity: str) -> str:
    return SEVERITY_BY_ORDER[min(3, SEVERITY_ORDER[severity] + 1)]


def _lower_severity(severity: str) -> str:
    return SEVERITY_BY_ORDER[max(0, SEVERITY_ORDER[severity] - 1)]


def _apply_surface_severity(finding, surface: Surface, horizon_years: float) -> None:
    if finding.class_name == "Q2" and surface.ciphertext_exposure == "private":
        finding.severity = "low"
    elif finding.class_name == "Q3":
        if surface.ciphertext_exposure == "private":
            finding.severity = "low"
        elif surface.data_lifetime_years is not None and surface.data_lifetime_years > horizon_years:
            finding.severity = "high"
    elif finding.class_name == "Q5" and surface.identity_rotatable is True:
        finding.severity = "low"
    elif finding.class_name == "Q6":
        lifetime = surface.signature_lifetime_years if surface.signature_lifetime_years is not None else surface.data_lifetime_years
        if lifetime is not None:
            if lifetime < 1:
                finding.severity = "low"
            elif lifetime > horizon_years:
                finding.severity = "high"


def _apply_deadlines(finding, as_of: dt.date) -> None:
    if finding.class_name not in {"Q2", "Q3", "Q5", "Q6", "Q7", "Q8"}:
        return
    if as_of >= dt.date(2035, 1, 1):
        finding.severity = "high"
    elif as_of >= dt.date(2030, 1, 1) and SEVERITY_ORDER[finding.severity] < SEVERITY_ORDER["medium"]:
        finding.severity = "medium"


def _effective_date(as_of: str | None) -> dt.date:
    return _parse_date(as_of, "--as-of") if as_of is not None else dt.datetime.now(dt.UTC).date()


def active_excludes(policy: Policy, as_of: str | None) -> tuple[Exclude, ...]:
    effective_date = _effective_date(as_of)
    return tuple(item for item in policy.excludes if effective_date <= item.expires)


def apply_policy(result: ScanResult, policy_path: Path | None, baseline_path: Path | None, as_of: str | None) -> ScanResult:
    policy = load_policy(policy_path) if policy_path is not None else Policy()
    baseline = load_baseline(baseline_path) if baseline_path is not None else []
    effective_date = _effective_date(as_of)
    result.context_declared = bool(policy.surfaces)

    active_baseline_ids = {entry.id for entry in baseline if effective_date <= entry.expires}
    for finding in result.findings:
        surface = _surface_for(finding, policy.surfaces)
        if surface is None:
            finding.context = "undeclared"
            if CONFIDENCE_RANK.get(finding.confidence, 2) < CONFIDENCE_RANK["medium"]:
                finding.confidence = "medium"
        else:
            finding.context = "declared"
            _apply_surface_severity(finding, surface, policy.horizon_years)
            lifetime = surface.signature_lifetime_years if surface.signature_lifetime_years is not None else surface.data_lifetime_years
            if finding.class_name == "Q6" and lifetime is not None and finding.confidence == "low":
                finding.confidence = "medium"

        if policy.min_symmetric_bits > 128 and finding.class_name == "Q0" and finding.algorithm.startswith("aes-128"):
            finding.severity = "low"
            finding.note = f"{finding.note}; below configured symmetric floor of {policy.min_symmetric_bits} bits"
        if policy.deadlines:
            _apply_deadlines(finding, effective_date)

        finding.suppressed = finding.id in active_baseline_ids
        severity_passes = SEVERITY_ORDER.get(finding.severity, -1) >= SEVERITY_ORDER[policy.min_severity]
        confidence_passes = CONFIDENCE_RANK.get(finding.confidence, 99) <= CONFIDENCE_RANK[policy.min_confidence]
        finding.gating = (
            finding.scope not in {"dev", "build", "test"}
            and finding.class_name in policy.classes
            and severity_passes
            and confidence_passes
            and not finding.suppressed
        )
    return result
