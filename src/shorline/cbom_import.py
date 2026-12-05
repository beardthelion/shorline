from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from shorline.classifier import DEFAULT_EXPOSURE, DEFAULT_SEVERITY
from shorline.ids import stable_finding_id
from shorline.models import Evidence, Finding, InventoryItem, Location, ScanResult
from shorline.registry import Registry


class CbomImportError(RuntimeError):
    pass


@dataclass(frozen=True)
class ImportedCrypto:
    algorithm: str
    function: str
    asset_type: str
    class_name: str
    confidence: str
    locations: tuple[Location, ...]
    bom_ref: str
    name: str
    properties: tuple[dict[str, str], ...]
    refs: tuple[str, ...]
    source_path: str


def _compact(text: str) -> str:
    return re.sub(r"[^a-z0-9]", "", text.lower())


def _component_text(component: dict[str, Any]) -> tuple[str, str]:
    crypto = component.get("cryptoProperties", {}) if isinstance(component.get("cryptoProperties"), dict) else {}
    algorithm_properties = crypto.get("algorithmProperties", {}) if isinstance(crypto.get("algorithmProperties"), dict) else {}
    protocol_properties = crypto.get("protocolProperties", {}) if isinstance(crypto.get("protocolProperties"), dict) else {}
    values = [str(component.get("name", ""))]
    for source in (algorithm_properties, protocol_properties):
        for key in ("primitive", "curve", "parameterSetIdentifier", "type", "variant"):
            value = source.get(key)
            if isinstance(value, str):
                values.append(value)
    return " ".join(values), str(algorithm_properties.get("primitive", "")).lower()


def _curve_p256(text: str) -> bool:
    return any(token in text for token in ("p256", "p-256", "prime256v1", "secp256r1", "nistp256"))


def _curve_p384(text: str) -> bool:
    return any(token in text for token in ("p384", "p-384", "secp384r1", "nistp384"))


def _curve_p521(text: str) -> bool:
    return any(token in text for token in ("p521", "p-521", "secp521r1", "nistp521"))


def _map_algorithm(component: dict[str, Any], registry: Registry) -> str:
    text, primitive = _component_text(component)
    lowered = text.lower()
    compact = _compact(text)
    if "x25519mlkem768" in compact or ("x25519" in compact and "mlkem768" in compact):
        return "x25519mlkem768"
    for algorithm in ("ml-kem-512", "ml-kem-768", "ml-kem-1024", "ml-dsa-44", "ml-dsa-65", "ml-dsa-87"):
        if _compact(algorithm) in compact:
            return algorithm
    if "ed25519" in compact:
        return "ed25519"
    if "ed448" in compact:
        return "ed448"
    if "x25519" in compact:
        return "x25519"
    if "x448" in compact:
        return "x448"
    if "rsa" in compact:
        if any(token in compact for token in ("oaep", "keytransport", "keyencipherment")) or primitive in {"pke", "key-agree", "key-transport"}:
            return "rsa-key-transport"
        if primitive == "signature" or any(token in compact for token in ("signature", "sign", "pss")):
            return "rsa-sign"
        return "unresolved-crypto"
    if "ecdsa" in compact or primitive == "signature" and any(token in lowered for token in ("p-256", "p-384", "p-521", "secp256k1")):
        if "secp256k1" in compact:
            return "ecdsa-secp256k1"
        if _curve_p256(compact):
            return "ecdsa-p256"
        if _curve_p384(compact):
            return "ecdsa-p384"
        if _curve_p521(compact):
            return "ecdsa-p521"
        return "unresolved-crypto"
    if "ecdh" in compact or primitive in {"key-agree", "key-establishment"}:
        if _curve_p256(compact):
            return "ecdh-p256"
        if _curve_p384(compact):
            return "ecdh-p384"
        if _curve_p521(compact):
            return "ecdh-p521"
        if "curve25519" in compact:
            return "x25519"
    family_matches = [
        algorithm
        for algorithm, entry in registry.entries.items()
        if compact == _compact(algorithm) or compact == _compact(entry.family)
    ]
    if len(family_matches) == 1:
        return family_matches[0]
    direct = (
        ("sha3-256", ("sha3256",)),
        ("sha3-384", ("sha3384",)),
        ("sha3-512", ("sha3512",)),
        ("sha256", ("sha256",)),
        ("sha384", ("sha384",)),
        ("sha512", ("sha512",)),
        ("sha1", ("sha1",)),
        ("md5", ("md5",)),
        ("rc4", ("rc4",)),
        ("3des", ("3des", "descbc3")),
        ("aes-128", ("aes128",)),
        ("aes-256", ("aes256",)),
        ("chacha20poly1305", ("chacha20poly1305",)),
        ("xchacha20poly1305", ("xchacha20poly1305",)),
    )
    for algorithm, tokens in direct:
        if any(token in compact for token in tokens):
            return algorithm
    return "unresolved-crypto"


def _classify(algorithm: str, function: str, asset_type: str, registry: Registry) -> str:
    entry = registry.entries.get(algorithm)
    if algorithm == "unresolved-crypto" or entry is None or entry.quantum == "unknown":
        return "Q10"
    if entry.quantum == "classical-weak":
        return "Q1"
    if entry.quantum in {"grover-only", "pq-standard"}:
        if asset_type == "protocol" and algorithm == "x25519mlkem768":
            return "Q4"
        return "Q0"
    if entry.quantum == "shor-broken":
        if function == "signature":
            return "Q6"
        if function == "key-establishment":
            return "Q3" if asset_type == "protocol" else "Q2"
    return "Q10"


def _occurrences(component: dict[str, Any]) -> tuple[Location, ...]:
    evidence = component.get("evidence", {}) if isinstance(component.get("evidence"), dict) else {}
    occurrences = evidence.get("occurrences", [])
    if not isinstance(occurrences, list):
        return ()
    locations = []
    for item in occurrences:
        if not isinstance(item, dict) or not isinstance(item.get("location"), str):
            continue
        line = item.get("line", 1)
        locations.append(Location(path=item["location"].lstrip("./"), line=line if isinstance(line, int) and line > 0 else 1))
    return tuple(locations)


def _properties(component: dict[str, Any]) -> tuple[dict[str, str], ...]:
    values = component.get("properties", [])
    if not isinstance(values, list):
        return ()
    properties = []
    for item in values:
        if isinstance(item, dict) and isinstance(item.get("name"), str) and isinstance(item.get("value"), str):
            properties.append({"name": item["name"], "value": item["value"]})
    return tuple(properties)


def load_external_cbom(path: Path, registry: Registry) -> list[ImportedCrypto]:
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise CbomImportError(f"cannot import CBOM {path}: {exc}") from exc
    if not isinstance(raw, dict) or raw.get("bomFormat") != "CycloneDX":
        raise CbomImportError(f"cannot import CBOM {path}: input is not a CycloneDX document")
    if raw.get("specVersion") != "1.6":
        raise CbomImportError(f"cannot import CBOM {path}: specVersion must be 1.6")
    components = raw.get("components")
    if not isinstance(components, list):
        raise CbomImportError(f"cannot import CBOM {path}: components must be a list")

    imported = []
    for index, component in enumerate(components):
        if not isinstance(component, dict) or component.get("type") != "cryptographic-asset":
            continue
        algorithm = _map_algorithm(component, registry)
        entry = registry.entries.get(algorithm)
        function = entry.function if entry else "other"
        crypto = component.get("cryptoProperties", {}) if isinstance(component.get("cryptoProperties"), dict) else {}
        asset_type = str(crypto.get("assetType", "algorithm"))
        locations = _occurrences(component)
        bom_ref = str(component.get("bom-ref") or f"external-crypto:{index}")
        imported.append(ImportedCrypto(
            algorithm=algorithm,
            function=function,
            asset_type=asset_type,
            class_name=_classify(algorithm, function, asset_type, registry),
            confidence="medium" if locations else "low",
            locations=locations,
            bom_ref=bom_ref,
            name=str(component.get("name") or algorithm),
            properties=_properties(component),
            refs=tuple(entry.refs if entry else []),
            source_path=path.as_posix(),
        ))
    return imported


def _normalized_import_path(path: str, scan_root: Path) -> str:
    cleaned = path.removeprefix("file://").lstrip("./")
    candidate = Path(cleaned)
    if candidate.is_absolute():
        try:
            return candidate.resolve().relative_to(scan_root.resolve()).as_posix()
        except (OSError, ValueError):
            return candidate.as_posix().lstrip("/")
    return candidate.as_posix()


def _finding(item: ImportedCrypto, scan_root: Path) -> Finding:
    locations = [
        Location(path=_normalized_import_path(location.path, scan_root), line=location.line)
        for location in item.locations
    ]
    primary_path = locations[0].path if locations else item.bom_ref
    rule_id = f"shl.cbom.{item.class_name.lower()}.{item.algorithm.replace('-', '_')}"
    evidence_location = f"{primary_path}:{locations[0].line}" if locations else f"{item.source_path}:1"
    return Finding(
        id=stable_finding_id(rule_id, primary_path, item.algorithm),
        rule_id=rule_id,
        class_name=item.class_name,
        agility=[],
        exposure=DEFAULT_EXPOSURE.get(item.class_name, "undetermined"),
        severity=DEFAULT_SEVERITY.get(item.class_name, "low"),
        confidence=item.confidence,
        algorithm=item.algorithm,
        function=item.function,
        locations=locations,
        evidence=[Evidence(source="CBOM", location=evidence_location, note=f"imported cryptographic asset {item.name}")],
        context="undeclared",
        refs=list(item.refs),
        note=f"imported {item.name} cryptographic asset",
        ecosystem="external",
        bom_ref=item.bom_ref,
        cbom_properties=list(item.properties),
    )


def _dedup_key(finding: Finding) -> set[tuple[str, str]]:
    return {(finding.algorithm, location.path) for location in finding.locations}


def merge_external_cbom(result: ScanResult, imported: list[ImportedCrypto]) -> int:
    scan_root = Path(result.scan_root)
    native_keys = set()
    for finding in result.findings:
        native_keys.update(_dedup_key(finding))
    inventory_keys = {
        (item.algorithm, item.function, location.path, location.line, item.crate, item.version)
        for item in result.inventory
        for location in item.locations
    }
    merged = 0
    imported_keys = {
        (finding.algorithm, finding.bom_ref)
        for finding in result.findings
        if finding.bom_ref is not None
    }
    for item in sorted(imported, key=lambda value: (value.algorithm, value.bom_ref)):
        finding = _finding(item, scan_root)
        if not finding.locations and (finding.algorithm, finding.bom_ref) in imported_keys:
            continue
        if finding.locations:
            unique_locations = [
                location for location in finding.locations
                if (finding.algorithm, location.path) not in native_keys
            ]
            if not unique_locations:
                continue
            if len(unique_locations) != len(finding.locations):
                finding.locations = unique_locations
                primary = unique_locations[0]
                finding.id = stable_finding_id(finding.rule_id, primary.path, finding.algorithm)
                finding.evidence = [Evidence(
                    source="CBOM",
                    location=f"{primary.path}:{primary.line}",
                    note=f"imported cryptographic asset {item.name}",
                )]
        result.findings.append(finding)
        imported_keys.add((finding.algorithm, finding.bom_ref))
        native_keys.update(_dedup_key(finding))
        merged += 1
        for location in finding.locations:
            key = (finding.algorithm, finding.function, location.path, location.line, None, None)
            if key in inventory_keys:
                continue
            result.inventory.append(InventoryItem(
                algorithm=finding.algorithm,
                function=finding.function,
                locations=[location],
                ecosystem="external",
            ))
            inventory_keys.add(key)
        if not finding.locations:
            key = (finding.algorithm, finding.function, "", 0, None, None)
            if key not in inventory_keys:
                result.inventory.append(InventoryItem(algorithm=finding.algorithm, function=finding.function, ecosystem="external"))
                inventory_keys.add(key)
    return merged
