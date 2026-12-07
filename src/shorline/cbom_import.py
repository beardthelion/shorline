from __future__ import annotations

import copy
import hashlib
import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlsplit

from shorline.classifier import DEFAULT_EXPOSURE, DEFAULT_SEVERITY
from shorline.ids import stable_finding_id
from shorline.models import Evidence, Finding, InventoryItem, Location, ScanResult
from shorline.registry import Registry

CBOM_SIZE_CAP_BYTES = 4 * 1024 * 1024
CBOM_JSON_DEPTH_CAP = 64
CBOM_COMPONENT_CAP = 10000
CBOM_PROPERTY_COUNT_CAP = 100
CBOM_PROPERTY_NAME_CAP = 256
CBOM_PROPERTY_VALUE_CAP = 1024
SECRET_VALUE_PATTERN = re.compile(
    r"(?:-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----|\b(?:RSA|EC|OPENSSH|PGP|ENCRYPTED)?[-_ ]*PRIVATE[-_ ]*KEY\b|openssh-key-v1)",
    re.IGNORECASE,
)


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
    protocol_properties: dict[str, Any] | None
    crypto_functions: list[str] | None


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
        line = item.get("line")
        locations.append(Location(path=item["location"], line=line if isinstance(line, int) and line > 0 else None))
    return tuple(locations)


def _properties(component: dict[str, Any]) -> tuple[dict[str, str], ...]:
    values = component.get("properties", [])
    if not isinstance(values, list):
        return ()
    properties = []
    for item in values[:CBOM_PROPERTY_COUNT_CAP]:
        if not isinstance(item, dict) or not isinstance(item.get("name"), str) or not isinstance(item.get("value"), str):
            continue
        name = item["name"][:CBOM_PROPERTY_NAME_CAP]
        value = item["value"]
        if SECRET_VALUE_PATTERN.search(value):
            value = "[redacted secret-shaped value]"
        elif len(value) > CBOM_PROPERTY_VALUE_CAP:
            value = "[omitted oversized value]"
        properties.append({"name": name, "value": value})
    return tuple(properties)


def _json_depth(value: Any) -> int:
    maximum = 1
    pending = [(value, 1)]
    while pending:
        current, depth = pending.pop()
        maximum = max(maximum, depth)
        if isinstance(current, dict):
            pending.extend((item, depth + 1) for item in current.values())
        elif isinstance(current, list):
            pending.extend((item, depth + 1) for item in current)
    return maximum


def _load_json_document(path: Path) -> dict[str, Any]:
    try:
        size = path.stat().st_size
    except OSError as exc:
        raise CbomImportError(f"cannot import CBOM {path}: {exc}") from exc
    if size > CBOM_SIZE_CAP_BYTES:
        raise CbomImportError(f"cannot import CBOM {path}: input exceeds {CBOM_SIZE_CAP_BYTES} bytes")
    try:
        text = path.read_text(encoding="utf-8")
        raw = json.loads(text)
    except (OSError, UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise CbomImportError(f"cannot import CBOM {path}: {exc}") from exc
    if not isinstance(raw, dict):
        raise CbomImportError(f"cannot import CBOM {path}: input is not a CycloneDX document")
    if _json_depth(raw) > CBOM_JSON_DEPTH_CAP:
        raise CbomImportError(f"cannot import CBOM {path}: input nesting exceeds {CBOM_JSON_DEPTH_CAP} levels")
    return raw


def _crypto_properties(component: dict[str, Any]) -> dict[str, Any]:
    crypto = component.get("cryptoProperties", {})
    return crypto if isinstance(crypto, dict) else {}


def _algorithm_reference(component: dict[str, Any], components_by_ref: dict[str, dict[str, Any]], registry: Registry) -> str | None:
    crypto = _crypto_properties(component)
    references = []
    certificate = crypto.get("certificateProperties", {}) if isinstance(crypto.get("certificateProperties"), dict) else {}
    related = crypto.get("relatedCryptoMaterialProperties", {}) if isinstance(crypto.get("relatedCryptoMaterialProperties"), dict) else {}
    if certificate:
        references.extend((certificate.get("subjectPublicKeyRef"), certificate.get("signatureAlgorithmRef")))
    if related:
        references.append(related.get("algorithmRef"))
    for reference in references:
        if not isinstance(reference, str):
            continue
        target = components_by_ref.get(reference)
        if target is None:
            continue
        target_crypto = _crypto_properties(target)
        if target_crypto.get("assetType") != "algorithm":
            continue
        algorithm = _map_algorithm(target, registry)
        if algorithm != "unresolved-crypto":
            return algorithm
    return None


def _protocol_properties(crypto: dict[str, Any]) -> dict[str, Any] | None:
    value = crypto.get("protocolProperties")
    return copy.deepcopy(value) if isinstance(value, dict) else None


def _crypto_functions(crypto: dict[str, Any]) -> list[str] | None:
    algorithm_properties = crypto.get("algorithmProperties", {}) if isinstance(crypto.get("algorithmProperties"), dict) else {}
    value = algorithm_properties.get("cryptoFunctions")
    if isinstance(value, list) and all(isinstance(item, str) for item in value):
        return list(value)
    return None


def load_external_cbom(path: Path, registry: Registry) -> list[ImportedCrypto]:
    raw = _load_json_document(path)
    if raw.get("bomFormat") != "CycloneDX":
        raise CbomImportError(f"cannot import CBOM {path}: input is not a CycloneDX document")
    if raw.get("specVersion") != "1.6":
        raise CbomImportError(f"cannot import CBOM {path}: specVersion must be 1.6")
    components = raw.get("components", [])
    if not isinstance(components, list):
        raise CbomImportError(f"cannot import CBOM {path}: components must be a list")
    if len(components) > CBOM_COMPONENT_CAP:
        raise CbomImportError(f"cannot import CBOM {path}: component count exceeds {CBOM_COMPONENT_CAP}")

    crypto_components = [
        component
        for component in components
        if isinstance(component, dict) and component.get("type") == "cryptographic-asset"
    ]
    components_by_ref = {
        component["bom-ref"]: component
        for component in crypto_components
        if isinstance(component.get("bom-ref"), str)
    }
    try:
        document_key = hashlib.sha256(path.resolve().as_posix().encode()).hexdigest()[:12]
    except OSError:
        document_key = hashlib.sha256(path.as_posix().encode()).hexdigest()[:12]

    imported = []
    for index, component in enumerate(crypto_components):
        crypto = _crypto_properties(component)
        asset_type = str(crypto.get("assetType", "algorithm"))
        algorithm = _algorithm_reference(component, components_by_ref, registry) or _map_algorithm(component, registry)
        entry = registry.entries.get(algorithm)
        function = entry.function if entry else "other"
        locations = _occurrences(component)
        bom_ref = str(component.get("bom-ref") or f"external-crypto:{document_key}:{index}")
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
            protocol_properties=_protocol_properties(crypto),
            crypto_functions=_crypto_functions(crypto),
        ))
    return imported


def _normalized_import_path(path: str, scan_root: Path) -> str:
    cleaned = path
    if cleaned.startswith("file://"):
        cleaned = unquote(urlsplit(cleaned).path)
    elif cleaned.startswith("./"):
        cleaned = cleaned[2:]
    candidate = Path(cleaned)
    if candidate.is_absolute():
        try:
            return candidate.resolve().relative_to(scan_root.resolve()).as_posix()
        except (OSError, ValueError):
            return candidate.as_posix()
    return candidate.as_posix()


def _format_location(path: str, line: int | None) -> str:
    return f"{path}:{line}" if line is not None else path


def _imported_id_key(item: ImportedCrypto, primary: Location | None) -> str:
    line = primary.line if primary is not None else None
    return f"{item.algorithm}:{item.bom_ref}:{item.source_path}:{line if line is not None else 'no-line'}"


def _finding(item: ImportedCrypto, scan_root: Path) -> Finding:
    locations = [
        Location(path=_normalized_import_path(location.path, scan_root), line=location.line)
        for location in item.locations
    ]
    primary_path = locations[0].path if locations else item.bom_ref
    primary = locations[0] if locations else None
    rule_id = f"shl.cbom.{item.class_name.lower()}.{item.algorithm.replace('-', '_')}"
    evidence_location = _format_location(primary.path, primary.line) if primary else item.source_path
    return Finding(
        id=stable_finding_id(rule_id, primary_path, _imported_id_key(item, primary)),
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
        cbom_asset_type=item.asset_type,
        cbom_protocol_properties=copy.deepcopy(item.protocol_properties) if item.protocol_properties is not None else None,
        cbom_crypto_functions=list(item.crypto_functions) if item.crypto_functions is not None else None,
        cbom_source_path=item.source_path,
    )


def _dedup_key(finding: Finding) -> set[tuple[str, str]]:
    return {(finding.algorithm, location.path) for location in finding.locations}


def _imported_location_keys(finding: Finding) -> set[tuple[str, str | None, str | None, str | None, int | None]]:
    source = finding.cbom_source_path
    reference = finding.bom_ref
    if not finding.locations:
        return {(finding.algorithm, reference, source, None, None)}
    return {
        (finding.algorithm, reference, source, location.path, location.line)
        for location in finding.locations
    }


def merge_external_cbom(result: ScanResult, imported: list[ImportedCrypto]) -> int:
    scan_root = Path(result.scan_root)
    native_keys = set()
    imported_keys = set()
    for finding in result.findings:
        if finding.bom_ref is None:
            native_keys.update(_dedup_key(finding))
        else:
            imported_keys.update(_imported_location_keys(finding))
    inventory_keys = {
        (item.algorithm, item.function, location.path, location.line, item.crate, item.version)
        for item in result.inventory
        for location in item.locations
    }
    merged = 0
    for item in sorted(imported, key=lambda value: (value.algorithm, value.bom_ref, value.source_path)):
        finding = _finding(item, scan_root)
        if not finding.locations:
            locationless_key = (finding.algorithm, finding.bom_ref, finding.cbom_source_path, None, None)
            if locationless_key in imported_keys:
                continue
        else:
            unique_locations = []
            seen_locations = set()
            for location in finding.locations:
                import_key = (finding.algorithm, finding.bom_ref, finding.cbom_source_path, location.path, location.line)
                if (finding.algorithm, location.path) in native_keys or import_key in imported_keys or import_key in seen_locations:
                    continue
                seen_locations.add(import_key)
                unique_locations.append(location)
            if not unique_locations:
                continue
            if len(unique_locations) != len(finding.locations):
                finding.locations = unique_locations
                primary = unique_locations[0]
                finding.id = stable_finding_id(finding.rule_id, primary.path, _imported_id_key(item, primary))
                finding.evidence = [Evidence(
                    source="CBOM",
                    location=_format_location(primary.path, primary.line),
                    note=f"imported cryptographic asset {item.name}",
                )]
        result.findings.append(finding)
        imported_keys.update(_imported_location_keys(finding))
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
            key = (finding.algorithm, finding.function, "", None, None, None)
            if key not in inventory_keys:
                result.inventory.append(InventoryItem(algorithm=finding.algorithm, function=finding.function, ecosystem="external"))
                inventory_keys.add(key)
    return merged
