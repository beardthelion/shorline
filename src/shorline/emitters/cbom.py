from __future__ import annotations

import json
from collections import defaultdict
from urllib.parse import quote

from shorline.models import Finding, InventoryItem, ScanResult

PURL_TYPE = {"rust": "cargo", "go": "golang", "npm": "npm", "pypi": "pypi"}


def package_purl(ecosystem: str, name: str, version: str | None) -> str:
    safe = "/" if ecosystem in {"go", "npm"} else ""
    encoded_name = quote(name, safe=safe)
    if not version or version == "unknown":
        return f"pkg:{PURL_TYPE.get(ecosystem, 'cargo')}/{encoded_name}"
    return f"pkg:{PURL_TYPE.get(ecosystem, 'cargo')}/{encoded_name}@{quote(version, safe='')}"

PRIMITIVE_BY_FUNCTION = {
    "key-establishment": "key-agree",
    "signature": "signature",
    "hash": "hash",
    "mac": "mac",
    "kdf": "kdf",
    "aead": "ae",
    "block-cipher": "block-cipher",
    "stream-cipher": "stream-cipher",
    "kem": "kem",
    "pke": "pke",
    "drbg": "drbg",
    "other": "other",
}


def _crypto_functions(finding: Finding) -> list[str]:
    text = " ".join([finding.note, *(item.note for item in finding.evidence)]).lower()
    if finding.function == "signature":
        functions = []
        if "sign" in text:
            functions.append("sign")
        if "verify" in text:
            functions.append("verify")
        return functions or ["sign", "verify"]
    if finding.function == "hash":
        return ["digest"]
    if finding.function == "mac":
        return ["tag"]
    if finding.function == "kdf":
        return ["keyderive"]
    if finding.function == "kem":
        return ["encapsulate", "decapsulate"]
    if finding.function in {"aead", "block-cipher", "stream-cipher", "pke", "key-establishment"}:
        return ["encrypt", "decrypt"]
    return []


def _properties(finding: Finding | None) -> list[dict[str, str]]:
    if finding is None:
        return []
    values = {
        "shorline:class": finding.class_name,
        "shorline:exposure": finding.exposure,
        "shorline:severity": finding.severity,
        "shorline:confidence": finding.confidence,
        "shorline:context": finding.context,
    }
    if finding.agility:
        values["shorline:agility"] = ",".join(finding.agility)
    return [{"name": name, "value": value} for name, value in sorted(values.items())]


def _occurrences(item: InventoryItem) -> list[dict[str, object]]:
    occurrences = []
    for location in item.locations:
        occurrence: dict[str, object] = {"location": location.path}
        if location.line:
            occurrence["line"] = location.line
        if location.snippet:
            occurrence["additionalContext"] = location.snippet[:200]
        occurrences.append(occurrence)
    return occurrences


def _inventory_matches(item: InventoryItem, finding: Finding) -> bool:
    if item.algorithm != finding.algorithm:
        return False
    if not item.locations and not finding.locations:
        return True
    return any(
        item_location.path == location.path and item_location.line == location.line
        for item_location in item.locations
        for location in finding.locations
    )


def _algorithm_properties(
    function: str,
    finding: Finding | None,
    registry_entries: dict[str, object],
    algorithm: str,
) -> dict[str, object]:
    entry = registry_entries.get(algorithm)
    registry_function = getattr(entry, "function", None)
    properties: dict[str, object] = {
        "primitive": PRIMITIVE_BY_FUNCTION.get(str(registry_function or function), "other"),
    }
    for registry_name, cbom_name in (
        ("parameter_set", "parameterSetIdentifier"),
        ("curve", "curve"),
        ("classical_security_level", "classicalSecurityLevel"),
        ("nist_quantum_security_level", "nistQuantumSecurityLevel"),
    ):
        value = getattr(entry, registry_name, None)
        if value is not None:
            properties[cbom_name] = value
    if finding is not None:
        functions = _crypto_functions(finding)
        if functions:
            properties["cryptoFunctions"] = functions
    return properties


def _crypto_component(
    *,
    algorithm: str,
    function: str,
    locations: list,
    crate: str | None,
    ecosystem: str = "rust",
    version: str | None,
    finding: Finding | None,
    registry_entries: dict[str, object],
    bom_ref: str,
) -> dict[str, object]:
    is_protocol = finding is not None and finding.class_name in {"Q3", "Q4"}
    crypto_properties: dict[str, object] = {"assetType": "protocol" if is_protocol else "algorithm"}
    if is_protocol:
        crypto_properties["protocolProperties"] = {"type": "tls"}
    else:
        crypto_properties["algorithmProperties"] = _algorithm_properties(function, finding, registry_entries, algorithm)
    item = InventoryItem(algorithm=algorithm, function=function, locations=locations, crate=crate, version=version, ecosystem=ecosystem)
    component: dict[str, object] = {
        "type": "cryptographic-asset",
        "bom-ref": bom_ref,
        "name": algorithm,
        "cryptoProperties": crypto_properties,
        "evidence": {"occurrences": _occurrences(item)},
    }
    properties = _properties(finding)
    if finding is not None:
        properties.append({"name": "shorline:finding_id", "value": finding.id})
        if finding.bom_ref is not None:
            properties.append({"name": "shorline:imported_bom_ref", "value": finding.bom_ref})
        properties.sort(key=lambda item: item["name"])
    if finding is not None and finding.cbom_properties:
        existing = {(item["name"], item["value"]) for item in properties}
        for item in finding.cbom_properties:
            key = (item.get("name"), item.get("value"))
            if key[0] is not None and key[1] is not None and key not in existing:
                properties.append({"name": key[0], "value": key[1]})
                existing.add(key)
        properties.sort(key=lambda item: (item["name"], item["value"]))
    if properties:
        component["properties"] = properties
    return component


def render_cbom(result: ScanResult) -> str:
    components: list[dict[str, object]] = []
    used_bom_refs: set[str] = set()

    def unique_bom_ref(base: str, disambiguator: str) -> str:
        candidate = base
        if candidate in used_bom_refs:
            candidate = f"{base}:{disambiguator}"
        suffix = 2
        while candidate in used_bom_refs:
            candidate = f"{base}:{disambiguator}:{suffix}"
            suffix += 1
        used_bom_refs.add(candidate)
        return candidate

    grouped_libraries: dict[tuple[str, str | None, str], list[InventoryItem]] = defaultdict(list)
    for item in result.inventory:
        if item.crate is not None:
            grouped_libraries[(item.crate, item.version, item.ecosystem)].append(item)
    for (crate, version, ecosystem), items in sorted(grouped_libraries.items(), key=lambda item: (item[0][0], item[0][1] or "", item[0][2])):
        bom_ref = unique_bom_ref(
            f"library:{crate}:{version or 'unknown'}" if ecosystem == "rust" else f"library:{ecosystem}:{crate}:{version or 'unknown'}",
            f"{ecosystem}:{crate}",
        )
        locations = []
        seen_locations = set()
        for item in items:
            for location in item.locations:
                key = (location.path, location.line, location.end_line)
                if key not in seen_locations:
                    locations.append(location)
                    seen_locations.add(key)
        library_item = InventoryItem(algorithm="", function="", locations=locations, crate=crate, version=version, ecosystem=ecosystem)
        components.append(
            {
                "type": "library",
                "bom-ref": bom_ref,
                "name": crate,
                **({"version": version} if version else {}),
                "evidence": {"occurrences": _occurrences(library_item)},
                "purl": package_purl(ecosystem, crate, version),
            }
        )

    consumed_inventory: set[int] = set()
    for finding in sorted(result.findings, key=lambda item: item.sort_key()):
        inventory_indices = [
            index
            for index, item in enumerate(result.inventory)
            if index not in consumed_inventory and _inventory_matches(item, finding)
        ]
        inventory = result.inventory[inventory_indices[0]] if inventory_indices else None
        consumed_inventory.update(inventory_indices)
        crate = finding.crate or (inventory.crate if inventory else None)
        version = inventory.version if inventory else None
        components.append(
            _crypto_component(
                algorithm=finding.algorithm,
                function=finding.function,
                locations=finding.locations,
                crate=crate,
                version=version,
                ecosystem=finding.ecosystem if finding else "rust",
                finding=finding,
                registry_entries=result.registry_entries,
                bom_ref=unique_bom_ref(finding.bom_ref or f"crypto:{finding.id}", finding.id),
            )
        )

    grouped_inventory: dict[tuple[str, str | None, str | None, str, str], list[InventoryItem]] = defaultdict(list)
    for index, item in enumerate(result.inventory):
        if index not in consumed_inventory:
            grouped_inventory[(item.algorithm, item.crate, item.version, item.function, item.ecosystem)].append(item)

    for (algorithm, crate, version, function, ecosystem), items in sorted(
        grouped_inventory.items(),
        key=lambda item: (item[0][0], item[0][1] or "", item[0][2] or "", item[0][3], item[0][4]),
    ):
        locations = [location for item in items for location in item.locations]
        components.append(
            _crypto_component(
                algorithm=algorithm,
                function=function,
                locations=locations,
                crate=crate,
                version=version,
                ecosystem=ecosystem,
                finding=None,
                registry_entries=result.registry_entries,
                bom_ref=unique_bom_ref(
                    f"crypto-inventory:{algorithm}:{crate or 'source'}:{version or 'unversioned'}:{function}" if ecosystem == "rust" else f"crypto-inventory:{ecosystem}:{algorithm}:{crate or 'source'}:{version or 'unversioned'}:{function}",
                    algorithm,
                ),
            )
        )

    document = {
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {
            "tools": [
                {
                    "name": "shorline",
                    "version": result.versions.get("tool", "unknown"),
                }
            ]
        },
        "components": components,
    }
    return json.dumps(document, sort_keys=True, indent=2) + "\n"
