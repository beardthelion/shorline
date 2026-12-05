from __future__ import annotations

import json
from collections import defaultdict

from shorline.models import Finding, InventoryItem, ScanResult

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


def render_cbom(result: ScanResult) -> str:
    findings_by_key: dict[tuple[str, str | None], list[Finding]] = defaultdict(list)
    for finding in result.findings:
        inventory = next((item for item in result.inventory if item.algorithm == finding.algorithm and item.locations == finding.locations), None)
        findings_by_key[(finding.algorithm, inventory.crate if inventory else None)].append(finding)

    components: list[dict[str, object]] = []
    grouped_libraries: dict[tuple[str, str | None], list[InventoryItem]] = defaultdict(list)
    for item in result.inventory:
        if item.crate is not None:
            grouped_libraries[(item.crate, item.version)].append(item)
    for (crate, version), items in sorted(grouped_libraries.items(), key=lambda item: (item[0][0], item[0][1] or "")):
        bom_ref = f"library:{crate}:{version or 'unknown'}"
        locations = []
        seen_locations = set()
        for item in items:
            for location in item.locations:
                key = (location.path, location.line, location.end_line)
                if key not in seen_locations:
                    locations.append(location)
                    seen_locations.add(key)
        library_item = InventoryItem(algorithm="", function="", locations=locations, crate=crate, version=version)
        components.append(
            {
                "type": "library",
                "bom-ref": bom_ref,
                "name": crate,
                **({"version": version} if version else {}),
                "evidence": {"occurrences": _occurrences(library_item)},
            }
        )

    grouped_inventory: dict[tuple[str, str | None, str | None], list[InventoryItem]] = defaultdict(list)
    for item in result.inventory:
        grouped_inventory[(item.algorithm, item.crate, item.version)].append(item)

    for (algorithm, crate, version), items in sorted(grouped_inventory.items(), key=lambda item: (item[0][0], item[0][1] or "", item[0][2] or "")):
        locations = [location for item in items for location in item.locations]
        related_findings = findings_by_key.get((algorithm, crate), [])
        primary = related_findings[0] if related_findings else None
        pseudo_item = InventoryItem(algorithm=algorithm, function=items[0].function, locations=locations, crate=crate, version=version)
        is_protocol = primary is not None and primary.class_name in {"Q3", "Q4"}
        crypto_properties: dict[str, object] = {"assetType": "protocol" if is_protocol else "algorithm"}
        if is_protocol:
            crypto_properties["protocolProperties"] = {"type": "tls"}
        else:
            algorithm_properties: dict[str, object] = {
                "primitive": PRIMITIVE_BY_FUNCTION.get(items[0].function, "other"),
                "executionEnvironment": "software-plain-ram",
                "implementationPlatform": "generic",
            }
            if primary is not None:
                functions = _crypto_functions(primary)
                if functions:
                    algorithm_properties["cryptoFunctions"] = functions
                if primary.algorithm.startswith(("rsa", "ecdsa", "ed", "x25519", "x448", "ecdh", "finite-field", "ecies")):
                    algorithm_properties["nistQuantumSecurityLevel"] = 0
            crypto_properties["algorithmProperties"] = algorithm_properties
        bom_ref = f"crypto:{algorithm}:{crate or 'source'}:{version or 'unversioned'}"
        component: dict[str, object] = {
            "type": "cryptographic-asset",
            "bom-ref": bom_ref,
            "name": algorithm,
            "cryptoProperties": crypto_properties,
            "evidence": {"occurrences": _occurrences(pseudo_item)},
        }
        properties = _properties(primary)
        if properties:
            component["properties"] = properties
        components.append(component)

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
