import json
from pathlib import Path

import pytest
from jsonschema import validators

from shorline.cbom_import import CbomImportError, load_external_cbom, merge_external_cbom
from shorline.cli import main
from shorline.emitters.cbom import render_cbom
from shorline.emitters.sarif import render_sarif
from shorline.models import Evidence, Finding, Location, ScanResult
from shorline.scanner import load_scan_data

ROOT = Path(__file__).resolve().parents[1]


def validate(instance, schema_path):
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    validator_cls = validators.validator_for(schema)
    validator_cls(schema).validate(instance)


def empty_result():
    registry = load_scan_data()[0]
    return ScanResult(
        versions={"tool": "test", "taxonomy": "0", "registry": registry.version, "catalog": "0.1.0"},
        scan_root="/tmp/scan-root",
        registry_entries=registry.entries,
    )


def external_document(**overrides):
    component = {
        "type": "cryptographic-asset",
        "bom-ref": "crypto:external-ed25519",
        "name": "Ed25519",
        "cryptoProperties": {
            "assetType": "algorithm",
            "algorithmProperties": {
                "primitive": "signature",
                "cryptoFunctions": ["sign"],
            },
        },
        "evidence": {"occurrences": [{"location": "src/identity.py", "line": 7}]},
        "properties": [{"name": "external:tool", "value": "synthetic"}],
    }
    component.update(overrides)
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "components": [component],
    }


def write_cbom(path, document):
    path.write_text(json.dumps(document))
    return path


def test_valid_external_cbom_merges_and_preserves_component_metadata(tmp_path):
    path = write_cbom(tmp_path / "external.cbom.json", external_document())
    registry = load_scan_data()[0]
    result = empty_result()

    imported = load_external_cbom(path, registry)
    merge_external_cbom(result, imported)

    finding = result.findings[0]
    assert finding.algorithm == "ed25519"
    assert finding.class_name == "Q6"
    assert finding.confidence == "medium"
    assert finding.evidence[0].source == "CBOM"
    assert finding.bom_ref == "crypto:external-ed25519"
    assert result.inventory[0].algorithm == "ed25519"

    cbom = json.loads(render_cbom(result))
    validate(cbom, ROOT / "tests" / "schemas" / "bom-1.6.schema.json")
    asset = next(component for component in cbom["components"] if component["type"] == "cryptographic-asset")
    assert asset["bom-ref"] == "crypto:external-ed25519"
    assert {"name": "external:tool", "value": "synthetic"} in asset["properties"]
    assert asset["evidence"]["occurrences"][0]["location"] == "src/identity.py"
    assert asset["cryptoProperties"]["algorithmProperties"]["cryptoFunctions"] == ["sign"]
    native_finding = finding.to_dict()
    assert native_finding["bom_ref"] == "crypto:external-ed25519"
    assert native_finding["cbom_asset_type"] == "algorithm"
    assert native_finding["cbom_crypto_functions"] == ["sign"]
    assert {"name": "external:tool", "value": "synthetic"} in native_finding["cbom_properties"]

    sarif = json.loads(render_sarif(result))
    validate(sarif, ROOT / "tests" / "schemas" / "sarif-schema-2.1.0.json")


def test_cbom_without_locations_has_low_confidence(tmp_path):
    document = external_document()
    del document["components"][0]["evidence"]
    path = write_cbom(tmp_path / "external.cbom.json", document)

    imported = load_external_cbom(path, load_scan_data()[0])

    assert imported[0].confidence == "low"
    assert imported[0].locations == ()


def test_imported_findings_deduplicate_against_native_algorithm_and_path(tmp_path):
    path = write_cbom(tmp_path / "external.cbom.json", external_document())
    registry = load_scan_data()[0]
    result = empty_result()
    native_location = Location(path="src/identity.py", line=7)
    result.findings.append(Finding(
        id="shl-native",
        rule_id="shl.native.q6.ed25519",
        class_name="Q6",
        agility=[],
        exposure="forgery-later",
        severity="medium",
        confidence="high",
        algorithm="ed25519",
        function="signature",
        locations=[native_location],
        evidence=[Evidence(source="D3", location="src/identity.py:7", note="native use")],
        context="undeclared",
        refs=[],
        note="native Ed25519 use",
    ))

    merge_external_cbom(result, load_external_cbom(path, registry))

    assert [finding.id for finding in result.findings] == ["shl-native"]


def test_malformed_json_and_non_cbom_are_fail_closed(tmp_path):
    malformed = tmp_path / "bad.json"
    malformed.write_text("{")
    with pytest.raises(CbomImportError):
        load_external_cbom(malformed, load_scan_data()[0])

    wrong = write_cbom(tmp_path / "wrong.json", {"bomFormat": "not-cyclonedx", "components": []})
    with pytest.raises(CbomImportError):
        load_external_cbom(wrong, load_scan_data()[0])

    wrong_version = write_cbom(tmp_path / "wrong-version.json", {"bomFormat": "CycloneDX", "specVersion": "1.5", "components": []})
    with pytest.raises(CbomImportError):
        load_external_cbom(wrong_version, load_scan_data()[0])


def test_cli_invalid_merged_cbom_exits_two(tmp_path, capsys):
    bad = tmp_path / "bad.json"
    bad.write_text("[]")

    rc = main(["scan", str(tmp_path), "--merge-cbom", str(bad), "--json"])

    assert rc == 2
    assert "CBOM" in capsys.readouterr().err


def test_cbom_deduplication_is_location_scoped(tmp_path):
    document = external_document()
    document["components"][0]["evidence"]["occurrences"] = [
        {"location": "src/identity.py", "line": 7},
        {"location": "src/second.py", "line": 9},
    ]
    path = write_cbom(tmp_path / "external.cbom.json", document)
    registry = load_scan_data()[0]
    result = empty_result()
    result.findings.append(Finding(
        id="shl-native",
        rule_id="shl.native.q6.ed25519",
        class_name="Q6",
        agility=[],
        exposure="forgery-later",
        severity="medium",
        confidence="high",
        algorithm="ed25519",
        function="signature",
        locations=[Location(path="src/identity.py", line=7)],
        evidence=[Evidence(source="D3", location="src/identity.py:7", note="native use")],
        context="undeclared",
        refs=[],
        note="native Ed25519 use",
    ))

    merge_external_cbom(result, load_external_cbom(path, registry))

    imported = next(finding for finding in result.findings if finding.id != "shl-native")
    assert [location.path for location in imported.locations] == ["src/second.py"]
    assert imported.refs


def test_locationless_import_does_not_emit_duplicate_cbom_assets(tmp_path):
    document = external_document()
    del document["components"][0]["evidence"]
    path = write_cbom(tmp_path / "external.cbom.json", document)
    result = empty_result()

    merge_external_cbom(result, load_external_cbom(path, load_scan_data()[0]))
    cbom = json.loads(render_cbom(result))

    assets = [
        component for component in cbom["components"]
        if component["type"] == "cryptographic-asset" and component["name"] == "ed25519"
    ]
    assert len(assets) == 1


def test_key_establishment_and_protocol_assets_keep_taxonomy_distinction(tmp_path):
    document = external_document()
    key_component = document["components"][0]
    key_component.update({
        "bom-ref": "crypto:x25519",
        "name": "X25519",
        "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {"primitive": "key-agree"}},
    })
    protocol_component = dict(key_component)
    protocol_component.update({
        "bom-ref": "protocol:x25519",
        "cryptoProperties": {"assetType": "protocol", "protocolProperties": {"type": "tls", "variant": "X25519"}},
        "evidence": {"occurrences": [{"location": "src/tls.py", "line": 3}]},
    })
    document["components"] = [key_component, protocol_component]
    path = write_cbom(tmp_path / "external.cbom.json", document)
    result = empty_result()

    merge_external_cbom(result, load_external_cbom(path, load_scan_data()[0]))
    by_ref = {finding.bom_ref: finding for finding in result.findings}

    assert by_ref["crypto:x25519"].class_name == "Q2"
    assert by_ref["protocol:x25519"].class_name == "Q3"


def test_duplicate_imported_bom_refs_are_unique_in_emitted_cbom(tmp_path):
    document = external_document()
    first = document["components"][0]
    second = dict(first)
    second["evidence"] = {"occurrences": [{"location": "src/other.py", "line": 11}]}
    document["components"] = [first, second]
    path = write_cbom(tmp_path / "external.cbom.json", document)
    result = empty_result()

    merge_external_cbom(result, load_external_cbom(path, load_scan_data()[0]))
    cbom = json.loads(render_cbom(result))
    refs = [component["bom-ref"] for component in cbom["components"]]

    assert len(refs) == len(set(refs))
    assert "crypto:external-ed25519" in refs
    assert "crypto:external-ed25519:2" in refs
    assert render_cbom(result) == render_cbom(result)
    assert all(
        {"name": "shorline:imported_bom_ref", "value": "crypto:external-ed25519"} in component.get("properties", [])
        for component in cbom["components"]
        if component["type"] == "cryptographic-asset"
    )


def test_repeated_locationless_import_is_not_duplicated(tmp_path):
    document = external_document()
    del document["components"][0]["evidence"]
    path = write_cbom(tmp_path / "external.cbom.json", document)
    registry = load_scan_data()[0]
    result = empty_result()

    merge_external_cbom(result, load_external_cbom(path, registry))
    merge_external_cbom(result, load_external_cbom(path, registry))

    assert len(result.findings) == 1
    assert len(result.inventory) == 1


def test_generic_algorithm_names_do_not_guess_parameter_sets(tmp_path):
    document = external_document()
    rsa_component = document["components"][0]
    rsa_component.update({
        "bom-ref": "crypto:rsa-generic",
        "name": "RSA",
        "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {}},
    })
    aes_component = dict(rsa_component)
    aes_component.update({"bom-ref": "crypto:aes-generic", "name": "AES"})
    document["components"] = [rsa_component, aes_component]
    path = write_cbom(tmp_path / "external.cbom.json", document)

    imported = load_external_cbom(path, load_scan_data()[0])

    assert {item.name: item.algorithm for item in imported} == {
        "RSA": "unresolved-crypto",
        "AES": "unresolved-crypto",
    }


def test_rsa_primitive_selects_signature_or_key_transport(tmp_path):
    document = external_document()
    signature = document["components"][0]
    signature.update({
        "bom-ref": "crypto:rsa-sign",
        "name": "RSA",
        "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {"primitive": "signature"}},
    })
    transport = dict(signature)
    transport.update({
        "bom-ref": "crypto:rsa-transport",
        "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {"primitive": "pke"}},
    })
    document["components"] = [signature, transport]
    path = write_cbom(tmp_path / "external.cbom.json", document)

    imported = load_external_cbom(path, load_scan_data()[0])

    assert [item.algorithm for item in imported] == ["rsa-sign", "rsa-key-transport"]


def test_occurrence_without_line_omits_line_everywhere(tmp_path):
    document = external_document()
    document["components"][0]["evidence"]["occurrences"] = [{"location": "src/no_line.py"}]
    path = write_cbom(tmp_path / "external.cbom.json", document)
    result = empty_result()

    merge_external_cbom(result, load_external_cbom(path, load_scan_data()[0]))
    finding = result.findings[0]

    assert finding.locations[0].line is None
    assert finding.evidence[0].location == "src/no_line.py"
    native = finding.to_dict()
    assert native["locations"] == [{"path": "src/no_line.py"}]
    cbom = json.loads(render_cbom(result))
    asset = next(component for component in cbom["components"] if component["type"] == "cryptographic-asset")
    assert asset["evidence"]["occurrences"] == [{"location": "src/no_line.py"}]
    sarif = json.loads(render_sarif(result))
    physical = sarif["runs"][0]["results"][0]["locations"][0]["physicalLocation"]
    assert physical["artifactLocation"]["uri"] == "src/no_line.py"
    assert "region" not in physical
    validate(sarif, ROOT / "tests" / "schemas" / "sarif-schema-2.1.0.json")


def test_import_path_normalization_variants(tmp_path):
    scan_root = tmp_path / "scan root"
    scan_root.mkdir()
    inside = scan_root / "src" / "inside.py"
    outside = tmp_path / "outside.py"
    locations = [
        {"location": inside.as_uri(), "line": 1},
        {"location": "./src/dot.py", "line": 2},
        {"location": ".hidden/secret.py", "line": 3},
        {"location": inside.as_posix(), "line": 4},
        {"location": outside.as_posix(), "line": 5},
        {"location": "../outside-relative.py", "line": 6},
    ]
    document = external_document()
    document["components"][0]["evidence"]["occurrences"] = locations
    path = write_cbom(tmp_path / "external.cbom.json", document)
    registry = load_scan_data()[0]
    result = empty_result()
    result.scan_root = scan_root.as_posix()

    merge_external_cbom(result, load_external_cbom(path, registry))

    assert [location.path for location in result.findings[0].locations] == [
        "src/inside.py",
        "src/dot.py",
        ".hidden/secret.py",
        "src/inside.py",
        outside.as_posix(),
        "../outside-relative.py",
    ]


def test_native_dedupe_accepts_dot_file_uri_and_absolute_path_variants(tmp_path):
    scan_root = tmp_path / "scan-root"
    scan_root.mkdir()
    inside = scan_root / "src" / "identity.py"
    variants = ["./src/identity.py", inside.as_uri(), inside.as_posix()]
    registry = load_scan_data()[0]
    for location_text in variants:
        document = external_document()
        document["components"][0]["evidence"]["occurrences"] = [{"location": location_text, "line": 7}]
        path = write_cbom(tmp_path / "external.cbom.json", document)
        result = empty_result()
        result.scan_root = scan_root.as_posix()
        result.findings.append(Finding(
            id="shl-native",
            rule_id="shl.native.q6.ed25519",
            class_name="Q6",
            agility=[],
            exposure="forgery-later",
            severity="medium",
            confidence="high",
            algorithm="ed25519",
            function="signature",
            locations=[Location(path="src/identity.py", line=7)],
            evidence=[Evidence(source="D3", location="src/identity.py:7", note="native use")],
            context="undeclared",
            refs=[],
            note="native Ed25519 use",
        ))

        assert merge_external_cbom(result, load_external_cbom(path, registry)) == 0
        assert [finding.id for finding in result.findings] == ["shl-native"]


def test_distinct_imported_lines_and_repeated_import_dedupe_correctly(tmp_path):
    document = external_document()
    first = document["components"][0]
    first["evidence"] = {"occurrences": [{"location": "src/same.py", "line": 3}]}
    second = dict(first)
    second["bom-ref"] = "crypto:external-ed25519-second"
    second["evidence"] = {"occurrences": [{"location": "src/same.py", "line": 9}]}
    document["components"] = [first, second]
    path = write_cbom(tmp_path / "external.cbom.json", document)
    registry = load_scan_data()[0]
    result = empty_result()

    assert merge_external_cbom(result, load_external_cbom(path, registry)) == 2
    lines = sorted(location.line for finding in result.findings for location in finding.locations)
    assert lines == [3, 9]
    assert len({finding.id for finding in result.findings}) == 2

    assert merge_external_cbom(result, load_external_cbom(path, registry)) == 0
    assert len(result.findings) == 2


def test_locationless_bom_ref_collision_across_source_documents_is_not_dropped(tmp_path):
    first_path = write_cbom(tmp_path / "one.cbom.json", external_document())
    second_path = write_cbom(tmp_path / "two.cbom.json", external_document())
    for path in (first_path, second_path):
        document = json.loads(path.read_text())
        del document["components"][0]["evidence"]
        path.write_text(json.dumps(document))
    registry = load_scan_data()[0]
    result = empty_result()

    merge_external_cbom(result, load_external_cbom(first_path, registry))
    merge_external_cbom(result, load_external_cbom(second_path, registry))

    assert len(result.findings) == 2
    assert len({finding.id for finding in result.findings}) == 2


def test_fallback_bom_refs_are_namespaced_by_source_document(tmp_path):
    document = external_document()
    del document["components"][0]["bom-ref"]
    first_path = write_cbom(tmp_path / "one.cbom.json", document)
    second_path = write_cbom(tmp_path / "two.cbom.json", document)
    registry = load_scan_data()[0]

    first = load_external_cbom(first_path, registry)[0].bom_ref
    second = load_external_cbom(second_path, registry)[0].bom_ref

    assert first != second
    assert first.startswith("external-crypto:")
    assert second.startswith("external-crypto:")


def test_certificate_and_related_material_algorithm_references_resolve_in_same_bom(tmp_path):
    algorithm_component = {
        "type": "cryptographic-asset",
        "bom-ref": "algorithm:ed25519",
        "name": "Ed25519",
        "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {"primitive": "signature"}},
    }
    certificate = {
        "type": "cryptographic-asset",
        "bom-ref": "certificate:device",
        "name": "device certificate",
        "cryptoProperties": {
            "assetType": "certificate",
            "certificateProperties": {"subjectPublicKeyRef": "algorithm:ed25519"},
        },
    }
    related = {
        "type": "cryptographic-asset",
        "bom-ref": "material:private-key",
        "name": "device private key",
        "cryptoProperties": {
            "assetType": "related-crypto-material",
            "relatedCryptoMaterialProperties": {"type": "private-key", "algorithmRef": "algorithm:ed25519"},
        },
    }
    document = external_document()
    document["components"] = [algorithm_component, certificate, related]
    path = write_cbom(tmp_path / "external.cbom.json", document)

    imported = load_external_cbom(path, load_scan_data()[0])
    by_ref = {item.bom_ref: item for item in imported}

    assert by_ref["certificate:device"].algorithm == "ed25519"
    assert by_ref["material:private-key"].algorithm == "ed25519"


def test_signature_algorithm_ref_is_resolved_when_public_key_ref_is_absent(tmp_path):
    algorithm_component = {
        "type": "cryptographic-asset",
        "bom-ref": "algorithm:sha1-rsa",
        "name": "sha1WithRSAEncryption",
        "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {"primitive": "signature"}},
    }
    certificate = {
        "type": "cryptographic-asset",
        "bom-ref": "certificate:legacy",
        "name": "legacy certificate",
        "cryptoProperties": {
            "assetType": "certificate",
            "certificateProperties": {"signatureAlgorithmRef": "algorithm:sha1-rsa"},
        },
    }
    document = external_document()
    document["components"] = [algorithm_component, certificate]
    path = write_cbom(tmp_path / "external.cbom.json", document)

    imported = load_external_cbom(path, load_scan_data()[0])
    by_ref = {item.bom_ref: item for item in imported}

    assert by_ref["certificate:legacy"].algorithm == "rsa-sign"


def test_secret_shaped_and_oversized_imported_properties_are_redacted_or_capped(tmp_path):
    secret = "-----BEGIN RSA PRIVATE KEY-----\nMIIBOg==\n-----END RSA PRIVATE KEY-----"
    properties = [
        {"name": "ordinary", "value": "kept"},
        {"name": "secret", "value": secret},
        {"name": "marker", "value": "contains ec-private-key material"},
        {"name": "oversized", "value": "x" * 1025},
    ]
    properties.extend({"name": f"extra:{index}", "value": "x"} for index in range(150))
    document = external_document()
    document["components"][0]["properties"] = properties
    path = write_cbom(tmp_path / "external.cbom.json", document)
    result = empty_result()

    merge_external_cbom(result, load_external_cbom(path, load_scan_data()[0]))
    finding = result.findings[0]
    by_name = {item["name"]: item["value"] for item in finding.cbom_properties}

    assert by_name["ordinary"] == "kept"
    assert by_name["secret"] == "[redacted secret-shaped value]"
    assert by_name["marker"] == "[redacted secret-shaped value]"
    assert by_name["oversized"] == "[omitted oversized value]"
    assert len(finding.cbom_properties) == 100
    rendered = json.dumps(result.to_dict()) + render_cbom(result) + render_sarif(result)
    assert "MIIBOg" not in rendered
    assert "x" * 1025 not in rendered


def test_missing_components_is_empty_merge_and_bad_component_shape_fails_closed(tmp_path):
    document = external_document()
    del document["components"]
    missing = write_cbom(tmp_path / "missing.cbom.json", document)
    registry = load_scan_data()[0]

    assert load_external_cbom(missing, registry) == []

    for name, value in (("object", {}), ("string", "crypto")):
        bad_document = external_document()
        bad_document["components"] = value
        bad_path = write_cbom(tmp_path / f"{name}.cbom.json", bad_document)
        with pytest.raises(CbomImportError, match="components must be a list"):
            load_external_cbom(bad_path, registry)


def test_cli_non_list_components_exits_two(tmp_path, capsys):
    document = external_document()
    document["components"] = {}
    bad = write_cbom(tmp_path / "bad.json", document)

    rc = main(["scan", str(tmp_path), "--merge-cbom", str(bad), "--json"])

    assert rc == 2
    assert "components must be a list" in capsys.readouterr().err


def test_deep_and_oversized_cbom_inputs_are_operational_errors(tmp_path, monkeypatch):
    deep = tmp_path / "deep.json"
    deep.write_text(
        '{"bomFormat":"CycloneDX","specVersion":"1.6","components":'
        + "[" * 100
        + "]" * 100
        + "}"
    )
    registry = load_scan_data()[0]
    with pytest.raises(CbomImportError, match="nesting exceeds|maximum recursion"):
        load_external_cbom(deep, registry)

    import shorline.cbom_import as cbom_import

    monkeypatch.setattr(cbom_import, "CBOM_SIZE_CAP_BYTES", 32)
    oversized = write_cbom(tmp_path / "oversized.json", external_document())
    with pytest.raises(CbomImportError, match="input exceeds"):
        load_external_cbom(oversized, registry)

    monkeypatch.setattr(cbom_import, "CBOM_SIZE_CAP_BYTES", 4 * 1024 * 1024)
    monkeypatch.setattr(cbom_import, "CBOM_COMPONENT_CAP", 1)
    crowded_document = external_document()
    crowded_document["components"].append(dict(crowded_document["components"][0]))
    crowded = write_cbom(tmp_path / "crowded.json", crowded_document)
    with pytest.raises(CbomImportError, match="component count exceeds"):
        load_external_cbom(crowded, registry)


def test_two_merge_cbom_inputs_are_scanned_together(tmp_path, capsys, monkeypatch):
    import shorline.scanner as scanner_module

    monkeypatch.setattr(scanner_module, "run_semgrep", lambda *_args, **_kwargs: [])
    first_document = external_document()
    second_document = external_document()
    second_component = second_document["components"][0]
    second_component["bom-ref"] = "crypto:external-x25519"
    second_component["name"] = "X25519"
    second_component["cryptoProperties"] = {"assetType": "algorithm", "algorithmProperties": {"primitive": "key-agree"}}
    second_component["evidence"] = {"occurrences": [{"location": "src/key.py", "line": 4}]}
    first = write_cbom(tmp_path / "one.cbom.json", first_document)
    second = write_cbom(tmp_path / "two.cbom.json", second_document)
    scan_root = tmp_path / "scan"
    scan_root.mkdir()

    rc = main(["scan", str(scan_root), "--merge-cbom", str(first), "--merge-cbom", str(second), "--json"])
    output = json.loads(capsys.readouterr().out)

    assert rc in {0, 1}
    assert {finding["algorithm"] for finding in output["findings"]} == {"ed25519", "x25519"}


def test_imported_protocol_and_crypto_functions_round_trip_without_rewriting(tmp_path):
    document = external_document()
    component = document["components"][0]
    component.update({
        "bom-ref": "protocol:ssh-x25519",
        "name": "SSH X25519",
        "cryptoProperties": {
            "assetType": "protocol",
            "protocolProperties": {"type": "ssh", "version": "2.0"},
            "algorithmProperties": {"primitive": "key-agree", "cryptoFunctions": ["keyderive"]},
        },
    })
    path = write_cbom(tmp_path / "external.cbom.json", document)
    result = empty_result()

    merge_external_cbom(result, load_external_cbom(path, load_scan_data()[0]))
    finding = result.findings[0]
    rendered = result.to_dict()["findings"][0]
    cbom = json.loads(render_cbom(result))
    asset = next(item for item in cbom["components"] if item["bom-ref"] == "protocol:ssh-x25519")

    assert rendered["cbom_asset_type"] == "protocol"
    assert rendered["cbom_protocol_properties"]["type"] == "ssh"
    assert rendered["cbom_crypto_functions"] == ["keyderive"]
    assert asset["cryptoProperties"]["assetType"] == "protocol"
    assert asset["cryptoProperties"]["protocolProperties"]["type"] == "ssh"
    assert asset["cryptoProperties"]["protocolProperties"]["version"] == "2.0"
    assert asset["cryptoProperties"]["algorithmProperties"]["cryptoFunctions"] == ["keyderive"]
    validate(cbom, ROOT / "tests" / "schemas" / "bom-1.6.schema.json")


def test_imported_certificate_asset_type_round_trips(tmp_path):
    algorithm_component = {
        "type": "cryptographic-asset",
        "bom-ref": "algorithm:ed25519",
        "name": "Ed25519",
        "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {"primitive": "signature"}},
    }
    certificate = {
        "type": "cryptographic-asset",
        "bom-ref": "certificate:device",
        "name": "device certificate",
        "cryptoProperties": {
            "assetType": "certificate",
            "certificateProperties": {"subjectPublicKeyRef": "algorithm:ed25519"},
        },
    }
    document = external_document()
    document["components"] = [algorithm_component, certificate]
    path = write_cbom(tmp_path / "external.cbom.json", document)
    result = empty_result()

    merge_external_cbom(result, load_external_cbom(path, load_scan_data()[0]))
    cbom = json.loads(render_cbom(result))
    asset = next(item for item in cbom["components"] if item["bom-ref"] == "certificate:device")

    assert asset["cryptoProperties"]["assetType"] == "certificate"
    assert "algorithmProperties" not in asset["cryptoProperties"]
    validate(cbom, ROOT / "tests" / "schemas" / "bom-1.6.schema.json")
