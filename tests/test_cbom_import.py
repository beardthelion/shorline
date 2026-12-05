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
