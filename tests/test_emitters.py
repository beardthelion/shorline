import json
from pathlib import Path

from jsonschema import validators

from shorline.emitters.cbom import render_cbom
from shorline.emitters.human import render_human
from shorline.emitters.sarif import render_sarif
from shorline.models import Evidence, Finding, InventoryItem, Location, ScanResult
from shorline.registry import load_registry

ROOT = Path(__file__).resolve().parents[1]


def sample_result() -> ScanResult:
    location = Location(path="src/encrypt.rs", line=12, end_line=14, snippet="bx.seal")
    finding = Finding(
        id="shl-0123456789abcdef",
        rule_id="shl.rust.q2.crypto_box_seal",
        class_name="Q2",
        agility=["A4"],
        exposure="hndl",
        severity="high",
        confidence="high",
        algorithm="x25519",
        function="key-establishment",
        locations=[location],
        evidence=[Evidence(source="D3", location="src/encrypt.rs:12", note="crypto_box seal")],
        context="declared",
        refs=["https://www.rfc-editor.org/rfc/rfc7748"],
        note="X25519 key wrap",
        gating=True,
    )
    return ScanResult(
        versions={"tool": "0.1.0", "taxonomy": "0", "registry": "0.1.0", "catalog": "0.1.0"},
        scan_root=".",
        context_declared=True,
        findings=[finding],
        inventory=[InventoryItem(algorithm="x25519", function="key-establishment", locations=[location], crate="crypto_box", version="0.10.0")],
        registry_entries=load_registry(ROOT / "data" / "registry.toml").entries,
    )


def validate(instance, schema_path):
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    validator_cls = validators.validator_for(schema)
    validator_cls.check_schema(schema)
    validator_cls(schema).validate(instance)


def test_cbom_validates_against_cyclonedx_16_schema():
    rendered = render_cbom(sample_result())
    instance = json.loads(rendered)

    validate(instance, ROOT / "tests" / "schemas" / "bom-1.6.schema.json")

    asset = next(component for component in instance["components"] if component["type"] == "cryptographic-asset")
    assert asset["cryptoProperties"]["assetType"] == "algorithm"
    assert asset["cryptoProperties"]["algorithmProperties"]["nistQuantumSecurityLevel"] == 0
    assert {prop["name"] for prop in asset["properties"]} >= {"shorline:class", "shorline:exposure", "shorline:severity"}


def test_sarif_validates_against_210_schema():
    rendered = render_sarif(sample_result())
    instance = json.loads(rendered)

    validate(instance, ROOT / "tests" / "schemas" / "sarif-schema-2.1.0.json")

    result = instance["runs"][0]["results"][0]
    assert result["ruleId"] == "SHL-Q2"
    assert result["level"] == "error"
    assert result["partialFingerprints"]["shorlineFindingId"] == "shl-0123456789abcdef"


def test_sarif_omits_q4_unless_include_info():
    result = sample_result()
    result.findings[0].class_name = "Q4"
    result.findings[0].severity = "info"

    omitted = json.loads(render_sarif(result))
    included = json.loads(render_sarif(result, include_info=True))

    assert omitted["runs"][0].get("results", []) == []
    assert len(included["runs"][0]["results"]) == 1


def test_human_report_groups_findings_and_states_static_limits():
    rendered = render_human(sample_result())

    assert "HNDL exposure" in rendered
    assert "[Q2] high" in rendered
    assert "src/encrypt.rs:12" in rendered
    assert "static scan" in rendered
    assert "context: declared" in rendered
    assert "registry 0.1.0" in rendered


def test_cbom_protocol_asset_for_transport_finding_validates():
    result = sample_result()
    result.findings[0].class_name = "Q3"
    result.findings[0].severity = "medium"
    result.findings[0].rule_id = "shl.rust.q3.provider.reqwest"

    instance = json.loads(render_cbom(result))
    validate(instance, ROOT / "tests" / "schemas" / "bom-1.6.schema.json")
    asset = next(component for component in instance["components"] if component["type"] == "cryptographic-asset")
    assert asset["cryptoProperties"]["assetType"] == "protocol"
    assert asset["cryptoProperties"]["protocolProperties"]["type"] == "tls"


def test_cbom_sorts_inventory_with_and_without_crates():
    result = sample_result()
    result.inventory.append(InventoryItem(algorithm="x25519", function="key-establishment", crate=None, version=None))

    instance = json.loads(render_cbom(result))

    validate(instance, ROOT / "tests" / "schemas" / "bom-1.6.schema.json")


def test_cbom_emits_one_library_component_per_crate_version():
    result = sample_result()
    result.inventory.append(
        InventoryItem(
            algorithm="sha256",
            function="hash",
            locations=[Location(path="Cargo.lock", line=20)],
            crate="ring",
            version="0.17.14",
        )
    )
    result.inventory.append(
        InventoryItem(
            algorithm="x25519",
            function="key-establishment",
            locations=[Location(path="Cargo.lock", line=20)],
            crate="ring",
            version="0.17.14",
        )
    )

    instance = json.loads(render_cbom(result))

    validate(instance, ROOT / "tests" / "schemas" / "bom-1.6.schema.json")
    libraries = [component for component in instance["components"] if component.get("type") == "library" and component["name"] == "ring"]
    assert len(libraries) == 1


def test_sarif_emits_agility_rule_identity():
    result = sample_result()
    result.findings[0].class_name = "A1"
    result.findings[0].rule_id = "shl.rust.a1.hardcoded_alg"
    result.findings[0].agility = ["A1"]

    instance = json.loads(render_sarif(result))

    assert instance["runs"][0]["results"][0]["ruleId"] == "SHL-A1"
    assert instance["runs"][0]["tool"]["driver"]["rules"][0]["id"] == "SHL-A1"


def test_sarif_related_locations_keep_line_regions():
    result = sample_result()
    result.findings[0].locations.append(Location(path="src/other.rs", line=44, end_line=45))

    instance = json.loads(render_sarif(result))
    related = instance["runs"][0]["results"][0]["relatedLocations"]

    assert any(
        item["physicalLocation"]["artifactLocation"]["uri"] == "src/other.rs"
        and item["physicalLocation"]["region"]["startLine"] == 44
        and item["physicalLocation"]["region"]["endLine"] == 45
        for item in related
    )


def test_cbom_uses_registry_facts_and_omits_unobserved_platform_facts():
    from shorline.registry import load_registry

    result = sample_result()
    result.registry_entries = load_registry(ROOT / "data" / "registry.toml").entries

    instance = json.loads(render_cbom(result))
    asset = next(component for component in instance["components"] if component["type"] == "cryptographic-asset")
    properties = asset["cryptoProperties"]["algorithmProperties"]

    assert properties["curve"] == "Curve25519"
    assert properties["classicalSecurityLevel"] == 128
    assert properties["nistQuantumSecurityLevel"] == 0
    assert "cryptoFunctions" not in properties
    assert "executionEnvironment" not in properties
    assert "implementationPlatform" not in properties


def test_cbom_does_not_merge_incompatible_findings_for_one_algorithm():
    result = sample_result()
    first = result.findings[0]
    second = Finding(
        id="shl-fedcba9876543210",
        rule_id="shl.rust.q2.other_x25519",
        class_name="Q2",
        agility=[],
        exposure="hndl",
        severity="low",
        confidence="medium",
        algorithm="x25519",
        function="key-establishment",
        locations=[Location(path="src/other.rs", line=8)],
        evidence=[Evidence(source="D3", location="src/other.rs:8", note="other seal")],
        context="undeclared",
        refs=[],
        note="other x25519 use",
    )
    result.findings.append(second)
    result.inventory.append(InventoryItem(algorithm="x25519", function="key-establishment", locations=second.locations))

    instance = json.loads(render_cbom(result))
    assets = [component for component in instance["components"] if component["type"] == "cryptographic-asset" and component["name"] == "x25519"]

    assert len(assets) == 2
    assert {asset["bom-ref"] for asset in assets} == {"crypto:shl-0123456789abcdef", "crypto:shl-fedcba9876543210"}
    assert {prop["value"] for asset in assets for prop in asset.get("properties", []) if prop["name"] == "shorline:severity"} == {"high", "low"}


def test_cbom_crypto_assets_do_not_carry_library_purls():
    instance = json.loads(render_cbom(sample_result()))
    assets = [component for component in instance["components"] if component["type"] == "cryptographic-asset"]
    assert assets
    assert all("purl" not in asset for asset in assets)
    library = next(component for component in instance["components"] if component["type"] == "library")
    assert library["purl"] == "pkg:cargo/crypto_box@0.10.0"


def test_cbom_uses_ecosystem_purls():
    result = sample_result()
    result.inventory[0].ecosystem = "npm"
    result.inventory[0].crate = "jose"
    instance = json.loads(render_cbom(result))
    validate(instance, ROOT / "tests" / "schemas" / "bom-1.6.schema.json")
    library = next(component for component in instance["components"] if component["type"] == "library")
    assert library["purl"] == "pkg:npm/jose@0.10.0"


def test_rust_output_omits_default_ecosystem_and_non_rust_carries_it():
    result = sample_result()
    rendered = result.to_dict()
    assert "ecosystem" not in rendered["findings"][0]
    result.findings[0].ecosystem = "npm"
    result.inventory[0].ecosystem = "npm"
    rendered = result.to_dict()
    assert rendered["findings"][0]["ecosystem"] == "npm"
    assert rendered["inventory"][0]["ecosystem"] == "npm"


def test_cbom_encodes_scoped_npm_purl():
    result = sample_result()
    result.inventory[0].crate = "@noble/curves"
    result.inventory[0].ecosystem = "npm"
    instance = json.loads(render_cbom(result))
    library = next(component for component in instance["components"] if component["type"] == "library")
    assert library["purl"] == "pkg:npm/%40noble/curves@0.10.0"


def test_go_purl_preserves_canonical_v_version():
    result = sample_result()
    result.inventory[0].ecosystem = "go"
    result.inventory[0].crate = "golang.org/x/crypto"
    result.inventory[0].version = "v0.35.0"
    instance = json.loads(render_cbom(result))
    library = next(component for component in instance["components"] if component["type"] == "library")
    assert library["purl"] == "pkg:golang/golang.org/x/crypto@v0.35.0"


def test_unknown_versions_render_unversioned_purls():
    result = sample_result()
    result.inventory[0].ecosystem = "pypi"
    result.inventory[0].crate = "cryptography"
    result.inventory[0].version = "unknown"
    instance = json.loads(render_cbom(result))
    library = next(component for component in instance["components"] if component["type"] == "library")
    assert library["purl"] == "pkg:pypi/cryptography"
