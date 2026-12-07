from shorline.models import Evidence, Finding, Location
from shorline.rust_ast import parse_rust_source
from shorline.rust_crossfile import CryptoObservation, build_symbol_index, run_rust_crossfile


def direct_finding(rule_id, class_name, algorithm, path, line, function="key-establishment", severity="high"):
    return Finding(
        id="direct-test",
        rule_id=rule_id,
        class_name=class_name,
        agility=[],
        exposure="hndl" if class_name == "Q2" else "forgery-later",
        severity=severity,
        confidence="high",
        algorithm=algorithm,
        function=function,
        locations=[Location(path=path, line=line)],
        evidence=[Evidence(source="D3", location=f"{path}:{line}", note="direct primitive")],
        context="undeclared",
        refs=[],
        note="direct primitive",
    )


def q2_workspace():
    encrypt = parse_rust_source(
        "pub fn seal(payload: &[u8]) {\n"
        "    let sealed_box = crypto_box::ChaChaBox::new(&public_key, &secret_key);\n"
        "    sealed_box.seal(nonce, payload).unwrap();\n"
        "}\n",
        "src/encrypt.rs",
    )
    pin = parse_rust_source(
        "pub fn store_pin(pin: &[u8]) {\n"
        "    encrypt::seal(pin);\n"
        "}\n",
        "src/encrypted_pin.rs",
    )
    observation = CryptoObservation(
        class_name="Q2",
        algorithm="x25519",
        path="src/encrypt.rs",
        line=3,
        rule_id="shl.rust.q2.crypto_box_seal",
        function="key-establishment",
        severity="high",
        confidence="high",
        exposure="hndl",
        note="X25519 key wrap",
    )
    return [encrypt, pin], observation


def test_q2_wrapper_propagates_across_files_with_d4_evidence_and_stable_id():
    rust_files, observation = q2_workspace()

    findings = run_rust_crossfile(rust_files, [observation])
    repeated = run_rust_crossfile(rust_files, [observation])

    assert len(findings) == 1
    finding = findings[0]
    assert finding.rule_id == "shl.rust.q2.crossfile_wrapper"
    assert finding.class_name == "Q2"
    assert finding.algorithm == "x25519"
    assert finding.function == "key-establishment"
    assert finding.confidence == "medium"
    assert finding.severity == "high"
    assert finding.primary_path() == "src/encrypted_pin.rs"
    assert finding.primary_line() == 2
    assert len(finding.locations) == 1
    assert all(item.source == "D4" for item in finding.evidence)
    assert finding.evidence[0].location == "src/encrypted_pin.rs:2"
    assert finding.evidence[1].location == "src/encrypt.rs:1"
    assert "x25519" in finding.evidence[1].note
    assert finding.id == repeated[0].id
    assert finding.id.startswith("shl-")


def test_signature_wrapper_with_freshness_check_emits_q7_not_q6():
    identity = parse_rust_source(
        "pub fn verify(bytes: &[u8], sig: &[u8]) -> bool {\n"
        "    verifying_key.verify(bytes, sig).is_ok()\n"
        "}\n",
        "src/identity.rs",
    )
    gossip = parse_rust_source(
        "pub fn check_message(msg: &[u8], sig: &[u8], now: u64, expires_at: u64) -> bool {\n"
        "    if now > expires_at {\n"
        "        return false;\n"
        "    }\n"
        "    identity::verify(msg, sig)\n"
        "}\n",
        "src/gossip.rs",
    )
    direct = direct_finding(
        "shl.rust.q6.ed25519_verify_longlived",
        "Q6",
        "ed25519",
        "src/identity.rs",
        2,
        function="signature",
        severity="medium",
    )

    findings = run_rust_crossfile([identity, gossip], [direct])

    assert len(findings) == 1
    finding = findings[0]
    assert finding.rule_id == "shl.rust.q7.crossfile_verify_wrapper"
    assert finding.class_name == "Q7"
    assert finding.algorithm == "ed25519"
    assert finding.confidence == "low"
    assert finding.severity == "low"
    assert finding.primary_path() == "src/gossip.rs"
    assert finding.primary_line() == 5
    assert not any(item.class_name == "Q6" for item in findings)


def test_signature_wrapper_without_freshness_propagates_q6_medium():
    identity = parse_rust_source(
        "pub fn verify(bytes: &[u8], sig: &[u8]) -> bool {\n"
        "    verifying_key.verify(bytes, sig).is_ok()\n"
        "}\n",
        "src/identity.rs",
    )
    gossip = parse_rust_source(
        "pub fn check_message(msg: &[u8], sig: &[u8]) -> bool {\n"
        "    identity::verify(msg, sig)\n"
        "}\n",
        "src/gossip.rs",
    )
    direct = direct_finding(
        "shl.rust.q6.ed25519_verify_longlived",
        "Q6",
        "ed25519",
        "src/identity.rs",
        2,
        function="signature",
        severity="medium",
    )

    findings = run_rust_crossfile([identity, gossip], [direct])

    assert len(findings) == 1
    finding = findings[0]
    assert finding.rule_id == "shl.rust.q6.crossfile_verify_wrapper"
    assert finding.class_name == "Q6"
    assert finding.confidence == "medium"
    assert finding.severity == "medium"
    assert finding.primary_line() == 2


def test_pub_use_alias_resolves_crate_style_reexport():
    identity = parse_rust_source(
        "pub fn verify(bytes: &[u8], sig: &[u8]) -> bool {\n"
        "    verifying_key.verify(bytes, sig).is_ok()\n"
        "}\n",
        "src/identity.rs",
    )
    lib = parse_rust_source(
        "pub use identity::verify as validate_identity;\n",
        "src/lib.rs",
    )
    caller = parse_rust_source(
        "pub fn validate(msg: &[u8], sig: &[u8]) -> bool {\n"
        "    crate::validate_identity(msg, sig)\n"
        "}\n",
        "src/gossip.rs",
    )
    direct = direct_finding(
        "shl.rust.q6.ed25519_verify_longlived",
        "Q6",
        "ed25519",
        "src/identity.rs",
        2,
        function="signature",
        severity="medium",
    )

    findings = run_rust_crossfile([identity, lib, caller], [direct])

    assert len(findings) == 1
    assert findings[0].primary_path() == "src/gossip.rs"
    assert findings[0].primary_line() == 2
    assert findings[0].class_name == "Q6"


def test_cyclic_helpers_terminate_with_cycle_protection():
    alpha = parse_rust_source(
        "pub fn alpha() -> bool {\n"
        "    beta::beta();\n"
        "    verifying_key.verify(bytes, sig).is_ok()\n"
        "}\n",
        "src/alpha.rs",
    )
    beta = parse_rust_source(
        "pub fn beta() -> bool {\n"
        "    alpha::alpha()\n"
        "}\n",
        "src/beta.rs",
    )
    direct = direct_finding(
        "shl.rust.q6.ed25519_verify_longlived",
        "Q6",
        "ed25519",
        "src/alpha.rs",
        3,
        function="signature",
        severity="medium",
    )

    findings = run_rust_crossfile([alpha, beta], [direct])

    assert len(findings) == 1
    assert findings[0].primary_path() == "src/beta.rs"
    assert findings[0].primary_line() == 2


def test_wrapper_propagation_stops_at_maximum_depth():
    rust_files = [
        parse_rust_source(
            "pub fn zero() {\n"
            "    crypto_box::ChaChaBox::new(&public_key, &secret_key).seal(nonce, payload).unwrap();\n"
            "}\n",
            "src/level0.rs",
        )
    ]
    for depth in range(1, 5):
        previous = f"level{depth - 1}::{('zero', 'one', 'two', 'three')[depth - 1]}"
        name = ("zero", "one", "two", "three", "four")[depth]
        rust_files.append(parse_rust_source(
            f"pub fn {name}() {{\n"
            f"    {previous}();\n"
            "}\n",
            f"src/level{depth}.rs",
        ))
    direct = direct_finding(
        "shl.rust.q2.crypto_box_seal",
        "Q2",
        "x25519",
        "src/level0.rs",
        2,
    )

    findings = run_rust_crossfile(rust_files, [direct])

    assert [(item.primary_path(), item.primary_line()) for item in findings] == [
        ("src/level1.rs", 2),
        ("src/level2.rs", 2),
        ("src/level3.rs", 2),
    ]
    assert all(item.primary_path() != "src/level4.rs" for item in findings)


def test_direct_finding_at_same_rule_family_location_deduplicates_crossfile_result():
    rust_files, observation = q2_workspace()
    overlapping_direct = direct_finding(
        "shl.rust.q2.crypto_box_seal",
        "Q2",
        "x25519",
        "src/encrypted_pin.rs",
        2,
    )

    assert run_rust_crossfile(rust_files, [observation, overlapping_direct]) == []


def test_q6_q7_rule_family_deduplicates_signature_results():
    identity = parse_rust_source(
        "pub fn verify(bytes: &[u8], sig: &[u8]) -> bool {\n"
        "    verifying_key.verify(bytes, sig).is_ok()\n"
        "}\n",
        "src/identity.rs",
    )
    caller = parse_rust_source(
        "pub fn check(msg: &[u8], sig: &[u8]) -> bool {\n"
        "    identity::verify(msg, sig)\n"
        "}\n",
        "src/gossip.rs",
    )
    seed = direct_finding(
        "shl.rust.q6.ed25519_verify_longlived",
        "Q6",
        "ed25519",
        "src/identity.rs",
        2,
        function="signature",
        severity="medium",
    )
    overlapping_q7 = direct_finding(
        "shl.rust.q7.ed25519_bounded_verify",
        "Q7",
        "ed25519",
        "src/gossip.rs",
        2,
        function="signature",
        severity="low",
    )

    assert run_rust_crossfile([identity, caller], [seed, overlapping_q7]) == []


def test_method_wrapper_resolves_receiver_type_across_files():
    encrypt = parse_rust_source(
        "impl Sealer {\n"
        "    pub fn seal(&self, payload: &[u8]) {\n"
        "        let sealed_box = crypto_box::ChaChaBox::new(&public_key, &secret_key);\n"
        "        sealed_box.seal(nonce, payload).unwrap();\n"
        "    }\n"
        "}\n",
        "src/encrypt.rs",
    )
    caller = parse_rust_source(
        "pub fn store_pin(sealer: &encrypt::Sealer, pin: &[u8]) {\n"
        "    sealer.seal(pin);\n"
        "}\n",
        "src/encrypted_pin.rs",
    )
    direct = direct_finding(
        "shl.rust.q2.crypto_box_seal",
        "Q2",
        "x25519",
        "src/encrypt.rs",
        4,
    )

    findings = run_rust_crossfile([encrypt, caller], [direct])

    assert len(findings) == 1
    assert findings[0].primary_path() == "src/encrypted_pin.rs"
    assert findings[0].primary_line() == 2


def test_symbol_index_is_deterministic_and_includes_functions_and_reexports():
    rust_files, _observation = q2_workspace()

    first = build_symbol_index(rust_files)
    second = build_symbol_index(list(reversed(rust_files)))

    assert first.symbols == second.symbols
    assert [symbol.full_path for symbol in first.symbols] == ["encrypt::seal", "encrypted_pin::store_pin"]
