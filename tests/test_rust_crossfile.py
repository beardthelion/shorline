import pytest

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
    assert finding.confidence == "medium"
    assert finding.severity == "low"
    assert finding.primary_path() == "src/gossip.rs"
    assert finding.primary_line() == 5
    assert not any(item.class_name == "Q6" for item in findings)


def test_q7_wrapper_remains_q7_without_caller_side_freshness_check():
    identity = parse_rust_source(
        "pub fn verify(bytes: &[u8], sig: &[u8], now: u64, expires_at: u64) -> bool {\n"
        "    if now > expires_at {\n"
        "        return false;\n"
        "    }\n"
        "    verifying_key.verify(bytes, sig).is_ok()\n"
        "}\n",
        "src/identity.rs",
    )
    caller = parse_rust_source(
        "pub fn check(msg: &[u8], sig: &[u8], now: u64, expires_at: u64) -> bool {\n"
        "    identity::verify(msg, sig, now, expires_at)\n"
        "}\n",
        "src/gossip.rs",
    )
    direct = direct_finding(
        "shl.rust.q7.ed25519_bounded_verify",
        "Q7",
        "ed25519",
        "src/identity.rs",
        5,
        function="signature",
        severity="low",
    )

    findings = run_rust_crossfile([identity, caller], [direct])

    assert len(findings) == 1
    assert findings[0].class_name == "Q7"
    assert findings[0].confidence == "medium"
    assert findings[0].severity == "low"


def test_signature_wrapper_freshness_check_after_verify_remains_q6():
    identity = parse_rust_source(
        "pub fn verify(bytes: &[u8], sig: &[u8]) -> bool {\n"
        "    verifying_key.verify(bytes, sig).is_ok()\n"
        "}\n",
        "src/identity.rs",
    )
    gossip = parse_rust_source(
        "pub fn check_message(msg: &[u8], sig: &[u8], now: u64, expires_at: u64) -> bool {\n"
        "    let valid = identity::verify(msg, sig);\n"
        "    if now > expires_at {\n"
        "        return false;\n"
        "    }\n"
        "    valid\n"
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
    assert findings[0].class_name == "Q6"
    assert findings[0].confidence == "medium"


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


def test_use_alias_and_module_import_resolve_wrapper_calls():
    encrypt = parse_rust_source(
        "pub fn seal(payload: &[u8]) {\n"
        "    crypto_box::ChaChaBox::new(public_key, secret_key).seal(nonce, payload).unwrap();\n"
        "}\n",
        "src/encrypt.rs",
    )
    alias_caller = parse_rust_source(
        "use crate::encrypt::seal as encrypt_seal;\n"
        "pub fn store_pin(pin: &[u8]) {\n"
        "    encrypt_seal(pin);\n"
        "}\n",
        "src/pin.rs",
    )
    module_caller = parse_rust_source(
        "use crate::encrypt as encryption;\n"
        "pub fn store_pin(pin: &[u8]) {\n"
        "    encryption::seal(pin);\n"
        "}\n",
        "src/pin.rs",
    )
    direct = direct_finding(
        "shl.rust.q2.crypto_box_seal",
        "Q2",
        "x25519",
        "src/encrypt.rs",
        2,
    )

    alias_findings = run_rust_crossfile([encrypt, alias_caller], [direct])
    module_findings = run_rust_crossfile([encrypt, module_caller], [direct])

    assert len(alias_findings) == 1
    assert alias_findings[0].primary_line() == 3
    assert len(module_findings) == 1
    assert module_findings[0].primary_line() == 3


def test_function_scoped_use_does_not_shadow_module_function_elsewhere():
    encrypt = parse_rust_source(
        "pub fn seal(payload: &[u8]) {\n"
        "    crypto_box::ChaChaBox::new(public_key, secret_key).seal(nonce, payload).unwrap();\n"
        "}\n",
        "src/encrypt.rs",
    )
    caller = parse_rust_source(
        "fn seal(payload: &[u8]) {}\n"
        "fn imported() {\n"
        "    use crate::encrypt::seal;\n"
        "    seal(&[]);\n"
        "}\n"
        "fn local() {\n"
        "    seal(&[]);\n"
        "}\n",
        "src/pin.rs",
    )
    direct = direct_finding(
        "shl.rust.q2.crypto_box_seal",
        "Q2",
        "x25519",
        "src/encrypt.rs",
        2,
    )

    findings = run_rust_crossfile([encrypt, caller], [direct])

    assert [(item.primary_path(), item.primary_line()) for item in findings] == [("src/pin.rs", 4)]


def test_use_alias_disambiguates_same_named_workspace_wrappers():
    first = parse_rust_source(
        "pub fn seal(payload: &[u8]) {\n"
        "    crypto_box::ChaChaBox::new(public_key, secret_key).seal(nonce, payload).unwrap();\n"
        "}\n",
        "crates/crypto-one/src/encrypt.rs",
    )
    second = parse_rust_source(
        "pub fn seal(payload: &[u8]) {\n"
        "    other::seal(payload);\n"
        "}\n",
        "crates/crypto_two/src/encrypt.rs",
    )
    caller = parse_rust_source(
        "use crypto_one::encrypt::seal;\n"
        "pub fn store_pin(pin: &[u8]) {\n"
        "    seal(pin);\n"
        "}\n",
        "crates/app/src/pin.rs",
    )
    direct = direct_finding(
        "shl.rust.q2.crypto_box_seal",
        "Q2",
        "x25519",
        "crates/crypto-one/src/encrypt.rs",
        2,
    )

    findings = run_rust_crossfile([first, second, caller], [direct])

    assert len(findings) == 1
    assert findings[0].primary_path() == "crates/app/src/pin.rs"
    assert findings[0].primary_line() == 3


def test_workspace_crate_module_import_resolves_twigpine_style_wrapper():
    encrypt = parse_rust_source(
        "pub fn seal(payload: &[u8]) {\n"
        "    crypto_box::ChaChaBox::new(public_key, secret_key).seal(nonce, payload).unwrap();\n"
        "}\n",
        "crates/twigpine-core/src/encrypt.rs",
    )
    caller = parse_rust_source(
        "use twigpine_core::encrypt;\n"
        "pub fn store_pin(pin: &[u8]) {\n"
        "    encrypt::seal(pin);\n"
        "}\n",
        "crates/twigpine-node/src/encrypted_pin.rs",
    )
    direct = direct_finding(
        "shl.rust.q2.crypto_box_seal",
        "Q2",
        "x25519",
        "crates/twigpine-core/src/encrypt.rs",
        2,
    )

    findings = run_rust_crossfile([encrypt, caller], [direct])

    assert len(findings) == 1
    assert findings[0].primary_path() == "crates/twigpine-node/src/encrypted_pin.rs"
    assert findings[0].primary_line() == 3


def test_symbol_index_is_deterministic_and_includes_functions_and_reexports():
    rust_files, _observation = q2_workspace()

    first = build_symbol_index(rust_files)
    second = build_symbol_index(list(reversed(rust_files)))

    assert first.symbols == second.symbols
    assert [symbol.full_path for symbol in first.symbols] == ["encrypt::seal", "encrypted_pin::store_pin"]


def signed_struct_source(fields="    pub payload: Vec<u8>,\n    pub signature: Vec<u8>,\n"):
    return (
        "#[derive(Serialize, Deserialize)]\n"
        "pub struct SignedMessage {\n"
        f"{fields}"
        "}\n"
    )


def signed_struct_files(verify_body, fields="    pub payload: Vec<u8>,\n    pub signature: Vec<u8>,\n"):
    model = parse_rust_source(signed_struct_source(fields), "src/model.rs")
    verifier = parse_rust_source(
        "pub fn verify_message(msg: &model::SignedMessage) -> bool {\n"
        f"{verify_body}"
        "}\n",
        "src/verify.rs",
    )
    return [model, verifier]


def test_a4_crossfile_signed_struct_without_algorithm_tag_is_medium_low():
    rust_files = signed_struct_files(
        "    verifying_key.verify(&msg.payload, &msg.signature).is_ok()\n"
    )

    findings = run_rust_crossfile(rust_files, [])

    assert len(findings) == 1
    finding = findings[0]
    assert finding.rule_id == "shl.rust.a4.crossfile_alg_tag"
    assert finding.class_name == "A4"
    assert finding.agility == ["A4"]
    assert finding.algorithm == "unresolved-crypto"
    assert finding.function == "signature"
    assert finding.confidence == "medium"
    assert finding.severity == "low"
    assert finding.primary_path() == "src/model.rs"
    assert finding.primary_line() == 2
    assert [item.source for item in finding.evidence] == ["D4", "D4"]
    assert [item.location for item in finding.evidence] == ["src/model.rs:2", "src/verify.rs:1"]


def test_a4_crossfile_algorithm_tag_present_but_unread_is_reported():
    rust_files = signed_struct_files(
        "    verifying_key.verify(&msg.payload, &msg.signature).is_ok()\n",
        fields="    pub payload: Vec<u8>,\n    pub signature: Vec<u8>,\n    pub alg: String,\n",
    )

    findings = run_rust_crossfile(rust_files, [])

    assert len(findings) == 1
    assert findings[0].rule_id == "shl.rust.a4.crossfile_alg_tag"
    assert findings[0].confidence == "medium"


def test_a4_crossfile_key_type_tag_present_but_unread_is_reported():
    rust_files = signed_struct_files(
        "    verifying_key.verify(&msg.payload, &msg.signature).is_ok()\n",
        fields="    pub payload: Vec<u8>,\n    pub signature: Vec<u8>,\n    pub key_type: String,\n",
    )

    findings = run_rust_crossfile(rust_files, [])

    assert len(findings) == 1
    assert findings[0].rule_id == "shl.rust.a4.crossfile_alg_tag"


def test_a4_crossfile_verify_function_reading_algorithm_tag_is_fixed():
    rust_files = signed_struct_files(
        "    match msg.alg.as_str() {\n"
        "        \"ed25519\" => verifying_key.verify(&msg.payload, &msg.signature).is_ok(),\n"
        "        _ => false,\n"
        "    }\n",
        fields="    pub payload: Vec<u8>,\n    pub signature: Vec<u8>,\n    pub alg: String,\n",
    )

    assert run_rust_crossfile(rust_files, []) == []


def test_a4_same_file_signed_struct_use_is_not_crossfile():
    combined = parse_rust_source(
        signed_struct_source()
        + "\n"
        + "pub fn verify_message(msg: &SignedMessage) -> bool {\n"
        + "    verifying_key.verify(&msg.payload, &msg.signature).is_ok()\n"
        + "}\n",
        "src/model.rs",
    )

    assert run_rust_crossfile([combined], []) == []


def test_a4_crossfile_deduplicates_direct_same_line_finding():
    rust_files = signed_struct_files(
        "    verifying_key.verify(&msg.payload, &msg.signature).is_ok()\n"
    )
    direct = direct_finding(
        "shl.rust.a4.missing_or_unread_algorithm_tag",
        "A4",
        "unresolved-crypto",
        "src/model.rs",
        2,
        function="signature",
        severity="low",
    )

    assert run_rust_crossfile(rust_files, [direct]) == []


def test_a8_named_crossfile_signing_bytes_without_version_is_low_info():
    format_rs = parse_rust_source(
        "pub fn signing_bytes(payload: &[u8]) -> Vec<u8> {\n"
        "    let mut out = Vec::new();\n"
        "    out.extend_from_slice(payload);\n"
        "    out\n"
        "}\n",
        "src/format.rs",
    )
    signer = parse_rust_source(
        "pub fn sign_payload(payload: &[u8]) {\n"
        "    let input = format::signing_bytes(payload);\n"
        "    signer.sign(&input);\n"
        "}\n",
        "src/sign.rs",
    )

    findings = run_rust_crossfile([format_rs, signer], [])

    assert len(findings) == 1
    finding = findings[0]
    assert finding.rule_id == "shl.rust.a8.unversioned_signed_bytes"
    assert finding.class_name == "A8"
    assert finding.agility == ["A8"]
    assert finding.algorithm == "unresolved-crypto"
    assert finding.function == "other"
    assert finding.confidence == "low"
    assert finding.severity == "info"
    assert finding.primary_path() == "src/format.rs"
    assert finding.primary_line() == 1
    assert [item.source for item in finding.evidence] == ["D4", "D4"]
    assert [item.location for item in finding.evidence] == ["src/format.rs:1", "src/sign.rs:3"]


def test_a8_version_constant_or_domain_prefix_is_fixed():
    versioned = parse_rust_source(
        "pub fn signing_bytes(payload: &[u8]) -> Vec<u8> {\n"
        "    let mut out = vec![FORMAT_VERSION];\n"
        "    out.extend_from_slice(payload);\n"
        "    out\n"
        "}\n",
        "src/versioned.rs",
    )
    domain = parse_rust_source(
        "pub fn signing_bytes(payload: &[u8]) -> Vec<u8> {\n"
        "    let mut out = Vec::new();\n"
        "    out.extend_from_slice(b\"receipt-v1:\");\n"
        "    out.extend_from_slice(payload);\n"
        "    out\n"
        "}\n",
        "src/domain.rs",
    )

    assert run_rust_crossfile([versioned, domain], []) == []


def test_a8_domain_text_in_comments_does_not_suppress_finding():
    source = parse_rust_source(
        "pub fn signing_bytes(payload: &[u8]) -> Vec<u8> {\n"
        "    // use b\"receipt-v1:\" before the payload in the next format\n"
        "    payload.to_vec()\n"
        "}\n",
        "src/format.rs",
    )

    findings = run_rust_crossfile([source], [])

    assert len(findings) == 1
    assert findings[0].class_name == "A8"


def test_a8_unnamed_helper_return_flowing_into_crossfile_sign_is_reported():
    format_rs = parse_rust_source(
        "pub fn receipt_bytes(payload: &[u8]) -> Vec<u8> {\n"
        "    let mut out = Vec::new();\n"
        "    out.extend_from_slice(payload);\n"
        "    out\n"
        "}\n",
        "src/format.rs",
    )
    signer = parse_rust_source(
        "pub fn sign_receipt(payload: &[u8]) {\n"
        "    let input = format::receipt_bytes(payload);\n"
        "    signer.sign(&input);\n"
        "}\n",
        "src/sign.rs",
    )

    findings = run_rust_crossfile([format_rs, signer], [])

    assert len(findings) == 1
    assert findings[0].rule_id == "shl.rust.a8.unversioned_signed_bytes"
    assert findings[0].primary_path() == "src/format.rs"


def test_a8_same_file_signing_bytes_is_reported():
    source = parse_rust_source(
        "pub fn signing_bytes(payload: &[u8]) -> Vec<u8> {\n"
        "    payload.to_vec()\n"
        "}\n"
        "pub fn sign_payload(payload: &[u8]) {\n"
        "    let input = signing_bytes(payload);\n"
        "    signer.sign(&input);\n"
        "}\n",
        "src/receipt.rs",
    )

    findings = run_rust_crossfile([source], [])

    assert len(findings) == 1
    assert findings[0].class_name == "A8"
    assert findings[0].primary_path() == "src/receipt.rs"


def test_a4_struct_used_outside_sign_or_verify_path_is_not_reported():
    model = parse_rust_source(signed_struct_source(), "src/model.rs")
    encoder = parse_rust_source(
        "pub fn encode_message(msg: &model::SignedMessage) -> Vec<u8> {\n"
        "    msg.payload.clone()\n"
        "}\n",
        "src/encode.rs",
    )

    assert run_rust_crossfile([model, encoder], []) == []


def test_a8_unnamed_helper_without_signing_flow_is_not_reported():
    format_rs = parse_rust_source(
        "pub fn receipt_bytes(payload: &[u8]) -> Vec<u8> {\n"
        "    payload.to_vec()\n"
        "}\n",
        "src/format.rs",
    )
    caller = parse_rust_source(
        "pub fn cache_receipt(payload: &[u8]) {\n"
        "    let input = format::receipt_bytes(payload);\n"
        "    cache::store(&input);\n"
        "}\n",
        "src/cache.rs",
    )

    assert run_rust_crossfile([format_rs, caller], []) == []


def test_a8_helper_passed_directly_to_sign_is_reported():
    format_rs = parse_rust_source(
        "pub fn receipt_bytes(payload: &[u8]) -> Vec<u8> {\n"
        "    payload.to_vec()\n"
        "}\n",
        "src/format.rs",
    )
    signer = parse_rust_source(
        "pub fn sign_receipt(payload: &[u8]) {\n"
        "    signer.sign(&format::receipt_bytes(payload));\n"
        "}\n",
        "src/sign.rs",
    )

    findings = run_rust_crossfile([format_rs, signer], [])

    assert len(findings) == 1
    assert findings[0].rule_id == "shl.rust.a8.unversioned_signed_bytes"
    assert [item.location for item in findings[0].evidence] == ["src/format.rs:1", "src/sign.rs:2"]


def test_a8_multiline_assignment_and_direct_sign_flows_are_reported():
    format_rs = parse_rust_source(
        "pub fn receipt_bytes(payload: &[u8]) -> Vec<u8> {\n"
        "    payload.to_vec()\n"
        "}\n",
        "src/format.rs",
    )
    assigned = parse_rust_source(
        "pub fn sign_receipt(payload: &[u8]) {\n"
        "    let input =\n"
        "        format::receipt_bytes(payload);\n"
        "    signer.sign(&input);\n"
        "}\n",
        "src/sign.rs",
    )
    direct = parse_rust_source(
        "pub fn sign_receipt(payload: &[u8]) {\n"
        "    signer.sign(\n"
        "        &format::receipt_bytes(payload),\n"
        "    );\n"
        "}\n",
        "src/sign.rs",
    )

    assert len(run_rust_crossfile([format_rs, assigned], [])) == 1
    assert len(run_rust_crossfile([format_rs, direct], [])) == 1


def test_crossfile_wrapper_and_agility_findings_have_deterministic_order():
    wrapper_files, observation = q2_workspace()
    agility_files = signed_struct_files(
        "    verifying_key.verify(&msg.payload, &msg.signature).is_ok()\n"
    )
    a8_files = [
        parse_rust_source(
            "pub fn signing_bytes(payload: &[u8]) -> Vec<u8> {\n"
            "    payload.to_vec()\n"
            "}\n",
            "src/format.rs",
        ),
        parse_rust_source(
            "pub fn sign_payload(payload: &[u8]) {\n"
            "    let input = format::signing_bytes(payload);\n"
            "    signer.sign(&input);\n"
            "}\n",
            "src/sign.rs",
        ),
    ]
    rust_files = wrapper_files + agility_files + a8_files

    first = run_rust_crossfile(rust_files, [observation])
    second = run_rust_crossfile(list(reversed(rust_files)), [observation])

    assert [(item.class_name, item.primary_path(), item.primary_line()) for item in first] == [
        ("Q2", "src/encrypted_pin.rs", 2),
        ("A8", "src/format.rs", 1),
        ("A4", "src/model.rs", 2),
    ]
    assert [(item.rule_id, item.id) for item in first] == [(item.rule_id, item.id) for item in second]


def write_wrapper_scan_tree(root):
    (root / "src").mkdir()
    (root / "Cargo.toml").write_text(
        "[package]\n"
        "name = \"scanner-wrapper-integration\"\n"
        "version = \"0.1.0\"\n"
        "edition = \"2021\"\n",
        encoding="utf-8",
    )
    (root / "src" / "lib.rs").write_text("pub mod encrypt;\npub mod pin;\n", encoding="utf-8")
    (root / "src" / "encrypt.rs").write_text(
        "pub fn seal(payload: &[u8]) {\n"
        "    let sealed_box = crypto_box::ChaChaBox::new(&public_key, &secret_key);\n"
        "    sealed_box.seal(nonce, payload).unwrap();\n"
        "}\n",
        encoding="utf-8",
    )
    (root / "src" / "pin.rs").write_text(
        "pub fn store_pin(pin: &[u8]) {\n"
        "    crate::encrypt::seal(pin);\n"
        "    crate::encrypt::seal(&pin[..]);\n"
        "}\n",
        encoding="utf-8",
    )


def test_scanner_integrates_q2_wrapper_end_to_end(tmp_path):
    from shorline.ids import stable_finding_id
    from shorline.scanner import scan_target

    write_wrapper_scan_tree(tmp_path)

    result = scan_target(tmp_path)

    crossfile = [item for item in result.findings if item.rule_id == "shl.rust.q2.crossfile_wrapper"]
    assert len(crossfile) == 1
    finding = crossfile[0]
    assert finding.class_name == "Q2"
    assert finding.algorithm == "x25519"
    assert finding.confidence == "medium"
    assert finding.id == stable_finding_id("shl.rust.q2.crossfile_wrapper", "src/pin.rs", "x25519")
    assert finding.primary_path() == "src/pin.rs"
    assert finding.primary_line() == 2
    assert [(location.path, location.line) for location in finding.locations] == [("src/pin.rs", 2), ("src/pin.rs", 3)]
    assert all(item.source == "D4" for item in finding.evidence)
    pin_inventory_lines = sorted(
        location.line
        for item in result.inventory
        if item.algorithm == "x25519" and item.function == "key-establishment"
        for location in item.locations
        if location.path == "src/pin.rs"
    )
    assert pin_inventory_lines == [2, 3]


def test_rust_ast_errors_become_operational_errors(tmp_path, monkeypatch):
    import shorline.scanner as scanner_module
    from shorline.rust_ast import RustAstError
    from shorline.scanner import OperationalError

    monkeypatch.setattr(scanner_module, "run_semgrep", lambda *_args: [])

    def fail_rust_ast(*_args):
        raise RustAstError("rust traversal failed")

    monkeypatch.setattr(scanner_module, "scan_rust_tree", fail_rust_ast)

    with pytest.raises(OperationalError, match="rust traversal failed"):
        scanner_module.scan_target(tmp_path)
