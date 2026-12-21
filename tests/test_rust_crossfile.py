import random
import time
from dataclasses import replace

import pytest

from shorline.models import Evidence, Finding, Location
from shorline.rust_ast import parse_rust_source, scan_rust_tree
from shorline.rust_crossfile import CryptoObservation, _seed_keys, build_symbol_index, run_rust_crossfile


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
        "pub fn check_message(envelope: &Envelope, sig: &[u8], now: u64) -> bool {\n"
        "    if now > envelope.expires_at {\n"
        "        return false;\n"
        "    }\n"
        "    identity::verify(envelope.payload, sig)\n"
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


def test_gated_freshness_without_artifact_binding_remains_q6():
    identity = parse_rust_source(
        "pub fn verify(bytes: &[u8], sig: &[u8]) -> bool {\n"
        "    verifying_key.verify(bytes, sig).is_ok()\n"
        "}\n",
        "src/identity.rs",
    )
    caller = parse_rust_source(
        "pub fn check(msg: &[u8], sig: &[u8], now: u64, expires_at: u64) -> bool {\n"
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

    findings = run_rust_crossfile([identity, caller], [direct])

    assert [item.class_name for item in findings] == ["Q6"]


def test_signature_wrapper_freshness_check_after_verify_remains_q6():
    identity = parse_rust_source(
        "pub fn verify(bytes: &[u8], sig: &[u8]) -> bool {\n"
        "    verifying_key.verify(bytes, sig).is_ok()\n"
        "}\n",
        "src/identity.rs",
    )
    gossip = parse_rust_source(
        "pub fn check_message(envelope: &Envelope, sig: &[u8], now: u64) -> bool {\n"
        "    let valid = identity::verify(envelope.payload, sig);\n"
        "    if now > envelope.expires_at {\n"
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


def test_a8_error_adapter_closure_calls_are_not_byte_constructors():
    err = parse_rust_source(
        'fn bad_request(msg: String) -> Error {\n'
        '    Error::Bad(format!("bad: {}", msg))\n'
        '}\n',
        'src/err.rs',
    )
    check = parse_rust_source(
        'pub fn check(sig: &[u8]) -> Result<(), Error> {\n'
        '    let manifest_bytes = load_manifest().ok_or_else(|| err::bad_request(String::new()))?;\n'
        '    verify(&manifest_bytes, sig)\n'
        '}\n',
        'src/check.rs',
    )
    check_function = check.functions[0]
    adapter_call = next(call for call in check_function.calls if call.name == "bad_request")

    assert check_function.body_text[adapter_call.offset:].startswith("err::bad_request")
    assert not any(f.class_name == "A8" for f in run_rust_crossfile([err, check], []))


def test_a8_constructor_outside_error_adapter_still_flows():
    err = parse_rust_source(
        'fn bad_request(msg: String) -> Error {\n'
        '    Error::Bad(format!("bad: {}", msg))\n'
        '}\n',
        'src/err.rs',
    )
    codec = parse_rust_source(
        'pub fn make(raw: &[u8]) -> Vec<u8> {\n'
        '    let mut out = Vec::new();\n'
        '    out.extend_from_slice(raw);\n'
        '    out\n'
        '}\n',
        'src/codec.rs',
    )
    check = parse_rust_source(
        'pub fn check(raw: &[u8], sig: &[u8]) -> Result<(), Error> {\n'
        '    let manifest_bytes = codec::make(raw).map_err(|e| err::bad_request(e))?;\n'
        '    verify(&manifest_bytes, sig)\n'
        '}\n',
        'src/check.rs',
    )

    findings = [f for f in run_rust_crossfile([err, codec, check], []) if f.class_name == "A8"]

    assert len(findings) == 1
    assert findings[0].primary_path() == "src/codec.rs"


def test_a8_field_access_does_not_match_local_binding():
    codec = parse_rust_source(
        'pub fn make(raw: &[u8]) -> Vec<u8> {\n'
        '    let mut out = Vec::new();\n'
        '    out.extend_from_slice(raw);\n'
        '    out\n'
        '}\n',
        'src/codec.rs',
    )
    check = parse_rust_source(
        'pub fn check(envelope: &Envelope, raw: &[u8], key: &Key, sig: &[u8]) {\n'
        '    let payload = codec::make(raw);\n'
        '    verify(&key, &envelope.payload, sig);\n'
        '    log(&payload);\n'
        '}\n',
        'src/check.rs',
    )

    assert not any(f.class_name == "A8" for f in run_rust_crossfile([codec, check], []))


def test_a8_local_binding_in_verify_still_flows():
    codec = parse_rust_source(
        'pub fn make(raw: &[u8]) -> Vec<u8> {\n'
        '    let mut out = Vec::new();\n'
        '    out.extend_from_slice(raw);\n'
        '    out\n'
        '}\n',
        'src/codec.rs',
    )
    check = parse_rust_source(
        'pub fn check(envelope: &Envelope, raw: &[u8], key: &Key, sig: &[u8]) {\n'
        '    let payload = codec::make(raw);\n'
        '    verify(&key, &payload, sig);\n'
        '}\n',
        'src/check.rs',
    )

    findings = [f for f in run_rust_crossfile([codec, check], []) if f.class_name == "A8"]

    assert len(findings) == 1
    assert findings[0].primary_path() == "src/codec.rs"


def test_a8_keypair_loader_in_key_argument_is_not_a_byte_constructor():
    kp = parse_rust_source(
        'pub fn load_keypair() -> Keypair {\n'
        '    let pem = read(format!("{}/key", dir));\n'
        '    Keypair::from_pem(&pem)\n'
        '}\n',
        'src/id.rs',
    )
    publish = parse_rust_source(
        'pub fn publish(manifest_bytes: &[u8]) {\n'
        '    let kp = id::load_keypair();\n'
        '    sign(\n'
        '        &SigningKey::from_bytes(&kp.to_seed()),\n'
        '        manifest_bytes,\n'
        '    );\n'
        '}\n',
        'src/pub.rs',
    )

    assert not any(f.class_name == "A8" for f in run_rust_crossfile([kp, publish], []))


def test_a8_non_key_first_argument_still_flows():
    codec = parse_rust_source(
        'pub fn make(raw: &[u8]) -> Vec<u8> {\n'
        '    let mut out = Vec::new();\n'
        '    out.extend_from_slice(raw);\n'
        '    out\n'
        '}\n',
        'src/codec.rs',
    )
    publish = parse_rust_source(
        'pub fn publish(raw: &[u8], manifest_bytes: &[u8]) {\n'
        '    let signer_material = codec::make(raw);\n'
        '    sign(\n'
        '        &signer_material,\n'
        '        manifest_bytes,\n'
        '    );\n'
        '}\n',
        'src/pub.rs',
    )

    findings = [f for f in run_rust_crossfile([codec, publish], []) if f.class_name == "A8"]

    assert len(findings) == 1
    assert findings[0].primary_path() == "src/codec.rs"


def test_a8_read_only_helper_is_not_a_byte_constructor():
    rd = parse_rust_source(
        'pub fn read_body(resp: Response) -> Result<Vec<u8>> {\n'
        '    let raw = read_capped(resp);\n'
        '    Ok(raw.bytes)\n'
        '}\n',
        'src/io.rs',
    )
    check = parse_rust_source(
        'pub fn check(resp: Response) {\n'
        '    let bytes = io::read_body(resp)?;\n'
        '    verify_manifest(&bytes);\n'
        '}\n',
        'src/check.rs',
    )

    assert not any(f.class_name == "A8" for f in run_rust_crossfile([rd, check], []))


def test_a8_extend_mutation_counts_as_byte_building():
    constructor = parse_rust_source(
        'pub fn extend_payload(header: &[u8], payload: &[u8]) -> Vec<u8> {\n'
        '    let mut out = Vec::from(header);\n'
        '    out.extend_from_slice(payload);\n'
        '    out\n'
        '}\n',
        'src/format.rs',
    )
    check = parse_rust_source(
        'pub fn check(header: &[u8], payload: &[u8]) {\n'
        '    let bytes = format::extend_payload(header, payload);\n'
        '    verify(&bytes);\n'
        '}\n',
        'src/check.rs',
    )

    findings = [f for f in run_rust_crossfile([constructor, check], []) if f.class_name == "A8"]

    assert len(findings) == 1
    assert findings[0].primary_path() == "src/format.rs"


def test_a8_copy_from_slice_preserves_byte_building_flow():
    constructor = parse_rust_source(
        'pub fn deep_hash(data: &[u8]) -> [u8; 48] {\n'
        '    let fields = vec![data.to_vec()];\n'
        '    let mut out = [0u8; 48];\n'
        '    out.copy_from_slice(&hash_chunks(&fields));\n'
        '    out\n'
        '}\n',
        'src/hash.rs',
    )
    check = parse_rust_source(
        'pub fn check(data: &[u8]) {\n'
        '    let bytes = hash::deep_hash(data);\n'
        '    verify(&bytes);\n'
        '}\n',
        'src/check.rs',
    )

    findings = [f for f in run_rust_crossfile([constructor, check], []) if f.class_name == "A8"]

    assert len(findings) == 1
    assert findings[0].primary_path() == "src/hash.rs"


def test_a8_byte_building_inside_error_adapter_does_not_count():
    blob = parse_rust_source(
        'pub fn read_blob(meta: &str) -> Result<Vec<u8>> {\n'
        '    let sha = meta.split(\' \').nth(1).with_context(|| format!("x"))?;\n'
        '    Ok(git(sha)?.stdout)\n'
        '}\n',
        'src/git.rs',
    )
    check = parse_rust_source(
        'pub fn check(meta: &str) {\n'
        '    let bytes = git::read_blob(meta)?;\n'
        '    verify_manifest(&bytes);\n'
        '}\n',
        'src/check.rs',
    )

    assert not any(f.class_name == "A8" for f in run_rust_crossfile([blob, check], []))


def test_a8_format_in_read_command_arguments_does_not_count():
    helper = parse_rust_source(
        'pub fn git_show(commit: &str) -> Result<Vec<u8>> {\n'
        '    let spec = format!("{commit}:manifest");\n'
        '    let out = run_git(spec)?;\n'
        '    Ok(out.stdout)\n'
        '}\n',
        'src/git.rs',
    )
    check = parse_rust_source(
        'pub fn check(commit: &str) {\n'
        '    let bytes = git::git_show(commit)?;\n'
        '    verify_manifest(&bytes);\n'
        '}\n',
        'src/check.rs',
    )

    assert not any(f.class_name == "A8" for f in run_rust_crossfile([helper, check], []))


def test_a8_byte_builder_returned_in_ok_still_counts():
    constructor = parse_rust_source(
        'pub fn make(raw: &[u8]) -> Result<Vec<u8>> {\n'
        '    let mut out = Vec::new();\n'
        '    out.extend_from_slice(raw);\n'
        '    Ok(out)\n'
        '}\n',
        'src/codec.rs',
    )
    check = parse_rust_source(
        'pub fn check(raw: &[u8]) {\n'
        '    let bytes = codec::make(raw)?;\n'
        '    verify(&bytes);\n'
        '}\n',
        'src/check.rs',
    )

    findings = [f for f in run_rust_crossfile([constructor, check], []) if f.class_name == "A8"]

    assert len(findings) == 1
    assert findings[0].primary_path() == "src/codec.rs"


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

    monkeypatch.setattr(scanner_module, "run_semgrep", lambda *_args, **_kwargs: [])

    def fail_rust_ast(*_args, **_kwargs):
        raise RustAstError("rust traversal failed")

    monkeypatch.setattr(scanner_module, "scan_rust_tree", fail_rust_ast)

    with pytest.raises(OperationalError, match="rust traversal failed"):
        scanner_module.scan_target(tmp_path)


def test_self_expanding_reexport_alias_does_not_recurse():
    lib = parse_rust_source(
        'pub use a::a as a;\n'
        'pub fn target() {}\n',
        'src/lib.rs',
    )

    index = build_symbol_index([lib])

    assert index.symbols


def test_block_scoped_import_does_not_resolve_after_block_end():
    encrypt = parse_rust_source(
        'pub fn seal() {}\n',
        'src/encrypt.rs',
    )
    caller = parse_rust_source(
        'pub fn caller() {\n'
        '    {\n'
        '        use crate::encrypt::seal;\n'
        '        seal();\n'
        '    }\n'
        '    seal();\n'
        '}\n',
        'src/lib.rs',
    )
    index = build_symbol_index([encrypt, caller])
    caller_fn = caller.functions[0]
    key = (caller_fn.path, caller_fn.line, caller_fn.impl_type or "", caller_fn.name)

    resolved = [(call.line, index.resolve_call(key, call)) for call in caller_fn.calls if call.name == "seal"]

    assert [line for line, targets in resolved if targets] == [4]
    assert any(line == 6 and not targets for line, targets in resolved)


def test_inline_module_path_resolves_cross_file_call():
    lib = parse_rust_source(
        'pub mod crypto {\n'
        '    pub fn seal() {}\n'
        '}\n',
        'src/lib.rs',
    )
    caller = parse_rust_source(
        'pub fn caller() {\n'
        '    crate::crypto::seal();\n'
        '}\n',
        'src/caller.rs',
    )
    index = build_symbol_index([lib, caller])
    caller_fn = caller.functions[0]
    key = (caller_fn.path, caller_fn.line, caller_fn.impl_type or "", caller_fn.name)

    targets = index.resolve_call(key, caller_fn.calls[0])

    assert [index.symbol(item).full_path for item in targets] == ["crypto::seal"]


def test_comment_freshness_text_does_not_downgrade_q6():
    identity = parse_rust_source(
        'pub fn verify(bytes: &[u8], sig: &[u8]) -> bool {\n'
        '    verifying_key.verify(bytes, sig).is_ok()\n'
        '}\n',
        'src/identity.rs',
    )
    caller = parse_rust_source(
        'pub fn check(envelope: &Envelope, sig: &[u8]) -> bool {\n'
        '    // if now > envelope.expires_at { return false; }\n'
        '    identity::verify(envelope.payload, sig)\n'
        '}\n',
        'src/gossip.rs',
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

    findings = run_rust_crossfile([identity, caller], [direct])

    assert [item.class_name for item in findings] == ["Q6"]


def test_unrelated_algorithm_tag_read_does_not_suppress_a4():
    model = parse_rust_source(
        '#[derive(Serialize)]\n'
        'pub struct SignedReceipt {\n'
        '    pub payload: Vec<u8>,\n'
        '    pub signature: Vec<u8>,\n'
        '    pub alg: String,\n'
        '}\n',
        'src/model.rs',
    )
    verifier = parse_rust_source(
        'pub struct Other {\n'
        '    pub alg: String,\n'
        '}\n'
        'pub fn verify_receipt(msg: &SignedReceipt, other: &Other) -> bool {\n'
        '    let _ = other.alg;\n'
        '    verifying_key.verify(&msg.payload, &msg.signature).is_ok()\n'
        '}\n',
        'src/verify.rs',
    )

    findings = run_rust_crossfile([model, verifier], [])

    assert any(item.class_name == "A4" for item in findings)


def test_owned_algorithm_tag_read_suppresses_a4():
    model = parse_rust_source(
        '#[derive(Serialize)]\n'
        'pub struct SignedReceipt {\n'
        '    pub payload: Vec<u8>,\n'
        '    pub signature: Vec<u8>,\n'
        '    pub alg: String,\n'
        '}\n',
        'src/model.rs',
    )
    verifier = parse_rust_source(
        'pub fn verify_receipt(msg: &SignedReceipt) -> bool {\n'
        '    let _ = msg.alg;\n'
        '    verifying_key.verify(&msg.payload, &msg.signature).is_ok()\n'
        '}\n',
        'src/verify.rs',
    )

    findings = run_rust_crossfile([model, verifier], [])

    assert not any(item.class_name == "A4" for item in findings)


def test_long_alias_chain_terminates_without_recursion():
    depth = 1100
    lines = [f"pub use chain::m{index} as m{index + 1};" for index in range(depth)]
    lines.append("pub mod chain {")
    lines.append(f"    pub use crate::m{depth} as m0;")
    lines.append("}")
    lines.append("pub fn target() {}")
    lib = parse_rust_source("\n".join(lines) + "\n", "src/lib.rs")

    index = build_symbol_index([lib])

    assert index.symbols


def test_a8_unused_version_token_does_not_suppress_finding():
    constructor = parse_rust_source(
        'pub fn make_bytes(payload: &[u8]) -> Vec<u8> {\n'
        '    let format_version = 1u8;\n'
        '    payload.to_vec()\n'
        '}\n',
        'src/format.rs',
    )
    caller = parse_rust_source(
        'pub fn sign_payload(payload: &[u8]) {\n'
        '    let input = format::make_bytes(payload);\n'
        '    signer.sign(&input);\n'
        '}\n',
        'src/sign.rs',
    )

    findings = run_rust_crossfile([constructor, caller], [])

    assert any(item.class_name == "A8" and item.primary_path() == "src/format.rs" for item in findings)


def test_a8_assignment_shadowing_stops_constructor_flow():
    constructor = parse_rust_source(
        'pub fn make_bytes(payload: &[u8]) -> Vec<u8> {\n'
        '    payload.to_vec()\n'
        '}\n',
        'src/format.rs',
    )
    caller = parse_rust_source(
        'pub fn sign_payload(payload: &[u8]) {\n'
        '    let input = format::make_bytes(payload);\n'
        '    let input = payload.to_vec();\n'
        '    signer.sign(&input);\n'
        '}\n',
        'src/sign.rs',
    )

    unshadowed = parse_rust_source(
        'pub fn sign_payload(payload: &[u8]) {\n'
        '    let input = format::make_bytes(payload);\n'
        '    signer.sign(&input);\n'
        '}\n',
        'src/sign.rs',
    )

    assert any(item.class_name == "A8" for item in run_rust_crossfile([constructor, unshadowed], []))
    findings = run_rust_crossfile([constructor, caller], [])

    assert not any(item.class_name == "A8" for item in findings)


def test_a4_helper_mediated_owned_tag_read_suppresses_finding():
    model = parse_rust_source(
        '#[derive(Serialize)]\n'
        'pub struct SignedReceipt {\n'
        '    pub payload: Vec<u8>,\n'
        '    pub signature: Vec<u8>,\n'
        '    pub alg: String,\n'
        '}\n',
        'src/model.rs',
    )
    verifier = parse_rust_source(
        'fn check_tag(msg: &SignedReceipt) -> bool {\n'
        '    !msg.alg.is_empty()\n'
        '}\n'
        'pub fn verify_receipt(msg: &SignedReceipt) -> bool {\n'
        '    let _checked = check_tag(msg);\n'
        '    verifying_key.verify(&msg.payload, &msg.signature).is_ok()\n'
        '}\n',
        'src/verify.rs',
    )

    findings = run_rust_crossfile([model, verifier], [])

    assert not any(item.class_name == "A4" for item in findings)


def test_manifest_package_name_resolves_workspace_import(tmp_path):
    first = tmp_path / "crates" / "renamed-one"
    first.joinpath("src").mkdir(parents=True)
    first.joinpath("Cargo.toml").write_text(
        '[package]\nname = "crypto-one"\nversion = "0.1.0"\n',
        encoding="utf-8",
    )
    first.joinpath("src", "encrypt.rs").write_text(
        'pub fn seal(payload: &[u8]) {\n'
        '    crypto_box::ChaChaBox::new(public_key, secret_key).seal(nonce, payload).unwrap();\n'
        '}\n',
        encoding="utf-8",
    )
    app = tmp_path / "crates" / "app"
    app.joinpath("src").mkdir(parents=True)
    app.joinpath("Cargo.toml").write_text(
        '[package]\nname = "app"\nversion = "0.1.0"\n',
        encoding="utf-8",
    )
    app.joinpath("src", "pin.rs").write_text(
        'use crypto_one::encrypt::seal;\n'
        'pub fn store_pin(pin: &[u8]) {\n'
        '    seal(pin);\n'
        '}\n',
        encoding="utf-8",
    )
    rust_files = scan_rust_tree(tmp_path)
    direct = direct_finding(
        "shl.rust.q2.crypto_box_seal",
        "Q2",
        "x25519",
        "crates/renamed-one/src/encrypt.rs",
        2,
    )

    findings = run_rust_crossfile(rust_files, [direct])

    assert [(item.primary_path(), item.primary_line()) for item in findings] == [("crates/app/src/pin.rs", 3)]


def q2_method_observation(path="src/encrypt.rs"):
    return direct_finding("shl.rust.q2.crypto_box_seal", "Q2", "x25519", path, 4)


def sealer_impl_file():
    return parse_rust_source(
        'pub struct Sealer;\n'
        'impl Sealer {\n'
        '    pub fn seal(&self, payload: &[u8]) {\n'
        '        crypto_box::ChaChaBox::new(public_key, secret_key).seal(nonce, payload).unwrap();\n'
        '    }\n'
        '}\n',
        'src/encrypt.rs',
    )


def test_crossfile_method_receiver_inference_covers_typed_and_constructed_locals():
    impl_file = sealer_impl_file()
    typed = parse_rust_source(
        'pub fn store() {\n'
        '    let sealer: encrypt::Sealer = make_sealer();\n'
        '    sealer.seal(pin);\n'
        '}\n',
        'src/pin.rs',
    )
    constructed = parse_rust_source(
        'pub fn store() {\n'
        '    let sealer = encrypt::Sealer::new();\n'
        '    sealer.seal(pin);\n'
        '}\n',
        'src/pin.rs',
    )
    defaulted = parse_rust_source(
        'pub fn store() {\n'
        '    let sealer = encrypt::Sealer::default();\n'
        '    sealer.seal(pin);\n'
        '}\n',
        'src/pin.rs',
    )

    typed_findings = run_rust_crossfile([impl_file, typed], [q2_method_observation()])
    constructed_findings = run_rust_crossfile([impl_file, constructed], [q2_method_observation()])
    defaulted_findings = run_rust_crossfile([impl_file, defaulted], [q2_method_observation()])

    assert [(item.primary_path(), item.primary_line()) for item in typed_findings] == [("src/pin.rs", 3)]
    assert [(item.primary_path(), item.primary_line()) for item in constructed_findings] == [("src/pin.rs", 3)]
    assert [(item.primary_path(), item.primary_line()) for item in defaulted_findings] == [("src/pin.rs", 3)]


def test_crossfile_method_receiver_inference_covers_self_in_transitive_chain():
    primitive = parse_rust_source(
        'impl Sealer {\n'
        '    pub fn primitive(&self) {\n'
        '        crypto_box::ChaChaBox::new(public_key, secret_key).seal(nonce, payload).unwrap();\n'
        '    }\n'
        '    pub fn outer(&self) {\n'
        '        self.primitive();\n'
        '    }\n'
        '}\n',
        'src/primitive.rs',
    )
    caller = parse_rust_source(
        'pub fn store(sealer: &primitive::Sealer) {\n'
        '    sealer.outer();\n'
        '}\n',
        'src/pin.rs',
    )
    direct = direct_finding("shl.rust.q2.crypto_box_seal", "Q2", "x25519", "src/primitive.rs", 3)

    findings = run_rust_crossfile([primitive, caller], [direct])

    assert [(item.primary_path(), item.primary_line()) for item in findings] == [("src/pin.rs", 2)]


def test_same_file_wrapper_call_is_not_crossfile_but_outer_crossfile_caller_is():
    wrapper = parse_rust_source(
        'pub fn seal(payload: &[u8]) {\n'
        '    crypto_box::ChaChaBox::new(public_key, secret_key).seal(nonce, payload).unwrap();\n'
        '}\n'
        'pub fn local_helper(payload: &[u8]) {\n'
        '    seal(payload);\n'
        '}\n',
        'src/encrypt.rs',
    )
    same_file = parse_rust_source(
        'pub fn seal(payload: &[u8]) {\n'
        '    crypto_box::ChaChaBox::new(public_key, secret_key).seal(nonce, payload).unwrap();\n'
        '}\n'
        'pub fn store(payload: &[u8]) {\n'
        '    seal(payload);\n'
        '}\n',
        'src/same.rs',
    )
    outer = parse_rust_source(
        'pub fn store(payload: &[u8]) {\n'
        '    encrypt::local_helper(payload);\n'
        '}\n',
        'src/pin.rs',
    )
    direct = direct_finding("shl.rust.q2.crypto_box_seal", "Q2", "x25519", "src/encrypt.rs", 2)
    same_direct = direct_finding("shl.rust.q2.crypto_box_seal", "Q2", "x25519", "src/same.rs", 2)

    same_findings = run_rust_crossfile([same_file], [same_direct])
    outer_findings = run_rust_crossfile([wrapper, outer], [direct])

    assert same_findings == []
    assert [(item.primary_path(), item.primary_line()) for item in outer_findings] == [("src/pin.rs", 2)]


def test_ambiguous_unimported_wrapper_names_fail_closed():
    first = parse_rust_source(
        'pub fn seal(payload: &[u8]) {\n'
        '    crypto_box::ChaChaBox::new(public_key, secret_key).seal(nonce, payload).unwrap();\n'
        '}\n',
        'src/one.rs',
    )
    second = parse_rust_source(
        'pub fn seal(payload: &[u8]) {\n'
        '    other::seal(payload);\n'
        '}\n',
        'src/two.rs',
    )
    caller = parse_rust_source(
        'pub fn store(payload: &[u8]) {\n'
        '    seal(payload);\n'
        '}\n',
        'src/pin.rs',
    )
    direct = direct_finding("shl.rust.q2.crypto_box_seal", "Q2", "x25519", "src/one.rs", 2)

    findings = run_rust_crossfile([first, second, caller], [direct])

    assert findings == []


def test_wrong_direction_artifact_freshness_gate_remains_q6():
    identity = parse_rust_source(
        'pub fn verify(bytes: &[u8], sig: &[u8]) -> bool {\n'
        '    verifying_key.verify(bytes, sig).is_ok()\n'
        '}\n',
        'src/identity.rs',
    )
    caller = parse_rust_source(
        'pub fn check(envelope: &Envelope, sig: &[u8], now: u64) -> bool {\n'
        '    if now < envelope.expires_at {\n'
        '        return false;\n'
        '    }\n'
        '    identity::verify(envelope.payload, sig)\n'
        '}\n',
        'src/gossip.rs',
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

    findings = run_rust_crossfile([identity, caller], [direct])

    assert [item.class_name for item in findings] == ["Q6"]


def test_destructured_artifact_freshness_gate_emits_q7():
    identity = parse_rust_source(
        'pub fn verify(bytes: &[u8], sig: &[u8]) -> bool {\n'
        '    verifying_key.verify(bytes, sig).is_ok()\n'
        '}\n',
        'src/identity.rs',
    )
    caller = parse_rust_source(
        'pub fn check(envelope: &Envelope, sig: &[u8], now: u64) -> bool {\n'
        '    let payload = envelope.payload;\n'
        '    let expiration = envelope.expires_at;\n'
        '    let expiry = expiration;\n'
        '    let expired = now > expiry;\n'
        '    if expired {\n'
        '        return false;\n'
        '    }\n'
        '    identity::verify(payload, sig)\n'
        '}\n',
        'src/gossip.rs',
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

    findings = run_rust_crossfile([identity, caller], [direct])

    assert [item.class_name for item in findings] == ["Q7"]


def test_freshness_passed_as_separate_verify_input_remains_q6():
    identity = parse_rust_source(
        'pub fn verify(bytes: &[u8], sig: &[u8]) -> bool {\n'
        '    verifying_key.verify(bytes, sig).is_ok()\n'
        '}\n',
        'src/identity.rs',
    )
    caller = parse_rust_source(
        'pub fn check(msg: &[u8], sig: &[u8], now: u64, expires_at: u64) -> bool {\n'
        '    if now > expires_at {\n'
        '        return false;\n'
        '    }\n'
        '    identity::verify(msg, sig, expires_at)\n'
        '}\n',
        'src/gossip.rs',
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

    findings = run_rust_crossfile([identity, caller], [direct])

    assert [item.class_name for item in findings] == ["Q6"]


def test_shadowed_artifact_freshness_binding_remains_q6():
    identity = parse_rust_source(
        'pub fn verify(bytes: &[u8], sig: &[u8]) -> bool {\n'
        '    verifying_key.verify(bytes, sig).is_ok()\n'
        '}\n',
        'src/identity.rs',
    )
    caller = parse_rust_source(
        'pub fn check(envelope: &Envelope, sig: &[u8], now: u64, unrelated_expiry: u64) -> bool {\n'
        '    let expiry = envelope.expires_at;\n'
        '    let expiry = unrelated_expiry;\n'
        '    let expired = now > expiry;\n'
        '    if expired {\n'
        '        return false;\n'
        '    }\n'
        '    identity::verify(envelope.payload, sig)\n'
        '}\n',
        'src/gossip.rs',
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

    mutated = parse_rust_source(
        'pub fn check(envelope: &Envelope, sig: &[u8], now: u64, unrelated_expiry: u64) -> bool {\n'
        '    let mut expiry = envelope.expires_at;\n'
        '    expiry = unrelated_expiry;\n'
        '    let expired = now > expiry;\n'
        '    if expired {\n'
        '        return false;\n'
        '    }\n'
        '    identity::verify(envelope.payload, sig)\n'
        '}\n',
        'src/gossip.rs',
    )

    findings = run_rust_crossfile([identity, caller], [direct])
    mutated_findings = run_rust_crossfile([identity, mutated], [direct])

    assert [item.class_name for item in findings] == ["Q6"]
    assert [item.class_name for item in mutated_findings] == ["Q6"]


def test_freshness_inside_macro_invocation_remains_q6():
    identity = parse_rust_source(
        'pub fn verify(bytes: &[u8], sig: &[u8]) -> bool {\n'
        '    verifying_key.verify(bytes, sig).is_ok()\n'
        '}\n',
        'src/identity.rs',
    )
    caller = parse_rust_source(
        'pub fn check(envelope: &Envelope, sig: &[u8], now: u64) -> bool {\n'
        '    enforce! {\n'
        '        if now > envelope.expires_at { return false; }\n'
        '    }\n'
        '    identity::verify(envelope.payload, sig)\n'
        '}\n',
        'src/gossip.rs',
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

    findings = run_rust_crossfile([identity, caller], [direct])

    assert [item.class_name for item in findings] == ["Q6"]


def test_ungated_freshness_comparison_does_not_downgrade_q6():
    identity = parse_rust_source(
        'pub fn verify(bytes: &[u8], sig: &[u8]) -> bool {\n'
        '    verifying_key.verify(bytes, sig).is_ok()\n'
        '}\n',
        'src/identity.rs',
    )
    caller = parse_rust_source(
        'pub fn check(envelope: &Envelope, sig: &[u8], now: u64) -> bool {\n'
        '    let unrelated = now > envelope.expires_at;\n'
        '    identity::verify(envelope.payload, sig)\n'
        '}\n',
        'src/gossip.rs',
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

    findings = run_rust_crossfile([identity, caller], [direct])

    assert [item.class_name for item in findings] == ["Q6"]


def test_shared_high_fanout_propagation_emits_each_reverse_edge_once():
    from shorline.rust_crossfile import _propagation_events, _seed_keys

    fanout = 8
    files = [parse_rust_source('pub fn primitive() {\n    primitive_call();\n}\n', 'src/l0.rs')]
    for index in range(fanout):
        files.append(parse_rust_source(f'pub fn fan1_{index}() {{\n    primitive();\n}}\n', f'src/f1_{index}.rs'))
    for index in range(fanout):
        body = ''.join(f'    fan1_{item}();\n' for item in range(fanout))
        files.append(parse_rust_source(f'pub fn fan2_{index}() {{\n{body}}}\n', f'src/f2_{index}.rs'))
    for index in range(fanout):
        body = ''.join(f'    fan2_{item}();\n' for item in range(fanout))
        files.append(parse_rust_source(f'pub fn fan3_{index}() {{\n{body}}}\n', f'src/f3_{index}.rs'))
    index = build_symbol_index(files)
    observation = CryptoObservation(class_name="Q2", algorithm="x25519", path="src/l0.rs", line=2)

    events = _propagation_events(index, _seed_keys(index, [observation]))

    assert len(events) == fanout + fanout * fanout + fanout * fanout
    assert len({(event.caller, event.wrapper, event.call.line, event.depth) for event in events}) == len(events)


def test_self_and_super_paths_resolve_in_module_hierarchy():
    parent = parse_rust_source(
        'pub fn seal() {}\n',
        'src/crypto/mod.rs',
    )
    child = parse_rust_source(
        'pub fn helper() {}\n'
        'pub fn caller() {\n'
        '    self::helper();\n'
        '    super::seal();\n'
        '}\n',
        'src/crypto/encrypt.rs',
    )
    index = build_symbol_index([parent, child])
    caller_fn = child.functions[1]
    key = (caller_fn.path, caller_fn.line, caller_fn.impl_type or "", caller_fn.name)

    resolved = [(call.call_path, [index.symbol(item).full_path for item in index.resolve_call(key, call)]) for call in caller_fn.calls]

    assert ("self::helper", ["crypto::encrypt::helper"]) in resolved
    assert ("super::seal", ["crypto::seal"]) in resolved


def test_a4_body_reference_and_neutral_verify_path_are_detected():
    model = parse_rust_source(
        '#[derive(Serialize)]\n'
        'pub struct SignedReceipt {\n'
        '    pub payload: Vec<u8>,\n'
        '    pub signature: Vec<u8>,\n'
        '}\n',
        'src/model.rs',
    )
    verifier = parse_rust_source(
        'pub fn validate(data: &[u8]) -> bool {\n'
        '    let msg: SignedReceipt = decode(data);\n'
        '    verifying_key.verify(&msg.payload, &msg.signature).is_ok()\n'
        '}\n',
        'src/verify.rs',
    )

    findings = run_rust_crossfile([model, verifier], [])

    assert any(item.class_name == "A4" for item in findings)


def test_a8_key_and_signature_variables_do_not_create_byte_flows():
    constructor = parse_rust_source(
        'pub fn make_bytes(payload: &[u8]) -> Vec<u8> {\n'
        '    payload.to_vec()\n'
        '}\n',
        'src/format.rs',
    )
    caller = parse_rust_source(
        'pub fn sign_payload(payload: &[u8]) {\n'
        '    let key = format::make_bytes(payload);\n'
        '    signer.sign(&key);\n'
        '}\n',
        'src/sign.rs',
    )

    findings = run_rust_crossfile([constructor, caller], [])

    assert not any(item.class_name == "A8" for item in findings)


def test_a4_same_named_struct_in_another_crate_is_not_attributed(tmp_path):
    model = tmp_path / "crates" / "model-crate"
    model.joinpath("src").mkdir(parents=True)
    model.joinpath("Cargo.toml").write_text('[package]\nname = "model-crate"\nversion = "0.1.0"\n', encoding="utf-8")
    model.joinpath("src", "model.rs").write_text(
        '#[derive(Serialize)]\n'
        'pub struct SignedReceipt {\n'
        '    pub payload: Vec<u8>,\n'
        '    pub signature: Vec<u8>,\n'
        '}\n',
        encoding="utf-8",
    )
    other = tmp_path / "crates" / "other-crate"
    other.joinpath("src").mkdir(parents=True)
    other.joinpath("Cargo.toml").write_text('[package]\nname = "other-crate"\nversion = "0.1.0"\n', encoding="utf-8")
    other.joinpath("src", "verify.rs").write_text(
        'pub struct SignedReceipt {\n'
        '    pub payload: Vec<u8>,\n'
        '    pub signature: Vec<u8>,\n'
        '}\n'
        'pub fn verify_receipt(msg: &SignedReceipt) -> bool {\n'
        '    verifying_key.verify(&msg.payload, &msg.signature).is_ok()\n'
        '}\n',
        encoding="utf-8",
    )

    findings = run_rust_crossfile(scan_rust_tree(tmp_path), [])

    assert not any(item.class_name == "A4" and item.primary_path() == "crates/model-crate/src/model.rs" for item in findings)


def test_propagation_state_budget_fails_closed(monkeypatch):
    import shorline.rust_crossfile as crossfile
    from shorline.rust_crossfile import RustCrossfileError, _propagation_events, _seed_keys

    monkeypatch.setattr(crossfile, "MAX_PROPAGATION_STATES", 0)
    primitive = parse_rust_source('pub fn primitive() {\n    primitive_call();\n}\n', 'src/l0.rs')
    caller = parse_rust_source('pub fn caller() {\n    primitive();\n}\n', 'src/l1.rs')
    index = build_symbol_index([primitive, caller])
    observation = CryptoObservation(class_name="Q2", algorithm="x25519", path="src/l0.rs", line=2)

    with pytest.raises(RustCrossfileError, match="propagation exceeded"):
        _propagation_events(index, _seed_keys(index, [observation]))


def test_crate_relative_path_does_not_resolve_into_another_workspace_crate():
    other = parse_rust_source(
        'pub fn seal() {}\n',
        'crates/crypto-one/src/encrypt.rs',
    )
    caller_file = parse_rust_source(
        'pub fn caller() {\n'
        '    crate::encrypt::seal();\n'
        '}\n',
        'crates/app/src/pin.rs',
    )
    index = build_symbol_index([other, caller_file])
    caller_fn = caller_file.functions[0]
    key = (caller_fn.path, caller_fn.line, caller_fn.impl_type or "", caller_fn.name)

    assert index.resolve_call(key, caller_fn.calls[0]) == []


def alias_chain_files(links):
    lines = ['pub mod real;', 'pub mod pin;'] + [f'pub use a{index + 1} as a{index};' for index in range(links)]
    lines.append(f'pub use real as a{links};')
    lib = parse_rust_source('\n'.join(lines) + '\n', 'src/lib.rs')
    real = parse_rust_source(
        'pub fn seal(payload: &[u8]) {\n'
        '    crypto_box::ChaChaBox::new(public_key, secret_key).seal(nonce, payload).unwrap();\n'
        '}\n',
        'src/real.rs',
    )
    caller = parse_rust_source(
        'pub fn store(payload: &[u8]) {\n'
        '    crate::a0::seal(payload);\n'
        '}\n',
        'src/pin.rs',
    )
    observation = CryptoObservation(class_name='Q2', algorithm='x25519', path='src/real.rs', line=2, rule_id='direct')
    return [lib, real, caller], observation


def test_alias_expansion_budget_fails_closed_instead_of_dropping_resolution(monkeypatch):
    import shorline.rust_crossfile as crossfile
    from shorline.rust_crossfile import RustCrossfileError

    monkeypatch.setattr(crossfile, "MAX_ALIAS_EXPANSION_STEPS", 16)
    under_files, observation = alias_chain_files(8)
    over_files, _ = alias_chain_files(32)

    assert [(item.class_name, item.primary_path()) for item in run_rust_crossfile(under_files, [observation])] == [("Q2", "src/pin.rs")]
    with pytest.raises(RustCrossfileError, match="alias expansion exceeded"):
        run_rust_crossfile(over_files, [observation])


def test_rust_crossfile_errors_become_operational_errors(tmp_path, monkeypatch):
    import shorline.scanner as scanner_module
    from shorline.rust_crossfile import RustCrossfileError
    from shorline.scanner import OperationalError

    write_wrapper_scan_tree(tmp_path)

    def fail_crossfile(*_args):
        raise RustCrossfileError("alias expansion exceeded 1024 steps")

    monkeypatch.setattr(scanner_module, "run_rust_crossfile", fail_crossfile)

    with pytest.raises(OperationalError, match="alias expansion exceeded"):
        scanner_module.scan_target(tmp_path)


def freshness_class_names(caller_source):
    identity = parse_rust_source(
        'pub fn verify(bytes: &[u8], sig: &[u8]) -> bool {\n'
        '    verifying_key.verify(bytes, sig).is_ok()\n'
        '}\n',
        'src/identity.rs',
    )
    caller = parse_rust_source(caller_source, 'src/gossip.rs')
    direct = direct_finding(
        "shl.rust.q6.ed25519_verify_longlived",
        "Q6",
        "ed25519",
        "src/identity.rs",
        2,
        function="signature",
        severity="medium",
    )
    return [item.class_name for item in run_rust_crossfile([identity, caller], [direct])]


def gated_caller(gate, params="envelope: &Envelope, sig: &[u8], now: u64"):
    return (
        f'pub fn check({params}) -> bool {{\n'
        f'{gate}'
        '    identity::verify(envelope.payload, sig)\n'
        '}\n'
    )


def test_artifact_freshness_gate_baseline_emits_q7():
    assert freshness_class_names(gated_caller('    if now > envelope.expires_at {\n        return false;\n    }\n')) == ["Q7"]
    assert freshness_class_names(gated_caller('    if now > envelope.expires_at || revoked {\n        return false;\n    }\n')) == ["Q7"]
    assert freshness_class_names(gated_caller('    if now > envelope.expires_at {\n        panic!("expired");\n    }\n')) == ["Q7"]
    assert freshness_class_names(gated_caller('    if now > envelope.expires_at {\n        log!("panic!(1)");\n    }\n')) == ["Q6"]


@pytest.mark.parametrize("gate", [
    '    if false {\n        if now > envelope.expires_at {\n            return false;\n        }\n    }\n',
    '    if now > envelope.expires_at {\n        if strict {\n            return false;\n        }\n    }\n',
    '    if ready {\n    } else if now > envelope.expires_at {\n        return false;\n    }\n',
    '    let gate = || {\n        if now > envelope.expires_at {\n            return false;\n        }\n        true\n    };\n',
    '    for _ in 0..0 {\n        if now > envelope.expires_at {\n            return false;\n        }\n    }\n',
])
def test_freshness_gate_that_does_not_dominate_verify_remains_q6(gate):
    assert freshness_class_names(gated_caller(gate)) == ["Q6"]


def test_freshness_gate_resolves_bindings_by_statement_order():
    gate = (
        '    let expiry = unrelated_expiry;\n'
        '    if now > expiry {\n'
        '        return false;\n'
        '    }\n'
        '    let expiry = envelope.expires_at;\n'
    )

    assert freshness_class_names(gated_caller(gate, "envelope: &Envelope, sig: &[u8], now: u64, unrelated_expiry: u64")) == ["Q6"]


@pytest.mark.parametrize("gate", [
    '    if now > expires_at && envelope.max_age > 0 {\n        return false;\n    }\n',
    '    if now > envelope.expires_at && strict {\n        return false;\n    }\n',
    '    if now > expires_at || envelope.max_age > 0 {\n        return false;\n    }\n',
])
def test_mixed_or_conjoined_freshness_condition_remains_q6(gate):
    params = "envelope: &Envelope, sig: &[u8], now: u64, expires_at: u64, strict: bool"

    assert freshness_class_names(gated_caller(gate, params)) == ["Q6"]


@pytest.mark.parametrize("field", ["exponent", "export", "experience"])
def test_freshness_vocabulary_matches_name_segments_not_substrings(field):
    gate = f'    if now > envelope.{field} {{\n        return false;\n    }}\n'

    assert freshness_class_names(gated_caller(gate)) == ["Q6"]


def test_rejecting_if_scan_is_linear_in_if_count():
    from shorline.rust_crossfile import _rejecting_if_conditions

    count = 20000
    bodies = [
        "if " * count,
        "if a { " * count + "}" * count,
        "if a { return false; } " * count,
    ]
    for body in bodies:
        started = time.perf_counter()
        _rejecting_if_conditions(body)
        assert time.perf_counter() - started < 3.0


def test_a8_constructor_walk_is_linear_in_assignment_chain():
    from shorline.rust_crossfile import _unversioned_byte_constructor
    from shorline.rust_ast import FnDef

    parts = 4000
    lines = ["    let p0 = payload.to_vec();"]
    lines.extend(f"    let p{index} = p{index - 1}.clone();" for index in range(1, parts))
    lines.append(f"    p{parts - 1}")
    body = "\n" + "\n".join(lines) + "\n"
    function = FnDef(name="signing_bytes", impl_type=None, path="src/x.rs", line=1, end_line=parts + 2, params=[], body_text=body, calls=[])

    started = time.perf_counter()
    assert _unversioned_byte_constructor(function) is True
    assert time.perf_counter() - started < 3.0


@pytest.mark.parametrize("reset", [
    "    let out = payload.to_vec();\n",
    "    out = payload.to_vec();\n",
    "    out.clear();\n",
])
def test_a8_version_marker_on_replaced_binding_does_not_suppress_finding(reset):
    source = parse_rust_source(
        "pub fn signing_bytes(payload: &[u8]) -> Vec<u8> {\n"
        "    let mut out = Vec::new();\n"
        "    out.push(FORMAT_VERSION);\n"
        f"{reset}"
        "    out.extend_from_slice(payload);\n"
        "    out\n"
        "}\n",
        "src/format.rs",
    )

    assert [item.class_name for item in run_rust_crossfile([source], [])] == ["A8"]


def test_a8_version_marker_written_before_output_still_suppresses_finding():
    source = parse_rust_source(
        "pub fn signing_bytes(payload: &[u8]) -> Vec<u8> {\n"
        "    let mut out = Vec::new();\n"
        "    out.push(FORMAT_VERSION);\n"
        "    out.extend_from_slice(payload);\n"
        "    out\n"
        "}\n",
        "src/format.rs",
    )

    assert run_rust_crossfile([source], []) == []


def two_receipt_files(verifier_source):
    model = parse_rust_source(
        '#[derive(Serialize)]\n'
        'pub struct SignedReceipt {\n'
        '    pub payload: Vec<u8>,\n'
        '    pub signature: Vec<u8>,\n'
        '    pub alg: String,\n'
        '}\n',
        'src/model.rs',
    )
    return [model, parse_rust_source(verifier_source, 'src/verify.rs')]


def test_a4_tag_read_from_another_instance_of_signed_type_does_not_suppress():
    direct = two_receipt_files(
        'pub fn verify_receipt(msg: &SignedReceipt, other: &SignedReceipt) -> bool {\n'
        '    let _ = other.alg;\n'
        '    verifying_key.verify(&msg.payload, &msg.signature).is_ok()\n'
        '}\n'
    )
    helper = two_receipt_files(
        'fn check_tag(receipt: &SignedReceipt) -> bool {\n'
        '    !receipt.alg.is_empty()\n'
        '}\n'
        'pub fn verify_receipt(msg: &SignedReceipt, other: &SignedReceipt) -> bool {\n'
        '    let _checked = check_tag(other);\n'
        '    verifying_key.verify(&msg.payload, &msg.signature).is_ok()\n'
        '}\n'
    )

    assert any(item.class_name == "A4" for item in run_rust_crossfile(direct, []))
    assert any(item.class_name == "A4" for item in run_rust_crossfile(helper, []))


def test_a4_tag_read_from_signed_instance_through_local_binding_suppresses():
    files = two_receipt_files(
        'pub fn verify_receipt(msg: &SignedReceipt, other: &SignedReceipt) -> bool {\n'
        '    let receipt = msg;\n'
        '    let _ = receipt.alg;\n'
        '    let _ = other.payload;\n'
        '    verifying_key.verify(&receipt.payload, &receipt.signature).is_ok()\n'
        '}\n'
    )

    assert not any(item.class_name == "A4" for item in run_rust_crossfile(files, []))


def test_block_import_does_not_resolve_call_on_closing_brace_line():
    encrypt = parse_rust_source('pub fn seal() {}\n', 'src/encrypt.rs')
    caller = parse_rust_source(
        'pub fn caller() {\n'
        '    { use crate::encrypt::seal; seal(); } seal();\n'
        '}\n',
        'src/lib.rs',
    )
    index = build_symbol_index([encrypt, caller])
    caller_fn = caller.functions[0]
    key = (caller_fn.path, caller_fn.line, caller_fn.impl_type or "", caller_fn.name)

    resolved = [bool(index.resolve_call(key, call)) for call in sorted(caller_fn.calls, key=lambda item: item.offset) if call.name == "seal"]

    assert resolved == [True, False]


def test_unresolved_plain_calls_do_not_rescan_every_function_path():
    count = 4000
    files = [
        parse_rust_source(f"pub fn f{index}() {{\n    missing_{index}();\n    other::thing();\n}}\n", f"src/m{index}.rs")
        for index in range(count)
    ]
    observation = CryptoObservation(class_name="Q2", algorithm="x25519", path="src/m0.rs", line=2)

    started = time.perf_counter()
    run_rust_crossfile(files, [observation])

    assert time.perf_counter() - started < 5.0


def test_plain_call_falls_back_to_unique_suffix_match_only():
    unique = parse_rust_source("pub fn seal() {}\n", "src/crypto/encrypt.rs")
    first = parse_rust_source("pub fn open() {}\n", "src/a.rs")
    second = parse_rust_source("pub fn open() {}\n", "src/b.rs")
    caller = parse_rust_source("pub fn caller() {\n    seal();\n    open();\n    thing::seal();\n}\n", "src/caller.rs")
    index = build_symbol_index([unique, first, second, caller])
    caller_fn = caller.functions[0]
    key = (caller_fn.path, caller_fn.line, caller_fn.impl_type or "", caller_fn.name)

    resolved = {call.call_path: [index.symbol(item).full_path for item in index.resolve_call(key, call)] for call in caller_fn.calls}

    assert resolved == {"seal": ["crypto::encrypt::seal"], "open": [], "thing::seal": []}


def _reference_seed_keys(index, observations):
    seeds = []
    for observation in observations:
        if observation.class_name not in {"Q2", "Q6", "Q7"} or ".crossfile" in observation.rule_id:
            continue
        containing = []
        for key, function in index._functions.items():
            if function.path == observation.path and function.line <= observation.line <= function.end_line:
                containing.append((function.end_line - function.line, -function.line, key))
        if containing:
            seeds.append((sorted(containing)[0][2], observation))
    return sorted(seeds, key=lambda item: (item[1].path, item[1].line, item[1].class_name, item[1].algorithm, item[0]))


def test_seed_keys_is_linear_in_functions_and_observations():
    count = 12000
    source = "".join(f"pub fn f{i}() {{\n    x();\n}}\n" for i in range(count))
    parsed = parse_rust_source(source, "src/a.rs")
    index = build_symbol_index([parsed])
    observations = [
        CryptoObservation(rule_id="shl.rust.q6.x", class_name="Q6", algorithm="ed25519", path="src/a.rs", line=3 * i + 2)
        for i in range(count)
    ]

    started = time.perf_counter()
    result = _seed_keys(index, observations)
    elapsed = time.perf_counter() - started

    assert elapsed < 2.0
    assert len(result) == count
    assert [key[3] for key, _observation in result] == [f"f{i}" for i in range(count)]


def test_seed_keys_matches_reference_on_random_nested_functions():
    rng = random.Random(230401)
    for round_index in range(300):
        pieces = []
        cursor = 1
        positions = []
        for item in range(12):
            depth = rng.randint(0, 2)
            opens = []
            for level in range(depth + 1):
                opens.append(f"pub fn f{item}_{level}() {{\n")
                positions.append((len(pieces) + len(opens), item, level))
            pieces.extend(opens)
            pieces.append("    x();\n")
            pieces.extend("}\n" for _ in range(depth + 1))
        source = "".join(pieces)
        parsed = parse_rust_source(source, "src/a.rs")
        index = build_symbol_index([parsed])
        lines = range(1, source.count("\n") + 2)
        observations = []
        for line in rng.sample(list(lines), min(20, len(lines))):
            observations.append(CryptoObservation(rule_id="direct", class_name=rng.choice(["Q2", "Q6", "A4"]), algorithm="ed25519", path="src/a.rs", line=line))
            observations.append(CryptoObservation(rule_id="x.crossfile", class_name="Q6", algorithm="ed25519", path="src/a.rs", line=line))
        assert _seed_keys(index, observations) == _reference_seed_keys(index, observations)


def test_seed_keys_falls_back_on_crossing_ranges():
    first = parse_rust_source("pub fn a() {\n    x();\n}\n", "src/a.rs")
    second = parse_rust_source("pub fn b() {\n    x();\n}\n", "src/a.rs")
    index = build_symbol_index([first, second])
    keys = sorted(index._functions)
    index._functions[keys[0]] = replace(index._functions[keys[0]], line=1, end_line=10)
    index._functions[keys[1]] = replace(index._functions[keys[1]], line=5, end_line=15)
    observations = [
        CryptoObservation(rule_id="direct", class_name="Q6", algorithm="ed25519", path="src/a.rs", line=line)
        for line in (3, 7, 12)
    ]

    assert _seed_keys(index, observations) == _reference_seed_keys(index, observations)


def _age_identity():
    return parse_rust_source(
        "pub fn verify(bytes: &[u8], sig: &[u8]) -> bool {\n"
        "    verifying_key.verify(bytes, sig).is_ok()\n"
        "}\n",
        "src/identity.rs",
    )


def _age_direct():
    return direct_finding(
        "shl.rust.q6.ed25519_verify_longlived",
        "Q6",
        "ed25519",
        "src/identity.rs",
        2,
        function="signature",
        severity="medium",
    )


def test_age_window_subtraction_check_emits_q7():
    identity = _age_identity()
    caller = parse_rust_source(
        "pub fn check(msg: &Msg, sig: &[u8]) -> Result<()> {\n"
        "    let now = Utc::now().timestamp();\n"
        "    let age = now - msg.created;\n"
        "    if age > MAX_AGE_SECS {\n"
        "        return Err(Error::Stale);\n"
        "    }\n"
        "    identity::verify(msg.bytes, sig)\n"
        "}\n",
        "src/gossip.rs",
    )
    findings = run_rust_crossfile([identity, caller], [_age_direct()])
    assert [item.class_name for item in findings] == ["Q7"]


def test_age_window_inline_check_emits_q7():
    identity = _age_identity()
    caller = parse_rust_source(
        "pub fn check(msg: &Msg, sig: &[u8]) -> Result<()> {\n"
        "    if Utc::now().timestamp() - msg.created > MAX_AGE {\n"
        "        return Err(Error::Stale);\n"
        "    }\n"
        "    identity::verify(msg.bytes, sig)\n"
        "}\n",
        "src/gossip.rs",
    )
    findings = run_rust_crossfile([identity, caller], [_age_direct()])
    assert [item.class_name for item in findings] == ["Q7"]


def test_age_window_saturating_sub_check_emits_q7():
    identity = _age_identity()
    caller = parse_rust_source(
        "pub fn check(msg: &Msg, sig: &[u8]) -> Result<()> {\n"
        "    let now = Utc::now().timestamp();\n"
        "    let age = now.saturating_sub(msg.created);\n"
        "    if age >= MAX_AGE_WINDOW {\n"
        "        return Err(Error::Stale);\n"
        "    }\n"
        "    identity::verify(msg.bytes, sig)\n"
        "}\n",
        "src/gossip.rs",
    )
    findings = run_rust_crossfile([identity, caller], [_age_direct()])
    assert [item.class_name for item in findings] == ["Q7"]


def test_age_window_literal_bound_remains_q6():
    identity = _age_identity()
    caller = parse_rust_source(
        "pub fn check(msg: &Msg, sig: &[u8]) -> Result<()> {\n"
        "    let now = Utc::now().timestamp();\n"
        "    let age = now - msg.created;\n"
        "    if age > 300 {\n"
        "        return Err(Error::Stale);\n"
        "    }\n"
        "    identity::verify(msg.bytes, sig)\n"
        "}\n",
        "src/gossip.rs",
    )
    findings = run_rust_crossfile([identity, caller], [_age_direct()])
    assert [item.class_name for item in findings] == ["Q6"]


def test_age_window_unconnected_object_remains_q6():
    identity = _age_identity()
    caller = parse_rust_source(
        "pub fn check(msg: &Msg, session: &Session, sig: &[u8]) -> Result<()> {\n"
        "    let now = Utc::now().timestamp();\n"
        "    let age = now - session.created;\n"
        "    if age > MAX_AGE_SECS {\n"
        "        return Err(Error::Stale);\n"
        "    }\n"
        "    identity::verify(msg.bytes, sig)\n"
        "}\n",
        "src/gossip.rs",
    )
    findings = run_rust_crossfile([identity, caller], [_age_direct()])
    assert [item.class_name for item in findings] == ["Q6"]


def test_age_window_without_now_source_remains_q6():
    identity = _age_identity()
    caller = parse_rust_source(
        "pub fn check(msg: &Msg, sig: &[u8]) -> Result<()> {\n"
        "    let age = msg.received - msg.created;\n"
        "    if age > MAX_AGE_SECS {\n"
        "        return Err(Error::Stale);\n"
        "    }\n"
        "    identity::verify(msg.bytes, sig)\n"
        "}\n",
        "src/gossip.rs",
    )
    findings = run_rust_crossfile([identity, caller], [_age_direct()])
    assert [item.class_name for item in findings] == ["Q6"]


def test_age_window_after_verify_remains_q6():
    identity = _age_identity()
    caller = parse_rust_source(
        "pub fn check(msg: &Msg, sig: &[u8]) -> Result<()> {\n"
        "    let now = Utc::now().timestamp();\n"
        "    identity::verify(msg.bytes, sig)?;\n"
        "    let age = now - msg.created;\n"
        "    if age > MAX_AGE_SECS {\n"
        "        return Err(Error::Stale);\n"
        "    }\n"
        "    Ok(())\n"
        "}\n",
        "src/gossip.rs",
    )
    findings = run_rust_crossfile([identity, caller], [_age_direct()])
    assert [item.class_name for item in findings] == ["Q6"]


def test_age_window_else_if_remains_q6():
    identity = _age_identity()
    caller = parse_rust_source(
        "pub fn check(msg: &Msg, sig: &[u8], strict: bool) -> Result<()> {\n"
        "    let now = Utc::now().timestamp();\n"
        "    let age = now - msg.created;\n"
        "    if strict {\n"
        "        return Err(Error::Strict);\n"
        "    } else if age > MAX_AGE_SECS {\n"
        "        return Err(Error::Stale);\n"
        "    }\n"
        "    identity::verify(msg.bytes, sig)\n"
        "}\n",
        "src/gossip.rs",
    )
    findings = run_rust_crossfile([identity, caller], [_age_direct()])
    assert [item.class_name for item in findings] == ["Q6"]


def test_age_window_conjoined_condition_remains_q6():
    identity = _age_identity()
    caller = parse_rust_source(
        "pub fn check(msg: &Msg, sig: &[u8], strict: bool) -> Result<()> {\n"
        "    let now = Utc::now().timestamp();\n"
        "    let age = now - msg.created;\n"
        "    if age > MAX_AGE_SECS && strict {\n"
        "        return Err(Error::Stale);\n"
        "    }\n"
        "    identity::verify(msg.bytes, sig)\n"
        "}\n",
        "src/gossip.rs",
    )
    findings = run_rust_crossfile([identity, caller], [_age_direct()])
    assert [item.class_name for item in findings] == ["Q6"]


def test_helper_if_let_err_before_verify_emits_q7():
    identity = _age_identity()
    sig = parse_rust_source(
        "pub struct Sig { pub components: Vec<String>, pub signature_bytes: Vec<u8>, pub created: i64 }\n"
        "impl Sig {\n"
        "    pub fn check_created(&self) -> Result<(), Error> {\n"
        "        const MAX_AGE_SECS: i64 = 300;\n"
        "        let now = Utc::now().timestamp();\n"
        "        let age = now.saturating_sub(self.created);\n"
        "        if age > MAX_AGE_SECS {\n"
        "            return Err(Error::Stale);\n"
        "        }\n"
        "        Ok(())\n"
        "    }\n"
        "}\n",
        "src/sig.rs",
    )
    caller = parse_rust_source(
        "pub fn check(input: &str, verifying_key: &VerifyingKey) {\n"
        "    let sig = match sig::Sig::parse(input) { Ok(s) => s, Err(_) => return resp() };\n"
        "    if let Err(e) = sig.check_created() { return resp(); }\n"
        "    let bytes = build_bytes(&sig.components);\n"
        "    let sig_array = sig.signature_bytes.clone();\n"
        "    identity::verify(&verifying_key, bytes.as_bytes(), &sig_array)\n"
        "}\n",
        "src/gossip.rs",
    )
    findings = run_rust_crossfile([identity, sig, caller], [_age_direct()])
    assert [item.class_name for item in findings] == ["Q7"]


def test_helper_question_mark_before_verify_emits_q7():
    identity = _age_identity()
    msg = parse_rust_source(
        "pub struct Msg { pub expires_at: i64 }\n"
        "impl Msg {\n"
        "    pub fn check_fresh(&self) -> Result<(), Error> {\n"
        "        let now = Utc::now().timestamp();\n"
        "        if self.expires_at < now {\n"
        "            return Err(Error::Stale);\n"
        "        }\n"
        "        Ok(())\n"
        "    }\n"
        "}\n",
        "src/msg.rs",
    )
    caller = parse_rust_source(
        "pub fn check(msg: &Msg, sig: &[u8]) -> Result<()> {\n"
        "    msg.check_fresh()?;\n"
        "    identity::verify(msg.bytes, sig)\n"
        "}\n",
        "src/gossip.rs",
    )
    findings = run_rust_crossfile([identity, msg, caller], [_age_direct()])
    assert [item.class_name for item in findings] == ["Q7"]


def test_helper_map_err_adapter_before_verify_emits_q7():
    identity = _age_identity()
    msg = parse_rust_source(
        "pub struct Msg { pub expires_at: i64 }\n"
        "impl Msg {\n"
        "    pub fn check_fresh(&self) -> Result<(), Error> {\n"
        "        let now = Utc::now().timestamp();\n"
        "        if self.expires_at < now {\n"
        "            return Err(Error::Stale);\n"
        "        }\n"
        "        Ok(())\n"
        "    }\n"
        "}\n",
        "src/msg.rs",
    )
    caller = parse_rust_source(
        "pub fn check(msg: &Msg, sig: &[u8]) -> Result<()> {\n"
        "    msg.check_fresh().map_err(Error::from)?;\n"
        "    identity::verify(msg.bytes, sig)\n"
        "}\n",
        "src/gossip.rs",
    )
    findings = run_rust_crossfile([identity, msg, caller], [_age_direct()])
    assert [item.class_name for item in findings] == ["Q7"]


def test_helper_is_err_block_before_verify_emits_q7():
    identity = _age_identity()
    msg = parse_rust_source(
        "pub struct Msg { pub expires_at: i64 }\n"
        "impl Msg {\n"
        "    pub fn check_fresh(&self) -> Result<(), Error> {\n"
        "        let now = Utc::now().timestamp();\n"
        "        if self.expires_at < now {\n"
        "            return Err(Error::Stale);\n"
        "        }\n"
        "        Ok(())\n"
        "    }\n"
        "}\n",
        "src/msg.rs",
    )
    caller = parse_rust_source(
        "pub fn check(msg: &Msg, sig: &[u8]) -> Result<()> {\n"
        "    if msg.check_fresh().is_err() {\n"
        "        return Err(Error::Stale);\n"
        "    }\n"
        "    identity::verify(msg.bytes, sig)\n"
        "}\n",
        "src/gossip.rs",
    )
    findings = run_rust_crossfile([identity, msg, caller], [_age_direct()])
    assert [item.class_name for item in findings] == ["Q7"]


def test_free_function_helper_before_verify_emits_q7():
    identity = _age_identity()
    msgmod = parse_rust_source(
        "pub struct Msg { pub exp: i64 }\n"
        "pub fn ensure_fresh(m: &Msg) -> Result<(), Error> {\n"
        "    let now = Utc::now().timestamp();\n"
        "    if m.exp < now {\n"
        "        return Err(Error::Stale);\n"
        "    }\n"
        "    Ok(())\n"
        "}\n",
        "src/msg.rs",
    )
    caller = parse_rust_source(
        "pub fn check(msg: &Msg, sig: &[u8]) -> Result<()> {\n"
        "    ensure_fresh(msg)?;\n"
        "    identity::verify(msg.bytes, sig)\n"
        "}\n",
        "src/gossip.rs",
    )
    findings = run_rust_crossfile([identity, msgmod, caller], [_age_direct()])
    assert [item.class_name for item in findings] == ["Q7"]


def _fresh_msg_module():
    return parse_rust_source(
        "pub struct Msg { pub expires_at: i64, pub exp: Option<i64> }\n"
        "impl Msg {\n"
        "    pub fn check_fresh(&self) -> Result<(), Error> {\n"
        "        let now = Utc::now().timestamp();\n"
        "        if self.expires_at < now {\n"
        "            return Err(Error::Stale);\n"
        "        }\n"
        "        Ok(())\n"
        "    }\n"
        "}\n",
        "src/msg.rs",
    )


def test_helper_after_verify_remains_q6():
    identity = _age_identity()
    caller = parse_rust_source(
        "pub fn check(msg: &Msg, sig: &[u8]) -> Result<()> {\n"
        "    identity::verify(msg.bytes, sig)?;\n"
        "    msg.check_fresh()?;\n"
        "    Ok(())\n"
        "}\n",
        "src/gossip.rs",
    )
    findings = run_rust_crossfile([identity, _fresh_msg_module(), caller], [_age_direct()])
    assert [item.class_name for item in findings] == ["Q6"]


def test_helper_inside_branch_remains_q6():
    identity = _age_identity()
    caller = parse_rust_source(
        "pub fn check(msg: &Msg, sig: &[u8], strict: bool) -> Result<()> {\n"
        "    if strict {\n"
        "        msg.check_fresh()?;\n"
        "    }\n"
        "    identity::verify(msg.bytes, sig)\n"
        "}\n",
        "src/gossip.rs",
    )
    findings = run_rust_crossfile([identity, _fresh_msg_module(), caller], [_age_direct()])
    assert [item.class_name for item in findings] == ["Q6"]


def test_helper_discarded_result_remains_q6():
    identity = _age_identity()
    caller_one = parse_rust_source(
        "pub fn check(msg: &Msg, sig: &[u8]) -> Result<()> {\n"
        "    let _ = msg.check_fresh();\n"
        "    identity::verify(msg.bytes, sig)\n"
        "}\n",
        "src/gossip.rs",
    )
    findings = run_rust_crossfile([identity, _fresh_msg_module(), caller_one], [_age_direct()])
    assert [item.class_name for item in findings] == ["Q6"]
    caller_two = parse_rust_source(
        "pub fn other(msg: &Msg, sig: &[u8]) -> Result<()> {\n"
        "    msg.check_fresh().ok();\n"
        "    identity::verify(msg.bytes, sig)\n"
        "}\n",
        "src/gossip.rs",
    )
    findings = run_rust_crossfile([identity, _fresh_msg_module(), caller_two], [_age_direct()])
    assert [item.class_name for item in findings] == ["Q6"]


def test_helper_non_rejecting_remains_q6():
    identity = _age_identity()
    log = parse_rust_source(
        "pub struct Msg { pub expires_at: i64 }\n"
        "impl Msg {\n"
        "    pub fn note_fresh(&self) {\n"
        "        let now = Utc::now().timestamp();\n"
        "        if self.expires_at < now {\n"
        "            log::warn!(\"stale\");\n"
        "        }\n"
        "    }\n"
        "}\n",
        "src/msg.rs",
    )
    caller = parse_rust_source(
        "pub fn check(msg: &Msg, sig: &[u8]) -> Result<()> {\n"
        "    msg.note_fresh();\n"
        "    identity::verify(msg.bytes, sig)\n"
        "}\n",
        "src/gossip.rs",
    )
    findings = run_rust_crossfile([identity, log, caller], [_age_direct()])
    assert [item.class_name for item in findings] == ["Q6"]
    flag = parse_rust_source(
        "pub struct Other { pub expires_at: i64 }\n"
        "impl Other {\n"
        "    pub fn is_fresh(&self) -> bool {\n"
        "        let now = Utc::now().timestamp();\n"
        "        self.expires_at > now\n"
        "    }\n"
        "}\n",
        "src/flag.rs",
    )
    caller_two = parse_rust_source(
        "pub fn other(msg: &Msg, sig: &[u8]) -> Result<()> {\n"
        "    msg.is_fresh();\n"
        "    identity::verify(msg.bytes, sig)\n"
        "}\n",
        "src/gossip.rs",
    )
    findings = run_rust_crossfile([identity, flag, caller_two], [_age_direct()])
    assert [item.class_name for item in findings] == ["Q6"]


def test_helper_unconnected_object_remains_q6():
    identity = _age_identity()
    caller = parse_rust_source(
        "pub fn check(msg: &Msg, session: &Session, sig: &[u8]) -> Result<()> {\n"
        "    session.check_fresh()?;\n"
        "    identity::verify(msg.bytes, sig)\n"
        "}\n",
        "src/gossip.rs",
    )
    findings = run_rust_crossfile([identity, _fresh_msg_module(), caller], [_age_direct()])
    assert [item.class_name for item in findings] == ["Q6"]


def test_helper_key_record_remains_q6():
    identity = _age_identity()
    record = parse_rust_source(
        "pub struct KeyRecord { pub expires_at: i64 }\n"
        "impl KeyRecord {\n"
        "    pub fn check_expiry(&self) -> Result<(), Error> {\n"
        "        let now = Utc::now().timestamp();\n"
        "        if self.expires_at < now {\n"
        "            return Err(Error::Stale);\n"
        "        }\n"
        "        Ok(())\n"
        "    }\n"
        "}\n",
        "src/keyrecord.rs",
    )
    caller = parse_rust_source(
        "pub fn check(msg: &Msg, verifying_key_record: &KeyRecord, sig: &[u8]) -> Result<()> {\n"
        "    verifying_key_record.check_expiry()?;\n"
        "    identity::verify(msg.bytes, sig)\n"
        "}\n",
        "src/gossip.rs",
    )
    findings = run_rust_crossfile([identity, record, caller], [_age_direct()])
    assert [item.class_name for item in findings] == ["Q6"]


def test_helper_ambiguous_method_name_remains_q6():
    identity = _age_identity()
    first = parse_rust_source(
        "pub struct A { pub expires_at: i64 }\n"
        "impl A {\n"
        "    pub fn check_fresh(&self) -> Result<(), Error> {\n"
        "        let now = Utc::now().timestamp();\n"
        "        if self.expires_at < now {\n"
        "            return Err(Error::Stale);\n"
        "        }\n"
        "        Ok(())\n"
        "    }\n"
        "}\n",
        "src/first.rs",
    )
    second = parse_rust_source(
        "pub struct B { pub expires_at: i64 }\n"
        "impl B {\n"
        "    pub fn check_fresh(&self) -> Result<(), Error> {\n"
        "        let now = Utc::now().timestamp();\n"
        "        if self.expires_at < now {\n"
        "            return Err(Error::Stale);\n"
        "        }\n"
        "        Ok(())\n"
        "    }\n"
        "}\n",
        "src/second.rs",
    )
    caller = parse_rust_source(
        "pub fn check(msg: &Msg, sig: &[u8]) -> Result<()> {\n"
        "    msg.check_fresh()?;\n"
        "    identity::verify(msg.bytes, sig)\n"
        "}\n",
        "src/gossip.rs",
    )
    findings = run_rust_crossfile([identity, first, second, caller], [_age_direct()])
    assert [item.class_name for item in findings] == ["Q6"]


def test_helper_optional_exp_remains_q6():
    identity = _age_identity()
    optional = parse_rust_source(
        "pub struct Token { pub exp: Option<i64> }\n"
        "impl Token {\n"
        "    pub fn check_fresh(&self) -> Result<(), Error> {\n"
        "        let now = Utc::now().timestamp();\n"
        "        if let Some(exp) = self.exp {\n"
        "            if exp < now {\n"
        "                return Err(Error::Stale);\n"
        "            }\n"
        "        }\n"
        "        Ok(())\n"
        "    }\n"
        "}\n",
        "src/token.rs",
    )
    caller = parse_rust_source(
        "pub fn check(token: &Token, sig: &[u8]) -> Result<()> {\n"
        "    token.check_fresh()?;\n"
        "    identity::verify(token.bytes, sig)\n"
        "}\n",
        "src/gossip.rs",
    )
    findings = run_rust_crossfile([identity, optional, caller], [_age_direct()])
    assert [item.class_name for item in findings] == ["Q6"]


def test_helper_two_hops_remains_q6():
    identity = _age_identity()
    inner = parse_rust_source(
        "pub struct Token { pub exp: i64 }\n"
        "impl Token {\n"
        "    fn inner_check(&self) -> Result<(), Error> {\n"
        "        let now = Utc::now().timestamp();\n"
        "        if self.exp < now {\n"
        "            return Err(Error::Stale);\n"
        "        }\n"
        "        Ok(())\n"
        "    }\n"
        "    pub fn check_fresh(&self) -> Result<(), Error> {\n"
        "        self.inner_check()?;\n"
        "        Ok(())\n"
        "    }\n"
        "}\n",
        "src/token.rs",
    )
    caller = parse_rust_source(
        "pub fn check(token: &Token, sig: &[u8]) -> Result<()> {\n"
        "    token.check_fresh()?;\n"
        "    identity::verify(token.bytes, sig)\n"
        "}\n",
        "src/gossip.rs",
    )
    findings = run_rust_crossfile([identity, inner, caller], [_age_direct()])
    assert [item.class_name for item in findings] == ["Q6"]


def _sig_direct(path, line):
    return direct_finding(
        "shl.rust.q6.ed25519_sign_longlived",
        "Q6",
        "ed25519",
        path,
        line,
        function="signature",
        severity="medium",
    )


def test_sign_side_linkage_twigpine_shape_emits_q7():
    sign = parse_rust_source(
        "pub fn build_input(components: &[&str], params: &str) -> String { String::new() }\n"
        "pub fn sign_request(keypair: &Keypair) -> Vec<u8> {\n"
        "    let created = Utc::now().timestamp();\n"
        "    let nonce = generate_nonce();\n"
        "    let params = format!(\"created={created};nonce={nonce}\");\n"
        "    let input = build_input(&[\"@method\"], &params);\n"
        "    keypair.sign(input.as_bytes()).to_bytes().to_vec()\n"
        "}\n",
        "src/sign.rs",
    )
    verifier = parse_rust_source(
        "pub struct Sig { pub created: i64, pub sig: Vec<u8>, pub components: Vec<String>, pub params: String }\n"
        "impl Sig {\n"
        "    pub fn check_created(&self) -> Result<(), String> {\n"
        "        let now = Utc::now().timestamp();\n"
        "        let age = now.saturating_sub(self.created);\n"
        "        if age > MAX_AGE_SECS { return Err(\"stale\".into()); }\n"
        "        Ok(())\n"
        "    }\n"
        "}\n"
        "pub fn verify_request(sig: &Sig, key: &VerifyingKey) -> bool {\n"
        "    if let Err(_e) = sig.check_created() { return false; }\n"
        "    let input = build_input(&sig.components, &sig.params);\n"
        "    key.verify(input.as_bytes(), &sig.sig).is_ok()\n"
        "}\n",
        "src/verify.rs",
    )
    caller_one = parse_rust_source(
        "pub fn send(keypair: &Keypair) -> Vec<u8> { sign::sign_request(keypair) }\n",
        "src/caller_one.rs",
    )
    caller_two = parse_rust_source(
        "pub fn relay(keypair: &Keypair) -> Vec<u8> { sign::sign_request(keypair) }\n",
        "src/caller_two.rs",
    )
    direct = _sig_direct("src/sign.rs", 7)
    findings = run_rust_crossfile([sign, verifier, caller_one, caller_two], [direct])
    classes = sorted(item.class_name for item in findings)
    crossfile = [item for item in findings if item.rule_id.endswith("crossfile_verify_wrapper")]
    assert sorted(item.class_name for item in crossfile) == ["Q7", "Q7"]


def test_sign_side_linkage_cfg_test_verifier_excluded_emits_q7():
    sign = parse_rust_source(
        "pub fn build_input(components: &[&str], params: &str) -> String { String::new() }\n"
        "pub fn sign_request(keypair: &Keypair) -> Vec<u8> {\n"
        "    let created = Utc::now().timestamp();\n"
        "    let nonce = generate_nonce();\n"
        "    let params = format!(\"created={created};nonce={nonce}\");\n"
        "    let input = build_input(&[\"@method\"], &params);\n"
        "    keypair.sign(input.as_bytes()).to_bytes().to_vec()\n"
        "}\n"
        "#[cfg(test)]\n"
        "mod tests {\n"
        "    pub fn stale_verifier(sig: &Sig, key: &VerifyingKey) -> bool {\n"
        "        let input = build_input(&[\"@method\"], \"params\");\n"
        "        key.verify(input.as_bytes(), &sig.sig).is_ok()\n"
        "    }\n"
        "}\n",
        "src/sign.rs",
    )
    verifier = parse_rust_source(
        "pub struct Sig { pub created: i64, pub sig: Vec<u8>, pub components: Vec<String>, pub params: String }\n"
        "impl Sig {\n"
        "    pub fn check_created(&self) -> Result<(), String> {\n"
        "        let now = Utc::now().timestamp();\n"
        "        let age = now.saturating_sub(self.created);\n"
        "        if age > MAX_AGE_SECS { return Err(\"stale\".into()); }\n"
        "        Ok(())\n"
        "    }\n"
        "}\n"
        "pub fn verify_request(sig: &Sig, key: &VerifyingKey) -> bool {\n"
        "    if let Err(_e) = sig.check_created() { return false; }\n"
        "    let input = build_input(&sig.components, &sig.params);\n"
        "    key.verify(input.as_bytes(), &sig.sig).is_ok()\n"
        "}\n",
        "src/verify.rs",
    )
    caller = parse_rust_source(
        "pub fn send(keypair: &Keypair) -> Vec<u8> { sign::sign_request(keypair) }\n",
        "src/caller.rs",
    )
    direct = _sig_direct("src/sign.rs", 7)
    findings = run_rust_crossfile([sign, verifier, caller], [direct])
    crossfile = [item for item in findings if item.rule_id.endswith("crossfile_verify_wrapper")]
    assert [item.class_name for item in crossfile] == ["Q7"]


def test_sign_side_linkage_direct_q7_verifier_emits_q7():
    sign = parse_rust_source(
        "pub fn build_input(components: &[&str], params: &str) -> String { String::new() }\n"
        "pub fn sign_request(keypair: &Keypair) -> Vec<u8> {\n"
        "    let created = Utc::now().timestamp();\n"
        "    let nonce = generate_nonce();\n"
        "    let params = format!(\"created={created};nonce={nonce}\");\n"
        "    let input = build_input(&[\"@method\"], &params);\n"
        "    keypair.sign(input.as_bytes()).to_bytes().to_vec()\n"
        "}\n",
        "src/sign.rs",
    )
    verifier = parse_rust_source(
        "pub struct Sig { pub sig: Vec<u8> }\n"
        "pub fn verify_request(sig: &Sig, key: &VerifyingKey) -> bool {\n"
        "    let input = build_input(&[\"@method\"], \"params\");\n"
        "    key.verify(input.as_bytes(), &sig.sig).is_ok()\n"
        "}\n",
        "src/verify.rs",
    )
    caller = parse_rust_source(
        "pub fn send(keypair: &Keypair) -> Vec<u8> { sign::sign_request(keypair) }\n",
        "src/caller.rs",
    )
    direct = _sig_direct("src/sign.rs", 7)
    direct_q7 = CryptoObservation(
        class_name="Q7",
        algorithm="ed25519",
        path="src/verify.rs",
        line=4,
        rule_id="shl.rust.q7.ed25519_bounded_verify",
        function="signature",
    )
    findings = run_rust_crossfile([sign, verifier, caller], [direct, direct_q7])
    crossfile = [item for item in findings if item.rule_id.endswith("crossfile_verify_wrapper")]
    assert [item.class_name for item in crossfile] == ["Q6"]


def test_sign_side_linkage_nonce_only_emits_q7():
    sign = parse_rust_source(
        "pub fn build_input(components: &[&str], params: &str) -> String { String::new() }\n"
        "pub fn sign_request(keypair: &Keypair) -> Vec<u8> {\n"
        "    let nonce = generate_nonce();\n"
        "    let params = push_nonce(nonce);\n"
        "    let input = build_input(&[\"@method\"], &params);\n"
        "    keypair.sign(input.as_bytes()).to_bytes().to_vec()\n"
        "}\n",
        "src/sign.rs",
    )
    verifier = parse_rust_source(
        "pub struct Sig { pub created: i64, pub sig: Vec<u8>, pub components: Vec<String>, pub params: String }\n"
        "impl Sig {\n"
        "    pub fn check_fresh(&self) -> Result<(), String> {\n"
        "        let now = Utc::now().timestamp();\n"
        "        let age = now.saturating_sub(self.created);\n"
        "        if age > MAX_AGE_SECS { return Err(\"stale\".into()); }\n"
        "        Ok(())\n"
        "    }\n"
        "}\n"
        "pub fn verify_request(sig: &Sig, key: &VerifyingKey) -> bool {\n"
        "    if let Err(_e) = sig.check_fresh() { return false; }\n"
        "    let input = build_input(&sig.components, &sig.params);\n"
        "    key.verify(input.as_bytes(), &sig.sig).is_ok()\n"
        "}\n",
        "src/verify.rs",
    )
    caller = parse_rust_source(
        "pub fn send(keypair: &Keypair) -> Vec<u8> { sign::sign_request(keypair) }\n",
        "src/caller.rs",
    )
    direct = _sig_direct("src/sign.rs", 6)
    findings = run_rust_crossfile([sign, verifier, caller], [direct])
    crossfile = [item for item in findings if item.rule_id.endswith("crossfile_verify_wrapper")]
    assert [item.class_name for item in crossfile] == ["Q7"]


def test_sign_side_certificate_shape_remains_q6():
    sign = parse_rust_source(
        "pub fn build_cert_bytes(subject: &str, now: i64) -> Vec<u8> { vec![] }\n"
        "pub fn sign_cert(keypair: &Keypair, subject: &str) -> Vec<u8> {\n"
        "    let now = Utc::now().timestamp();\n"
        "    let bytes = build_cert_bytes(subject, now);\n"
        "    keypair.sign(&bytes).to_bytes().to_vec()\n"
        "}\n",
        "src/cert.rs",
    )
    verifier = parse_rust_source(
        "pub struct Cert { pub created: i64, pub sig: Vec<u8> }\n"
        "pub fn verify_cert(cert: &Cert, key: &VerifyingKey, subject: &str) -> bool {\n"
        "    let bytes = build_cert_bytes(subject, cert.created);\n"
        "    key.verify(&bytes, &cert.sig).is_ok()\n"
        "}\n",
        "src/verify.rs",
    )
    caller = parse_rust_source(
        "pub fn issue(keypair: &Keypair, subject: &str) -> Vec<u8> { cert::sign_cert(keypair, subject) }\n",
        "src/caller.rs",
    )
    direct = _sig_direct("src/cert.rs", 6)
    findings = run_rust_crossfile([sign, verifier, caller], [direct])
    crossfile = [item for item in findings if item.rule_id.endswith("crossfile_verify_wrapper")]
    assert [item.class_name for item in crossfile] == ["Q6"]


def test_sign_side_shared_constructor_remains_q6():
    sign = parse_rust_source(
        "pub fn build_input(components: &[&str], params: &str) -> String { String::new() }\n"
        "pub fn sign_request(keypair: &Keypair) -> Vec<u8> {\n"
        "    let created = Utc::now().timestamp();\n"
        "    let nonce = generate_nonce();\n"
        "    let params = format!(\"created={created};nonce={nonce}\");\n"
        "    let input = build_input(&[\"@method\"], &params);\n"
        "    keypair.sign(input.as_bytes()).to_bytes().to_vec()\n"
        "}\n",
        "src/sign.rs",
    )
    fresh = parse_rust_source(
        "pub struct Sig { pub created: i64, pub sig: Vec<u8>, pub components: Vec<String>, pub params: String }\n"
        "pub fn verify_fresh(sig: &Sig, key: &VerifyingKey) -> bool {\n"
        "    let now = Utc::now().timestamp();\n"
        "    if now.saturating_sub(sig.created) > MAX_AGE_SECS { return false; }\n"
        "    let input = build_input(&[\"@method\"], \"params\");\n"
        "    key.verify(input.as_bytes(), &sig.sig).is_ok()\n"
        "}\n",
        "src/fresh.rs",
    )
    stale = parse_rust_source(
        "pub struct Old { pub bytes: Vec<u8>, pub sig: Vec<u8> }\n"
        "pub fn verify_stale(old: &Old, key: &VerifyingKey) -> bool {\n"
        "    let input = build_input(&[\"@method\"], \"params\");\n"
        "    key.verify(&old.bytes, &old.sig).is_ok()\n"
        "}\n",
        "src/stale.rs",
    )
    caller = parse_rust_source(
        "pub fn send(keypair: &Keypair) -> Vec<u8> { sign::sign_request(keypair) }\n",
        "src/caller.rs",
    )
    direct = _sig_direct("src/sign.rs", 7)
    findings = run_rust_crossfile([sign, fresh, stale, caller], [direct])
    crossfile = [item for item in findings if item.rule_id.endswith("crossfile_verify_wrapper")]
    assert [item.class_name for item in crossfile] == ["Q6"]


def test_sign_side_no_verifier_remains_q6():
    sign = parse_rust_source(
        "pub fn build_input(components: &[&str], params: &str) -> String { String::new() }\n"
        "pub fn sign_request(keypair: &Keypair) -> Vec<u8> {\n"
        "    let created = Utc::now().timestamp();\n"
        "    let nonce = generate_nonce();\n"
        "    let params = format!(\"created={created};nonce={nonce}\");\n"
        "    let input = build_input(&[\"@method\"], &params);\n"
        "    keypair.sign(input.as_bytes()).to_bytes().to_vec()\n"
        "}\n",
        "src/sign.rs",
    )
    caller = parse_rust_source(
        "pub fn send(keypair: &Keypair) -> Vec<u8> { sign::sign_request(keypair) }\n",
        "src/caller.rs",
    )
    direct = _sig_direct("src/sign.rs", 7)
    findings = run_rust_crossfile([sign, caller], [direct])
    crossfile = [item for item in findings if item.rule_id.endswith("crossfile_verify_wrapper")]
    assert [item.class_name for item in crossfile] == ["Q6"]


def test_sign_side_only_test_verifier_remains_q6():
    sign = parse_rust_source(
        "pub fn build_input(components: &[&str], params: &str) -> String { String::new() }\n"
        "pub fn sign_request(keypair: &Keypair) -> Vec<u8> {\n"
        "    let created = Utc::now().timestamp();\n"
        "    let nonce = generate_nonce();\n"
        "    let params = format!(\"created={created};nonce={nonce}\");\n"
        "    let input = build_input(&[\"@method\"], &params);\n"
        "    keypair.sign(input.as_bytes()).to_bytes().to_vec()\n"
        "}\n"
        "#[cfg(test)]\n"
        "mod tests {\n"
        "    pub fn fresh_verifier(sig: &Sig, key: &VerifyingKey) -> bool {\n"
        "        if let Err(_e) = sig.check_created() { return false; }\n"
        "        let input = build_input(&[\"@method\"], \"params\");\n"
        "        key.verify(input.as_bytes(), &sig.sig).is_ok()\n"
        "    }\n"
        "}\n",
        "src/sign.rs",
    )
    caller = parse_rust_source(
        "pub fn send(keypair: &Keypair) -> Vec<u8> { sign::sign_request(keypair) }\n",
        "src/caller.rs",
    )
    direct = _sig_direct("src/sign.rs", 7)
    findings = run_rust_crossfile([sign, caller], [direct])
    crossfile = [item for item in findings if item.rule_id.endswith("crossfile_verify_wrapper")]
    assert [item.class_name for item in crossfile] == ["Q6"]


def test_sign_side_without_freshness_value_remains_q6():
    sign = parse_rust_source(
        "pub fn build_input(components: &[&str], params: &str) -> String { String::new() }\n"
        "pub fn sign_request(keypair: &Keypair) -> Vec<u8> {\n"
        "    let params = String::from(\"fixed\");\n"
        "    let input = build_input(&[\"@method\"], &params);\n"
        "    keypair.sign(input.as_bytes()).to_bytes().to_vec()\n"
        "}\n",
        "src/sign.rs",
    )
    verifier = parse_rust_source(
        "pub struct Sig { pub created: i64, pub sig: Vec<u8>, pub components: Vec<String>, pub params: String }\n"
        "impl Sig {\n"
        "    pub fn check_created(&self) -> Result<(), String> {\n"
        "        let now = Utc::now().timestamp();\n"
        "        let age = now.saturating_sub(self.created);\n"
        "        if age > MAX_AGE_SECS { return Err(\"stale\".into()); }\n"
        "        Ok(())\n"
        "    }\n"
        "}\n"
        "pub fn verify_request(sig: &Sig, key: &VerifyingKey) -> bool {\n"
        "    if let Err(_e) = sig.check_created() { return false; }\n"
        "    let input = build_input(&[\"@method\"], \"params\");\n"
        "    key.verify(input.as_bytes(), &sig.sig).is_ok()\n"
        "}\n",
        "src/verify.rs",
    )
    caller = parse_rust_source(
        "pub fn send(keypair: &Keypair) -> Vec<u8> { sign::sign_request(keypair) }\n",
        "src/caller.rs",
    )
    direct = _sig_direct("src/sign.rs", 5)
    findings = run_rust_crossfile([sign, verifier, caller], [direct])
    crossfile = [item for item in findings if item.rule_id.endswith("crossfile_verify_wrapper")]
    assert [item.class_name for item in crossfile] == ["Q6"]


def test_sign_side_verify_seed_keeps_existing_remains_q6():
    verify_fn = parse_rust_source(
        "pub fn verify_bytes(bytes: &[u8], sig: &[u8]) -> bool {\n"
        "    verifying_key.verify(bytes, sig).is_ok()\n"
        "}\n",
        "src/verify.rs",
    )
    caller = parse_rust_source(
        "pub fn check(msg: &[u8], sig: &[u8]) -> bool { verify::verify_bytes(msg, sig) }\n",
        "src/caller.rs",
    )
    direct = direct_finding(
        "shl.rust.q6.ed25519_verify_longlived",
        "Q6",
        "ed25519",
        "src/verify.rs",
        2,
        function="signature",
        severity="medium",
    )
    findings = run_rust_crossfile([verify_fn, caller], [direct])
    crossfile = [item for item in findings if item.rule_id.endswith("crossfile_verify_wrapper")]
    assert [item.class_name for item in crossfile] == ["Q6"]


def test_sign_side_error_adapter_constructor_remains_q6():
    sign = parse_rust_source(
        "pub fn build_input(components: &[&str], params: &str) -> String { String::new() }\n"
        "pub fn sign_request(keypair: &Keypair) -> Result<Vec<u8>, Error> {\n"
        "    let created = Utc::now().timestamp();\n"
        "    let nonce = generate_nonce();\n"
        "    let params = format!(\"created={created};nonce={nonce}\");\n"
        "    let input = Ok(()).map_err(|_e| build_input(&[], \"fallback\"))?;\n"
        "    keypair.sign(input.as_bytes()).to_bytes().to_vec()\n"
        "}\n",
        "src/sign.rs",
    )
    verifier = parse_rust_source(
        "pub struct Sig { pub created: i64, pub sig: Vec<u8>, pub components: Vec<String>, pub params: String }\n"
        "impl Sig {\n"
        "    pub fn check_created(&self) -> Result<(), String> {\n"
        "        let now = Utc::now().timestamp();\n"
        "        let age = now.saturating_sub(self.created);\n"
        "        if age > MAX_AGE_SECS { return Err(\"stale\".into()); }\n"
        "        Ok(())\n"
        "    }\n"
        "}\n"
        "pub fn verify_request(sig: &Sig, key: &VerifyingKey) -> bool {\n"
        "    if let Err(_e) = sig.check_created() { return false; }\n"
        "    let input = build_input(&[\"@method\"], \"params\");\n"
        "    key.verify(input.as_bytes(), &sig.sig).is_ok()\n"
        "}\n",
        "src/verify.rs",
    )
    caller = parse_rust_source(
        "pub fn send(keypair: &Keypair) -> Vec<u8> { sign::sign_request(keypair).unwrap() }\n",
        "src/caller.rs",
    )
    direct = _sig_direct("src/sign.rs", 7)
    findings = run_rust_crossfile([sign, verifier, caller], [direct])
    crossfile = [item for item in findings if item.rule_id.endswith("crossfile_verify_wrapper")]
    assert [item.class_name for item in crossfile] == ["Q6"]


def test_age_window_future_skew_caller_remains_q6():
    identity = _age_identity()
    caller = parse_rust_source(
        "pub fn check(msg: &Msg, sig: &[u8]) -> Result<()> {\n"
        "    let now = Utc::now().timestamp();\n"
        "    let ahead = msg.created - now;\n"
        "    if ahead > MAX_SKEW_WINDOW {\n"
        "        return Err(Error::Skew);\n"
        "    }\n"
        "    identity::verify(msg.bytes, sig)\n"
        "}\n",
        "src/gossip.rs",
    )
    findings = run_rust_crossfile([identity, caller], [_age_direct()])
    crossfile = [item for item in findings if item.rule_id.endswith("crossfile_verify_wrapper")]
    assert [item.class_name for item in crossfile] == ["Q6"]


def test_age_window_future_skew_helper_remains_q6():
    identity = _age_identity()
    helper = parse_rust_source(
        "pub struct Msg { pub created: i64 }\n"
        "impl Msg {\n"
        "    pub fn check_skew(&self) -> Result<(), Error> {\n"
        "        let now = Utc::now().timestamp();\n"
        "        let ahead = self.created - now;\n"
        "        if ahead > MAX_FUTURE_WINDOW {\n"
        "            return Err(Error::Skew);\n"
        "        }\n"
        "        Ok(())\n"
        "    }\n"
        "}\n",
        "src/msg.rs",
    )
    caller = parse_rust_source(
        "pub fn check(msg: &Msg, sig: &[u8]) -> Result<()> {\n"
        "    msg.check_skew()?;\n"
        "    identity::verify(msg.bytes, sig)\n"
        "}\n",
        "src/gossip.rs",
    )
    findings = run_rust_crossfile([identity, helper, caller], [_age_direct()])
    crossfile = [item for item in findings if item.rule_id.endswith("crossfile_verify_wrapper")]
    assert [item.class_name for item in crossfile] == ["Q6"]


def test_age_window_reversed_subtraction_remains_q6():
    identity = _age_identity()
    caller = parse_rust_source(
        "pub fn check(msg: &Msg, sig: &[u8]) -> Result<()> {\n"
        "    let now = Utc::now().timestamp();\n"
        "    let age = msg.created.saturating_sub(now);\n"
        "    if age > MAX_AGE {\n"
        "        return Err(Error::Stale);\n"
        "    }\n"
        "    identity::verify(msg.bytes, sig)\n"
        "}\n",
        "src/gossip.rs",
    )
    findings = run_rust_crossfile([identity, caller], [_age_direct()])
    crossfile = [item for item in findings if item.rule_id.endswith("crossfile_verify_wrapper")]
    assert [item.class_name for item in crossfile] == ["Q6"]


def test_method_helper_self_expiry_off_by_one_remains_q6():
    identity = _age_identity()
    session_mod = parse_rust_source(
        "pub struct Session { pub expires_at: i64 }\n"
        "impl Session {\n"
        "    pub fn admit(&self, m: &Msg) -> Result<(), Error> {\n"
        "        let now = Utc::now().timestamp();\n"
        "        if self.expires_at < now {\n"
        "            return Err(Error::SessionExpired);\n"
        "        }\n"
        "        Ok(())\n"
        "    }\n"
        "}\n",
        "src/s.rs",
    )
    caller = parse_rust_source(
        "pub fn check(msg: &Msg, sig: &[u8], session: &s::Session) -> Result<()> {\n"
        "    session.admit(msg)?;\n"
        "    identity::verify(msg.bytes, sig)\n"
        "}\n",
        "src/gossip.rs",
    )
    findings = run_rust_crossfile([identity, session_mod, caller], [_age_direct()])
    crossfile = [item for item in findings if item.rule_id.endswith("crossfile_verify_wrapper")]
    assert [item.class_name for item in crossfile] == ["Q6"]


def test_method_helper_checks_artifact_arg_emits_q7():
    identity = _age_identity()
    session_mod = parse_rust_source(
        "pub struct Session { pub id: u64 }\n"
        "impl Session {\n"
        "    pub fn admit(&self, m: &Msg) -> Result<(), Error> {\n"
        "        let now = Utc::now().timestamp();\n"
        "        if m.expires_at < now {\n"
        "            return Err(Error::Stale);\n"
        "        }\n"
        "        Ok(())\n"
        "    }\n"
        "}\n",
        "src/s.rs",
    )
    caller = parse_rust_source(
        "pub fn check(msg: &Msg, sig: &[u8], session: &s::Session) -> Result<()> {\n"
        "    session.admit(msg)?;\n"
        "    identity::verify(msg.bytes, sig)\n"
        "}\n",
        "src/gossip.rs",
    )
    findings = run_rust_crossfile([identity, session_mod, caller], [_age_direct()])
    crossfile = [item for item in findings if item.rule_id.endswith("crossfile_verify_wrapper")]
    assert [item.class_name for item in crossfile] == ["Q7"]


def test_path_call_helper_checks_artifact_arg_emits_q7():
    identity = _age_identity()
    session_mod = parse_rust_source(
        "pub struct Session { pub id: u64 }\n"
        "impl Session {\n"
        "    pub fn admit(&self, m: &Msg) -> Result<(), Error> {\n"
        "        let now = Utc::now().timestamp();\n"
        "        if m.expires_at < now {\n"
        "            return Err(Error::Stale);\n"
        "        }\n"
        "        Ok(())\n"
        "    }\n"
        "}\n",
        "src/s.rs",
    )
    caller = parse_rust_source(
        "pub fn check(msg: &Msg, sig: &[u8], session: &s::Session) -> Result<()> {\n"
        "    s::Session::admit(session, msg)?;\n"
        "    identity::verify(msg.bytes, sig)\n"
        "}\n",
        "src/gossip.rs",
    )
    findings = run_rust_crossfile([identity, session_mod, caller], [_age_direct()])
    crossfile = [item for item in findings if item.rule_id.endswith("crossfile_verify_wrapper")]
    assert [item.class_name for item in crossfile] == ["Q7"]


def test_helper_credit_structure_counts_stay_bounded(monkeypatch):
    import shorline.rust_crossfile as rc_module
    counts = {"delim": 0, "owners": 0}
    original_delim = rc_module._delimiter_pairs
    original_owners = rc_module._brace_owners

    def counting_delim(text):
        counts["delim"] += 1
        return original_delim(text)

    def counting_owners(text, positions):
        counts["owners"] += 1
        return original_owners(text, positions)

    monkeypatch.setattr(rc_module, "_delimiter_pairs", counting_delim)
    monkeypatch.setattr(rc_module, "_brace_owners", counting_owners)
    identity = _age_identity()
    n = 100
    body = "".join(
        f"    let v{i} = step{i % 7}(v{i-1 if i else 0})?;\n"
        f"    if v{i}.is_empty() {{ return Err(Error::E); }}\n"
        for i in range(n)
    )
    files = [identity]
    for c in range(5):
        files.append(
            parse_rust_source(
                f"pub fn handle{c}(msg: &Msg, sig: &[u8]) -> Result<()> {{\n{body}    identity::verify(msg.bytes, sig);\n    identity::verify(msg.bytes, sig)\n}}\n",
                f"src/h{c}.rs",
            )
        )
    run_rust_crossfile(files, [_age_direct()])
    function_count = sum(len(item.functions) for item in files)
    assert counts["delim"] <= 20 * function_count, counts
    assert counts["owners"] <= 20 * function_count, counts


def test_sign_side_shared_generic_canonical_remains_q6():
    codec = parse_rust_source(
        "pub fn canonical<T>(v: &T) -> Vec<u8> { Vec::new() }\n",
        "src/codec.rs",
    )
    cert = parse_rust_source(
        "pub struct Cert { pub subject: String, pub issued: i64 }\n"
        "pub fn issue_cert(keypair: &Keypair, subject: &str) -> Vec<u8> {\n"
        "    let issued = Utc::now().timestamp();\n"
        "    let body = Cert { subject: subject.to_string(), issued };\n"
        "    let bytes = codec::canonical(&body);\n"
        "    keypair.sign(&bytes).to_bytes().to_vec()\n"
        "}\n",
        "src/cert.rs",
    )
    verifier = parse_rust_source(
        "pub struct Sig { pub created: i64, pub sig: Vec<u8> }\n"
        "impl Sig {\n"
        "    pub fn check_created(&self) -> Result<(), String> {\n"
        "        let now = Utc::now().timestamp();\n"
        "        let age = now.saturating_sub(self.created);\n"
        "        if age > MAX_AGE_SECS { return Err(\"stale\".into()); }\n"
        "        Ok(())\n"
        "    }\n"
        "}\n"
        "pub struct Req { pub id: u64 }\n"
        "pub fn verify_request(sig: &Sig, req: &Req, key: &VerifyingKey) -> bool {\n"
        "    if let Err(_e) = sig.check_created() { return false; }\n"
        "    let input = codec::canonical(req);\n"
        "    key.verify(&input, &sig.sig).is_ok()\n"
        "}\n",
        "src/http.rs",
    )
    caller = parse_rust_source(
        "pub fn mint(keypair: &Keypair) -> Vec<u8> { cert::issue_cert(keypair, \"x\") }\n",
        "src/mint.rs",
    )
    direct = _sig_direct("src/cert.rs", 6)
    findings = run_rust_crossfile([codec, cert, verifier, caller], [direct])
    crossfile = [item for item in findings if item.rule_id.endswith("crossfile_verify_wrapper")]
    assert [item.class_name for item in crossfile] == ["Q6"]


def test_sign_side_generic_same_value_remains_q6():
    codec = parse_rust_source(
        "pub fn canonical<T>(v: &T) -> Vec<u8> { Vec::new() }\n",
        "src/codec.rs",
    )
    cert = parse_rust_source(
        "pub struct Cert { pub subject: String, pub issued: i64 }\n"
        "pub fn issue_cert(keypair: &Keypair, subject: &str) -> Vec<u8> {\n"
        "    let issued = Utc::now().timestamp();\n"
        "    let body = Cert { subject: subject.to_string(), issued };\n"
        "    let bytes = codec::canonical(&body);\n"
        "    keypair.sign(&bytes).to_bytes().to_vec()\n"
        "}\n",
        "src/cert.rs",
    )
    verifier = parse_rust_source(
        "pub struct Sig { pub created: i64, pub sig: Vec<u8>, pub payload: Vec<u8> }\n"
        "impl Sig {\n"
        "    pub fn check_created(&self) -> Result<(), String> {\n"
        "        let now = Utc::now().timestamp();\n"
        "        let age = now.saturating_sub(self.created);\n"
        "        if age > MAX_AGE_SECS { return Err(\"stale\".into()); }\n"
        "        Ok(())\n"
        "    }\n"
        "}\n"
        "pub fn verify_request(sig: &Sig, key: &VerifyingKey) -> bool {\n"
        "    if let Err(_e) = sig.check_created() { return false; }\n"
        "    let input = codec::canonical(&sig.payload);\n"
        "    key.verify(&input, &sig.sig).is_ok()\n"
        "}\n",
        "src/http.rs",
    )
    caller = parse_rust_source(
        "pub fn mint(keypair: &Keypair) -> Vec<u8> { cert::issue_cert(keypair, \"x\") }\n",
        "src/mint.rs",
    )
    direct = _sig_direct("src/cert.rs", 6)
    findings = run_rust_crossfile([codec, cert, verifier, caller], [direct])
    crossfile = [item for item in findings if item.rule_id.endswith("crossfile_verify_wrapper")]
    assert [item.class_name for item in crossfile] == ["Q6"]


def test_sign_side_unconnected_bytes_remains_q6():
    build_mod = parse_rust_source(
        "pub fn build_input(components: &[&str], params: &str) -> String { String::new() }\n",
        "src/build.rs",
    )
    sign = parse_rust_source(
        "pub fn sign_request(keypair: &Keypair) -> Vec<u8> {\n"
        "    let created = Utc::now().timestamp();\n"
        "    let nonce = generate_nonce();\n"
        "    let params = format!(\"created={created};nonce={nonce}\");\n"
        "    let input = build::build_input(&[\"@method\"], &params);\n"
        "    keypair.sign(input.as_bytes()).to_bytes().to_vec()\n"
        "}\n",
        "src/sign.rs",
    )
    verifier = parse_rust_source(
        "pub struct Sig { pub created: i64, pub sig: Vec<u8> }\n"
        "impl Sig {\n"
        "    pub fn check_created(&self) -> Result<(), String> {\n"
        "        let now = Utc::now().timestamp();\n"
        "        let age = now.saturating_sub(self.created);\n"
        "        if age > MAX_AGE_SECS { return Err(\"stale\".into()); }\n"
        "        Ok(())\n"
        "    }\n"
        "}\n"
        "pub struct Other { pub components: Vec<String>, pub params: String }\n"
        "pub fn verify_request(sig: &Sig, other: &Other, key: &VerifyingKey) -> bool {\n"
        "    if let Err(_e) = sig.check_created() { return false; }\n"
        "    let input = build::build_input(&other.components, &other.params);\n"
        "    key.verify(input.as_bytes(), &sig.sig).is_ok()\n"
        "}\n",
        "src/verify.rs",
    )
    caller = parse_rust_source(
        "pub fn send(keypair: &Keypair) -> Vec<u8> { sign::sign_request(keypair) }\n",
        "src/caller.rs",
    )
    direct = _sig_direct("src/sign.rs", 6)
    findings = run_rust_crossfile([build_mod, sign, verifier, caller], [direct])
    crossfile = [item for item in findings if item.rule_id.endswith("crossfile_verify_wrapper")]
    assert [item.class_name for item in crossfile] == ["Q6"]


def _tok_module_defaulting():
    return parse_rust_source(
        "pub struct Tok { pub bytes: Vec<u8>, pub exp: Option<i64> }\n",
        "src/tok.rs",
    )


def test_defaulting_unwrap_or_inline_remains_q6():
    identity = _age_identity()
    caller = parse_rust_source(
        "pub fn check(tok: &Tok, sig: &[u8]) -> Result<()> {\n"
        "    let now = Utc::now().timestamp();\n"
        "    let exp = tok.exp.unwrap_or(i64::MAX);\n"
        "    if exp < now {\n"
        "        return Err(Error::Expired);\n"
        "    }\n"
        "    identity::verify(tok.bytes, sig)\n"
        "}\n",
        "src/gossip.rs",
    )
    findings = run_rust_crossfile([identity, _tok_module_defaulting(), caller], [_age_direct()])
    crossfile = [item for item in findings if item.rule_id.endswith("crossfile_verify_wrapper")]
    assert [item.class_name for item in crossfile] == ["Q6"]


def test_defaulting_unwrap_or_helper_remains_q6():
    identity = _age_identity()
    helper = parse_rust_source(
        "pub struct Tok { pub bytes: Vec<u8>, pub exp: Option<i64> }\n"
        "impl Tok {\n"
        "    pub fn check_exp(&self) -> Result<(), Error> {\n"
        "        let now = Utc::now().timestamp();\n"
        "        let exp = self.exp.unwrap_or(i64::MAX);\n"
        "        if exp < now {\n"
        "            return Err(Error::Expired);\n"
        "        }\n"
        "        Ok(())\n"
        "    }\n"
        "}\n",
        "src/tok.rs",
    )
    caller = parse_rust_source(
        "pub fn check(tok: &Tok, sig: &[u8]) -> Result<()> {\n"
        "    tok.check_exp()?;\n"
        "    identity::verify(tok.bytes, sig)\n"
        "}\n",
        "src/gossip.rs",
    )
    findings = run_rust_crossfile([identity, helper, caller], [_age_direct()])
    crossfile = [item for item in findings if item.rule_id.endswith("crossfile_verify_wrapper")]
    assert [item.class_name for item in crossfile] == ["Q6"]


def test_defaulting_unwrap_or_default_remains_q6():
    identity = _age_identity()
    caller = parse_rust_source(
        "pub fn check(tok: &Tok, sig: &[u8]) -> Result<()> {\n"
        "    let now = Utc::now().timestamp();\n"
        "    let exp = tok.exp.unwrap_or_default();\n"
        "    if exp < now {\n"
        "        return Err(Error::Expired);\n"
        "    }\n"
        "    identity::verify(tok.bytes, sig)\n"
        "}\n",
        "src/gossip.rs",
    )
    findings = run_rust_crossfile([identity, _tok_module_defaulting(), caller], [_age_direct()])
    crossfile = [item for item in findings if item.rule_id.endswith("crossfile_verify_wrapper")]
    assert [item.class_name for item in crossfile] == ["Q6"]


def test_defaulting_map_or_condition_remains_q6():
    identity = _age_identity()
    caller = parse_rust_source(
        "pub fn check(tok: &Tok, sig: &[u8]) -> Result<()> {\n"
        "    let now = Utc::now().timestamp();\n"
        "    if tok.exp.map_or(false, |e| e < now) {\n"
        "        return Err(Error::Expired);\n"
        "    }\n"
        "    identity::verify(tok.bytes, sig)\n"
        "}\n",
        "src/gossip.rs",
    )
    findings = run_rust_crossfile([identity, _tok_module_defaulting(), caller], [_age_direct()])
    crossfile = [item for item in findings if item.rule_id.endswith("crossfile_verify_wrapper")]
    assert [item.class_name for item in crossfile] == ["Q6"]


def test_rejecting_ok_or_question_inline_emits_q7():
    identity = _age_identity()
    caller = parse_rust_source(
        "pub fn check(tok: &Tok, sig: &[u8]) -> Result<()> {\n"
        "    let now = Utc::now().timestamp();\n"
        "    let exp = tok.exp.ok_or(Error::NoExp)?;\n"
        "    if exp < now {\n"
        "        return Err(Error::Expired);\n"
        "    }\n"
        "    identity::verify(tok.bytes, sig)\n"
        "}\n",
        "src/gossip.rs",
    )
    findings = run_rust_crossfile([identity, _tok_module_defaulting(), caller], [_age_direct()])
    crossfile = [item for item in findings if item.rule_id.endswith("crossfile_verify_wrapper")]
    assert [item.class_name for item in crossfile] == ["Q7"]


def test_rejecting_ok_or_question_helper_emits_q7():
    identity = _age_identity()
    helper = parse_rust_source(
        "pub struct Tok { pub bytes: Vec<u8>, pub exp: Option<i64> }\n"
        "impl Tok {\n"
        "    pub fn check_exp(&self) -> Result<(), Error> {\n"
        "        let now = Utc::now().timestamp();\n"
        "        let exp = self.exp.ok_or(Error::NoExp)?;\n"
        "        if exp < now {\n"
        "            return Err(Error::Expired);\n"
        "        }\n"
        "        Ok(())\n"
        "    }\n"
        "}\n",
        "src/tok.rs",
    )
    caller = parse_rust_source(
        "pub fn check(tok: &Tok, sig: &[u8]) -> Result<()> {\n"
        "    tok.check_exp()?;\n"
        "    identity::verify(tok.bytes, sig)\n"
        "}\n",
        "src/gossip.rs",
    )
    findings = run_rust_crossfile([identity, helper, caller], [_age_direct()])
    crossfile = [item for item in findings if item.rule_id.endswith("crossfile_verify_wrapper")]
    assert [item.class_name for item in crossfile] == ["Q7"]


def test_nonces_seen_ledger_does_not_link_remains_q6():
    ledger_mod = parse_rust_source(
        "pub struct Ledger { pub nonces_seen: Vec<u64> }\n",
        "src/ledger.rs",
    )
    sign = parse_rust_source(
        "pub fn build_input_u64(value: u64) -> String { String::new() }\n"
        "pub fn sign_ref(ledger: &Ledger, keypair: &Keypair) -> Vec<u8> {\n"
        "    let seen = ledger.nonces_seen.len();\n"
        "    let input = build_input_u64(seen as u64);\n"
        "    keypair.sign(input.as_bytes()).to_bytes().to_vec()\n"
        "}\n",
        "src/sign.rs",
    )
    verifier = parse_rust_source(
        "pub struct Sig { pub created: i64, pub sig: Vec<u8> }\n"
        "impl Sig {\n"
        "    pub fn check_created(&self) -> Result<(), String> {\n"
        "        let now = Utc::now().timestamp();\n"
        "        let age = now.saturating_sub(self.created);\n"
        "        if age > MAX_AGE_SECS { return Err(\"stale\".into()); }\n"
        "        Ok(())\n"
        "    }\n"
        "}\n"
        "pub fn verify_ref(sig: &Sig, key: &VerifyingKey) -> bool {\n"
        "    if let Err(_e) = sig.check_created() { return false; }\n"
        "    let input = build_input_u64(sig.created as u64);\n"
        "    key.verify(input.as_bytes(), &sig.sig).is_ok()\n"
        "}\n",
        "src/verify.rs",
    )
    caller = parse_rust_source(
        "pub fn send(ledger: &Ledger, keypair: &Keypair) -> Vec<u8> { sign::sign_ref(ledger, keypair) }\n",
        "src/caller.rs",
    )
    direct = _sig_direct("src/sign.rs", 5)
    findings = run_rust_crossfile([ledger_mod, sign, verifier, caller], [direct])
    crossfile = [item for item in findings if item.rule_id.endswith("crossfile_verify_wrapper")]
    assert [item.class_name for item in crossfile] == ["Q6"]



def _defaulting_caller_class(exp_lines):
    identity = _age_identity()
    caller = parse_rust_source(
        "pub fn check(tok: &Tok, sig: &[u8]) -> Result<()> {\n"
        "    let now = Utc::now().timestamp();\n"
        + exp_lines
        + "    if exp < now {\n"
        "        return Err(Error::Expired);\n"
        "    }\n"
        "    identity::verify(tok.bytes, sig)\n"
        "}\n",
        "src/gossip.rs",
    )
    findings = run_rust_crossfile([identity, _tok_module_defaulting(), caller], [_age_direct()])
    return [item.class_name for item in findings if item.rule_id.endswith("crossfile_verify_wrapper")]


@pytest.mark.parametrize(
    "exp_lines",
    [
        "    let exp = tok.exp.copied().unwrap_or(i64::MAX);\n",
        "    let exp = tok.exp.as_ref().map_or(i64::MAX, |e| *e);\n",
        "    let raw = tok.exp;\n    let exp = raw.unwrap_or(i64::MAX);\n",
        "    let exp = if let Some(e) = tok.exp { e } else { i64::MAX };\n",
        "    let exp = match tok.exp { Some(e) => e, None => i64::MAX };\n",
    ],
    ids=["copied_unwrap_or", "as_ref_map_or", "alias_unwrap_or", "if_let_else_default", "match_none_default"],
)
def test_defaulted_expiry_forms_remain_q6(exp_lines):
    assert _defaulting_caller_class(exp_lines) == ["Q6"]


@pytest.mark.parametrize(
    "exp_lines",
    [
        "    let exp = match tok.exp { Some(e) => e, None => return Err(Error::NoExp) };\n",
        "    let exp = if let Some(e) = tok.exp { e } else { return Err(Error::NoExp) };\n",
        "    let exp = tok.exp.copied().ok_or(Error::NoExp)?;\n",
    ],
    ids=["match_none_rejects", "if_let_else_rejects", "copied_ok_or_question"],
)
def test_rejecting_missing_expiry_forms_emit_q7(exp_lines):
    assert _defaulting_caller_class(exp_lines) == ["Q7"]


def test_defaulted_expiry_copied_in_helper_remains_q6():
    identity = _age_identity()
    helper = parse_rust_source(
        "pub struct Tok { pub bytes: Vec<u8>, pub exp: Option<i64> }\n"
        "impl Tok {\n"
        "    pub fn check_exp(&self) -> Result<(), Error> {\n"
        "        let now = Utc::now().timestamp();\n"
        "        let exp = self.exp.copied().unwrap_or(i64::MAX);\n"
        "        if exp < now {\n"
        "            return Err(Error::Expired);\n"
        "        }\n"
        "        Ok(())\n"
        "    }\n"
        "}\n",
        "src/tok.rs",
    )
    caller = parse_rust_source(
        "pub fn check(tok: &Tok, sig: &[u8]) -> Result<()> {\n"
        "    tok.check_exp()?;\n"
        "    identity::verify(tok.bytes, sig)\n"
        "}\n",
        "src/gossip.rs",
    )
    findings = run_rust_crossfile([identity, helper, caller], [_age_direct()])
    crossfile = [item for item in findings if item.rule_id.endswith("crossfile_verify_wrapper")]
    assert [item.class_name for item in crossfile] == ["Q6"]


def test_age_alias_resolves_second_hop_at_first_binding():
    identity = _age_identity()
    caller = parse_rust_source(
        "pub fn check(tok: &Tok, sig: &[u8]) -> Result<()> {\n"
        "    let now = Utc::now().timestamp();\n"
        "    let a = tok.created - now;\n"
        "    let age = a;\n"
        "    let a = now - tok.created;\n"
        "    if age > MAX_AGE {\n"
        "        return Err(Error::Stale);\n"
        "    }\n"
        "    identity::verify(tok.bytes, sig)\n"
        "}\n",
        "src/gossip.rs",
    )
    findings = run_rust_crossfile([identity, caller], [_age_direct()])
    crossfile = [item for item in findings if item.rule_id.endswith("crossfile_verify_wrapper")]
    assert [item.class_name for item in crossfile] == ["Q6"]


def test_age_two_hop_alias_still_credited():
    identity = _age_identity()
    caller = parse_rust_source(
        "pub fn check(tok: &Tok, sig: &[u8]) -> Result<()> {\n"
        "    let now = Utc::now().timestamp();\n"
        "    let a = now - tok.created;\n"
        "    let age = a;\n"
        "    if age > MAX_AGE {\n"
        "        return Err(Error::Stale);\n"
        "    }\n"
        "    identity::verify(tok.bytes, sig)\n"
        "}\n",
        "src/gossip.rs",
    )
    findings = run_rust_crossfile([identity, caller], [_age_direct()])
    crossfile = [item for item in findings if item.rule_id.endswith("crossfile_verify_wrapper")]
    assert [item.class_name for item in crossfile] == ["Q7"]
