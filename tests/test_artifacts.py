import base64
import json
import os

import pytest

from shorline.artifacts import scan_artifacts
from shorline.cli import main
from shorline.emitters.cbom import render_cbom
from shorline.emitters.human import render_human
from shorline.emitters.sarif import render_sarif
from shorline.scanner import load_scan_data, scan_target


def registry():
    return load_scan_data()[0]


def der_len(length):
    if length < 128:
        return bytes([length])
    raw = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def tlv(tag, value):
    return bytes([tag]) + der_len(len(value)) + value


def seq(*parts):
    return tlv(0x30, b"".join(parts))


def oid_hex(hex_text):
    return tlv(0x06, bytes.fromhex(hex_text))


def integer(value):
    return tlv(0x02, value)


def bit_string(value):
    return tlv(0x03, b"\x00" + value)


def octet_string(value):
    return tlv(0x04, value)


def null():
    return b"\x05\x00"


def pem(label, der):
    encoded = base64.b64encode(der).decode()
    lines = [f"-----BEGIN {label}-----"]
    lines.extend(encoded[index:index + 64] for index in range(0, len(encoded), 64))
    lines.append(f"-----END {label}-----")
    return "\n".join(lines) + "\n"


def rsa_public_key(modulus):
    return seq(integer(modulus), integer((65537).to_bytes(3, "big")))


def spki(algorithm_oid, parameters, public_key):
    algorithm = seq(oid_hex(algorithm_oid), *(() if parameters is None else (parameters,)))
    return seq(algorithm, bit_string(public_key))


def utc_time():
    return tlv(0x17, b"260101000000Z")


def x509_name():
    common_name = seq(oid_hex("550403"), tlv(0x13, b"example"))
    return seq(tlv(0x31, common_name))


def certificate(spki_der, signature_oid):
    signature_algorithm = seq(oid_hex(signature_oid), null())
    tbs = seq(
        tlv(0xA0, integer(b"\x02")),
        integer(b"\x01"),
        signature_algorithm,
        x509_name(),
        seq(utc_time(), utc_time()),
        x509_name(),
        spki_der,
    )
    return seq(tbs, signature_algorithm, bit_string(b"signature"))


RSA_ENCRYPTION = "2a864886f70d010101"
SHA256_WITH_RSA = "2a864886f70d01010b"
SHA1_WITH_RSA = "2a864886f70d010105"
EC_PUBLIC_KEY = "2a8648ce3d0201"
SECP256R1 = "2a8648ce3d030107"
ECDSA_WITH_SHA256 = "2a8648ce3d040302"
ED25519 = "2b6570"


def rsa_certificate_der():
    modulus = b"\x00" + b"\x80" + b"\x01" * 255
    key = spki(RSA_ENCRYPTION, null(), rsa_public_key(modulus))
    return certificate(key, SHA256_WITH_RSA)


def ssh_string(value):
    return len(value).to_bytes(4, "big") + value


def test_rsa_pem_certificate_is_classified_without_secret_material(tmp_path):
    (tmp_path / "server.crt").write_text(pem("CERTIFICATE", rsa_certificate_der()))

    findings, inventory = scan_artifacts(tmp_path, registry())

    finding = next(item for item in findings if item.class_name == "Q6")
    assert finding.algorithm == "rsa-sign"
    assert finding.evidence[0].source == "D5"
    assert "RSA-2048" in finding.evidence[0].note
    assert not finding.locations[0].snippet
    assert any(item.algorithm == "rsa-sign" for item in inventory)


def test_ecdsa_p256_public_key_is_an_identity_key(tmp_path):
    key = spki(EC_PUBLIC_KEY, oid_hex(SECP256R1), b"\x04" + b"\x01" * 64)
    (tmp_path / "identity.pem").write_text(pem("PUBLIC KEY", key))

    findings, _inventory = scan_artifacts(tmp_path, registry())

    finding = next(item for item in findings if item.algorithm == "ecdsa-p256")
    assert finding.class_name == "Q5"
    assert finding.locations[0].path == "identity.pem"
    assert finding.locations[0].line == 1


def test_der_certificate_is_parsed_without_external_tools(tmp_path):
    key = spki(EC_PUBLIC_KEY, oid_hex(SECP256R1), b"\x04" + b"\x02" * 64)
    (tmp_path / "device.der").write_bytes(certificate(key, ECDSA_WITH_SHA256))

    findings, _inventory = scan_artifacts(tmp_path, registry())

    finding = next(item for item in findings if item.class_name == "Q6")
    assert finding.algorithm == "ecdsa-p256"
    assert finding.locations[0].path == "device.der"


def test_sha1_certificate_signature_is_classically_weak(tmp_path):
    modulus = b"\x00" + b"\x80" + b"\x04" * 255
    key = spki(RSA_ENCRYPTION, null(), rsa_public_key(modulus))
    (tmp_path / "weak.crt").write_bytes(certificate(key, SHA1_WITH_RSA))

    findings, _inventory = scan_artifacts(tmp_path, registry())

    weak = next(item for item in findings if item.algorithm == "sha1")
    assert weak.class_name == "Q1"
    assert weak.evidence[0].note == "SHA-1 certificate"
    assert any(item.algorithm == "rsa-sign" and item.class_name == "Q6" for item in findings)


def test_openssh_public_keys_report_algorithm_and_rsa_size(tmp_path):
    ed_blob = ssh_string(b"ssh-ed25519") + ssh_string(b"\x01" * 32)
    rsa_modulus = b"\x80" + b"\x01" * 255
    rsa_blob = ssh_string(b"ssh-rsa") + ssh_string((65537).to_bytes(3, "big")) + ssh_string(rsa_modulus)
    (tmp_path / "authorized_keys").write_text(
        "ssh-ed25519 " + base64.b64encode(ed_blob).decode() + " user@example\n"
        "ssh-rsa " + base64.b64encode(rsa_blob).decode() + " legacy\n"
    )

    findings, _inventory = scan_artifacts(tmp_path, registry())
    by_algorithm = {item.algorithm: item for item in findings}

    assert by_algorithm["ed25519"].class_name == "Q5"
    assert by_algorithm["rsa-sign"].class_name == "Q5"
    assert "RSA-2048" in by_algorithm["rsa-sign"].evidence[0].note


def test_openssh_private_key_header_reports_algorithm_without_key_material(tmp_path):
    public_blob = ssh_string(b"ssh-ed25519") + ssh_string(b"\x01" * 32)
    private = b"openssh-key-v1\x00" + ssh_string(b"none") + ssh_string(b"none") + ssh_string(b"") + (1).to_bytes(4, "big") + ssh_string(public_blob)
    body = base64.b64encode(private).decode()
    text = "-----BEGIN OPENSSH PRIVATE KEY-----\n" + body + "\n-----END OPENSSH PRIVATE KEY-----\n"
    (tmp_path / "id_ed25519").write_text(text)

    findings, _inventory = scan_artifacts(tmp_path, registry())

    assert any(item.algorithm == "ed25519" for item in findings)
    assert body not in json.dumps([item.to_dict() for item in findings])


def test_der_subject_public_key_info_is_parsed(tmp_path):
    key = spki(EC_PUBLIC_KEY, oid_hex(SECP256R1), b"\x04" + b"\x03" * 64)
    (tmp_path / "identity.der").write_bytes(key)

    findings, _inventory = scan_artifacts(tmp_path, registry())

    assert any(item.algorithm == "ecdsa-p256" for item in findings)


def test_non_regular_extensionless_files_are_not_read(tmp_path):
    os.mkfifo(tmp_path / "key-material")

    findings, inventory = scan_artifacts(tmp_path, registry())

    assert findings == []
    assert inventory == []


def test_symlinked_artifacts_outside_scan_root_are_not_followed(tmp_path):
    scan_root = tmp_path / "scan"
    outside = tmp_path / "outside"
    scan_root.mkdir()
    outside.mkdir()
    key = spki(EC_PUBLIC_KEY, oid_hex(SECP256R1), b"\x04" + b"\x05" * 64)
    (outside / "identity.pem").write_text(pem("PUBLIC KEY", key))
    (scan_root / "identity.pem").symlink_to(outside / "identity.pem")

    findings, inventory = scan_artifacts(scan_root, registry())

    assert findings == []
    assert inventory == []


def test_artifact_scan_errors_become_operational_errors(tmp_path, monkeypatch):
    import shorline.scanner as scanner_module
    from shorline.artifacts import ArtifactScanError
    from shorline.scanner import OperationalError

    monkeypatch.setattr(scanner_module, "run_semgrep", lambda *_args, **_kwargs: [])

    def fail_artifacts(*_args, **_kwargs):
        raise ArtifactScanError("artifact traversal failed")

    monkeypatch.setattr(scanner_module, "scan_artifacts", fail_artifacts)

    with pytest.raises(OperationalError, match="artifact traversal failed"):
        scanner_module.scan_target(tmp_path)


def test_private_key_material_never_appears_in_any_output(tmp_path, capsys):
    secret = b"private-key-material-that-must-not-leak"
    private_info = seq(integer(b"\x00"), seq(oid_hex(ED25519)), octet_string(secret))
    encoded = base64.b64encode(private_info).decode()
    (tmp_path / "id.key").write_text("-----BEGIN PRIVATE KEY-----\n" + encoded + "\n-----END PRIVATE KEY-----\n")

    result = scan_target(tmp_path)
    outputs = [json.dumps(result.to_dict()), render_human(result), render_cbom(result), render_sarif(result)]

    assert any(item.algorithm == "ed25519" for item in result.inventory)
    for output in outputs:
        assert encoded not in output
        assert secret.decode() not in output


def test_classical_only_tls_config_is_q3_with_a7(tmp_path):
    (tmp_path / "nginx.conf").write_text("""
server {
    ssl_ecdh_curve X25519:prime256v1;
}
""")

    findings, _inventory = scan_artifacts(tmp_path, registry())
    q3 = [item for item in findings if item.class_name == "Q3"]

    assert {item.algorithm for item in q3} == {"x25519", "ecdh-p256"}
    assert all("A7" in item.agility for item in q3)
    assert all(item.evidence[0].source == "D5" for item in q3)


def test_hybrid_tls_config_is_q4(tmp_path):
    (tmp_path / "openssl.cnf").write_text("""
[system_default_sect]
Groups = X25519MLKEM768:X25519
""")

    findings, _inventory = scan_artifacts(tmp_path, registry())

    q4 = next(item for item in findings if item.class_name == "Q4")
    assert q4.algorithm == "x25519mlkem768"
    assert q4.severity == "info"
    assert not any(item.class_name == "Q3" for item in findings)


def test_legacy_tls_versions_and_ciphers_are_q1(tmp_path):
    (tmp_path / "haproxy.cfg").write_text("""
global
    ssl-default-bind-options ssl-min-ver TLSv1.0
    ssl-default-bind-ciphers ECDHE-RSA-3DES-EDE-CBC-SHA:RC4-SHA
""")

    findings, _inventory = scan_artifacts(tmp_path, registry())
    q1 = [item for item in findings if item.class_name == "Q1"]

    assert {item.algorithm for item in q1} >= {"3des", "rc4", "unresolved-crypto"}
    assert all(item.severity == "low" for item in q1)


def test_policy_surface_globs_apply_to_artifact_paths(tmp_path):
    certs = tmp_path / "certs"
    certs.mkdir()
    ed_blob = ssh_string(b"ssh-ed25519") + ssh_string(b"\x01" * 32)
    (certs / "host.pub").write_text("ssh-ed25519 " + base64.b64encode(ed_blob).decode() + " host\n")
    policy = tmp_path / "shorline.toml"
    policy.write_text('''[[surfaces]]
name = "rotatable host identity"
paths = ["certs/**"]
identity_rotatable = true
''')

    from shorline.policy import apply_policy
    result = apply_policy(scan_target(tmp_path), policy_path=policy, baseline_path=None, as_of=None)
    finding = next(item for item in result.findings if item.algorithm == "ed25519")

    assert finding.context == "declared"
    assert finding.severity == "low"


def test_repeated_openssh_key_lines_emit_one_cbom_asset(tmp_path):
    blob = ssh_string(b"ssh-ed25519") + ssh_string(b"\x01" * 32)
    line = "ssh-ed25519 " + base64.b64encode(blob).decode() + " host\n"
    (tmp_path / "authorized_keys").write_text(line + line)

    result = scan_target(tmp_path)
    cbom = json.loads(render_cbom(result))
    assets = [
        component for component in cbom["components"]
        if component["type"] == "cryptographic-asset" and component["name"] == "ed25519"
    ]

    assert len(assets) == 1
    assert len(assets[0]["evidence"]["occurrences"]) == 2


def rsa_modulus(bits):
    byte_count = bits // 8
    return b"\x00" + b"\x80" + b"\x01" * (byte_count - 1)


def test_deeply_nested_der_certificate_input_does_not_abort_scan(tmp_path):
    key = spki(EC_PUBLIC_KEY, oid_hex(SECP256R1), b"\x04" + b"\x06" * 64)
    nested = key
    for _ in range(2000):
        nested = seq(nested)
    (tmp_path / "nested.der").write_bytes(certificate(nested, ECDSA_WITH_SHA256))
    (tmp_path / "valid.pem").write_text(pem("PUBLIC KEY", key))

    findings, inventory = scan_artifacts(tmp_path, registry())

    assert [finding.locations[0].path for finding in findings] == ["valid.pem"]
    assert findings[0].algorithm == "ecdsa-p256"
    assert len(inventory) == 1


def test_rsa_1024_is_q1_in_addition_to_certificate_role(tmp_path):
    key = spki(RSA_ENCRYPTION, null(), rsa_public_key(rsa_modulus(1024)))
    (tmp_path / "weak-rsa.crt").write_bytes(certificate(key, SHA256_WITH_RSA))

    findings, _inventory = scan_artifacts(tmp_path, registry())
    rsa_findings = [item for item in findings if item.algorithm == "rsa-sign"]

    assert {item.class_name for item in rsa_findings} == {"Q1", "Q6"}


def test_rsa_1024_private_key_and_openssh_key_are_q1_in_addition_to_identity_role(tmp_path):
    modulus = rsa_modulus(1024)
    private_der = seq(integer(b"\x00"), integer(modulus), integer((65537).to_bytes(3, "big")))
    (tmp_path / "weak.key").write_text(pem("RSA PRIVATE KEY", private_der))
    rsa_blob = ssh_string(b"ssh-rsa") + ssh_string((65537).to_bytes(3, "big")) + ssh_string(modulus)
    (tmp_path / "authorized_keys").write_text("ssh-rsa " + base64.b64encode(rsa_blob).decode() + " legacy\n")

    findings, _inventory = scan_artifacts(tmp_path, registry())
    rsa_findings = [item for item in findings if item.algorithm == "rsa-sign"]

    assert any("weak.key" in evidence.location and finding.class_name == "Q1" for finding in rsa_findings for evidence in finding.evidence)
    assert any("weak.key" in evidence.location and finding.class_name == "Q5" for finding in rsa_findings for evidence in finding.evidence)
    assert any("authorized_keys" in evidence.location and finding.class_name == "Q1" for finding in rsa_findings for evidence in finding.evidence)
    assert any("authorized_keys" in evidence.location and finding.class_name == "Q5" for finding in rsa_findings for evidence in finding.evidence)


def test_traditional_rsa_and_ec_private_key_formats_are_positive_and_redacted(tmp_path):
    modulus = rsa_modulus(2048)
    rsa_private_der = seq(integer(b"\x00"), integer(modulus), integer((65537).to_bytes(3, "big")))
    rsa_pem = pem("RSA PRIVATE KEY", rsa_private_der)
    (tmp_path / "rsa.key").write_text(rsa_pem)
    ec_private_der = seq(
        integer(b"\x01"),
        octet_string(b"\x07" * 32),
        tlv(0xA0, oid_hex(SECP256R1)),
    )
    ec_pem = pem("EC PRIVATE KEY", ec_private_der)
    (tmp_path / "ec.key").write_text(ec_pem)

    findings, _inventory = scan_artifacts(tmp_path, registry())
    by_path = {finding.locations[0].path: finding for finding in findings}
    rendered = json.dumps([finding.to_dict() for finding in findings])

    assert by_path["rsa.key"].algorithm == "rsa-sign"
    assert "RSA-2048" in by_path["rsa.key"].evidence[0].note
    assert not any(finding.algorithm == "rsa-sign" and finding.class_name == "Q1" for finding in findings)
    assert by_path["ec.key"].algorithm == "ecdsa-p256"
    assert rsa_pem.splitlines()[1] not in rendered
    assert ec_pem.splitlines()[1] not in rendered


def test_rsa_public_key_and_x25519_public_key_formats_are_positive(tmp_path):
    (tmp_path / "rsa.pubkey.pem").write_text(pem("RSA PUBLIC KEY", rsa_public_key(rsa_modulus(2048))))
    x25519_key = spki("2b656e", None, b"\x01" * 32)
    (tmp_path / "x25519.pem").write_text(pem("PUBLIC KEY", x25519_key))

    findings, _inventory = scan_artifacts(tmp_path, registry())
    by_path = {finding.locations[0].path: finding for finding in findings}

    assert by_path["rsa.pubkey.pem"].algorithm == "rsa-sign"
    assert by_path["rsa.pubkey.pem"].class_name == "Q5"
    assert by_path["x25519.pem"].algorithm == "x25519"
    assert by_path["x25519.pem"].class_name == "Q2"


def test_oversize_artifact_is_skipped_even_when_it_contains_key_material(tmp_path):
    key = spki(EC_PUBLIC_KEY, oid_hex(SECP256R1), b"\x04" + b"\x08" * 64)
    content = pem("PUBLIC KEY", key) + ("# padding\n" * (1024 * 1024 // 10))
    (tmp_path / "oversize.pem").write_text(content)

    findings, inventory = scan_artifacts(tmp_path, registry())

    assert findings == []
    assert inventory == []


def test_unknown_mlkem_hybrid_is_not_mislabeled_as_x25519mlkem768(tmp_path):
    (tmp_path / "openssl.cnf").write_text("Groups = SecP256r1MLKEM768:X25519\n")

    findings, _inventory = scan_artifacts(tmp_path, registry())

    assert not any(item.algorithm == "x25519mlkem768" for item in findings)
    assert not any(item.class_name == "Q3" for item in findings)
    unknown = next(item for item in findings if item.class_name == "Q10")
    assert unknown.algorithm == "unresolved-crypto"
    assert "SecP256r1MLKEM768" in unknown.evidence[0].note


def test_negated_tls_cipher_tokens_do_not_report_disabled_algorithms(tmp_path):
    (tmp_path / "openssl.cnf").write_text(
        "CipherString = ECDHE-RSA-AES256-GCM-SHA384:!RC4:!3DES:!SHA\n"
    )

    findings, _inventory = scan_artifacts(tmp_path, registry())

    assert not any(item.class_name == "Q1" for item in findings)


def test_positive_tls_cipher_tokens_still_report_enabled_weak_algorithms(tmp_path):
    (tmp_path / "openssl.cnf").write_text(
        "CipherString = ECDHE-RSA-RC4-SHA:ECDHE-RSA-3DES-EDE-CBC-SHA\n"
    )

    findings, _inventory = scan_artifacts(tmp_path, registry())
    q1 = [item for item in findings if item.class_name == "Q1"]

    assert {item.algorithm for item in q1} == {"3des", "rc4", "sha1"}


def test_openssl_min_max_protocol_directives_detect_only_legacy_versions(tmp_path):
    (tmp_path / "openssl.cnf").write_text(
        "MinProtocol = TLSv1.0\n"
        "MaxProtocol = TLSv1.1\n"
    )

    findings, _inventory = scan_artifacts(tmp_path, registry())
    legacy_lines = {item.locations[0].line for item in findings if item.class_name == "Q1"}
    assert legacy_lines == {1, 2}

    (tmp_path / "openssl.cnf").write_text(
        "MinProtocol = TLSv1.2\n"
        "MaxProtocol = TLSv1.3\n"
    )
    findings, _inventory = scan_artifacts(tmp_path, registry())
    assert not any(item.class_name == "Q1" for item in findings)


def test_malformed_openssh_token_does_not_hide_later_valid_key_on_line(tmp_path):
    blob = ssh_string(b"ssh-ed25519") + ssh_string(b"\x01" * 32)
    encoded = base64.b64encode(blob).decode()
    (tmp_path / "authorized_keys").write_text(f"ssh-ed25519 AAAA ssh-ed25519 {encoded} host\n")

    findings, _inventory = scan_artifacts(tmp_path, registry())

    assert any(item.algorithm == "ed25519" for item in findings)


def ed25519_private_key_pem():
    private_info = seq(integer(b"\x00"), seq(oid_hex(ED25519)), octet_string(b"\x11" * 32))
    encoded = base64.b64encode(private_info).decode()
    return "-----BEGIN PRIVATE KEY-----\n" + encoded + "\n-----END PRIVATE KEY-----\n"


def test_private_key_under_tests_directory_is_test_scoped_and_does_not_gate(tmp_path, capsys):
    key = tmp_path / "tests" / "data" / "id.key"
    key.parent.mkdir(parents=True)
    key.write_text(ed25519_private_key_pem())

    rc = main(["scan", str(tmp_path), "--json"])
    output = json.loads(capsys.readouterr().out)

    findings = [item for item in output["findings"] if item["locations"][0]["path"] == "tests/data/id.key"]
    assert rc == 0
    assert findings
    assert all(item["scope"] == "test" and item["gating"] is False for item in findings)
    assert any(item["algorithm"] == "ed25519" for item in output["inventory"])


def test_private_key_outside_tests_still_gates(tmp_path, capsys):
    key = tmp_path / "keys" / "id.key"
    key.parent.mkdir(parents=True)
    key.write_text(ed25519_private_key_pem())

    rc = main(["scan", str(tmp_path), "--json"])
    output = json.loads(capsys.readouterr().out)

    findings = [item for item in output["findings"] if item["locations"][0]["path"] == "keys/id.key"]
    assert rc == 1
    assert any(item["scope"] == "normal" and item["gating"] is True for item in findings)


def test_test_scope_requires_every_location_in_tests():
    from shorline.models import Finding, Location
    from shorline.scanner import _tag_test_scoped_artifacts

    def artifact(paths):
        return Finding(
            id="shl-test",
            rule_id="shl.artifact.q5.private_key.ed25519",
            class_name="Q5",
            agility=[],
            exposure="forgery-later",
            severity="high",
            confidence="medium",
            algorithm="ed25519",
            function="signature",
            locations=[Location(path=path, line=1) for path in paths],
            evidence=[],
            context="undeclared",
            refs=[],
            note="key",
        )

    mixed = artifact(["tests/data/id.key", "src/id.key"])
    only_tests = artifact(["tests/a.key", "crates/x/tests/b.key"])
    _tag_test_scoped_artifacts([mixed, only_tests])

    assert mixed.scope == "normal"
    assert only_tests.scope == "test"


def test_excluded_artifact_is_not_scanned(tmp_path):
    from shorline.policy import Exclude
    import datetime as dt

    key = tmp_path / "third_party" / "keys" / "id.key"
    key.parent.mkdir(parents=True)
    key.write_text(ed25519_private_key_pem())

    without = scan_target(tmp_path)
    excluded = scan_target(tmp_path, excludes=[Exclude(paths=("third_party/**",), reason="vendored", expires=dt.date(2099, 1, 1))])

    def at_path(result):
        return [item for item in result.findings if item.locations[0].path == "third_party/keys/id.key"], [
            item for item in result.inventory if any(location.path == "third_party/keys/id.key" for location in item.locations)
        ]

    assert all(at_path(without))
    assert at_path(excluded) == ([], [])
