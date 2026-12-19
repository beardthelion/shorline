import json

import pytest
import sys
from pathlib import Path

from shorline.cli import main


def write_case(root: Path, name: str, source: str, labels: str) -> Path:
    case = root / name
    (case / "src").mkdir(parents=True)
    (case / "src" / "lib.rs").write_text(source, encoding="utf-8")
    (case / "labels.toml").write_text(labels, encoding="utf-8")
    return case


def test_empty_scan_returns_native_json(tmp_path, capsys):
    rc = main(["scan", str(tmp_path), "--json"])

    assert rc == 0
    output = json.loads(capsys.readouterr().out)
    assert output["schema"] == "shorline/result/0"
    assert output["findings"] == []
    assert output["inventory"] == []
    assert output["scan_root"] == str(tmp_path)
    assert set(output["versions"]) == {"tool", "taxonomy", "registry", "catalog"}


def test_missing_semgrep_is_operational_failure(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("PATH", "")

    rc = main(["scan", str(tmp_path), "--json"])

    assert rc == 2
    captured = capsys.readouterr()
    assert "semgrep" in captured.err.lower()


def test_scan_reports_cataloged_lockfile_dependency(tmp_path, capsys):
    (tmp_path / "Cargo.lock").write_text(
        '''
version = 3

[[package]]
name = "ring"
version = "0.17.14"
source = "registry+https://github.com/rust-lang/crates.io-index"
''',
        encoding="utf-8",
    )

    rc = main(["scan", str(tmp_path), "--json"])

    assert rc == 0
    output = json.loads(capsys.readouterr().out)
    assert len(output["findings"]) == 1
    finding = output["findings"][0]
    assert finding["class"] == "Q10"
    assert finding["confidence"] == "low"
    assert finding["gating"] is False
    assert finding["evidence"][0]["source"] == "D1"
    assert finding["locations"][0]["path"] == "Cargo.lock"
    assert any(item["crate"] == "ring" and item["algorithm"] == "x25519" for item in output["inventory"])


def test_scan_reports_manifest_provider_selection(tmp_path, capsys):
    (tmp_path / "Cargo.toml").write_text(
        '''
[package]
name = "demo"
version = "0.1.0"

[dependencies]
reqwest = { version = "0.12", default-features = false, features = ["rustls-tls"] }
''',
        encoding="utf-8",
    )

    rc = main(["scan", str(tmp_path), "--json"])

    assert rc == 0
    output = json.loads(capsys.readouterr().out)
    finding = next(item for item in output["findings"] if item["class"] == "Q3")
    assert finding["algorithm"] == "x25519"
    assert finding["agility"] == ["A7"]
    assert finding["evidence"][0]["source"] == "D2"
    assert finding["locations"][0]["path"] == "Cargo.toml"


def test_scan_reports_sha1_source_usage(tmp_path, capsys):
    src = tmp_path / "src"
    src.mkdir()
    (src / "lib.rs").write_text(
        "pub fn object_id() {\n    let mut digest = sha1::Sha1::new();\n}\n",
        encoding="utf-8",
    )

    rc = main(["scan", str(tmp_path), "--json"])

    assert rc == 0
    output = json.loads(capsys.readouterr().out)
    finding = next(item for item in output["findings"] if item["class"] == "Q1")
    assert finding["algorithm"] == "sha1"
    assert finding["confidence"] == "medium"
    assert finding["evidence"][0]["source"] == "D3"
    assert finding["locations"][0]["path"] == "src/lib.rs"


def test_scan_writes_cbom_sarif_and_default_human_output(tmp_path, capsys):
    cbom = tmp_path / "out.cbom.json"
    sarif = tmp_path / "out.sarif"

    rc = main(["scan", str(tmp_path), "--cbom", str(cbom), "--sarif", str(sarif)])

    assert rc == 0
    assert json.loads(cbom.read_text(encoding="utf-8"))["bomFormat"] == "CycloneDX"
    assert json.loads(sarif.read_text(encoding="utf-8"))["version"] == "2.1.0"
    assert "shorline" in capsys.readouterr().out


def make_q2_tree(tmp_path):
    src = tmp_path / "src"
    src.mkdir()
    (src / "lib.rs").write_text(
        "pub fn wrap() {\n"
        "    let sealed_box = crypto_box::ChaChaBox::new(&public_key, &secret_key);\n"
        "    let bytes = sealed_box.seal(&nonce, plaintext).unwrap();\n"
        "}\n",
        encoding="utf-8",
    )


def scan_json(tmp_path, capsys, *extra):
    rc = main(["scan", str(tmp_path), "--json", *extra])
    return rc, json.loads(capsys.readouterr().out)


def test_seeded_q2_exits_one(tmp_path, capsys):
    make_q2_tree(tmp_path)

    rc, output = scan_json(tmp_path, capsys)

    assert rc == 1
    q2 = next(item for item in output["findings"] if item["class"] == "Q2")
    assert q2["gating"] is True
    assert q2["confidence"] == "medium"
    assert q2["context"] == "undeclared"


def test_future_baseline_suppresses_q2_and_expired_baseline_does_not(tmp_path, capsys):
    make_q2_tree(tmp_path)
    rc, output = scan_json(tmp_path, capsys)
    assert rc == 1
    finding_id = next(item for item in output["findings"] if item["class"] == "Q2")["id"]
    baseline = tmp_path / "baseline.toml"
    baseline.write_text(
        f'[[entries]]\nid = "{finding_id}"\nreason = "tracked migration"\nexpires = "2099-01-01"\n',
        encoding="utf-8",
    )

    rc, output = scan_json(tmp_path, capsys, "--baseline", str(baseline), "--as-of", "2026-01-01")

    assert rc == 0
    q2 = next(item for item in output["findings"] if item["class"] == "Q2")
    assert q2["suppressed"] is True
    assert q2["gating"] is False

    rc, output = scan_json(tmp_path, capsys, "--baseline", str(baseline), "--as-of", "2099-01-02")

    assert rc == 1
    q2 = next(item for item in output["findings"] if item["class"] == "Q2")
    assert q2["suppressed"] is False
    assert q2["gating"] is True


def test_invalid_baseline_is_operational_failure(tmp_path, capsys):
    make_q2_tree(tmp_path)
    baseline = tmp_path / "baseline.toml"
    baseline.write_text('[[entries]]\nid = "shl-aaaaaaaaaaaaaaaa"\nreason = "missing expiry"\n', encoding="utf-8")

    rc = main(["scan", str(tmp_path), "--baseline", str(baseline)])

    assert rc == 2
    assert "baseline" in capsys.readouterr().err.lower()


def test_policy_auto_detects_target_shorline_toml_and_declared_context(tmp_path, capsys):
    make_q2_tree(tmp_path)
    (tmp_path / "shorline.toml").write_text(
        '[[surfaces]]\nname = "private-store"\npaths = ["src/lib.rs"]\nciphertext_exposure = "private"\n',
        encoding="utf-8",
    )

    rc, output = scan_json(tmp_path, capsys)

    assert rc == 0
    assert output["context_declared"] is True
    q2 = next(item for item in output["findings"] if item["class"] == "Q2")
    assert q2["context"] == "declared"
    assert q2["severity"] == "low"
    assert q2["gating"] is False


def test_scan_ignores_usage_inside_cfg_test_module(tmp_path, capsys):
    src = tmp_path / "src"
    src.mkdir()
    (src / "lib.rs").write_text(
        "pub fn object_id() {\n    let value = 32;\n}\n\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn hashes() {\n        let mut digest = sha1::Sha1::new();\n    }\n}\n",
        encoding="utf-8",
    )

    rc, output = scan_json(tmp_path, capsys)

    assert rc == 0
    assert not [item for item in output["findings"] if item["class"] == "Q1"]


def test_workspace_template_does_not_emit_provider_finding(tmp_path, capsys):
    (tmp_path / "Cargo.toml").write_text(
        '''
[workspace]
members = []

[workspace.dependencies]
rustls = { version = "0.23", default-features = false, features = ["aws_lc_rs", "prefer-post-quantum"] }
''',
        encoding="utf-8",
    )

    rc, output = scan_json(tmp_path, capsys)

    assert rc == 0
    assert output["findings"] == []


def test_hybrid_feature_resolution_reclassifies_explicit_aws_lc_install(tmp_path, capsys):
    (tmp_path / "Cargo.toml").write_text(
        '''
[package]
name = "demo"
version = "0.1.0"

[dependencies]
rustls = { version = "0.23", default-features = false, features = ["aws_lc_rs", "prefer-post-quantum"] }
''',
        encoding="utf-8",
    )
    src = tmp_path / "src"
    src.mkdir()
    (src / "lib.rs").write_text(
        "pub fn install() {\n    rustls::crypto::aws_lc_rs::default_provider().install_default().unwrap();\n}\n",
        encoding="utf-8",
    )

    rc, output = scan_json(tmp_path, capsys)

    assert rc == 0
    source_findings = [item for item in output["findings"] if item["locations"][0]["path"] == "src/lib.rs"]
    assert len(source_findings) == 1
    assert source_findings[0]["class"] == "Q4"
    assert source_findings[0]["algorithm"] == "x25519mlkem768"
    assert source_findings[0]["agility"] == []


def test_output_write_failure_is_operational_failure(tmp_path, capsys):
    missing_parent = tmp_path / "missing" / "out.json"

    rc = main(["scan", str(tmp_path), "--json", str(missing_parent)])

    assert rc == 2
    assert "cannot write output" in capsys.readouterr().err.lower()


def test_cli_corpus_validate_exits_2_without_jsonschema(tmp_path, monkeypatch, capsys):
    write_case(
        tmp_path,
        "sha1-positive",
        "pub fn object_id() {\n    let mut digest = sha1::Sha1::new();\n}\n",
        '[[expect]]\nrule_id = "shl.rust.q1.sha1_constructor"\nclass = "Q1"\nalgorithm = "sha1"\npath = "src/lib.rs"\n',
    )
    monkeypatch.setitem(sys.modules, "jsonschema", None)
    capsys.readouterr()

    rc = main(["corpus-validate", str(tmp_path)])

    assert rc == 2
    assert "jsonschema" in capsys.readouterr().err


CFG_PATTERN_SOURCE = (
    "struct S { a: u8, b: u8 }\n"
    "fn f(v: S) {\n"
    "    let S {\n"
    "        #[cfg(feature = \"x\")]\n"
    "        a,\n"
    "        b,\n"
    "    } = v;\n"
    "}\n"
)


def _partial_parse_tree(tmp_path, capsys):
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "cfgpat.rs").write_text(CFG_PATTERN_SOURCE)
    (tmp_path / "src" / "lib.rs").write_text("fn sign_it(keypair: &K, m: &[u8]) { let s = keypair.sign(m); }\n")
    rc = main(["scan", str(tmp_path), "--json"])
    captured = capsys.readouterr()
    if rc in (0, 1):
        pytest.skip("installed Semgrep parses cfg attributes on pattern fields")
    assert rc == 2
    assert "PartialParsing" in captured.err


def _write_exclude_policy(tmp_path, expires):
    (tmp_path / "shorline.toml").write_text(
        '[[exclude]]\npaths = ["src/cfgpat.rs"]\nreason = "Semgrep cannot parse cfg on pattern fields"\n'
        f'expires = "{expires}"\n'
    )


def test_policy_exclude_tolerates_semgrep_partial_parse(tmp_path, capsys):
    _partial_parse_tree(tmp_path, capsys)
    _write_exclude_policy(tmp_path, "2099-01-01")

    rc = main(["scan", str(tmp_path), "--json"])
    output = json.loads(capsys.readouterr().out)

    assert rc != 2
    assert any(
        item["rule_id"] == "shl.rust.q6.ed25519_sign_longlived" and item["locations"][0]["path"] == "src/lib.rs"
        for item in output["findings"]
    )
    assert output["exclusions"] == [
        {"paths": ["src/cfgpat.rs"], "reason": "Semgrep cannot parse cfg on pattern fields", "expires": "2099-01-01"}
    ]
    assert [item["path"] for item in output["excluded_errors"]] == ["src/cfgpat.rs"]


def test_expired_policy_exclude_stops_tolerating(tmp_path, capsys):
    _partial_parse_tree(tmp_path, capsys)
    _write_exclude_policy(tmp_path, "2000-01-01")

    rc = main(["scan", str(tmp_path), "--json"])

    assert rc == 2
    assert "PartialParsing" in capsys.readouterr().err


def test_invalid_exclude_entry_is_operational_failure(tmp_path, capsys):
    (tmp_path / "shorline.toml").write_text('[[exclude]]\npaths = ["x/**"]\nexpires = "2099-01-01"\n')

    rc = main(["scan", str(tmp_path)])

    assert rc == 2
    assert "reason" in capsys.readouterr().err


def test_native_json_lists_empty_exclusions(tmp_path, capsys):
    rc = main(["scan", str(tmp_path), "--json"])
    output = json.loads(capsys.readouterr().out)

    assert rc == 0
    assert output["exclusions"] == []
    assert output["excluded_errors"] == []
