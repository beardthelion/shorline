import json

from shorline.cli import main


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
    assert finding["confidence"] == "high"
    assert finding["evidence"][0]["source"] == "D3"
    assert finding["locations"][0]["path"] == "src/lib.rs"
