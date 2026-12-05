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
