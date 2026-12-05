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
