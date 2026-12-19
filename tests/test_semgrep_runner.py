import json
import subprocess
from pathlib import Path

import pytest

from shorline.semgrep_runner import SemgrepExecutionError, parse_semgrep_output, run_semgrep


def test_run_semgrep_parses_matches_with_relative_paths(tmp_path):
    rules = tmp_path / "rules"
    rules.mkdir()
    (rules / "test.yaml").write_text(
        '''
rules:
  - id: test.sha1
    languages: [rust]
    severity: WARNING
    message: test sha1
    metadata:
      shl_class: Q1
    pattern: sha1::Sha1::new()
''',
        encoding="utf-8",
    )
    src = tmp_path / "scan" / "src"
    src.mkdir(parents=True)
    (src / "lib.rs").write_text("fn hash() {\n    let mut digest = sha1::Sha1::new();\n}\n", encoding="utf-8")

    matches = run_semgrep(tmp_path / "scan", rules)

    assert len(matches) == 1
    assert matches[0].rule_id == "test.sha1"
    assert matches[0].path == "src/lib.rs"
    assert matches[0].line == 2
    assert matches[0].metadata["shl_class"] == "Q1"


def test_run_semgrep_raises_operational_error(monkeypatch, tmp_path):
    def fail(*args, **kwargs):
        raise FileNotFoundError("semgrep")

    monkeypatch.setattr(subprocess, "run", fail)

    with pytest.raises(SemgrepExecutionError, match="semgrep"):
        run_semgrep(tmp_path, tmp_path)


def test_run_semgrep_disables_version_check(monkeypatch, tmp_path):
    commands = []

    def complete(command, **kwargs):
        commands.append(command)
        return subprocess.CompletedProcess(command, 0, stdout='{"results":[],"errors":[]}', stderr="")

    monkeypatch.setattr(subprocess, "run", complete)

    assert run_semgrep(tmp_path, [tmp_path / "one", tmp_path / "two"]) == []
    assert "--disable-version-check" in commands[0]
    assert commands[0].count("--config") == 2
    assert str(tmp_path / "one") in commands[0]
    assert str(tmp_path / "two") in commands[0]


def test_semgrep_exit_zero_with_analysis_errors_is_incomplete(monkeypatch, tmp_path):
    payload = json.dumps(
        {
            "results": [],
            "errors": [{"type": "PartialParsing", "message": "could not parse src/broken.rs"}],
        }
    )

    def complete(command, **kwargs):
        return subprocess.CompletedProcess(command, 0, stdout=payload, stderr="")

    monkeypatch.setattr(subprocess, "run", complete)

    with pytest.raises(SemgrepExecutionError, match="analysis incomplete"):
        run_semgrep(tmp_path, tmp_path)


def _semgrep_payload(scan_root, error_path=None, result_path="src/lib.rs", with_error=True):
    errors = []
    if with_error:
        error = {"type": ["PartialParsing", [{"path": "x"}]], "message": "", "level": "warn"}
        if error_path is not None:
            error["path"] = str(scan_root / error_path)
        errors.append(error)
    results = [
        {
            "check_id": "test.rule",
            "path": str(scan_root / result_path),
            "start": {"line": 1, "col": 1},
            "end": {"line": 1, "col": 5},
            "extra": {"message": "m", "metadata": {}, "lines": "x"},
        }
    ]
    return json.dumps({"results": results, "errors": errors})


def test_partial_parsing_error_in_excluded_path_is_tolerated(tmp_path):
    tolerated = []
    matches = parse_semgrep_output(
        _semgrep_payload(tmp_path, error_path="vendor/bad.rs"),
        tmp_path,
        excluded=lambda path: path.startswith("vendor/"),
        tolerated=tolerated,
    )

    assert [match.path for match in matches] == ["src/lib.rs"]
    assert len(tolerated) == 1
    assert tolerated[0]["path"] == "vendor/bad.rs"
    assert "PartialParsing" in tolerated[0]["type"]


def test_error_outside_excluded_path_still_fails(tmp_path):
    with pytest.raises(SemgrepExecutionError, match="analysis incomplete"):
        parse_semgrep_output(
            _semgrep_payload(tmp_path, error_path="src/other.rs"),
            tmp_path,
            excluded=lambda path: path.startswith("vendor/"),
            tolerated=[],
        )


def test_error_without_path_still_fails_with_excludes(tmp_path):
    with pytest.raises(SemgrepExecutionError, match="analysis incomplete"):
        parse_semgrep_output(_semgrep_payload(tmp_path), tmp_path, excluded=lambda path: True, tolerated=[])


def test_match_in_excluded_path_is_dropped(tmp_path):
    matches = parse_semgrep_output(
        _semgrep_payload(tmp_path, result_path="vendor/x.rs", with_error=False),
        tmp_path,
        excluded=lambda path: path.startswith("vendor/"),
    )

    assert matches == []
