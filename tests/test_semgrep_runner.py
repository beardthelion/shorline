import json
import subprocess
from pathlib import Path

import pytest

from shorline.semgrep_runner import SemgrepExecutionError, run_semgrep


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
