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
