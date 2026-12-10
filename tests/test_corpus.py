from __future__ import annotations

import sys
from pathlib import Path

import pytest

import shorline.corpus as corpus
from shorline.corpus import CorpusError, validate_corpus


def write_case(root: Path, name: str, source: str, labels: str) -> Path:
    case = root / name
    (case / "src").mkdir(parents=True)
    (case / "src" / "lib.rs").write_text(source, encoding="utf-8")
    (case / "labels.toml").write_text(labels, encoding="utf-8")
    return case


def test_corpus_validate_passes_matching_positive_and_negative(tmp_path):
    write_case(
        tmp_path,
        "sha1-positive",
        "pub fn object_id() {\n    let mut digest = sha1::Sha1::new();\n}\n",
        '[[expect]]\nrule_id = "shl.rust.q1.sha1_constructor"\nclass = "Q1"\nalgorithm = "sha1"\npath = "src/lib.rs"\n',
    )
    write_case(
        tmp_path,
        "sha1-negative",
        "// sha1::Sha1::new() is documentation only\npub fn object_id() {\n    let value = 32;\n}\n",
        '[[forbid]]\nrule_id = "shl.rust.q1.sha1_constructor"\nlookalike = "sha1::Sha1::new()"\n',
    )

    report = validate_corpus(tmp_path, max_workers=2, enforce_rule_coverage=False)

    assert report.failures == []
    assert report.coverage["shl.rust.q1.sha1_constructor"] == {"positive": True, "negative": True}


def test_corpus_validate_fails_missing_expected_finding(tmp_path):
    write_case(
        tmp_path,
        "sha1-missing",
        "pub fn object_id() {\n    let value = 32;\n}\n",
        '[[expect]]\nrule_id = "shl.rust.q1.sha1_constructor"\nclass = "Q1"\nalgorithm = "sha1"\npath = "src/lib.rs"\n',
    )

    report = validate_corpus(tmp_path, max_workers=1, enforce_rule_coverage=False)

    assert any("expected finding missing" in failure for failure in report.failures)


def test_corpus_validate_fails_unexpected_medium_confidence_finding(tmp_path):
    write_case(
        tmp_path,
        "sha1-unexpected",
        "pub fn object_id() {\n    let mut digest = sha1::Sha1::new();\n}\n",
        "",
    )

    report = validate_corpus(tmp_path, max_workers=1, enforce_rule_coverage=False)

    assert any("unexpected finding" in failure for failure in report.failures)


def test_corpus_validate_fails_when_rule_fires_on_forbidden_fixed_twin(tmp_path):
    write_case(
        tmp_path,
        "sha1-fixed-twin",
        "pub fn object_id() {\n    let mut digest = sha1::Sha1::new();\n}\n",
        '[[forbid]]\nrule_id = "shl.rust.q1.sha1_constructor"\n',
    )

    report = validate_corpus(tmp_path, max_workers=1, enforce_rule_coverage=False)

    assert any("forbidden finding present" in failure for failure in report.failures)


def test_location_scoped_label_predicates_match_one_location():
    from shorline.corpus import _matches
    from shorline.models import Evidence, Finding, Location

    finding = Finding(
        id="finding",
        rule_id="rule",
        class_name="Q6",
        agility=[],
        exposure="forgery-later",
        severity="medium",
        confidence="medium",
        algorithm="ed25519",
        function="signature",
        locations=[Location(path="src/a.rs", line=3), Location(path="src/b.rs", line=30)],
        evidence=[Evidence(source="D3", location="src/a.rs:3", note="sign")],
        context="undeclared",
        refs=[],
        note="sign",
    )
    label = {"path": "src/a.rs", "line_min": 10, "line_max": 40}

    assert not _matches(label, finding)
    label = {"path": "src/b.rs", "line_min": 10, "line_max": 40}
    assert _matches(label, finding)


def test_non_twin_negative_coverage_requires_exercised_lookalike(tmp_path):
    write_case(
        tmp_path,
        "unrelated-negative",
        "pub fn object_id() {\n    let value = 32;\n}\n",
        '[[forbid]]\nrule_id = "shl.rust.q1.sha1_constructor"\n',
    )

    report = validate_corpus(tmp_path, max_workers=1, enforce_rule_coverage=False)

    assert report.coverage["shl.rust.q1.sha1_constructor"]["negative"] is False
    assert any("negative label does not identify exercised lookalike" in failure for failure in report.failures)


def test_negative_lookalike_marker_in_labels_file_does_not_count_as_exercised(tmp_path):
    write_case(
        tmp_path,
        "self-referential-negative",
        "pub fn object_id() {\n    let value = 32;\n}\n",
        '[[forbid]]\nrule_id = "shl.rust.q1.sha1_constructor"\nlookalike = "sha1::Sha1::new()"\n',
    )

    report = validate_corpus(tmp_path, max_workers=1, enforce_rule_coverage=False)

    assert report.coverage["shl.rust.q1.sha1_constructor"]["negative"] is False
    assert any("negative label does not identify exercised lookalike" in failure for failure in report.failures)


def test_corpus_validate_fails_closed_without_jsonschema(tmp_path, monkeypatch):
    write_case(
        tmp_path,
        "sha1-positive",
        "pub fn object_id() {\n    let mut digest = sha1::Sha1::new();\n}\n",
        '[[expect]]\nrule_id = "shl.rust.q1.sha1_constructor"\nclass = "Q1"\nalgorithm = "sha1"\npath = "src/lib.rs"\n',
    )
    monkeypatch.setitem(sys.modules, "jsonschema", None)

    with pytest.raises(CorpusError, match="jsonschema"):
        validate_corpus(tmp_path, max_workers=1, enforce_rule_coverage=False)


def test_corpus_validate_fails_closed_without_schema_dir(tmp_path, monkeypatch):
    write_case(
        tmp_path,
        "sha1-positive",
        "pub fn object_id() {\n    let mut digest = sha1::Sha1::new();\n}\n",
        '[[expect]]\nrule_id = "shl.rust.q1.sha1_constructor"\nclass = "Q1"\nalgorithm = "sha1"\npath = "src/lib.rs"\n',
    )
    monkeypatch.setattr(corpus, "_schema_dir", lambda: tmp_path / "missing")

    with pytest.raises(CorpusError, match="schema directory"):
        validate_corpus(tmp_path, max_workers=1, enforce_rule_coverage=False)
