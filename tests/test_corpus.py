from __future__ import annotations

from pathlib import Path

from shorline.corpus import validate_corpus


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
        "pub fn object_id() {\n    let value = 32;\n}\n",
        '[[forbid]]\nrule_id = "shl.rust.q1.sha1_constructor"\n',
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
