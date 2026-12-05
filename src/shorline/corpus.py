from __future__ import annotations

import json
import tomllib
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from shorline.emitters.cbom import render_cbom
from shorline.emitters.sarif import render_sarif
from shorline.models import Finding, ScanResult
from shorline.scanner import OperationalError, repository_root, scan_target

CONFIDENCE_AT_LEAST_MEDIUM = {"high", "medium"}


class CorpusError(Exception):
    pass


@dataclass(frozen=True)
class CaseReport:
    name: str
    result: ScanResult | None = None
    failures: tuple[str, ...] = ()


@dataclass
class CorpusReport:
    cases: list[CaseReport] = field(default_factory=list)
    failures: list[str] = field(default_factory=list)
    coverage: dict[str, dict[str, bool]] = field(default_factory=dict)

    @property
    def passed(self) -> bool:
        return not self.failures


def _load_labels(path: Path) -> tuple[list[dict], list[dict], str | None]:
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as exc:
        raise CorpusError(f"invalid labels file {path}: {exc}") from exc
    expect = data.get("expect", [])
    forbid = data.get("forbid", [])
    fixed_twin_of = data.get("fixed_twin_of")
    if not isinstance(expect, list) or not all(isinstance(item, dict) for item in expect):
        raise CorpusError(f"labels file {path}: expect must be a list of tables")
    if not isinstance(forbid, list) or not all(isinstance(item, dict) for item in forbid):
        raise CorpusError(f"labels file {path}: forbid must be a list of tables")
    if fixed_twin_of is not None and not isinstance(fixed_twin_of, str):
        raise CorpusError(f"labels file {path}: fixed_twin_of must be a case name string")
    return expect, forbid, fixed_twin_of


def _matches(label: dict, finding: Finding) -> bool:
    checks = {
        "rule_id": finding.rule_id,
        "class": finding.class_name,
        "algorithm": finding.algorithm,
        "function": finding.function,
    }
    for key, actual in checks.items():
        if key in label and label[key] != actual:
            return False
    if "agility" in label:
        expected_agility = label["agility"]
        if isinstance(expected_agility, str):
            expected_agility = [expected_agility]
        if not set(expected_agility).issubset(set(finding.agility)):
            return False
    if "path" in label and not any(location.path == label["path"] for location in finding.locations):
        return False
    if "line" in label and not any(location.line == label["line"] for location in finding.locations):
        return False
    if "line_min" in label and not any(location.line >= label["line_min"] for location in finding.locations):
        return False
    if "line_max" in label and not any(location.line <= label["line_max"] for location in finding.locations):
        return False
    return True


def _label_text(label: dict) -> str:
    return str(label.get("rule_id") or f"{label.get('class', '?')}:{label.get('algorithm', '?')}")


def _validate_output_schema(case_name: str, result: ScanResult, failures: list[str]) -> None:
    try:
        import jsonschema
    except ImportError:
        return
    schemas = repository_root() / "tests" / "schemas"
    documents = [
        ("CBOM", json.loads(render_cbom(result)), schemas / "bom-1.6.schema.json"),
        ("SARIF", json.loads(render_sarif(result, include_info=True)), schemas / "sarif-schema-2.1.0.json"),
    ]
    for name, document, schema_path in documents:
        try:
            jsonschema.validate(document, json.loads(schema_path.read_text(encoding="utf-8")))
        except Exception as exc:
            failures.append(f"{case_name}: {name} output does not validate: {exc}")


def _scan_case(case: Path) -> CaseReport:
    failures: list[str] = []
    try:
        expect, forbid, _fixed_twin_of = _load_labels(case / "labels.toml")
        result = scan_target(case)
    except (CorpusError, OperationalError) as exc:
        return CaseReport(name=case.name, failures=(f"{case.name}: {exc}",))

    for label in expect:
        if not any(_matches(label, finding) for finding in result.findings):
            failures.append(f"{case.name}: expected finding missing: {_label_text(label)}")
    for label in forbid:
        if any(_matches(label, finding) for finding in result.findings):
            failures.append(f"{case.name}: forbidden finding present: {_label_text(label)}")
    for finding in result.findings:
        if finding.confidence in CONFIDENCE_AT_LEAST_MEDIUM and not any(_matches(label, finding) for label in expect):
            failures.append(f"{case.name}: unexpected finding: {finding.rule_id} at {finding.primary_path()}:{finding.primary_line()}")
    _validate_output_schema(case.name, result, failures)
    return CaseReport(name=case.name, result=result, failures=tuple(failures))


def _rule_ids(rules_dir: Path) -> set[str]:
    ids = set()
    for path in sorted(rules_dir.glob("*.yaml")):
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
        for rule in data.get("rules", []):
            ids.add(rule["id"])
    return ids


def validate_corpus(corpus_dir: Path, max_workers: int | None = None, enforce_rule_coverage: bool = True) -> CorpusReport:
    if not corpus_dir.is_dir():
        raise CorpusError(f"corpus directory does not exist: {corpus_dir}")
    case_dirs = sorted(path for path in corpus_dir.iterdir() if path.is_dir() and (path / "labels.toml").is_file())
    if not case_dirs:
        raise CorpusError(f"corpus directory has no labeled cases: {corpus_dir}")

    workers = max_workers or min(8, len(case_dirs))
    cases = []
    with ThreadPoolExecutor(max_workers=workers) as executor:
        futures = {executor.submit(_scan_case, case): case for case in case_dirs}
        for future in as_completed(futures):
            cases.append(future.result())
    cases.sort(key=lambda item: item.name)

    failures = [failure for case in cases for failure in case.failures]
    coverage = {rule_id: {"positive": False, "negative": False} for rule_id in _rule_ids(repository_root() / "rules" / "rust")}
    for case in case_dirs:
        try:
            expect, forbid, _fixed_twin_of = _load_labels(case / "labels.toml")
        except CorpusError:
            continue
        for label in expect:
            rule_id = label.get("rule_id")
            if rule_id in coverage:
                coverage[rule_id]["positive"] = True
        for label in forbid:
            rule_id = label.get("rule_id")
            if rule_id in coverage:
                coverage[rule_id]["negative"] = True
    by_name = {case.name: case for case in cases}
    for case_dir in case_dirs:
        try:
            _expect, _forbid, fixed_twin_of = _load_labels(case_dir / "labels.toml")
        except CorpusError:
            continue
        if fixed_twin_of is None:
            continue
        fixed_case = by_name.get(case_dir.name)
        vulnerable_case = by_name.get(fixed_twin_of)
        if fixed_case is None or fixed_case.result is None or vulnerable_case is None or vulnerable_case.result is None:
            continue
        vulnerable_rules = {finding.rule_id for finding in vulnerable_case.result.findings}
        try:
            twin_expect, _twin_forbid, _twin_fixed = _load_labels(corpus_dir / fixed_twin_of / "labels.toml")
        except CorpusError:
            twin_expect = []
        vulnerable_rules.update(str(label.get("rule_id")) for label in twin_expect if label.get("rule_id"))
        repeated = sorted(finding.rule_id for finding in fixed_case.result.findings if finding.rule_id in vulnerable_rules)
        for rule_id in repeated:
            failures.append(f"{case_dir.name}: fixed twin still triggers {rule_id} from {fixed_twin_of}")

    if enforce_rule_coverage:
        for rule_id, state in sorted(coverage.items()):
            if not state["positive"]:
                failures.append(f"rule coverage missing positive instance: {rule_id}")
            if not state["negative"]:
                failures.append(f"rule coverage missing negative instance: {rule_id}")

    return CorpusReport(cases=cases, failures=failures, coverage=coverage)
