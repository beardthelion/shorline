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
CORPUS_SUFFIXES = {".rs", ".toml", ".go", ".js", ".ts", ".jsx", ".tsx", ".py", ".json", ".txt", ".lock", ".pem", ".crt", ".cer", ".key", ".der", ".pub", ".conf", ".cfg", ".cnf", ".yaml", ".yml"}
CORPUS_FILENAMES = {"go.mod", "go.sum", "package-lock.json", "pnpm-lock.yaml", "requirements.txt", "authorized_keys", "known_hosts"}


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
    location_keys = {"path", "line", "line_min", "line_max"} & set(label)
    if location_keys:
        return any(
            all(
                (key != "path" or location.path == label[key])
                and (key != "line" or location.line == label[key])
                and (key != "line_min" or (location.line is not None and location.line >= label[key]))
                and (key != "line_max" or (location.line is not None and location.line <= label[key]))
                for key in location_keys
            )
            for location in finding.locations
        )
    return True


def _case_text(case: Path) -> str:
    parts = []
    for path in sorted(case.rglob("*")):
        if path.is_file() and path.name != "labels.toml" and (path.suffix in CORPUS_SUFFIXES or path.name in CORPUS_FILENAMES):
            try:
                parts.append(path.read_text(encoding="utf-8"))
            except (OSError, UnicodeDecodeError):
                continue
    return "\n".join(parts)


def _constructive_negative(label: dict, case_text: str, fixed_twin_of: str | None) -> bool:
    if fixed_twin_of is not None:
        return True
    lookalike = label.get("lookalike")
    return isinstance(lookalike, str) and bool(lookalike) and lookalike in case_text


def _label_text(label: dict) -> str:
    return str(label.get("rule_id") or f"{label.get('class', '?')}:{label.get('algorithm', '?')}")


def _schema_dir() -> Path:
    candidates = [
        repository_root() / "tests" / "schemas",
        Path(__file__).resolve().parents[2] / "tests" / "schemas",
    ]
    for candidate in candidates:
        if candidate.is_dir():
            return candidate
    return candidates[-1]


def _load_output_schemas() -> tuple[object, dict, dict]:
    try:
        import jsonschema
    except ImportError as exc:
        raise CorpusError("output schema validation needs the jsonschema package; install shorline with the test extra: pip install -e '.[test]'") from exc
    schema_dir = _schema_dir()
    if not schema_dir.is_dir():
        raise CorpusError(f"output schema directory not found: {schema_dir}")
    schemas = []
    for name in ("bom-1.6.schema.json", "sarif-schema-2.1.0.json"):
        path = schema_dir / name
        try:
            schemas.append(json.loads(path.read_text(encoding="utf-8")))
        except (OSError, json.JSONDecodeError) as exc:
            raise CorpusError(f"output schema unreadable: {path}: {exc}") from exc
    return jsonschema, schemas[0], schemas[1]


def _validate_output_schema(case_name: str, result: ScanResult, failures: list[str], output_schemas: tuple[object, dict, dict]) -> None:
    jsonschema, cbom_schema, sarif_schema = output_schemas
    documents = [
        ("CBOM", json.loads(render_cbom(result)), cbom_schema),
        ("SARIF", json.loads(render_sarif(result, include_info=True)), sarif_schema),
    ]
    for name, document, schema in documents:
        try:
            jsonschema.validate(document, schema)
        except Exception as exc:
            failures.append(f"{case_name}: {name} output does not validate: {exc}")


def _scan_case(case: Path, output_schemas: tuple[object, dict, dict]) -> CaseReport:
    failures: list[str] = []
    try:
        expect, forbid, fixed_twin_of = _load_labels(case / "labels.toml")
        result = scan_target(case)
    except (CorpusError, OperationalError) as exc:
        return CaseReport(name=case.name, failures=(f"{case.name}: {exc}",))

    for label in expect:
        if not any(_matches(label, finding) for finding in result.findings):
            failures.append(f"{case.name}: expected finding missing: {_label_text(label)}")
    case_text = _case_text(case)
    for label in forbid:
        if not _constructive_negative(label, case_text, fixed_twin_of):
            failures.append(f"{case.name}: negative label does not identify exercised lookalike: {_label_text(label)}")
        if any(_matches(label, finding) for finding in result.findings):
            failures.append(f"{case.name}: forbidden finding present: {_label_text(label)}")
    for finding in result.findings:
        if finding.confidence in CONFIDENCE_AT_LEAST_MEDIUM and not any(_matches(label, finding) for label in expect):
            failures.append(f"{case.name}: unexpected finding: {finding.rule_id} at {finding.primary_path()}:{finding.primary_line()}")
    _validate_output_schema(case.name, result, failures, output_schemas)
    return CaseReport(name=case.name, result=result, failures=tuple(failures))


def _rule_ids(rules_dir: Path) -> set[str]:
    ids = set()
    language_dirs = [path for path in sorted(rules_dir.iterdir()) if path.is_dir()] if rules_dir.is_dir() else []
    rule_dirs = language_dirs or [rules_dir]
    for rule_dir in rule_dirs:
        for path in sorted(rule_dir.glob("*.yaml")):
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

    output_schemas = _load_output_schemas()
    workers = max_workers or min(8, len(case_dirs))
    cases = []
    with ThreadPoolExecutor(max_workers=workers) as executor:
        futures = {executor.submit(_scan_case, case, output_schemas): case for case in case_dirs}
        for future in as_completed(futures):
            cases.append(future.result())
    cases.sort(key=lambda item: item.name)

    failures = [failure for case in cases for failure in case.failures]
    coverage = {rule_id: {"positive": False, "negative": False} for rule_id in _rule_ids(repository_root() / "rules")}
    for case in case_dirs:
        try:
            expect, forbid, _fixed_twin_of = _load_labels(case / "labels.toml")
        except CorpusError:
            continue
        for label in expect:
            rule_id = label.get("rule_id")
            if rule_id in coverage:
                coverage[rule_id]["positive"] = True
        case_text = _case_text(case)
        for label in forbid:
            rule_id = label.get("rule_id")
            if rule_id in coverage and _constructive_negative(label, case_text, _fixed_twin_of):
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
