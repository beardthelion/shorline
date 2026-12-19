from __future__ import annotations

import json
import subprocess
from dataclasses import dataclass
from collections.abc import Callable
from pathlib import Path
from typing import Any


class SemgrepExecutionError(RuntimeError):
    pass


@dataclass(frozen=True)
class SemgrepMatch:
    rule_id: str
    path: str
    line: int
    end_line: int | None
    message: str
    metadata: dict[str, Any]
    snippet: str | None


def _normalized_path(raw_path: str, scan_root: Path) -> str:
    path = Path(raw_path)
    if path.is_absolute():
        try:
            return path.resolve().relative_to(scan_root.resolve()).as_posix()
        except ValueError:
            return path.as_posix()
    return path.as_posix()


def parse_semgrep_output(
    text: str,
    scan_root: Path,
    excluded: Callable[[str], bool] | None = None,
    tolerated: list[dict[str, str]] | None = None,
) -> list[SemgrepMatch]:
    try:
        raw = json.loads(text)
    except json.JSONDecodeError as exc:
        raise SemgrepExecutionError(f"semgrep did not produce valid JSON: {exc}") from exc
    errors = []
    for error in raw.get("errors", []):
        raw_path = error.get("path") if isinstance(error, dict) else None
        if excluded is not None and isinstance(raw_path, str) and raw_path:
            relative = _normalized_path(raw_path, scan_root)
            if excluded(relative):
                if tolerated is not None:
                    tolerated.append({"path": relative, "type": str(error.get("type", "unknown"))})
                continue
        errors.append(error)
    if errors:
        details = []
        for error in errors:
            if isinstance(error, dict):
                error_type = str(error.get("type", "unknown"))
                message = str(error.get("message", ""))
                path = str(error.get("path", ""))
                detail = error_type if not message else f"{error_type}: {message}"
                details.append(f"{path}: {detail}" if path else detail)
            else:
                details.append(str(error))
        raise SemgrepExecutionError("semgrep analysis incomplete: " + "; ".join(details))
    matches: list[SemgrepMatch] = []
    for result in raw.get("results", []):
        extra = result.get("extra", {})
        start = result.get("start", {})
        end = result.get("end", {})
        path = _normalized_path(result.get("path", ""), scan_root)
        if excluded is not None and excluded(path):
            continue
        matches.append(
            SemgrepMatch(
                rule_id=result.get("check_id", ""),
                path=path,
                line=int(start.get("line", 1)),
                end_line=int(end["line"]) if isinstance(end, dict) and "line" in end else None,
                message=extra.get("message", ""),
                metadata=extra.get("metadata", {}) if isinstance(extra.get("metadata", {}), dict) else {},
                snippet=extra.get("lines"),
            )
        )
    return sorted(matches, key=lambda item: (item.path, item.line, item.rule_id))


def run_semgrep(
    scan_root: Path,
    rules_dir: Path | list[Path],
    timeout_seconds: int = 120,
    excluded: Callable[[str], bool] | None = None,
    tolerated: list[dict[str, str]] | None = None,
) -> list[SemgrepMatch]:
    command = [
        "semgrep",
        "scan",
        "--json",
        "--metrics=off",
        "--disable-version-check",
        "--no-rewrite-rule-ids",
        "--no-git-ignore",
    ]
    rule_paths = [rules_dir] if isinstance(rules_dir, Path) else rules_dir
    for rule_path in rule_paths:
        command.extend(["--config", str(rule_path)])
    command.append(str(scan_root))
    try:
        completed = subprocess.run(command, shell=False, capture_output=True, text=True, timeout=timeout_seconds, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise SemgrepExecutionError(f"semgrep execution failed: {exc}") from exc
    if completed.returncode >= 2:
        detail = completed.stderr.strip() or completed.stdout.strip() or f"exit code {completed.returncode}"
        raise SemgrepExecutionError(f"semgrep execution failed: {detail}")
    return parse_semgrep_output(completed.stdout, scan_root, excluded=excluded, tolerated=tolerated)
