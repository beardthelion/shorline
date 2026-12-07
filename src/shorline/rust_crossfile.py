from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import PurePosixPath
from typing import Iterable, Sequence

from shorline.ids import stable_finding_id
from shorline.models import Evidence, Finding, Location
from shorline.rust_ast import CallSite, FnDef, RustFile

MAX_WRAPPER_DEPTH = 3
PROPAGATED_CLASSES = {"Q2", "Q6", "Q7"}
SIGNATURE_CLASSES = {"Q6", "Q7"}
FRESHNESS_RE = re.compile(r"(?i)(?:expiry|expires|exp|max_age|window|nonce)")

_FunctionKey = tuple[str, int, str, str]


@dataclass(frozen=True)
class CryptoObservation:
    class_name: str
    algorithm: str
    path: str
    line: int
    end_line: int | None = None
    rule_id: str = ""
    function: str = "other"
    severity: str = ""
    confidence: str = ""
    exposure: str = ""
    agility: tuple[str, ...] = ()
    refs: tuple[str, ...] = ()
    note: str = ""
    crate: str | None = None
    ecosystem: str = "rust"


@dataclass(frozen=True)
class RustSymbol:
    full_path: str
    module_path: str
    function: FnDef


@dataclass(frozen=True)
class _Edge:
    caller: _FunctionKey
    callee: _FunctionKey
    call: CallSite


@dataclass(frozen=True)
class _PropagationEvent:
    caller: _FunctionKey
    wrapper: _FunctionKey
    call: CallSite
    observation: CryptoObservation
    depth: int


def _join_path(prefix: str, name: str) -> str:
    return f"{prefix}::{name}" if prefix else name


def _module_path(path: str) -> str:
    parts = list(PurePosixPath(path).with_suffix("").parts)
    if "src" in parts:
        src_index = len(parts) - 1 - parts[::-1].index("src")
        parts = parts[src_index + 1:]
    if parts and parts[-1] in {"lib", "main", "mod"}:
        parts = parts[:-1]
    return "::".join(parts)


def _function_key(function: FnDef) -> _FunctionKey:
    return (function.path, function.line, function.impl_type or "", function.name)


def _normalize_type(type_text: str) -> str:
    text = type_text.strip()
    while text.lstrip().startswith("&"):
        text = re.sub(r"^&\s*(?:'[A-Za-z_][A-Za-z0-9_]*\s*)?(?:mut\s+)?", "", text.lstrip())
    text = re.sub(r"^mut\s+", "", text)
    text = re.sub(r"\s+", "", text)
    text = text.split("<", 1)[0]
    return text.strip()


def _clean_rust_path(path: str) -> str:
    return path.strip().removeprefix("::").removeprefix("crate::")


def _reexport_target(target: str, module: str) -> str:
    path = target.strip().removeprefix("::")
    if path.startswith("crate::"):
        return path.removeprefix("crate::")
    if path.startswith("self::"):
        return _join_path(module, path.removeprefix("self::"))
    if path.startswith("super::"):
        parent = module.rsplit("::", 1)[0] if "::" in module else ""
        return _join_path(parent, path.removeprefix("super::"))
    return path


class RustSymbolIndex:
    def __init__(self, rust_files: Sequence[RustFile]):
        self.files = tuple(sorted(rust_files, key=lambda item: item.path))
        self.module_by_path = {item.path: _module_path(item.path) for item in self.files}
        self._functions: dict[_FunctionKey, FnDef] = {}
        self._symbols: dict[_FunctionKey, RustSymbol] = {}
        self._paths: dict[str, list[_FunctionKey]] = {}
        self._aliases: dict[str, list[str]] = {}

        for rust_file in self.files:
            module = self.module_by_path[rust_file.path]
            for function in rust_file.functions:
                key = _function_key(function)
                self._functions[key] = function
                parts = [part for part in (module, function.impl_type, function.name) if part]
                full_path = "::".join(parts)
                self._symbols[key] = RustSymbol(full_path=full_path, module_path=module, function=function)
                self._paths.setdefault(full_path, []).append(key)
            for reexport in rust_file.reexports:
                alias_path = _join_path(module, reexport.alias)
                self._aliases.setdefault(alias_path, []).append(_reexport_target(reexport.target, module))

        self._alias_keys: dict[str, list[_FunctionKey]] = {}
        for alias in sorted(self._aliases):
            keys = []
            for target in self._aliases[alias]:
                keys.extend(self._resolve_aliased_target(target, frozenset()))
            self._alias_keys[alias] = list(dict.fromkeys(keys))
        symbols = sorted(self._symbols.values(), key=lambda item: (item.full_path, item.function.path, item.function.line))
        self.symbols = tuple(symbols)

    def function(self, key: _FunctionKey) -> FnDef:
        return self._functions[key]

    def symbol(self, key: _FunctionKey) -> RustSymbol:
        return self._symbols[key]

    def _exact_keys(self, path: str) -> list[_FunctionKey]:
        keys = list(self._paths.get(path, ()))
        keys.extend(self._alias_keys.get(path, ()))
        return list(dict.fromkeys(keys))

    def _suffix_keys(self, path: str) -> list[_FunctionKey]:
        if "::" not in path:
            return []
        suffix = f"::{path}"
        matches = []
        for full_path, keys in sorted(self._paths.items()):
            if full_path.endswith(suffix):
                matches.extend(keys)
        return list(dict.fromkeys(matches))

    def _resolve_aliased_target(self, target: str, seen: frozenset[str]) -> list[_FunctionKey]:
        target = _clean_rust_path(target)
        if target in seen:
            return []
        direct = self._paths.get(target, []) or self._suffix_keys(target)
        if direct:
            return list(direct)
        resolved = []
        for alias_target in self._aliases.get(target, []):
            resolved.extend(self._resolve_aliased_target(alias_target, seen | {target}))
        return list(dict.fromkeys(resolved))

    def _resolve_module_alias_path(self, path: str, seen: frozenset[str]) -> list[_FunctionKey]:
        if path in seen:
            return []
        matches = []
        for alias in sorted(self._aliases, key=lambda item: (-item.count("::"), item)):
            if path != alias and not path.startswith(f"{alias}::"):
                continue
            suffix = path[len(alias):]
            for target in self._aliases[alias]:
                replaced = f"{target}{suffix}"
                direct = self._paths.get(replaced, []) or self._suffix_keys(replaced)
                if direct:
                    matches.extend(direct)
                else:
                    matches.extend(self._resolve_module_alias_path(replaced, seen | {path}))
        return list(dict.fromkeys(matches))

    def _resolve_path(self, path: str, caller_module: str) -> list[_FunctionKey]:
        path = path.strip().removeprefix("::")
        candidates = []
        if path.startswith("crate::"):
            candidates.append(path.removeprefix("crate::"))
        elif path.startswith("self::"):
            candidates.append(_join_path(caller_module, path.removeprefix("self::")))
        elif path.startswith("super::"):
            parent = caller_module.rsplit("::", 1)[0] if "::" in caller_module else ""
            candidates.append(_join_path(parent, path.removeprefix("super::")))
        else:
            candidates.append(path)
            if caller_module and "::" in path:
                candidates.append(_join_path(caller_module, path))

        keys = []
        for candidate in dict.fromkeys(candidates):
            keys.extend(self._exact_keys(candidate))
        if not keys and "::" in path:
            keys.extend(self._suffix_keys(path.removeprefix("crate::")))
        if not keys:
            keys.extend(self._resolve_module_alias_path(path.removeprefix("crate::"), frozenset()))
        keys = list(dict.fromkeys(keys))
        return keys if len(keys) == 1 else []

    def _receiver_type(self, function: FnDef, receiver: str) -> str:
        root = receiver.split(".", 1)[0]
        for name, type_text in function.params:
            if name == root:
                return _normalize_type(type_text)
        escaped = re.escape(root)
        typed = re.search(rf"\blet\s+(?:mut\s+)?{escaped}\s*:\s*([^=;]+)", function.body_text)
        if typed:
            return _normalize_type(typed.group(1))
        constructed = re.search(
            rf"\blet\s+(?:mut\s+)?{escaped}\s*=\s*([A-Za-z_][A-Za-z0-9_:]*)::(?:new|default)\s*\(",
            function.body_text,
        )
        if constructed:
            return _clean_rust_path(constructed.group(1))
        return ""

    def _resolve_method(self, caller: _FunctionKey, call: CallSite) -> list[_FunctionKey]:
        function = self._functions[caller]
        module = self.module_by_path[function.path]
        if call.receiver == "self":
            if not function.impl_type:
                return []
            type_path = _join_path(module, function.impl_type)
        else:
            type_path = self._receiver_type(function, call.receiver or "")
            if not type_path:
                return []
            if type_path == "Self":
                if not function.impl_type:
                    return []
                type_path = _join_path(module, function.impl_type)
        return self._resolve_path(f"{type_path}::{call.name}", module)

    def resolve_call(self, caller: _FunctionKey, call: CallSite) -> list[_FunctionKey]:
        function = self._functions[caller]
        module = self.module_by_path[function.path]
        if call.receiver:
            return self._resolve_method(caller, call)
        if "::" in (call.call_path or ""):
            return self._resolve_path(call.call_path or call.name, module)

        same_module = self._exact_keys(_join_path(module, call.name))
        if len(same_module) == 1:
            return same_module
        scoped_alias = self._alias_keys.get(_join_path(module, call.name), [])
        if len(scoped_alias) == 1:
            return scoped_alias
        root_alias = self._alias_keys.get(call.name, [])
        if len(root_alias) == 1:
            return root_alias
        matches = []
        for full_path, keys in sorted(self._paths.items()):
            if full_path == call.name or full_path.endswith(f"::{call.name}"):
                matches.extend(key for key in keys if not self._functions[key].impl_type)
        matches = list(dict.fromkeys(matches))
        return matches if len(matches) == 1 else []


def build_symbol_index(rust_files: Sequence[RustFile]) -> RustSymbolIndex:
    return RustSymbolIndex(rust_files)


def has_bounded_freshness(function: FnDef) -> bool:
    compact = re.sub(r"\s+", " ", function.body_text)
    for segment in re.split(r"[;{}]", compact):
        if ("<" in segment or ">" in segment) and FRESHNESS_RE.search(segment):
            return True
    return False


def _observations(items: Iterable[object]) -> list[CryptoObservation]:
    observations = []
    for item in items:
        if isinstance(item, CryptoObservation):
            observations.append(item)
            continue
        locations = getattr(item, "locations", None)
        if locations is None:
            continue
        for location in locations:
            if location.line is None:
                continue
            observations.append(CryptoObservation(
                class_name=str(getattr(item, "class_name", "")),
                algorithm=str(getattr(item, "algorithm", "")),
                path=location.path,
                line=location.line,
                end_line=location.end_line,
                rule_id=str(getattr(item, "rule_id", "")),
                function=str(getattr(item, "function", "other")),
                severity=str(getattr(item, "severity", "")),
                confidence=str(getattr(item, "confidence", "")),
                exposure=str(getattr(item, "exposure", "")),
                agility=tuple(getattr(item, "agility", ()) or ()),
                refs=tuple(getattr(item, "refs", ()) or ()),
                note=str(getattr(item, "note", "")),
                crate=getattr(item, "crate", None),
                ecosystem=str(getattr(item, "ecosystem", "rust")),
            ))
    return sorted(observations, key=lambda item: (item.path, item.line, item.class_name, item.algorithm, item.rule_id))


def _seed_keys(index: RustSymbolIndex, observations: list[CryptoObservation]) -> list[tuple[_FunctionKey, CryptoObservation]]:
    seeds = []
    for observation in observations:
        if observation.class_name not in PROPAGATED_CLASSES or ".crossfile" in observation.rule_id:
            continue
        containing = []
        for key, function in index._functions.items():
            if function.path == observation.path and function.line <= observation.line <= function.end_line:
                containing.append((function.end_line - function.line, -function.line, key))
        if containing:
            seeds.append((sorted(containing)[0][2], observation))
    return sorted(seeds, key=lambda item: (item[1].path, item[1].line, item[1].class_name, item[1].algorithm, item[0]))


def _rule_family(class_name: str) -> str:
    return "signature" if class_name in SIGNATURE_CLASSES else class_name


def _direct_keys(observations: list[CryptoObservation]) -> set[tuple[str, str, int, str]]:
    return {
        (_rule_family(item.class_name), item.path, item.line, item.algorithm)
        for item in observations
    }


def _edges(index: RustSymbolIndex) -> dict[_FunctionKey, list[_Edge]]:
    reverse: dict[_FunctionKey, list[_Edge]] = {}
    seen = set()
    for key in sorted(index._functions):
        function = index.function(key)
        for call in sorted(function.calls, key=lambda item: (item.line, item.call_path or item.name)):
            for callee in index.resolve_call(key, call):
                if callee == key:
                    continue
                edge_key = (key, callee, call.line, call.call_path or call.name)
                if edge_key in seen:
                    continue
                seen.add(edge_key)
                reverse.setdefault(callee, []).append(_Edge(caller=key, callee=callee, call=call))
    for edges in reverse.values():
        edges.sort(key=lambda edge: (
            index.function(edge.caller).path,
            edge.call.line,
            index.function(edge.caller).line,
            index.symbol(edge.callee).full_path,
        ))
    return reverse


def _propagation_events(index: RustSymbolIndex, seeds: list[tuple[_FunctionKey, CryptoObservation]]) -> list[_PropagationEvent]:
    reverse = _edges(index)
    events = []

    def walk(current: _FunctionKey, observation: CryptoObservation, depth: int, visited: frozenset[_FunctionKey]) -> None:
        if depth >= MAX_WRAPPER_DEPTH:
            return
        for edge in reverse.get(current, []):
            if edge.caller in visited:
                continue
            if index.function(edge.caller).path != index.function(current).path:
                events.append(_PropagationEvent(
                    caller=edge.caller,
                    wrapper=current,
                    call=edge.call,
                    observation=observation,
                    depth=depth + 1,
                ))
            walk(edge.caller, observation, depth + 1, visited | {edge.caller})

    for key, observation in seeds:
        walk(key, observation, 0, frozenset({key}))
    return sorted(events, key=lambda event: (
        event.call.path,
        event.call.line,
        event.observation.class_name,
        event.observation.algorithm,
        index.symbol(event.wrapper).full_path,
        event.depth,
    ))


def _classification(caller: FnDef, observation: CryptoObservation) -> tuple[str, str, str]:
    if observation.class_name == "Q2":
        return "Q2", "medium", observation.severity or "high"
    if observation.class_name in SIGNATURE_CLASSES:
        if has_bounded_freshness(caller):
            return "Q7", "low", "low"
        return "Q6", "medium", "medium"
    return observation.class_name, "medium", observation.severity or "low"


def _finding_from_event(index: RustSymbolIndex, event: _PropagationEvent) -> Finding:
    caller = index.function(event.caller)
    wrapper = index.function(event.wrapper)
    caller_symbol = index.symbol(event.caller)
    wrapper_symbol = index.symbol(event.wrapper)
    observation = event.observation
    class_name, confidence, severity = _classification(caller, observation)
    if class_name == "Q2":
        rule_id = "shl.rust.q2.crossfile_wrapper"
    elif class_name == "Q7":
        rule_id = "shl.rust.q7.crossfile_verify_wrapper"
    else:
        rule_id = "shl.rust.q6.crossfile_verify_wrapper"
    path = event.call.path
    line = event.call.line
    source = observation.rule_id or "direct observation"
    evidence = [
        Evidence(
            source="D4",
            location=f"{path}:{line}",
            note=f"{caller_symbol.full_path} calls wrapper {wrapper_symbol.full_path}",
        ),
        Evidence(
            source="D4",
            location=f"{wrapper.path}:{wrapper.line}",
            note=f"wrapper definition inherits {observation.class_name}/{observation.algorithm} from {source} at {observation.path}:{observation.line}",
        ),
    ]
    return Finding(
        id=stable_finding_id(rule_id, path, observation.algorithm),
        rule_id=rule_id,
        class_name=class_name,
        agility=list(observation.agility),
        exposure=observation.exposure or ("hndl" if class_name == "Q2" else "forgery-later"),
        severity=severity,
        confidence=confidence,
        algorithm=observation.algorithm,
        function=observation.function,
        locations=[Location(path=path, line=line)],
        evidence=evidence,
        context="undeclared",
        refs=list(observation.refs),
        note=observation.note or f"{observation.algorithm} usage reaches this call through wrapper {wrapper_symbol.full_path}",
        crate=observation.crate,
        ecosystem=observation.ecosystem,
    )


def resolve_wrapper_findings(rust_files: Sequence[RustFile], direct: Iterable[object]) -> list[Finding]:
    index = build_symbol_index(rust_files)
    observations = _observations(direct)
    seeds = _seed_keys(index, observations)
    if not seeds:
        return []
    events = _propagation_events(index, seeds)
    direct_keys = _direct_keys(observations)
    selected: dict[tuple[str, str, int, str], _PropagationEvent] = {}
    for event in events:
        caller = index.function(event.caller)
        class_name, _confidence, _severity = _classification(caller, event.observation)
        key = (_rule_family(class_name), event.call.path, event.call.line, event.observation.algorithm)
        if key in direct_keys:
            continue
        existing = selected.get(key)
        if existing is None or (event.depth, index.symbol(event.wrapper).full_path) < (existing.depth, index.symbol(existing.wrapper).full_path):
            selected[key] = event
    findings = [_finding_from_event(index, selected[key]) for key in sorted(selected)]
    return sorted(findings, key=lambda item: (item.primary_path(), item.primary_line(), item.class_name, item.algorithm, item.rule_id))


def run_rust_crossfile(rust_files: Sequence[RustFile], direct: Iterable[object]) -> list[Finding]:
    return resolve_wrapper_findings(rust_files, direct)
