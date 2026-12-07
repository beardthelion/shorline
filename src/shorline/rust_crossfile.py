from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import PurePosixPath
from typing import Iterable, Sequence

from shorline.ids import stable_finding_id
from shorline.models import Evidence, Finding, Location
from shorline.rust_ast import CallSite, FnDef, RustFile, StructDef, _mask_rust, _split_top_level

MAX_WRAPPER_DEPTH = 3
PROPAGATED_CLASSES = {"Q2", "Q6", "Q7"}
SIGNATURE_CLASSES = {"Q6", "Q7"}
FRESHNESS_RE = re.compile(r"(?i)(?:expiry|expires|exp|max_age|window|nonce)")
SIGNATURE_FIELD_NAMES = {"signature", "sig"}
ALGORITHM_TAG_FIELDS = {"alg", "algorithm", "key_type", "sig_type"}
SERIALIZE_DERIVES = {"serialize", "deserialize"}
SIGNED_STRUCT_NAME_RE = re.compile(r"(?i)(?:signed|signature|receipt|certificate|attestation|credential)")
SIGNED_PAYLOAD_FIELDS = {"payload", "message", "data", "body", "content", "bytes"}
SIGN_VERIFY_NAME_RE = re.compile(r"(?i)(?:^|_)(?:sign|verify)(?:_|$)")
SIGNING_INPUT_NAME_PARTS = ("signing_bytes", "to_sign_bytes", "canonical_bytes")
SIGN_INPUT_USE_RE = re.compile(
    r"(?:(?P<receiver>[A-Za-z_][A-Za-z0-9_]*)\s*\.\s*)?"
    r"(?P<method>(?:sign|verify)(?:_[A-Za-z0-9_]+)?)(?![A-Za-z0-9_])\s*\((?P<args>.*?)\)",
    re.DOTALL,
)
ASSIGNMENT_RE = re.compile(r"\blet\s+(?:mut\s+)?(?P<var>[A-Za-z_][A-Za-z0-9_]*)\s*(?::[^=;]+)?=")
STRING_OR_BYTES_PREFIX_RE = re.compile(
    r"b\s*\"(?P<bytes>(?:\\.|[^\"\\])*)\"|\"(?P<string>(?:\\.|[^\"\\])*)\"\s*\.\s*as_bytes\s*\("
)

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


@dataclass(frozen=True)
class _StructUse:
    struct: StructDef
    function: FnDef
    line: int


@dataclass(frozen=True)
class _ByteFlow:
    constructor: _FunctionKey
    caller: _FunctionKey
    line: int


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


def _crate_name(path: str) -> str:
    parts = list(PurePosixPath(path).parts)
    if "src" not in parts:
        return ""
    src_index = len(parts) - 1 - parts[::-1].index("src")
    if src_index == 0:
        return ""
    return parts[src_index - 1].replace("-", "_")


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
        self._crate_name_by_key: dict[_FunctionKey, str] = {}
        self._symbols: dict[_FunctionKey, RustSymbol] = {}
        self._paths: dict[str, list[_FunctionKey]] = {}
        self._aliases: dict[str, list[str]] = {}
        self._imports_by_file: dict[str, dict[str, list[tuple[str, _FunctionKey | None]]]] = {}
        self._crate_names = {
            name
            for name in (_crate_name(item.path) for item in self.files)
            if name
        }

        for rust_file in self.files:
            module = self.module_by_path[rust_file.path]
            for function in rust_file.functions:
                key = _function_key(function)
                self._functions[key] = function
                self._crate_name_by_key[key] = _crate_name(rust_file.path)
                parts = [part for part in (module, function.impl_type, function.name) if part]
                full_path = "::".join(parts)
                self._symbols[key] = RustSymbol(full_path=full_path, module_path=module, function=function)
                self._paths.setdefault(full_path, []).append(key)
            for reexport in rust_file.reexports:
                alias_path = _join_path(module, reexport.alias)
                self._aliases.setdefault(alias_path, []).append(_reexport_target(reexport.target, module))
            imports: dict[str, list[tuple[str, _FunctionKey | None]]] = {}
            for use_import in rust_file.imports:
                containing = []
                for function in rust_file.functions:
                    if function.line <= use_import.line <= function.end_line:
                        containing.append((function.end_line - function.line, -function.line, _function_key(function)))
                owner = sorted(containing)[0][2] if containing else None
                target = _reexport_target(use_import.target, module)
                imports.setdefault(use_import.alias, []).append((target, owner))
            self._imports_by_file[rust_file.path] = imports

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

    def _split_local_crate_prefix(self, path: str) -> tuple[str, str]:
        parts = path.split("::")
        if len(parts) > 1 and parts[0] in self._crate_names:
            return parts[0], "::".join(parts[1:])
        return "", path

    def _resolve_aliased_target(self, target: str, seen: frozenset[str]) -> list[_FunctionKey]:
        crate_prefix, target = self._split_local_crate_prefix(_clean_rust_path(target))
        if target in seen:
            return []
        direct = self._paths.get(target, []) or self._suffix_keys(target)
        if crate_prefix:
            direct = [key for key in direct if self._crate_name_by_key[key] == crate_prefix]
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

    def _import_targets(self, function: FnDef, alias: str) -> list[str]:
        entries = self._imports_by_file.get(function.path, {}).get(alias, [])
        caller_key = _function_key(function)
        scoped = [target for target, owner in entries if owner == caller_key]
        if scoped:
            return list(dict.fromkeys(scoped))
        module_scoped = [target for target, owner in entries if owner is None]
        return list(dict.fromkeys(module_scoped))

    def _rewrite_import_path(self, path: str, function: FnDef) -> str | None:
        root, separator, rest = path.partition("::")
        if not separator:
            return None
        targets = self._import_targets(function, root)
        if len(targets) != 1:
            return None
        return f"{targets[0]}::{rest}"

    def _resolve_path(self, path: str, caller_module: str, function: FnDef) -> list[_FunctionKey]:
        path = path.strip().removeprefix("::")
        rewritten = self._rewrite_import_path(path, function)
        return self._resolve_expanded_path(rewritten or path, caller_module)

    def _resolve_expanded_path(self, path: str, caller_module: str) -> list[_FunctionKey]:
        crate_prefix, path = self._split_local_crate_prefix(path.strip().removeprefix("::"))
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
            if not crate_prefix and caller_module and "::" in path:
                candidates.append(_join_path(caller_module, path))

        keys = []
        for candidate in dict.fromkeys(candidates):
            keys.extend(self._exact_keys(candidate))
        if not keys and "::" in path:
            keys.extend(self._suffix_keys(path.removeprefix("crate::")))
        if not keys:
            keys.extend(self._resolve_module_alias_path(path.removeprefix("crate::"), frozenset()))
        keys = list(dict.fromkeys(keys))
        if crate_prefix:
            keys = [key for key in keys if self._crate_name_by_key[key] == crate_prefix]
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
        return self._resolve_path(f"{type_path}::{call.name}", module, function)

    def resolve_call(self, caller: _FunctionKey, call: CallSite) -> list[_FunctionKey]:
        function = self._functions[caller]
        module = self.module_by_path[function.path]
        if call.receiver:
            return self._resolve_method(caller, call)
        if "::" in (call.call_path or ""):
            return self._resolve_path(call.call_path or call.name, module, function)

        import_targets = self._import_targets(function, call.name)
        if import_targets:
            if len(import_targets) != 1:
                return []
            imported = self._resolve_aliased_target(import_targets[0], frozenset())
            return imported if len(imported) == 1 else []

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


def has_bounded_freshness(function: FnDef, before_offset: int | None = None) -> bool:
    body = function.body_text if before_offset is None else function.body_text[:before_offset]
    compact = re.sub(r"\s+", " ", body)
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


def _classification(caller: FnDef, observation: CryptoObservation, call: CallSite | None = None) -> tuple[str, str, str]:
    if observation.class_name == "Q2":
        return "Q2", "medium", observation.severity or "high"
    if observation.class_name == "Q7":
        return "Q7", "medium", "low"
    if observation.class_name == "Q6":
        if has_bounded_freshness(caller, call.offset if call is not None else None):
            return "Q7", "medium", "low"
        return "Q6", "medium", "medium"
    return observation.class_name, "medium", observation.severity or "low"


def _finding_from_event(index: RustSymbolIndex, event: _PropagationEvent) -> Finding:
    caller = index.function(event.caller)
    wrapper = index.function(event.wrapper)
    caller_symbol = index.symbol(event.caller)
    wrapper_symbol = index.symbol(event.wrapper)
    observation = event.observation
    class_name, confidence, severity = _classification(caller, observation, event.call)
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


def _resolve_wrapper_findings(index: RustSymbolIndex, observations: list[CryptoObservation]) -> list[Finding]:
    seeds = _seed_keys(index, observations)
    if not seeds:
        return []
    events = _propagation_events(index, seeds)
    direct_keys = _direct_keys(observations)
    selected: dict[tuple[str, str, int, str], _PropagationEvent] = {}
    for event in events:
        caller = index.function(event.caller)
        class_name, _confidence, _severity = _classification(caller, event.observation, event.call)
        key = (_rule_family(class_name), event.call.path, event.call.line, event.observation.algorithm)
        if key in direct_keys:
            continue
        existing = selected.get(key)
        if existing is None or (event.depth, index.symbol(event.wrapper).full_path) < (existing.depth, index.symbol(existing.wrapper).full_path):
            selected[key] = event
    findings = [_finding_from_event(index, selected[key]) for key in sorted(selected)]
    return sorted(findings, key=lambda item: (item.primary_path(), item.primary_line(), item.class_name, item.algorithm, item.rule_id))


def resolve_wrapper_findings(rust_files: Sequence[RustFile], direct: Iterable[object]) -> list[Finding]:
    return _resolve_wrapper_findings(build_symbol_index(rust_files), _observations(direct))


def _masked_body(function: FnDef) -> str:
    return _mask_rust(function.body_text)


def _body_line(function: FnDef, index: int) -> int:
    opening_brace_line = function.end_line - function.body_text.count("\n")
    return opening_brace_line + function.body_text[:max(0, index)].count("\n")


def _serialized_signed_struct(struct: StructDef) -> bool:
    fields = {field.lower() for field in struct.fields}
    if not fields & SIGNATURE_FIELD_NAMES:
        return False
    derives = {derive.rsplit("::", 1)[-1].lower() for derive in struct.derives}
    if derives & SERIALIZE_DERIVES:
        return True
    if SIGNED_STRUCT_NAME_RE.search(struct.name):
        return True
    return bool(fields & SIGNED_PAYLOAD_FIELDS)


def _struct_reference(function: FnDef, struct: StructDef) -> int | None:
    pattern = re.compile(rf"\b{re.escape(struct.name)}\b")
    masked = _masked_body(function)
    body_match = pattern.search(masked)
    if body_match is not None:
        return _body_line(function, body_match.start())
    if any(pattern.search(type_text) for _name, type_text in function.params):
        return function.line
    return None


def _is_sign_or_verify_function(function: FnDef) -> bool:
    if SIGN_VERIFY_NAME_RE.search(function.name):
        return True
    if any(SIGN_VERIFY_NAME_RE.search(call.name) for call in function.calls):
        return True
    return re.search(r"(?:\.\s*|::)(?:sign|verify)(?:_[A-Za-z0-9_]+)?(?![A-Za-z0-9_])\s*\(", _masked_body(function), re.IGNORECASE) is not None


def _reads_algorithm_tag(function: FnDef) -> bool:
    return re.search(r"\.\s*(?:alg|algorithm|key_type|sig_type)\b", _masked_body(function)) is not None


def _direct_class_line_keys(observations: list[CryptoObservation]) -> set[tuple[str, str, int]]:
    return {(item.class_name, item.path, item.line) for item in observations}


def _a4_struct_uses(index: RustSymbolIndex, struct: StructDef) -> list[_StructUse]:
    uses = []
    for key in sorted(index._functions):
        function = index.function(key)
        if function.path == struct.path or not _is_sign_or_verify_function(function):
            continue
        line = _struct_reference(function, struct)
        if line is not None:
            uses.append(_StructUse(struct=struct, function=function, line=line))
    return sorted(uses, key=lambda item: (item.function.path, item.line, item.function.line, item.function.name))


def _a4_finding(struct: StructDef, uses: list[_StructUse], missing_tag: bool) -> Finding:
    rule_id = "shl.rust.a4.crossfile_alg_tag"
    path = struct.path
    line = struct.line
    evidence = [
        Evidence(
            source="D4",
            location=f"{path}:{line}",
            note=f"serialized signed struct {struct.name} has {'no algorithm tag field' if missing_tag else 'an algorithm tag field'}",
        )
    ]
    seen_uses = set()
    for use in uses:
        use_key = (use.function.path, use.line)
        if use_key in seen_uses:
            continue
        seen_uses.add(use_key)
        evidence.append(Evidence(
            source="D4",
            location=f"{use.function.path}:{use.line}",
            note=f"{use.function.name} uses {struct.name} on a cross-file signing or verification path",
        ))
    condition = "no algorithm tag field" if missing_tag else "an algorithm tag field that is not read"
    return Finding(
        id=stable_finding_id(rule_id, path, "unresolved-crypto"),
        rule_id=rule_id,
        class_name="A4",
        agility=["A4"],
        exposure="none",
        severity="low",
        confidence="medium",
        algorithm="unresolved-crypto",
        function="signature",
        locations=[Location(path=path, line=line)],
        evidence=evidence,
        context="undeclared",
        refs=[],
        note=f"serialized signed struct {struct.name} reaches a cross-file signing or verification path with {condition}",
    )


def _resolve_a4_findings(index: RustSymbolIndex, observations: list[CryptoObservation]) -> list[Finding]:
    findings = []
    direct_keys = _direct_class_line_keys(observations)
    structs = sorted(
        (struct for rust_file in index.files for struct in rust_file.structs),
        key=lambda item: (item.path, item.line, item.name),
    )
    for struct in structs:
        if not _serialized_signed_struct(struct):
            continue
        fields = {field.lower() for field in struct.fields}
        tags = fields & ALGORITHM_TAG_FIELDS
        missing_tag = not tags
        uses = _a4_struct_uses(index, struct)
        if not missing_tag:
            uses = [use for use in uses if not _reads_algorithm_tag(use.function)]
        if not uses or ("A4", struct.path, struct.line) in direct_keys:
            continue
        unique_uses = []
        seen = set()
        for use in uses:
            key = (use.function.path, use.line, use.function.name)
            if key not in seen:
                seen.add(key)
                unique_uses.append(use)
        findings.append(_a4_finding(struct, unique_uses, missing_tag))
    return findings


def _version_marker_present(body: str) -> bool:
    for token in re.findall(r"\b[A-Za-z_][A-Za-z0-9_]*\b", _mask_rust(body)):
        lowered = token.lower()
        parts = [part for part in lowered.split("_") if part]
        if lowered == "version" or "version" in parts:
            return True
        if re.fullmatch(r"v\d+", lowered) or any(re.fullmatch(r"v\d+", part) for part in parts):
            return True
    return False


def _domain_prefix_present(body: str) -> bool:
    masked = _mask_rust(body)
    for match in STRING_OR_BYTES_PREFIX_RE.finditer(body):
        if not masked[match.start():match.end()].strip():
            continue
        value = match.group("bytes") if match.group("bytes") is not None else match.group("string")
        if ":" in value or re.search(r"(?:^|[-_/])v\d+(?:[-_:]|$)", value, re.IGNORECASE):
            return True
    for token in re.findall(r"\b[A-Za-z_][A-Za-z0-9_]*\b", masked):
        parts = [part for part in token.lower().split("_") if part]
        if "domain" in parts:
            return True
    return False


def _unversioned_byte_constructor(function: FnDef) -> bool:
    return not _version_marker_present(function.body_text) and not _domain_prefix_present(function.body_text)


def _is_sign_input_use_name(name: str) -> bool:
    return re.fullmatch(r"(?:sign|verify)(?:_[A-Za-z0-9_]+)?", name, re.IGNORECASE) is not None


def _byte_like_variable(name: str) -> bool:
    lowered = name.lower()
    parts = {part for part in lowered.replace("-", "_").split("_") if part}
    return bool(parts & {"byte", "bytes", "payload", "message", "msg", "data", "input", "preimage"})


def _key_or_signature_variable(name: str) -> bool:
    lowered = name.lower()
    parts = {part for part in lowered.replace("-", "_").split("_") if part}
    return bool(parts & {"key", "vk", "sig", "signature", "pubkey"})


def _first_call_argument(args: str) -> str:
    parts = _split_top_level(args)
    return parts[0] if parts else args


def _call_expression_in_text(call: CallSite, text: str) -> bool:
    compact = re.sub(r"\s+", "", text)
    candidates = {call.name}
    if call.call_path:
        candidates.add(re.sub(r"\s+", "", call.call_path))
    return any(candidate and candidate in compact for candidate in candidates)


def _constructor_calls_on_line(
    index: RustSymbolIndex,
    caller: _FunctionKey,
    line: int,
    required_text: str | None = None,
    end_line: int | None = None,
) -> list[_FunctionKey]:
    function = index.function(caller)
    resolved = []
    last_line = line if end_line is None else end_line
    for call in sorted(function.calls, key=lambda item: (item.line, item.call_path or item.name)):
        if call.line < line or call.line > last_line or _is_sign_input_use_name(call.name):
            continue
        if required_text is not None and not _call_expression_in_text(call, required_text):
            continue
        resolved.extend(index.resolve_call(caller, call))
    return list(dict.fromkeys(resolved))


def _byte_flows(index: RustSymbolIndex) -> list[_ByteFlow]:
    flows = set()
    for caller in sorted(index._functions):
        function = index.function(caller)
        masked = _masked_body(function)
        sign_uses = tuple(SIGN_INPUT_USE_RE.finditer(masked))
        for assignment in ASSIGNMENT_RE.finditer(masked):
            variable = assignment.group("var")
            if _key_or_signature_variable(variable):
                continue
            assignment_line = _body_line(function, assignment.start())
            assignment_end = masked.find(";", assignment.end())
            assignment_end_line = _body_line(function, assignment_end) if assignment_end != -1 else assignment_line
            variable_re = re.compile(rf"\b{re.escape(variable)}\b")
            for use in sign_uses:
                args = use.group("args")
                if use.start() <= assignment.end() or not variable_re.search(args):
                    continue
                variable_in_first_argument = variable_re.search(_first_call_argument(args)) is not None
                use_line = _body_line(function, use.start())
                constructors = _constructor_calls_on_line(index, caller, assignment_line, end_line=assignment_end_line)
                for constructor in constructors:
                    if constructor != caller and (variable_in_first_argument or _byte_like_variable(variable)):
                        flows.add(_ByteFlow(constructor=constructor, caller=caller, line=use_line))
                break
        for use in sign_uses:
            use_line = _body_line(function, use.start())
            use_end = masked.find(";", use.end())
            use_end_line = _body_line(function, use_end) if use_end != -1 else _body_line(function, len(masked))
            first_argument = _first_call_argument(use.group("args"))
            constructors = _constructor_calls_on_line(index, caller, use_line, first_argument, use_end_line)
            for constructor in constructors:
                if constructor != caller:
                    flows.add(_ByteFlow(constructor=constructor, caller=caller, line=use_line))
    return sorted(flows, key=lambda item: (
        index.function(item.constructor).path,
        index.function(item.constructor).line,
        index.function(item.caller).path,
        item.line,
    ))


def _named_signing_input_constructor(function: FnDef) -> bool:
    lowered = function.name.lower()
    return any(part in lowered for part in SIGNING_INPUT_NAME_PARTS)


def _a8_finding(index: RustSymbolIndex, constructor: _FunctionKey, use: _ByteFlow | None) -> Finding:
    function = index.function(constructor)
    symbol = index.symbol(constructor)
    rule_id = "shl.rust.a8.unversioned_signed_bytes"
    evidence = [
        Evidence(
            source="D4",
            location=f"{function.path}:{function.line}",
            note=f"{symbol.full_path} constructs signing input bytes without a visible format version or domain-separation prefix",
        )
    ]
    if use is not None:
        caller = index.function(use.caller)
        evidence.append(Evidence(
            source="D4",
            location=f"{caller.path}:{use.line}",
            note=f"return value reaches a signing or verification call in {index.symbol(use.caller).full_path}",
        ))
    return Finding(
        id=stable_finding_id(rule_id, function.path, "unresolved-crypto"),
        rule_id=rule_id,
        class_name="A8",
        agility=["A8"],
        exposure="none",
        severity="info",
        confidence="low",
        algorithm="unresolved-crypto",
        function="other",
        locations=[Location(path=function.path, line=function.line)],
        evidence=evidence,
        context="undeclared",
        refs=[],
        note=f"{symbol.full_path} constructs signed bytes without a visible format version or domain-separation prefix",
    )


def _resolve_a8_findings(index: RustSymbolIndex, observations: list[CryptoObservation]) -> list[Finding]:
    direct_keys = _direct_class_line_keys(observations)
    flows_by_constructor: dict[_FunctionKey, list[_ByteFlow]] = {}
    for flow in _byte_flows(index):
        flows_by_constructor.setdefault(flow.constructor, []).append(flow)

    findings = []
    for constructor in sorted(index._functions):
        function = index.function(constructor)
        if not _unversioned_byte_constructor(function):
            continue
        flows = sorted(flows_by_constructor.get(constructor, []), key=lambda item: (index.function(item.caller).path, item.line))
        if not _named_signing_input_constructor(function) and not flows:
            continue
        if ("A8", function.path, function.line) in direct_keys:
            continue
        findings.append(_a8_finding(index, constructor, flows[0] if flows else None))
    return findings


def _resolve_agility_findings(index: RustSymbolIndex, observations: list[CryptoObservation]) -> list[Finding]:
    findings = _resolve_a4_findings(index, observations) + _resolve_a8_findings(index, observations)
    return sorted(findings, key=lambda item: (item.primary_path(), item.primary_line(), item.class_name, item.algorithm, item.rule_id, item.id))


def run_rust_crossfile(rust_files: Sequence[RustFile], direct: Iterable[object]) -> list[Finding]:
    index = build_symbol_index(rust_files)
    observations = _observations(list(direct))
    findings = _resolve_wrapper_findings(index, observations) + _resolve_agility_findings(index, observations)
    return sorted(findings, key=lambda item: (item.primary_path(), item.primary_line(), item.class_name, item.algorithm, item.rule_id, item.id))
