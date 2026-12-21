from __future__ import annotations

import re
from bisect import bisect_left
from collections import deque
from dataclasses import dataclass
from pathlib import PurePosixPath
from typing import Callable, Iterable, Sequence

from shorline.classifier import DEFAULT_EXPOSURE, DEFAULT_SEVERITY
from shorline.ids import stable_finding_id
from shorline.models import Evidence, Finding, Location
from shorline.rust_ast import CONTROL_WORDS, CallSite, FnDef, RustFile, StructDef, _delimiter_pairs, _mask_rust, _mask_rust_without_macros, _split_top_level, module_path_for_file

MAX_WRAPPER_DEPTH = 3
MAX_PROPAGATION_STATES = 100_000
PROPAGATED_CLASSES = {"Q2", "Q6", "Q7"}
SIGNATURE_CLASSES = {"Q6", "Q7"}
FRESHNESS_RE = re.compile(r"(?i)(?:expiry|expires|exp|max_age|window|nonce)")
FRESHNESS_NAME_PARTS = {"exp", "expire", "expires", "expiry", "expiration", "window", "nonce"}
FRESHNESS_TIMESTAMP_FIELDS = {"created", "iat", "issued_at", "timestamp", "signed_at"}
NOW_SOURCE_RE = re.compile(r"(?:Utc|SystemTime|Instant|OffsetDateTime)\s*::\s*now(?:_utc)?\s*\(")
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
ERROR_ADAPTER_RE = re.compile(r"\.\s*(?:map_err|ok_or_else|ok_or|with_context|context)\s*\(")
KEY_EXPRESSION_RE = re.compile(r"\b(?:SigningKey|VerifyingKey|Keypair|KeyPair|PublicKey|SecretKey|PrivateKey)\b|\.\s*to_seed\s*\(")
BYTE_BUILD_RE = re.compile(
    r"\b(?:format|concat|vec)!\s*[(\[{]"
    r"|\.\s*(?:extend_from_slice|extend|push_str|push|append|concat|join|to_vec|into_bytes|copy_from_slice|encode)\s*\("
    r"|\bserde_json::to_vec\s*\("
    r"|\bserde_json::to_string\s*\("
    r"|\bbincode::serialize\s*\("
    r"|\bVec::new\s*\("
    r"|\bVec::with_capacity\s*\("
    r"|\bString::new\s*\("
    r"|\bString::with_capacity\s*\("
)
BINDING_RE = re.compile(r"(?P<let>\blet\s+(?:mut\s+)?)?(?<![A-Za-z0-9_.:])(?P<var>[A-Za-z_][A-Za-z0-9_]*)\s*(?::[^=;{}]+)?=(?![=>])")
MUTATION_RE = re.compile(
    r"(?<![A-Za-z0-9_.:])(?P<var>[A-Za-z_][A-Za-z0-9_]*)\s*\.\s*(?P<method>extend_from_slice|extend|push_str|push|append|insert|copy_from_slice|clear)\s*\("
)
MAX_ALIAS_EXPANSION_STEPS = 1024


class RustCrossfileError(RuntimeError):
    pass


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
    return module_path_for_file(path)


def _crate_name(path: str, manifest_crate: str | None = None) -> str:
    if manifest_crate:
        return manifest_crate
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
        self.crate_by_path = {item.path: _crate_name(item.path, item.crate) for item in self.files}
        self._functions: dict[_FunctionKey, FnDef] = {}
        self._crate_name_by_key: dict[_FunctionKey, str] = {}
        self._symbols: dict[_FunctionKey, RustSymbol] = {}
        self._paths: dict[str, list[_FunctionKey]] = {}
        self._aliases: dict[str, list[str]] = {}
        self._imports_by_file: dict[str, dict[str, list[tuple[str, _FunctionKey | None, int | None, int | None]]]] = {}
        self._module_by_key: dict[_FunctionKey, str] = {}
        self._alias_resolution_cache: dict[str, list[_FunctionKey]] = {}
        self._module_alias_resolution_cache: dict[str, list[_FunctionKey]] = {}
        self._aliases_by_specificity: list[str] | None = None
        self._crate_names = {
            name
            for name in (_crate_name(item.path, item.crate) for item in self.files)
            if name
        }

        for rust_file in self.files:
            file_module = self.module_by_path[rust_file.path]
            file_crate = _crate_name(rust_file.path, rust_file.crate)
            for function in rust_file.functions:
                key = _function_key(function)
                module = function.module or file_module
                self._functions[key] = function
                self._crate_name_by_key[key] = file_crate
                self._module_by_key[key] = module
                parts = [part for part in (module, function.impl_type, function.name) if part]
                full_path = "::".join(parts)
                self._symbols[key] = RustSymbol(full_path=full_path, module_path=module, function=function)
                self._paths.setdefault(full_path, []).append(key)
            for reexport in rust_file.reexports:
                module = reexport.module or file_module
                alias_path = _join_path(module, reexport.alias)
                self._aliases.setdefault(alias_path, []).append(_reexport_target(reexport.target, module))
            imports: dict[str, list[tuple[str, _FunctionKey | None, int | None, int | None]]] = {}
            for use_import in rust_file.imports:
                containing = []
                for function in rust_file.functions:
                    if function.line <= use_import.line <= function.end_line:
                        containing.append((function.end_line - function.line, -function.line, _function_key(function)))
                owner = sorted(containing)[0][2] if containing else None
                target = _reexport_target(use_import.target, use_import.module or file_module)
                imports.setdefault(use_import.alias, []).append((target, owner, use_import.scope_start_offset, use_import.scope_end_offset))
            self._imports_by_file[rust_file.path] = imports

        self._paths_by_name: dict[str, list[str]] = {}
        for full_path in sorted(self._paths):
            self._paths_by_name.setdefault(full_path.rsplit("::", 1)[-1], []).append(full_path)
        self._alias_keys: dict[str, list[_FunctionKey]] = {}
        for alias in sorted(self._aliases):
            keys = []
            for target in self._aliases[alias]:
                keys.extend(self._resolve_aliased_target(target))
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
        for full_path in self._paths_by_name.get(path.rsplit("::", 1)[-1], ()):
            if full_path.endswith(suffix):
                matches.extend(self._paths[full_path])
        return list(dict.fromkeys(matches))

    def _split_local_crate_prefix(self, path: str) -> tuple[str, str]:
        parts = path.split("::")
        if len(parts) > 1 and parts[0] in self._crate_names:
            return parts[0], "::".join(parts[1:])
        return "", path

    def _resolve_aliased_target(self, target: str) -> list[_FunctionKey]:
        cache_key = _clean_rust_path(target)
        if cache_key in self._alias_resolution_cache:
            return list(self._alias_resolution_cache[cache_key])
        resolved = []
        queue = [(cache_key, 0)]
        processed = set()
        while queue:
            current, depth = queue.pop(0)
            crate_prefix, current = self._split_local_crate_prefix(_clean_rust_path(current))
            state = (crate_prefix, current)
            if state in processed or depth > len(self._aliases) + 1:
                continue
            processed.add(state)
            direct = self._paths.get(current, []) or self._suffix_keys(current)
            if crate_prefix:
                direct = [key for key in direct if self._crate_name_by_key[key] == crate_prefix]
            resolved.extend(direct)
            if depth <= len(self._aliases):
                for alias_target in self._aliases.get(current, []):
                    queue.append((alias_target, depth + 1))
        result = list(dict.fromkeys(resolved))
        self._alias_resolution_cache[cache_key] = result
        return list(result)

    def _resolve_module_alias_path(self, path: str) -> list[_FunctionKey]:
        if path in self._module_alias_resolution_cache:
            return list(self._module_alias_resolution_cache[path])
        matches = []
        queue = deque([(path, 0)])
        processed = set()
        steps = 0
        if self._aliases_by_specificity is None:
            self._aliases_by_specificity = sorted(self._aliases, key=lambda item: (-item.count("::"), item))
        while queue:
            if steps >= MAX_ALIAS_EXPANSION_STEPS:
                raise RustCrossfileError(f"cross-file Rust alias expansion exceeded {MAX_ALIAS_EXPANSION_STEPS} steps resolving {path}")
            current, depth = queue.popleft()
            steps += 1
            if current in processed or depth > len(self._aliases) + 1:
                continue
            processed.add(current)
            for alias in self._aliases_by_specificity:
                if current != alias and not current.startswith(f"{alias}::"):
                    continue
                suffix = current[len(alias):]
                for target in self._aliases[alias]:
                    replaced = f"{target}{suffix}"
                    direct = self._paths.get(replaced, []) or self._suffix_keys(replaced)
                    if direct:
                        matches.extend(direct)
                    elif depth <= len(self._aliases) and replaced != current:
                        queue.append((replaced, depth + 1))
        result = list(dict.fromkeys(matches))
        self._module_alias_resolution_cache[path] = result
        return list(result)

    def _import_targets(self, function: FnDef, alias: str, call_offset: int | None = None) -> list[str]:
        entries = self._imports_by_file.get(function.path, {}).get(alias, [])
        caller_key = _function_key(function)

        def visible(scope_start: int | None, scope_end: int | None) -> bool:
            return (
                scope_start is None
                or scope_end is None
                or call_offset is None
                or scope_start <= call_offset <= scope_end
            )

        scoped = [
            target
            for target, owner, scope_start, scope_end in entries
            if owner == caller_key and visible(scope_start, scope_end)
        ]
        if scoped:
            return list(dict.fromkeys(scoped))
        module_scoped = [
            target
            for target, owner, scope_start, scope_end in entries
            if owner is None and visible(scope_start, scope_end)
        ]
        return list(dict.fromkeys(module_scoped))

    def _has_function_scoped_import(self, function: FnDef, alias: str) -> bool:
        caller_key = _function_key(function)
        return any(
            owner == caller_key
            for _target, owner, _scope_start, _scope_end in self._imports_by_file.get(function.path, {}).get(alias, [])
        )

    def _rewrite_import_path(self, path: str, function: FnDef, call_offset: int | None = None) -> str | None:
        root, separator, rest = path.partition("::")
        if not separator:
            return None
        targets = self._import_targets(function, root, call_offset)
        if len(targets) != 1:
            return None
        return f"{targets[0]}::{rest}"

    def _resolve_path(self, path: str, caller_module: str, function: FnDef, call_offset: int | None = None) -> list[_FunctionKey]:
        path = path.strip().removeprefix("::")
        rewritten = self._rewrite_import_path(path, function, call_offset)
        return self._resolve_expanded_path(rewritten or path, caller_module, _function_key(function))

    def _resolve_expanded_path(self, path: str, caller_module: str, caller_key: _FunctionKey) -> list[_FunctionKey]:
        original_path = path.strip().removeprefix("::")
        crate_prefix, path = self._split_local_crate_prefix(original_path)
        caller_crate = self._crate_name_by_key.get(caller_key, "")
        restrict_crate = crate_prefix or caller_crate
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
            keys.extend(self._resolve_module_alias_path(path.removeprefix("crate::")))
        keys = list(dict.fromkeys(keys))
        if restrict_crate:
            keys = [key for key in keys if self._crate_name_by_key[key] == restrict_crate]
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
        module = self._module_by_key[caller]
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
        return self._resolve_path(f"{type_path}::{call.name}", module, function, function.body_offset + call.offset)

    def resolve_call(self, caller: _FunctionKey, call: CallSite) -> list[_FunctionKey]:
        function = self._functions[caller]
        module = self._module_by_key[caller]
        if call.receiver:
            return self._resolve_method(caller, call)
        if "::" in (call.call_path or ""):
            return self._resolve_path(call.call_path or call.name, module, function, function.body_offset + call.offset)

        import_targets = self._import_targets(function, call.name, function.body_offset + call.offset)
        if import_targets:
            if len(import_targets) != 1:
                return []
            imported = self._resolve_aliased_target(import_targets[0])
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
        if self._has_function_scoped_import(function, call.name):
            return []
        matches = []
        for full_path in self._paths_by_name.get(call.name, ()):
            matches.extend(key for key in self._paths[full_path] if not self._functions[key].impl_type)
        matches = list(dict.fromkeys(matches))
        return matches if len(matches) == 1 else []


def build_symbol_index(rust_files: Sequence[RustFile]) -> RustSymbolIndex:
    return RustSymbolIndex(rust_files)


IDENTIFIER = r"[A-Za-z_][A-Za-z0-9_]*"
FIELD_PATH = rf"{IDENTIFIER}(?:\s*\.\s*{IDENTIFIER})*"
REJECTING_EXIT_RE = re.compile(r"\breturn\s+false\b|\breturn\s+Err\s*\(|\bpanic\s*!")
EXPIRED_RIGHT_OPERAND_RE = re.compile(rf"(?<![-=>])>(?!>)=?\s*\(?\s*(?P<operand>{FIELD_PATH})")
EXPIRED_LEFT_OPERAND_RE = re.compile(rf"(?<![A-Za-z0-9_.])(?P<operand>{FIELD_PATH})\s*\)?\s*(?<!<)<(?!<)")
FIELD_ACCESS_RE = re.compile(rf"(?<![A-Za-z0-9_.])(?P<root>{IDENTIFIER})(?P<fields>(?:\s*\.\s*{IDENTIFIER})+)")
MAX_BINDING_LOOKBACK = 64
MAX_FRESHNESS_WALK = 256


def _is_freshness_name(identifier: str) -> bool:
    parts = [part for part in identifier.lower().split("_") if part]
    if any(part in FRESHNESS_NAME_PARTS for part in parts):
        return True
    return any(first == "max" and second == "age" for first, second in zip(parts, parts[1:]))


def _path_segments(path: str) -> list[str]:
    return [segment.strip() for segment in path.split(".")]


def _brace_owners(masked: str, positions: Iterable[int]) -> tuple[dict[int, int], dict[int, int | None]]:
    ordered = sorted(set(positions))
    owners: dict[int, int | None] = {}
    pairs: dict[int, int] = {}
    stack: list[int] = []
    cursor = 0
    for brace in re.finditer(r"[{}]", masked):
        while cursor < len(ordered) and ordered[cursor] < brace.start():
            owners[ordered[cursor]] = stack[-1] if stack else None
            cursor += 1
        if brace.group() == "{":
            stack.append(brace.start())
        elif stack:
            pairs[stack.pop()] = brace.start()
    for position in ordered[cursor:]:
        owners[position] = stack[-1] if stack else None
    return pairs, owners


@dataclass(frozen=True)
class _Binding:
    variable: str
    start: int
    value_start: int
    value_end: int
    kind: str
    visible_until: int


class _Bindings:
    """Assignments and mutations in one function body, ordered by offset."""

    def __init__(self, masked: str):
        self.masked = masked
        delimiters = _delimiter_pairs(masked)
        found = []
        for match in BINDING_RE.finditer(masked):
            end = masked.find(";", match.end())
            found.append((match.start(), match.group("var"), "let" if match.group("let") else "assign", match.end(), len(masked) if end == -1 else end))
        for match in MUTATION_RE.finditer(masked):
            open_paren = match.end() - 1
            close = delimiters.get(open_paren, len(masked))
            kind = "clear" if match.group("method") == "clear" else "mutate"
            found.append((match.start(), match.group("var"), kind, open_paren + 1, close))
        brace_pairs, owners = _brace_owners(masked, [item[0] for item in found])
        self.by_variable: dict[str, list[_Binding]] = {}
        for start, variable, kind, value_start, value_end in sorted(found):
            owner = owners[start]
            visible_until = len(masked) if kind != "let" or owner is None else brace_pairs.get(owner, len(masked))
            self.by_variable.setdefault(variable, []).append(_Binding(variable, start, value_start, value_end, kind, visible_until))
        self._starts = {variable: [item.start for item in items] for variable, items in self.by_variable.items()}
        self._values = {
            variable: [item for item in items if item.kind in {"let", "assign"}]
            for variable, items in self.by_variable.items()
        }
        self._value_starts = {variable: [item.start for item in items] for variable, items in self._values.items()}
        self._processed: dict[str, set[int]] = {}

    def text(self, binding: _Binding) -> str:
        return self.masked[binding.value_start:binding.value_end]

    def value_at(self, variable: str, offset: int) -> _Binding | None:
        values = self._values.get(variable, [])
        position = bisect_left(self._value_starts.get(variable, []), offset) - 1
        steps = 0
        while position >= 0 and steps < MAX_BINDING_LOOKBACK:
            binding = values[position]
            if binding.visible_until >= offset:
                return binding
            position -= 1
            steps += 1
        return None

    def contributions(self, variable: str, offset: int) -> list[_Binding]:
        """Bindings that built the value `variable` holds at `offset`, newest first.

        Walks back to the nearest reset (a visible `let`, a plain assignment, or `clear()`), so a
        write to a binding that was later shadowed or replaced does not count. Each binding is
        returned at most once per instance, which keeps repeated walks linear.
        """
        items = self.by_variable.get(variable, [])
        processed = self._processed.setdefault(variable, set())
        position = bisect_left(self._starts.get(variable, []), offset) - 1
        result = []
        while position >= 0 and position not in processed:
            binding = items[position]
            processed.add(position)
            if binding.kind == "let" and binding.visible_until < offset:
                position -= 1
                continue
            if binding.kind != "clear":
                result.append(binding)
            if binding.kind != "mutate":
                break
            position -= 1
        return result


def _condition_stops(masked: str, delimiters: dict[int, int]) -> list[int | None]:
    stops: list[int | None] = [None] * (len(masked) + 1)
    for index in range(len(masked) - 1, -1, -1):
        char = masked[index]
        if char in "{;":
            stops[index] = index
        elif char in "([" and index in delimiters:
            stops[index] = stops[delimiters[index] + 1]
        else:
            stops[index] = stops[index + 1]
    return stops


def _follows_else(masked: str, index: int) -> bool:
    cursor = index - 1
    while cursor >= 0 and masked[cursor].isspace():
        cursor -= 1
    return cursor >= 3 and masked[cursor - 3:cursor + 1] == "else" and (cursor < 4 or not (masked[cursor - 4].isalnum() or masked[cursor - 4] == "_"))


def _rejecting_if_conditions(masked: str) -> list[tuple[int, str]]:
    """Conditions of `if` gates that reject before the end of `masked` on every path.

    The gate must sit in a block that is still open at the end of `masked` (so it runs before the
    verify call that truncates the body), must not be an `else if`, and its own block must contain
    a rejecting exit at its top level. One pass over the text keeps the cost linear.
    """
    if_matches = list(re.finditer(r"\bif\b", masked))
    if not if_matches:
        return []
    exits = [match.start() for match in REJECTING_EXIT_RE.finditer(masked)]
    brace_pairs, owners = _brace_owners(masked, [match.start() for match in if_matches] + exits)
    rejecting_blocks = {owners[position] for position in exits if owners[position] is not None}
    stops = _condition_stops(masked, _delimiter_pairs(masked))
    conditions = []
    for match in if_matches:
        owner = owners[match.start()]
        if owner is not None and owner in brace_pairs:
            continue
        if _follows_else(masked, match.start()):
            continue
        brace = stops[match.end()]
        if brace is None or masked[brace] != "{" or brace not in brace_pairs or brace not in rejecting_blocks:
            continue
        conditions.append((match.start(), masked[match.end():brace]))
    return conditions


def _call_argument_text(function: FnDef, call: CallSite | None) -> str:
    if call is None:
        return ""
    masked = _mask_rust(function.body_text)
    cursor = call.offset
    while cursor < len(masked) and cursor - call.offset < 256 and masked[cursor] != "(":
        if masked[cursor] in ";{}":
            return ""
        cursor += 1
    if cursor >= len(masked) or masked[cursor] != "(":
        return ""
    depth = 1
    end = cursor + 1
    while end < len(masked) and depth:
        if masked[end] == "(":
            depth += 1
        elif masked[end] == ")":
            depth -= 1
        end += 1
    if depth:
        return ""
    return function.body_text[cursor + 1:end - 1]


def _root_identifier(expression: str) -> str | None:
    cursor = expression.strip()
    while cursor.startswith(("&", "*", "(")):
        cursor = cursor[1:].strip()
    match = re.match(r"(?:r#)?([A-Za-z_][A-Za-z0-9_]*)", cursor)
    return match.group(1) if match else None


def _root_closure(variable: str, offset: int, bindings: _Bindings) -> set[str]:
    roots = set()
    current: str | None = variable
    at = offset
    while current and current not in roots and len(roots) < MAX_BINDING_LOOKBACK:
        roots.add(current)
        binding = bindings.value_at(current, at)
        if binding is None:
            break
        current = _root_identifier(bindings.text(binding))
        at = binding.start
    return roots


def _artifact_roots(bindings: _Bindings, argument_text: str, call: CallSite | None) -> set[str]:
    arguments = _split_top_level(argument_text)
    seeds = set()
    if call is not None and call.receiver:
        root = _root_identifier(call.receiver)
        if root:
            seeds.add(root)
    if arguments:
        root = _root_identifier(arguments[0])
        if root:
            seeds.add(root)
    connected = set()
    for seed in seeds:
        connected.update(_root_closure(seed, len(bindings.masked), bindings))
    return connected


def _has_artifact_freshness_access(expression: str, offset: int, artifact_roots: set[str], bindings: _Bindings) -> bool:
    for match in FIELD_ACCESS_RE.finditer(expression):
        fields = _path_segments(match.group("fields"))[1:]
        if any(_is_freshness_name(field) for field in fields) and _root_closure(match.group("root"), offset, bindings) & artifact_roots:
            return True
    return False


DEFAULTING_ADAPTER_RE = re.compile(r"\.\s*(?:unwrap_or|unwrap_or_else|unwrap_or_default|map_or|map_or_else)\s*\(")
NONE_ARM_RE = re.compile(r"\bNone\s*=>")
IF_LET_SOME_RE = re.compile(r"\bif\s+let\s+Some\s*\(")
ELSE_RE = re.compile(r"\belse\b")
DIVERGING_RE = re.compile(r"\s*\{?\s*(?:return\b|panic\s*!|unreachable\s*!|todo\s*!|break\b|continue\b)")


def _field_passes_defaulting(expression: str) -> bool:
    """True when a value in `expression` falls back to a default when the field is absent.

    Covers the `Option` adapters, a `None` match arm, and the `else` of an `if let Some(..)`,
    unless that arm or branch leaves the function (return, panic and similar).
    """
    if DEFAULTING_ADAPTER_RE.search(expression):
        return True
    if any(not DIVERGING_RE.match(expression, match.end()) for match in NONE_ARM_RE.finditer(expression)):
        return True
    if IF_LET_SOME_RE.search(expression):
        return any(not DIVERGING_RE.match(expression, match.end()) for match in ELSE_RE.finditer(expression))
    return False


def _variable_holds_artifact_freshness(variable: str, offset: int, artifact_roots: set[str], bindings: _Bindings) -> bool:
    pending = [(variable, offset)]
    seen = set()
    while pending and len(seen) < MAX_FRESHNESS_WALK:
        current, at = pending.pop()
        binding = bindings.value_at(current, at)
        if binding is None or (current, binding.start) in seen:
            continue
        seen.add((current, binding.start))
        expression = bindings.text(binding)
        if _field_passes_defaulting(expression):
            return False
        if _has_artifact_freshness_access(expression, binding.start, artifact_roots, bindings):
            return True
        for identifier in re.findall(rf"\b{IDENTIFIER}\b", expression):
            pending.append((identifier, binding.start))
    return False


def _operand_bound_to_artifact(operand: str, offset: int, artifact_roots: set[str], bindings: _Bindings) -> bool:
    segments = _path_segments(operand)
    if len(segments) > 1:
        return (
            any(_is_freshness_name(segment) for segment in segments[1:])
            and bool(_root_closure(segments[0], offset, bindings) & artifact_roots)
        )
    return _is_freshness_name(segments[0]) and _variable_holds_artifact_freshness(segments[0], offset, artifact_roots, bindings)


def _top_level_disjuncts(condition: str) -> list[str]:
    parts = []
    depth = 0
    start = 0
    index = 0
    while index < len(condition):
        char = condition[index]
        if char in "([{":
            depth += 1
        elif char in ")]}":
            depth = max(0, depth - 1)
        elif depth == 0 and condition.startswith("||", index):
            parts.append(condition[start:index])
            index += 2
            start = index
            continue
        index += 1
    parts.append(condition[start:])
    return parts


def _top_level_comparison(text: str) -> tuple[str, str, str] | None:
    """The single top-level comparison operator of `text`, as (op, left, right)."""
    depth = 0
    found = []
    index = 0
    while index < len(text):
        char = text[index]
        if char in "([{":
            depth += 1
        elif char in ")]}":
            depth = max(0, depth - 1)
        elif depth == 0:
            pair = text[index:index + 2]
            if pair in (">=", "<="):
                found.append((pair, index))
                index += 2
                continue
            if char in "><":
                found.append((char, index))
        index += 1
    if len(found) != 1:
        return None
    op, position = found[0]
    width = len(op)
    return op, text[:position], text[position + width:]


def _strip_balanced_parens(text: str) -> str:
    while True:
        stripped = text.strip()
        if len(stripped) >= 2 and stripped[0] == "(" and stripped[-1] == ")":
            inner = stripped[1:-1]
            depth = 0
            balanced = True
            for char in inner:
                if char in "([{":
                    depth += 1
                elif char in ")]}":
                    depth -= 1
                    if depth < 0:
                        balanced = False
                        break
            if balanced and depth == 0:
                text = inner
                continue
        return stripped


def _age_side_texts(age: str, offset: int, bindings: _Bindings) -> list[tuple[str, int]]:
    """Expressions reached from the age side, each with the offset to judge it at."""
    texts: list[tuple[str, int]] = []
    seen: set[tuple[str, int]] = set()
    pending: list[tuple[str, int]] = []
    if re.fullmatch(rf"{IDENTIFIER}", age.strip()):
        pending.append((age.strip(), offset))
    else:
        texts.append((age, offset))
        for identifier in re.findall(rf"\b{IDENTIFIER}\b", age):
            pending.append((identifier, offset))
    while pending and len(seen) < MAX_FRESHNESS_WALK:
        current, at = pending.pop()
        if (current, at) in seen:
            continue
        seen.add((current, at))
        binding = bindings.value_at(current, at)
        if binding is None:
            continue
        expression = bindings.text(binding)
        texts.append((expression, binding.start))
        for identifier in re.findall(rf"\b{IDENTIFIER}\b", expression):
            pending.append((identifier, binding.start))
    return texts


AGE_SUB_METHODS = ("saturating_sub", "checked_sub", "duration_since", "signed_duration_since")


def _age_side_now_source(a: str, offset: int, bindings: _Bindings) -> bool:
    text = a.strip()
    if NOW_SOURCE_RE.search(text):
        return True
    match = re.match(rf"({IDENTIFIER})(?:\s*\.\s*{IDENTIFIER}\s*\(\s*\))*$", text)
    if match is None:
        return False
    root = match.group(1)
    binding = bindings.value_at(root, offset)
    return binding is not None and bool(NOW_SOURCE_RE.search(bindings.text(binding)))


def _age_side_timestamp_field(b: str, offset: int, artifact_roots: set[str], bindings: _Bindings) -> bool:
    text = b.strip()
    match = re.match(rf"({IDENTIFIER})((?:\s*\.\s*{IDENTIFIER})+)(?:\s*\.\s*{IDENTIFIER}\s*\(\s*\))*$", text)
    if match is None:
        return False
    fields = _path_segments(match.group(2))[1:]
    if not fields or fields[-1] not in FRESHNESS_TIMESTAMP_FIELDS:
        return False
    return bool(_root_closure(match.group(1), offset, bindings) & artifact_roots)


def _age_expression_rejects_stale(expression: str, offset: int, artifact_roots: set[str], bindings: _Bindings) -> bool:
    text = _strip_balanced_parens(expression)
    parts = _split_top_level_minus(text)
    if len(parts) == 2:
        left, right = (_strip_balanced_parens(part) for part in parts)
        if _age_side_now_source(left, offset, bindings) and _age_side_timestamp_field(right, offset, artifact_roots, bindings):
            return True
        return False
    for method in AGE_SUB_METHODS:
        match = re.match(rf"(.+?)\s*\.\s*{method}\s*\(", text, re.DOTALL)
        if match is None:
            continue
        open_paren = match.end() - 1
        close = _delimiter_pairs(text).get(open_paren)
        if close is None:
            continue
        receiver = _strip_balanced_parens(match.group(1))
        argument = _strip_balanced_parens(text[match.end():close])
        rest = text[close + 1:].strip()
        if rest and not re.fullmatch(r"(?:\?|\s*\.\s*unwrap\s*\(\s*\)|\s*\.\s*expect\s*\([^()]*\))+", rest):
            continue
        if _age_side_now_source(receiver, offset, bindings) and _age_side_timestamp_field(argument, offset, artifact_roots, bindings):
            return True
    return False


def _split_top_level_minus(text: str) -> list[str]:
    parts = []
    depth = 0
    start = 0
    index = 0
    while index < len(text):
        char = text[index]
        if char in "([{":
            depth += 1
        elif char in ")]}":
            depth = max(0, depth - 1)
        elif depth == 0 and char == "-" and not text[index:index + 2] == "->":
            parts.append(text[start:index])
            index += 1
            start = index
            continue
        index += 1
    parts.append(text[start:])
    return parts


def _age_resolve_identifier(age: str, offset: int, bindings: _Bindings) -> tuple[str, int]:
    """Follow up to two alias hops, each resolved where the previous binding was made."""
    text = age.strip()
    at = offset
    for _hop in range(2):
        if not re.fullmatch(rf"{IDENTIFIER}", text):
            return text, at
        binding = bindings.value_at(text, at)
        if binding is None:
            return text, at
        text = bindings.text(binding).strip()
        at = binding.start
    return text, at


def _age_window_rejects(disjunct: str, offset: int, artifact_roots: set[str], bindings: _Bindings) -> bool:
    """True when the disjunct is an age-window comparison that rejects a stale artifact.

    The form is `L > R`, `L >= R`, `R < L` or `R <= L` with a freshness-named bound `R`, and an age
    side that subtracts the artifact timestamp from a now source.
    """
    comparison = _top_level_comparison(disjunct)
    if comparison is None:
        return False
    op, left, right = comparison
    if op in (">", ">="):
        bound, age = right, left
    else:
        bound, age = left, right
    bound = _strip_balanced_parens(bound)
    age = _strip_balanced_parens(age)
    segments = _path_segments(bound)
    if not segments or not _is_freshness_name(segments[-1]):
        return False
    expression, at = _age_resolve_identifier(age, offset, bindings)
    return _age_expression_rejects_stale(expression, at, artifact_roots, bindings)


def _condition_enforces_artifact_freshness(condition: str, offset: int, artifact_roots: set[str], bindings: _Bindings, depth: int = 0) -> bool:
    """True when some `||` branch alone rejects an expired artifact.

    A branch counts only when it has no `&&` or negation, and the freshness operand of its
    expired comparison is itself bound to the signed artifact. A bare boolean variable is
    followed to the assignment that reaches this offset.
    """
    for disjunct in _top_level_disjuncts(condition):
        text = disjunct.strip()
        if "&&" in text or re.search(r"!(?!=)", text):
            continue
        variable = re.fullmatch(rf"\(*\s*({IDENTIFIER})\s*\)*", text)
        if variable is not None:
            binding = bindings.value_at(variable.group(1), offset)
            if depth < 2 and binding is not None and _condition_enforces_artifact_freshness(
                bindings.text(binding), binding.start, artifact_roots, bindings, depth + 1
            ):
                return True
            continue
        operands = [match.group("operand") for match in EXPIRED_RIGHT_OPERAND_RE.finditer(text)]
        operands.extend(match.group("operand") for match in EXPIRED_LEFT_OPERAND_RE.finditer(text))
        if any(_operand_bound_to_artifact(operand, offset, artifact_roots, bindings) for operand in operands):
            return True
        if _age_window_rejects(text, offset, artifact_roots, bindings):
            return True
    return False




HELPER_KEY_ROOT_PARTS = {"key", "vk", "pubkey", "kp", "keypair", "signer"}


def _root_has_key_parts(root: str) -> bool:
    return any(part in HELPER_KEY_ROOT_PARTS for part in root.split("_"))


def _connected_artifact_identifiers(function: FnDef, call: CallSite, bindings: _Bindings) -> set[str]:
    argument_text = _call_argument_text(function, call)
    arguments = _split_top_level(argument_text) if argument_text else []
    parts: list[str] = []
    if call.receiver:
        parts.append(call.receiver)
    parts.extend(arguments)
    roots: list[str] = []
    for part in parts:
        root = _root_identifier(part)
        if root is None:
            continue
        if KEY_EXPRESSION_RE.search(part) or _root_has_key_parts(root):
            continue
        roots.append(root)
    connected: set[str] = set()
    pending: list[tuple[str, int]] = [(root, call.offset) for root in roots]
    seen: set[tuple[str, int]] = set()
    while pending and len(seen) < MAX_FRESHNESS_WALK:
        current, at = pending.pop()
        if (current, at) in seen:
            continue
        seen.add((current, at))
        connected.add(current)
        binding = bindings.value_at(current, at)
        if binding is None:
            continue
        expression = bindings.text(binding)
        for identifier in re.findall(rf"\b{IDENTIFIER}\b", expression):
            if identifier in CONTROL_WORDS or identifier in {"mut", "ref"}:
                continue
            pending.append((identifier, binding.start))
    return connected


def _brace_chain(masked: str, position: int, owners: dict[int, int] | None = None) -> list[int]:
    chain: list[int] = []
    current = position
    while True:
        if owners is None:
            _pairs, owners_local = _brace_owners(masked, [current])
            owner = owners_local[current]
        else:
            owner = owners.get(current)
        if owner is None or owner == current:
            return chain
        chain.append(owner)
        current = owner


def _brace_is_loopish(masked: str, open_pos: int) -> bool:
    preceding = masked[max(0, open_pos - 40):open_pos]
    if re.search(r"\b(for|while|loop)\b[^;{}]*$", preceding):
        return True
    if "|" in preceding[-8:]:
        return True
    if re.search(r"\belse\b[^;{}]*$", preceding):
        return True
    return False


def _skip_adapters(masked: str, position: int, pairs: dict[int, int] | None = None) -> int:
    pos = position
    if pairs is None:
        pairs = _delimiter_pairs(masked)
    while True:
        match = re.match(r"\s*\.\s*(?:map_err|context|with_context)\s*\(", masked[pos:])
        if not match:
            return pos
        open_paren = pos + match.end() - 1
        close = pairs.get(open_paren)
        if close is None:
            return pos
        pos = close + 1


def _call_close(masked: str, offset: int, pairs: dict[int, int] | None = None) -> int | None:
    cursor = offset
    while cursor < len(masked) and masked[cursor] != "(":
        if masked[cursor] in ";{}":
            return None
        cursor += 1
    if cursor >= len(masked):
        return None
    if pairs is None:
        pairs = _delimiter_pairs(masked)
    close = pairs.get(cursor)
    if close is None or close >= len(masked):
        return None
    return close


def _statement_bounds(masked: str, position: int) -> tuple[int, int]:
    start = max(masked.rfind(";", 0, position), masked.rfind("{", 0, position), masked.rfind("}", 0, position)) + 1
    end = masked.find(";", position)
    if end == -1:
        end = len(masked)
    return start, end


def _helper_block_top_level_return(masked: str, block_open: int, pairs: dict[int, int], owners: dict[int, int] | None = None) -> bool:
    close = pairs.get(block_open)
    if close is None:
        close = len(masked)
    inside = masked[block_open + 1:close]
    for match in re.finditer(r"\breturn\b", inside):
        position = block_open + 1 + match.start()
        if owners is None:
            _pairs, owners_local = _brace_owners(masked, [position])
            owner = owners_local[position]
        else:
            owner = owners.get(position)
        if owner == block_open:
            return True
    return False


def _helper_body_fresh(helper: FnDef, roots: set[str]) -> bool:
    masked = _mask_rust_without_macros(helper.body_text)
    conditions = _rejecting_if_conditions(masked)
    if not conditions:
        return False
    bindings = _Bindings(masked)
    return any(
        _condition_enforces_artifact_freshness(condition, offset, roots, bindings)
        for offset, condition in conditions
    )


def _helper_credit(function: FnDef, call: CallSite, index: "RustSymbolIndex") -> tuple[bool, str, _FunctionKey | None, frozenset[str]]:
    before = call.offset
    body = function.body_text[:before]
    masked = _mask_rust_without_macros(body)
    full = _mask_rust_without_macros(function.body_text)
    pairs_full = _delimiter_pairs(full)
    bindings = _Bindings(masked)
    connected = _connected_artifact_identifiers(function, call, bindings)
    if not connected:
        return False, "", None, frozenset()
    brace_opens = [match.start() for match in re.finditer(r"\{", full)]
    return_positions = [match.start() for match in re.finditer(r"\breturn\b", full)]
    owners_all_positions = brace_opens + return_positions + [call.offset] + [other.offset for other in function.calls]
    _pairs_all, owners_all = _brace_owners(full, owners_all_positions)
    verify_chain = set(_brace_chain(full, call.offset, owners_all))
    caller_key = _function_key(function)
    for other in function.calls:
        if other.offset >= before or other.offset == call.offset:
            continue
        start, _end = _statement_bounds(masked, other.offset)
        pre = masked[start:min(other.offset + 300, len(masked))]
        if "?" not in pre and "Err(" not in pre and "is_err" not in pre:
            continue
        close = _call_close(masked, other.offset, pairs_full)
        if close is None:
            continue
        semicolon = masked.find(";", close)
        if semicolon == -1:
            semicolon = len(masked)
        statement_end = semicolon + 1
        start, _end = _statement_bounds(masked, other.offset)
        statement = masked[start:statement_end]
        head = masked[start:other.offset]
        after_adapters = _skip_adapters(masked, close + 1, pairs_full)
        shape = None
        if re.match(r"\s*\?\s*;", masked[after_adapters:statement_end]):
            shape = "a"
        elif re.search(r"if\s+let\s+Err\s*\([^)]*\)\s*=\s*(?:[A-Za-z_][A-Za-z0-9_]*\s*\.\s*)?$", head):
            shape = "b"
        elif re.match(r"\s*\.\s*is_err\s*\(\s*\)\s*\{", masked[close + 1:statement_end]) and re.fullmatch(r"if\s+(?:[A-Za-z_][A-Za-z0-9_]*\s*\.\s*)?", head.lstrip()):
            shape = "c"
        if shape is None:
            continue
        if re.search(r"\blet\s+_\s*=", statement) or ".ok()" in statement or ".unwrap_or(" in statement or re.search(r"\bmatch\b", statement):
            continue
        if shape == "a" and re.search(r"[=;{}]", head):
            continue
        chain = _brace_chain(full, other.offset, owners_all)
        if not verify_chain.issuperset(chain):
            continue
        if any(_brace_is_loopish(full, brace) for brace in chain):
            continue
        if shape in ("b", "c"):
            if _follows_else(masked, start):
                continue
            brace_open = masked.find("{", close)
            if brace_open == -1 or brace_open >= statement_end:
                continue
            if not _helper_block_top_level_return(masked, brace_open, pairs_full, owners_all):
                continue
        roots: list[str] = []
        if other.receiver:
            root = _root_identifier(other.receiver)
            if root:
                roots.append(root)
        argument_text = _call_argument_text(function, other)
        helper_args = _split_top_level(argument_text) if argument_text else []
        for arg in helper_args:
            root = _root_identifier(arg)
            if root:
                roots.append(root)
        if not any(root in connected for root in roots):
            continue
        resolved = index.resolve_call(caller_key, other)
        if not resolved and other.receiver:
            matches = [
                key for key in index._functions
                if index._functions[key].name == other.name and index._functions[key].impl_type
            ]
            if len(matches) == 1:
                resolved = matches
        if len(resolved) != 1:
            continue
        helper = index.function(resolved[0])
        if other.receiver and _root_identifier(other.receiver) in connected:
            helper_roots = {"self"}
        else:
            helper_roots = set()
            offset = 0
            if other.receiver and helper.params and helper.params[0][0] == "self":
                offset = 1
            for position, arg in enumerate(helper_args):
                root = _root_identifier(arg)
                param_index = position + offset
                if root is not None and root in connected and param_index < len(helper.params):
                    helper_roots.add(helper.params[param_index][0])
            if not helper_roots:
                continue
        if not _helper_body_fresh(helper, helper_roots):
            continue
        note = f"freshness enforced by helper {index.symbol(resolved[0]).full_path} before verification"
        credited_roots = frozenset(root for root in roots if root in connected)
        return True, note, resolved[0], credited_roots
    return False, "", None, frozenset()


def has_bounded_freshness(function: FnDef, before_offset: int | None = None, call: CallSite | None = None) -> bool:
    credited, _roots = has_bounded_freshness_roots(function, before_offset, call)
    return credited


def has_bounded_freshness_roots(function: FnDef, before_offset: int | None = None, call: CallSite | None = None) -> tuple[bool, frozenset[str]]:
    body = function.body_text if before_offset is None else function.body_text[:before_offset]
    masked = _mask_rust_without_macros(body)
    if not FRESHNESS_RE.search(masked):
        return False, frozenset()
    conditions = _rejecting_if_conditions(masked)
    if not conditions:
        return False, frozenset()
    bindings = _Bindings(masked)
    artifact_roots = _artifact_roots(bindings, _call_argument_text(function, call), call)
    if not artifact_roots:
        return False, frozenset()
    credited = any(
        _condition_enforces_artifact_freshness(condition, offset, artifact_roots, bindings)
        for offset, condition in conditions
    )
    if credited:
        return True, frozenset(artifact_roots)
    return False, frozenset()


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
    def reference(path: str, path_observations: list[CryptoObservation]) -> list[tuple[_FunctionKey, CryptoObservation]]:
        found = []
        functions = by_path.get(path, [])
        for observation in path_observations:
            containing = [
                (end_line - line, -line, key)
                for line, end_line, key in functions
                if line <= observation.line <= end_line
            ]
            if containing:
                found.append((sorted(containing)[0][2], observation))
        return found

    by_path: dict[str, list[tuple[int, int, _FunctionKey]]] = {}
    for key, function in index._functions.items():
        by_path.setdefault(function.path, []).append((function.line, function.end_line, key))
    observations_by_path: dict[str, list[CryptoObservation]] = {}
    for observation in observations:
        if observation.class_name not in PROPAGATED_CLASSES or ".crossfile" in observation.rule_id:
            continue
        observations_by_path.setdefault(observation.path, []).append(observation)

    seeds = []
    for path, path_observations in observations_by_path.items():
        functions = sorted(by_path.get(path, []), key=lambda item: (item[0], -item[1], item[2]))
        ordered_observations = sorted(path_observations, key=lambda item: item.line)
        crossing = False
        stack: list[tuple[int, int, _FunctionKey]] = []
        next_function = 0
        fallback = False
        for observation in ordered_observations:
            while next_function < len(functions) and functions[next_function][0] <= observation.line:
                line, end_line, key = functions[next_function]
                while stack and stack[-1][1] < line:
                    stack.pop()
                if stack and line < stack[-1][1] and end_line > stack[-1][1]:
                    crossing = True
                stack.append((line, end_line, key))
                next_function += 1
            while stack and stack[-1][1] < observation.line:
                stack.pop()
            if crossing:
                fallback = True
                break
            best = None
            best_span = None
            for line, end_line, key in reversed(stack):
                span = end_line - line
                if best_span is not None and span > best_span:
                    break
                candidate = (span, -line, key)
                if best is None or candidate < best:
                    best = candidate
                    best_span = span
            if best is not None:
                seeds.append((best[2], observation))
        if fallback:
            seeds = [item for item in seeds if item[1].path != path]
            seeds.extend(reference(path, path_observations))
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
    event_keys = set()
    states = 0

    for key, observation in seeds:
        stack = [(key, 0, frozenset({key}))]
        expanded = set()
        while stack:
            current, depth, visited = stack.pop()
            if depth >= MAX_WRAPPER_DEPTH:
                continue
            for edge in reverse.get(current, []):
                if edge.caller in visited:
                    continue
                next_depth = depth + 1
                state = (observation, current, edge.caller, edge.call.line, next_depth)
                if state in expanded:
                    continue
                expanded.add(state)
                states += 1
                if states > MAX_PROPAGATION_STATES:
                    raise RustCrossfileError(f"cross-file Rust wrapper propagation exceeded {MAX_PROPAGATION_STATES} states")
                if index.function(edge.caller).path != index.function(current).path:
                    event_key = (observation, edge.caller, current, edge.call.line, next_depth)
                    if event_key not in event_keys:
                        event_keys.add(event_key)
                        events.append(_PropagationEvent(
                            caller=edge.caller,
                            wrapper=current,
                            call=edge.call,
                            observation=observation,
                            depth=next_depth,
                        ))
                stack.append((edge.caller, next_depth, visited | {edge.caller}))

    return sorted(events, key=lambda event: (
        event.call.path,
        event.call.line,
        event.observation.class_name,
        event.observation.algorithm,
        index.symbol(event.wrapper).full_path,
        event.depth,
    ))


def _freshness_credited(function: FnDef, call: CallSite | None, index: "RustSymbolIndex", memo: dict | None = None) -> tuple[bool, str, _FunctionKey | None, frozenset[str]]:
    if memo is not None and call is not None:
        key = (_function_key(function), call.offset)
        if key in memo:
            return memo[key]
    if call is None:
        credited = has_bounded_freshness(function)
        result = (credited, "", None, frozenset())
    else:
        credited_inline, inline_roots = has_bounded_freshness_roots(function, call.offset, call)
        if credited_inline:
            result = (True, "", None, inline_roots)
        else:
            result = _helper_credit(function, call, index)
    if memo is not None and call is not None:
        memo[(_function_key(function), call.offset)] = result
    return result


def _classification(caller: FnDef, observation: CryptoObservation, call: CallSite | None = None, index: "RustSymbolIndex | None" = None, memo: dict | None = None, linked: dict | None = None) -> tuple[str, str, str, str | None, _FunctionKey | None, str | None]:
    if observation.class_name == "Q2":
        return "Q2", "medium", observation.severity or DEFAULT_SEVERITY["Q2"], None, None, None
    if observation.class_name == "Q7":
        return "Q7", "medium", DEFAULT_SEVERITY["Q7"], None, None, None
    if observation.class_name == "Q6":
        credited = False
        note = None
        helper_key = None
        linked_note = None
        if index is not None:
            linked_store = linked if linked is not None else {}
            if observation in linked_store:
                return "Q7", "medium", DEFAULT_SEVERITY["Q7"], None, None, linked_store[observation]
            credited, note, helper_key, _credited_roots = _freshness_credited(caller, call, index, memo)
        elif call is not None:
            credited = has_bounded_freshness(caller, call.offset, call)
        if credited:
            return "Q7", "medium", DEFAULT_SEVERITY["Q7"], note, helper_key, None
        return "Q6", "medium", DEFAULT_SEVERITY["Q6"], None, None, None
    return observation.class_name, "medium", observation.severity or DEFAULT_SEVERITY.get(observation.class_name, "low"), None, None, None


def _finding_from_event(index: RustSymbolIndex, event: _PropagationEvent, memo: dict | None = None, linked: dict | None = None) -> Finding:
    caller = index.function(event.caller)
    wrapper = index.function(event.wrapper)
    caller_symbol = index.symbol(event.caller)
    wrapper_symbol = index.symbol(event.wrapper)
    observation = event.observation
    class_name, confidence, severity, helper_note, helper_key, linked_note = _classification(caller, observation, event.call, index, memo, linked)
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
    if helper_key is not None:
        helper_def = index.function(helper_key)
        evidence.append(
            Evidence(
                source="D4",
                location=f"{helper_def.path}:{helper_def.line}",
                note=helper_note or "freshness enforced by a helper before verification",
            )
        )
    if linked_note:
        evidence.append(
            Evidence(
                source="D4",
                location=f"{observation.path}:{observation.line}",
                note=linked_note,
            )
        )
    return Finding(
        id=stable_finding_id(rule_id, path, observation.algorithm),
        rule_id=rule_id,
        class_name=class_name,
        agility=list(observation.agility),
        exposure=observation.exposure or DEFAULT_EXPOSURE.get(class_name, "undetermined"),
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




def _signing_input_constructors(index: "RustSymbolIndex", key: _FunctionKey, call: CallSite) -> set[_FunctionKey]:
    """Repo functions that build the signed bytes for a sign or verify call site."""
    function = index.function(key)
    masked = _mask_rust_without_macros(function.body_text)
    error_spans = _error_adapter_spans(masked)
    bindings = _Bindings(masked)
    close = _call_close(masked, call.offset)
    argument_text = _call_argument_text(function, call)
    args = _split_top_level(argument_text) if argument_text else []
    spans: list[tuple[int, int]] = []
    if close is not None:
        spans.append((call.offset, close))
    seeds: list[str] = []
    for arg in args:
        root = _root_identifier(arg)
        if root is None:
            continue
        if KEY_EXPRESSION_RE.search(arg) or _root_has_key_parts(root):
            continue
        seeds.append(root)
    texts: list[tuple[int, int]] = []
    for root in seeds:
        binding = bindings.value_at(root, call.offset)
        if binding is None:
            continue
        texts.append((binding.value_start, binding.value_end))
        expression = bindings.text(binding)
        alias = re.fullmatch(rf"{IDENTIFIER}", expression.strip())
        if alias is not None and alias.group(0) != root:
            second = bindings.value_at(alias.group(0), binding.start)
            if second is not None:
                texts.append((second.value_start, second.value_end))
    constructors: set[_FunctionKey] = set()
    for other in function.calls:
        if any(start <= other.offset < end for start, end in spans + texts):
            if any(s <= other.offset < e for s, e in error_spans):
                continue
            if _is_sign_input_use_name(other.name):
                continue
            constructors.update(index.resolve_call(key, other))
    return constructors


NOW_SOURCE_PARTS = {"Utc", "SystemTime", "Instant", "OffsetDateTime"}


def _sign_call_on_line(index: "RustSymbolIndex", key: _FunctionKey, line: int) -> CallSite | None:
    function = index.function(key)
    for call in sorted(function.calls, key=lambda item: item.offset):
        if call.line == line and call.name.startswith("sign"):
            return call
    return None


def _verify_constructors_map(index: "RustSymbolIndex", memo: dict | None = None) -> dict[_FunctionKey, list[tuple[_FunctionKey, CallSite]]]:
    mapping: dict[_FunctionKey, list[tuple[_FunctionKey, CallSite]]] = {}
    for verifier_key in sorted(index._functions):
        function = index.function(verifier_key)
        for call in function.calls:
            if not call.name.startswith("verify"):
                continue
            for constructor in _signing_input_constructors(index, verifier_key, call):
                mapping.setdefault(constructor, []).append((verifier_key, call))
    return mapping


def _verifier_fresh(index: "RustSymbolIndex", verifier_key: _FunctionKey, call: CallSite, observations: list[CryptoObservation], memo: dict | None = None) -> tuple[bool, frozenset[str]]:
    credited, _note, _key, roots = _freshness_credited(index.function(verifier_key), call, index, memo)
    if credited:
        return True, roots
    return False, frozenset()


def _raw_outside_and_interpolations(slice_text: str) -> tuple[str, list[str]]:
    outside: list[str] = []
    interpolations: list[str] = []
    index = 0
    length = len(slice_text)
    while index < length:
        char = slice_text[index]
        if char == '"':
            closing = index + 1
            while closing < length:
                if slice_text[closing] == "\\":
                    closing += 2
                    continue
                if slice_text[closing] == '"':
                    break
                closing += 1
            inner = slice_text[index + 1:closing]
            for match in re.finditer(r"\{([A-Za-z_][A-Za-z0-9_]*)\}", inner):
                interpolations.append(match.group(1))
            index = closing + 1
            continue
        outside.append(char)
        index += 1
    return "".join(outside), interpolations


def _walk_reaches_freshness(index: "RustSymbolIndex", key: _FunctionKey, call: CallSite) -> bool:
    function = index.function(key)
    masked = _mask_rust_without_macros(function.body_text)
    bindings = _Bindings(masked)
    argument_text = _call_argument_text(function, call)
    args = _split_top_level(argument_text) if argument_text else []
    roots: list[str] = []
    if call.receiver:
        root = _root_identifier(call.receiver)
        if root and not (KEY_EXPRESSION_RE.search(call.receiver) or _root_has_key_parts(root)):
            roots.append(root)
    for arg in args:
        root = _root_identifier(arg)
        if root is None:
            continue
        if KEY_EXPRESSION_RE.search(arg) or _root_has_key_parts(root):
            continue
        roots.append(root)
    texts: list[str] = []
    visited: list[str] = []
    seen: set[tuple[str, int]] = set()
    pending: list[tuple[str, int]] = [(root, call.offset) for root in roots]
    body = function.body_text
    while pending and len(seen) < MAX_FRESHNESS_WALK:
        current, at = pending.pop()
        if (current, at) in seen:
            continue
        seen.add((current, at))
        visited.append(current)
        binding = bindings.value_at(current, at)
        if binding is None:
            continue
        raw = body[binding.value_start:binding.value_end]
        outside, interpolations = _raw_outside_and_interpolations(raw)
        texts.append(outside)
        for identifier in re.findall(rf"\b{IDENTIFIER}\b", outside):
            if identifier in CONTROL_WORDS or identifier in {"mut", "ref"}:
                continue
            pending.append((identifier, binding.start))
        for identifier in interpolations:
            pending.append((identifier, binding.start))
    for text in texts:
        if NOW_SOURCE_RE.search(text):
            return True
    pool: list[str] = list(visited)
    for text in texts:
        pool.extend(re.findall(rf"\b{IDENTIFIER}\b", text))
    for identifier in pool:
        if identifier.lower() in {"nonce", "nonces"}:
            return True
    return False


def _verifier_roots_reach_constructor(index: "RustSymbolIndex", verifier_key: _FunctionKey, verifier_call: CallSite, constructor: _FunctionKey, credited_roots: frozenset[str]) -> bool:
    if not credited_roots:
        return False
    function = index.function(verifier_key)
    masked = _mask_rust_without_macros(function.body_text)
    bindings = _Bindings(masked)
    for other in function.calls:
        resolved = index.resolve_call(verifier_key, other)
        if constructor not in resolved:
            continue
        argument_text = _call_argument_text(function, other)
        args = _split_top_level(argument_text) if argument_text else []
        roots: list[str] = []
        if other.receiver:
            root = _root_identifier(other.receiver)
            if root and not (KEY_EXPRESSION_RE.search(other.receiver) or _root_has_key_parts(root)):
                roots.append(root)
        for arg in args:
            root = _root_identifier(arg)
            if root is None:
                continue
            if KEY_EXPRESSION_RE.search(arg) or _root_has_key_parts(root):
                continue
            roots.append(root)
        reached: set[str] = set()
        pending: list[tuple[str, int]] = [(root, other.offset) for root in roots]
        seen: set[tuple[str, int]] = set()
        while pending and len(seen) < MAX_FRESHNESS_WALK:
            current, at = pending.pop()
            if (current, at) in seen:
                continue
            seen.add((current, at))
            reached.add(current)
            binding = bindings.value_at(current, at)
            if binding is None:
                continue
            expression = bindings.text(binding)
            for identifier in re.findall(rf"\b{IDENTIFIER}\b", expression):
                if identifier in CONTROL_WORDS or identifier in {"mut", "ref"}:
                    continue
                pending.append((identifier, binding.start))
        if reached & set(credited_roots):
            return True
    return False


def _constructor_is_generic(index: "RustSymbolIndex", constructor: _FunctionKey) -> bool:
    function = index.function(constructor)
    for _name, type_text in function.params:
        if "impl " in type_text or "dyn " in type_text:
            return True
        for generic in function.generics:
            if re.search(rf"\b{re.escape(generic)}\b", type_text):
                return True
    return False


def _linked_sign_seed(index: "RustSymbolIndex", seed_key: _FunctionKey, observation: CryptoObservation, observations: list[CryptoObservation], verify_map: dict[_FunctionKey, list[tuple[_FunctionKey, CallSite]]], memo: dict | None = None) -> tuple[bool, str]:
    call = _sign_call_on_line(index, seed_key, observation.line)
    if call is None:
        return False, ""
    constructors = _signing_input_constructors(index, seed_key, call)
    if not constructors:
        return False, ""
    if any(_constructor_is_generic(index, constructor) for constructor in constructors):
        return False, ""
    verifier_names: list[str] = []
    for constructor in sorted(constructors):
        verifiers = verify_map.get(constructor, [])
        if not verifiers:
            return False, ""
        for verifier_key, verifier_call in verifiers:
            fresh, credited_roots = _verifier_fresh(index, verifier_key, verifier_call, memo)
            if not fresh:
                return False, ""
            if not _verifier_roots_reach_constructor(index, verifier_key, verifier_call, constructor, credited_roots):
                return False, ""
            verifier_names.append(f"{index.symbol(verifier_key).full_path} at {index.function(verifier_key).path}:{verifier_call.line}")
    if not _walk_reaches_freshness(index, seed_key, call):
        return False, ""
    constructor_names = ", ".join(sorted({index.symbol(c).full_path for c in constructors}))
    note = (
        f"signed bytes built by {constructor_names}; every in-repo verifier "
        f"({'; '.join(sorted(set(verifier_names)))}) rejects stale signatures before verification"
    )
    return True, note


def _resolve_wrapper_findings(index: RustSymbolIndex, observations: list[CryptoObservation], freshness_memo: dict | None = None) -> list[Finding]:
    seeds = _seed_keys(index, observations)
    if not seeds:
        return []
    linked: dict[CryptoObservation, str] = {}
    verify_map = _verify_constructors_map(index, freshness_memo)
    for seed_key, observation in seeds:
        if observation.class_name != "Q6":
            continue
        ok, note = _linked_sign_seed(index, seed_key, observation, observations, verify_map, freshness_memo)
        if ok:
            linked[observation] = note
    events = _propagation_events(index, seeds)
    direct_keys = _direct_keys(observations)
    selected: dict[tuple[str, str, int, str], _PropagationEvent] = {}
    for event in events:
        caller = index.function(event.caller)
        key = (_rule_family(event.observation.class_name), event.call.path, event.call.line, event.observation.algorithm)
        if key in direct_keys:
            continue
        existing = selected.get(key)
        if existing is None or (event.depth, index.symbol(event.wrapper).full_path) < (existing.depth, index.symbol(existing.wrapper).full_path):
            selected[key] = event
    findings = [_finding_from_event(index, selected[key], freshness_memo, linked) for key in sorted(selected)]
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


SIGN_CALL_RE = re.compile(
    rf"(?:(?P<receiver>{FIELD_PATH})\s*\.\s*)?(?<![A-Za-z0-9_])(?P<method>(?:sign|verify)(?:_[A-Za-z0-9_]+)?)(?![A-Za-z0-9_])\s*\("
)
TAG_FIELD_PATTERN = "(?:" + "|".join(re.escape(field) for field in sorted(ALGORITHM_TAG_FIELDS)) + ")"


def _signed_roots(masked: str, bindings: _Bindings) -> set[str]:
    delimiters = _delimiter_pairs(masked)
    roots = set()
    for match in SIGN_CALL_RE.finditer(masked):
        open_paren = match.end() - 1
        close = delimiters.get(open_paren)
        expressions = [] if close is None else _split_top_level(masked[open_paren + 1:close])
        if match.group("receiver"):
            expressions.append(match.group("receiver"))
        for expression in expressions:
            root = _root_identifier(expression)
            if root:
                roots.update(_root_closure(root, match.start(), bindings))
    return roots


def _reads_algorithm_tag(
    function: FnDef,
    struct: StructDef,
    index: RustSymbolIndex | None = None,
    seen: frozenset[_FunctionKey] = frozenset(),
    targets: frozenset[str] | None = None,
) -> bool:
    """True when the function reads the algorithm tag of the value it signs or verifies.

    At the top level the read must go through a binding of the struct's type that also reaches
    a sign or verify call. A helper counts when that binding is passed to it and the helper
    reads the tag of the matching parameter.
    """
    masked = _masked_body(function)
    bindings = _Bindings(masked)
    if targets is None:
        typed = {
            name
            for name, type_text in function.params
            if re.search(rf"\b{re.escape(struct.name)}\b", type_text)
        }
        for match in re.finditer(
            rf"\blet\s+(?:mut\s+)?(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s*:\s*[^=;]*\b{re.escape(struct.name)}\b",
            masked,
        ):
            typed.add(match.group("name"))
        targets = frozenset(typed & _signed_roots(masked, bindings))
    if not targets:
        return False

    def reaches_target(name: str, offset: int) -> bool:
        return bool(_root_closure(name, offset, bindings) & targets)

    for match in re.finditer(rf"(?<![A-Za-z0-9_.])(?P<name>{IDENTIFIER})\s*\.\s*{TAG_FIELD_PATTERN}\b", masked):
        if reaches_target(match.group("name"), match.start()):
            return True
    for match in re.finditer(
        rf"\blet\s+{re.escape(struct.name)}\s*\{{(?P<fields>[^}}]*)\}}\s*=\s*&?\s*(?P<name>{IDENTIFIER})\b",
        masked,
    ):
        if re.search(TAG_FIELD_PATTERN, match.group("fields")) and reaches_target(match.group("name"), match.start()):
            return True
    if index is None or len(seen) >= 2:
        return False
    caller_key = _function_key(function)
    if caller_key in seen:
        return False
    next_seen = seen | {caller_key}
    for call in function.calls:
        passed = []
        if call.receiver:
            receiver_root = _root_identifier(call.receiver)
            if receiver_root and reaches_target(receiver_root, call.offset):
                passed.append(-1)
        for position, argument in enumerate(_split_top_level(_call_argument_text(function, call))):
            root = _root_identifier(argument)
            if root and reaches_target(root, call.offset):
                passed.append(position)
        if not passed:
            continue
        for target in index.resolve_call(caller_key, call):
            target_function = index.function(target)
            if index.crate_by_path.get(target_function.path) != index.crate_by_path.get(function.path):
                continue
            names = [name for name, _type_text in target_function.params]
            shift = 1 if call.receiver and names[:1] == ["self"] else 0
            parameters = set()
            for position in passed:
                slot = 0 if position == -1 else position + shift
                if position == -1 and shift == 0:
                    continue
                if slot < len(names):
                    parameters.add(names[slot])
            if parameters and _reads_algorithm_tag(target_function, struct, index, next_seen, frozenset(parameters)):
                return True
    return False


def _direct_class_line_keys(observations: list[CryptoObservation]) -> set[tuple[str, str, int]]:
    return {(item.class_name, item.path, item.line) for item in observations}


def _a4_struct_uses(index: RustSymbolIndex, struct: StructDef) -> list[_StructUse]:
    uses = []
    for key in sorted(index._functions):
        function = index.function(key)
        if function.path == struct.path or not _is_sign_or_verify_function(function):
            continue
        if index.crate_by_path.get(function.path) != index.crate_by_path.get(struct.path):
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
            uses = [use for use in uses if not _reads_algorithm_tag(use.function, struct, index)]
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


def _output_expression_spans(body: str) -> list[tuple[int, int]]:
    masked = _mask_rust(body)
    spans = []
    for match in re.finditer(r"\breturn\b", masked):
        end = masked.find(";", match.end())
        if end != -1:
            spans.append((match.end(), end))
    tail_start = masked.rfind(";") + 1
    if masked[tail_start:].strip():
        spans.append((tail_start, len(masked)))
    return spans


def _expression_identifiers(text: str, include_call_arguments: bool = True) -> list[str]:
    ignored = CONTROL_WORDS | {"vec", "Vec", "Some", "None", "Ok", "Err", "self"}
    masked = _mask_rust(text)
    transparent_constructor = re.match(
        r"\s*(?:Ok|Some|[A-Z][A-Za-z0-9_]*(?:::[A-Za-z_][A-Za-z0-9_]*)*)\s*\(",
        masked,
    )
    visible_text = masked
    if not include_call_arguments and not transparent_constructor:
        visible = []
        depth = 0
        for char in masked:
            if char in "([{" :
                depth += 1
                visible.append(" ")
            elif char in ")]}":
                depth = max(0, depth - 1)
                visible.append(" ")
            else:
                visible.append(char if depth == 0 else " ")
        visible_text = "".join(visible)
    return [
        token
        for token in re.findall(r"\b[A-Za-z_][A-Za-z0-9_]*\b", visible_text)
        if token not in ignored
    ]


def _construction_marker_present(body: str, marker_present: Callable[[str], bool]) -> bool:
    """True when a marker reaches the returned bytes through the writes that build them.

    Follows each output identifier back through the assignment that reaches it and the
    mutations made after that assignment, in statement order, so a marker written to a binding
    that is later shadowed, reassigned or cleared does not count.
    """
    bindings = _Bindings(_mask_rust(body))
    for start, end in _output_expression_spans(body):
        expression = body[start:end]
        if marker_present(expression):
            return True
        queue = deque((variable, start) for variable in _expression_identifiers(expression))
        while queue:
            variable, offset = queue.popleft()
            for binding in bindings.contributions(variable, offset):
                segment_expression = body[binding.value_start:binding.value_end]
                marker_expression = segment_expression
                if binding.kind == "mutate":
                    marker_expression = body[binding.start + len(binding.variable):binding.value_end]
                if marker_present(marker_expression):
                    return True
                queue.extend((name, binding.start) for name in _expression_identifiers(segment_expression, include_call_arguments=False))
    return False


def _unversioned_byte_constructor(function: FnDef) -> bool:
    return (
        not _construction_marker_present(function.body_text, _version_marker_present)
        and not _construction_marker_present(function.body_text, _domain_prefix_present)
    )


def _is_sign_input_use_name(name: str) -> bool:
    return re.fullmatch(r"(?:sign|verify)(?:_[A-Za-z0-9_]+)?", name, re.IGNORECASE) is not None


def _byte_like_variable(name: str) -> bool:
    lowered = name.lower()
    parts = {part for part in lowered.replace("-", "_").split("_") if part}
    return bool(parts & {"byte", "bytes", "payload", "message", "msg", "data", "input", "preimage"})


def _key_or_signature_variable(name: str) -> bool:
    lowered = name.lower()
    parts = {part for part in lowered.replace("-", "_").split("_") if part}
    return bool(parts & {"key", "vk", "sig", "signature", "pubkey", "kp", "keypair"})


def _sign_use_arguments(masked: str, use: re.Match[str], delimiters: dict[int, int]) -> str:
    args = use.group("args")
    opening = use.start("args") - 1
    if opening < 0 or masked[opening] != "(":
        return args
    closing = delimiters.get(opening)
    if closing is None:
        return args
    return masked[opening + 1:closing]


def _first_non_key_argument(args: str) -> str:
    for part in _split_top_level(args):
        if not KEY_EXPRESSION_RE.search(part):
            return part
    return ""


def _call_expression_in_text(call: CallSite, text: str) -> bool:
    compact = re.sub(r"\s+", "", text)
    candidates = {call.name}
    if call.call_path:
        candidates.add(re.sub(r"\s+", "", call.call_path))
    return any(candidate and candidate in compact for candidate in candidates)


def _error_adapter_spans(masked: str) -> list[tuple[int, int]]:
    delimiters = _delimiter_pairs(masked)
    spans = []
    for match in ERROR_ADAPTER_RE.finditer(masked):
        opening = match.end() - 1
        closing = delimiters.get(opening)
        if closing is not None:
            spans.append((opening + 1, closing))
    return spans


def _error_adapter_args_blanked(body: str) -> str:
    blanked = list(body)
    for start, end in _error_adapter_spans(_mask_rust(body)):
        blanked[start:end] = [" "] * (end - start)
    return "".join(blanked)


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
    error_adapter_spans = _error_adapter_spans(_masked_body(function))
    for call in sorted(function.calls, key=lambda item: (item.line, item.call_path or item.name)):
        if call.line < line or call.line > last_line or _is_sign_input_use_name(call.name):
            continue
        if any(start <= call.offset < end for start, end in error_adapter_spans):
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
        delimiters = _delimiter_pairs(masked)
        sign_uses = tuple(SIGN_INPUT_USE_RE.finditer(masked))
        assignments = tuple(ASSIGNMENT_RE.finditer(masked))
        for assignment in assignments:
            variable = assignment.group("var")
            if _key_or_signature_variable(variable):
                continue
            assignment_line = _body_line(function, assignment.start())
            assignment_end = masked.find(";", assignment.end())
            assignment_end_line = _body_line(function, assignment_end) if assignment_end != -1 else assignment_line
            variable_re = re.compile(rf"(?<![A-Za-z0-9_.])(?<!::){re.escape(variable)}\b")
            for use in sign_uses:
                args = _sign_use_arguments(masked, use, delimiters)
                if use.start() <= assignment.end():
                    continue
                argument_parts = _split_top_level(args)
                non_key_argument_parts = [part for part in argument_parts if not KEY_EXPRESSION_RE.search(part)]
                if not any(variable_re.search(part) for part in non_key_argument_parts):
                    continue
                shadowed = any(
                    other is not assignment
                    and other.group("var") == variable
                    and assignment.end() < other.end() < use.start()
                    for other in assignments
                )
                if shadowed:
                    continue
                first_non_key_argument = non_key_argument_parts[0] if non_key_argument_parts else ""
                variable_in_first_argument = variable_re.search(first_non_key_argument) is not None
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
            args = _sign_use_arguments(masked, use, delimiters)
            first_argument = _first_non_key_argument(args)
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
        named_constructor = _named_signing_input_constructor(function)
        if not named_constructor and not flows:
            continue
        if not named_constructor:
            body_with_error_adapter_args_blanked = _error_adapter_args_blanked(function.body_text)
            if not _construction_marker_present(
                body_with_error_adapter_args_blanked,
                lambda text: BYTE_BUILD_RE.search(text) is not None,
            ):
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
    freshness_memo: dict = {}
    findings = _resolve_wrapper_findings(index, observations, freshness_memo) + _resolve_agility_findings(index, observations)
    return sorted(findings, key=lambda item: (item.primary_path(), item.primary_line(), item.class_name, item.algorithm, item.rule_id, item.id))
