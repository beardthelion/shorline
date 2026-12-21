from __future__ import annotations

import os
import re
import stat
import tomllib
from bisect import bisect_left, bisect_right
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from pathlib import Path

from shorline.test_scope import cfg_test_item_ranges, _mask_strings_and_comments, _merge_ranges, is_test_path

SIZE_CAP_BYTES = 1024 * 1024
MAX_NESTING_DEPTH = 256
MAX_FUNCTION_NESTING_DEPTH = 4
IGNORED_DIRECTORIES = {".git", "target", "node_modules", ".venv", "venv", "__pycache__", "vendor"}


class RustAstError(RuntimeError):
    pass


@dataclass(frozen=True)
class StructDef:
    name: str
    path: str
    line: int
    fields: list[str]
    derives: list[str]
    module: str | None = None


@dataclass(frozen=True)
class CallSite:
    name: str
    path: str
    line: int
    receiver: str | None = None
    call_path: str | None = None
    offset: int = 0


@dataclass(frozen=True)
class FnDef:
    name: str
    impl_type: str | None
    path: str
    line: int
    end_line: int
    params: list[tuple[str, str]]
    body_text: str
    calls: list[CallSite]
    module: str | None = None
    body_offset: int = 0
    generics: tuple[str, ...] = ()


@dataclass(frozen=True)
class UseBinding:
    alias: str
    target: str
    path: str
    line: int
    scope_start_line: int | None = None
    scope_end_line: int | None = None
    module: str | None = None
    scope_start_offset: int | None = None
    scope_end_offset: int | None = None


@dataclass(frozen=True)
class RustFile:
    path: str
    structs: list[StructDef] = field(default_factory=list)
    functions: list[FnDef] = field(default_factory=list)
    reexports: list[UseBinding] = field(default_factory=list)
    imports: list[UseBinding] = field(default_factory=list)
    crate: str | None = None


STRUCT_RE = re.compile(r"\bstruct\s+(?:r#)?([A-Za-z_][A-Za-z0-9_]*)")
FN_RE = re.compile(r"\bfn\s+(?:r#)?([A-Za-z_][A-Za-z0-9_]*)")
IMPL_RE = re.compile(r"\bimpl\b")
MOD_RE = re.compile(r"\bmod\s+(?:r#)?([A-Za-z_][A-Za-z0-9_]*)")
MACRO_RULES_RE = re.compile(r"\bmacro_rules\s*!\s*(?:r#)?[A-Za-z_][A-Za-z0-9_]*")
MACRO_INVOKE_RE = re.compile(r"(?<![A-Za-z0-9_])(?:[A-Za-z_][A-Za-z0-9_]*\s*::\s*)*[A-Za-z_][A-Za-z0-9_]*\s*!\s*([{[(])")
PUB_USE_RE = re.compile(r"\bpub(?:\s*\([^)]*\))?\s+use\b")
USE_RE = re.compile(r"\buse\b")
DERIVE_RE = re.compile(r"#\s*\[\s*derive\s*\(([^\]#]*?)\)\s*\]")
LIFETIME_RE = re.compile(r"'[A-Za-z_][A-Za-z0-9_]*(?!')")
LIFETIME_APOSTROPHE = "\ue000"
CONTROL_WORDS = {
    "as", "async", "break", "const", "continue", "else", "enum", "fn", "for", "if", "impl",
    "in", "let", "loop", "match", "mod", "move", "pub", "return", "struct", "trait", "type",
    "unsafe", "use", "where", "while",
}
CALL_RE = re.compile(
    r"""
    (?P<path>(?:[A-Za-z_][A-Za-z0-9_]*\s*::\s*)+[A-Za-z_][A-Za-z0-9_]*)
        (?:\s*::\s*<[^\n;{}()]*>)?\s*\(
    |
    (?<![A-Za-z0-9_:.])
    (?P<receiver>[A-Za-z_][A-Za-z0-9_]*(?:\s*\.\s*[A-Za-z_][A-Za-z0-9_]*)*)
        \s*\.\s*(?P<method>[A-Za-z_][A-Za-z0-9_]*)
        (?:\s*::\s*<[^\n;{}()]*>)?\s*\(
    |
    (?<![A-Za-z0-9_:.])
    (?P<plain>[A-Za-z_][A-Za-z0-9_]*)
        (?:\s*::\s*<[^\n;{}()]*>)?\s*\(
    """,
    re.VERBOSE,
)


def _mask_rust(text: str) -> str:
    chars = list(text)
    for match in LIFETIME_RE.finditer(text):
        chars[match.start()] = LIFETIME_APOSTROPHE
    return _mask_strings_and_comments("".join(chars))


def _mask_rust_without_macros(text: str) -> str:
    masked = _mask_rust(text)
    regions = _macro_regions(masked, _delimiter_pairs(masked))
    if not regions:
        return masked
    chars = list(masked)
    for start, end in regions:
        for index in range(start, min(end + 1, len(chars))):
            if chars[index] != "\n":
                chars[index] = " "
    return "".join(chars)


def _line_starts(text: str) -> list[int]:
    starts = [0]
    starts.extend(index + 1 for index, char in enumerate(text) if char == "\n")
    return starts


def _line_at(starts: list[int], index: int) -> int:
    return bisect_right(starts, index)


def _delimiter_pairs(text: str) -> dict[int, int]:
    pairs = {}
    stacks = {"(": [], "[": [], "{": []}
    closing = {")": "(", "]": "[", "}": "{"}
    for index, char in enumerate(text):
        if char in stacks:
            stacks[char].append(index)
        elif char in closing and stacks[closing[char]]:
            pairs[stacks[closing[char]].pop()] = index
    return pairs


def _matching_delimiter(text: str, start: int, opening: str, closing: str, pairs: dict[int, int] | None = None) -> int | None:
    if pairs is not None:
        return pairs.get(start)
    depth = 0
    for index in range(start, len(text)):
        if text[index] == opening:
            depth += 1
            if depth > MAX_NESTING_DEPTH:
                return None
        elif text[index] == closing:
            depth -= 1
            if depth == 0:
                return index
    return None


def _compact_spaces(text: str) -> str:
    return re.sub(r"\s+", " ", text).strip()


@dataclass(frozen=True)
class _ScanTables:
    """Per-file lookup tables, each built in one pass, so item scans never rescan the text."""

    signature_stops: list[int | None]
    next_struct_stop: list[int | None]
    angle_pairs: dict[int, int]


def _scan_tables(masked: str, delimiters: dict[int, int]) -> _ScanTables:
    length = len(masked)
    signature_stops: list[int | None] = [None] * (length + 1)
    next_struct_stop: list[int | None] = [None] * (length + 1)
    for index in range(length - 1, -1, -1):
        char = masked[index]
        next_struct_stop[index] = index if char in "{();" else next_struct_stop[index + 1]
        if char in "{;":
            signature_stops[index] = index
        elif char in "([":
            close = delimiters.get(index)
            signature_stops[index] = None if close is None else signature_stops[close + 1]
        else:
            signature_stops[index] = signature_stops[index + 1]
    angle_pairs = {}
    stack = []
    for match in re.finditer(r"[<>]", masked):
        index = match.start()
        if masked[index] == "<":
            stack.append(index)
        elif stack and (index == 0 or masked[index - 1] != "-"):
            angle_pairs[stack.pop()] = index
    return _ScanTables(signature_stops, next_struct_stop, angle_pairs)


def _previous_non_space(masked: str, index: int) -> int:
    cursor = index - 1
    while cursor >= 0 and masked[cursor].isspace():
        cursor -= 1
    return cursor


def _inside_ranges(index: int, ranges: list[tuple[int, int]]) -> bool:
    position = bisect_right(ranges, (index, float("inf"))) - 1
    return position >= 0 and ranges[position][0] <= index <= ranges[position][1]


def module_path_for_file(path: str) -> str:
    parts = list(Path(path).with_suffix("").parts)
    if "src" in parts:
        src_index = len(parts) - 1 - parts[::-1].index("src")
        parts = parts[src_index + 1:]
    if parts and parts[-1] in {"lib", "main", "mod"}:
        parts = parts[:-1]
    return "::".join(parts)


def _macro_regions(masked: str, delimiters: dict[int, int]) -> list[tuple[int, int]]:
    regions = []
    opening_for = {"{": "}", "(": ")", "[": "]"}
    for match in MACRO_RULES_RE.finditer(masked):
        cursor = match.end()
        while cursor < len(masked) and masked[cursor].isspace():
            cursor += 1
        if cursor >= len(masked) or masked[cursor] != "{":
            continue
        end = _matching_delimiter(masked, cursor, "{", "}", delimiters)
        if end is not None:
            regions.append((match.start(), end))
    for match in MACRO_INVOKE_RE.finditer(masked):
        opening = match.group(1)
        start = match.end() - 1
        end = _matching_delimiter(masked, start, opening, opening_for[opening], delimiters)
        if end is not None:
            regions.append((start, end))
    return _merge_ranges(regions)


@dataclass(frozen=True)
class _ModuleRegions:
    """Inline `mod` bodies sorted by start, with each region's parent index and full relative path."""

    starts: list[int]
    ends: list[int]
    parents: list[int]
    paths: list[str]


def _inline_module_regions(masked: str, test_ranges: list[tuple[int, int]], delimiters: dict[int, int], path: str) -> _ModuleRegions:
    regions = []
    for match in MOD_RE.finditer(masked):
        if _inside_ranges(match.start(), test_ranges):
            continue
        cursor = match.end()
        while cursor < len(masked) and masked[cursor].isspace():
            cursor += 1
        if cursor >= len(masked) or masked[cursor] != "{":
            continue
        end = _matching_delimiter(masked, cursor, "{", "}", delimiters)
        if end is not None:
            regions.append((cursor, end, match.group(1)))
    regions.sort(key=lambda item: (item[0], item[1]))
    # Brace pairs nest, so one stack sweep gives each region its parent. The
    # depth cap bounds both the stored path length and the parent walk in
    # `_module_at`, which would otherwise grow with nesting depth per lookup.
    parents: list[int] = []
    paths: list[str] = []
    stack: list[int] = []
    for position, (start, _end, name) in enumerate(regions):
        while stack and regions[stack[-1]][1] <= start:
            stack.pop()
        if len(stack) >= MAX_NESTING_DEPTH:
            raise RustAstError(f"cannot parse Rust file {path}: inline module nesting exceeds {MAX_NESTING_DEPTH}")
        parent = stack[-1] if stack else -1
        parents.append(parent)
        paths.append(name if parent < 0 else f"{paths[parent]}::{name}")
        stack.append(position)
    return _ModuleRegions(
        starts=[start for start, _end, _name in regions],
        ends=[end for _start, end, _name in regions],
        parents=parents,
        paths=paths,
    )


def _module_at(regions: _ModuleRegions, index: int, base_module: str) -> str:
    position = bisect_left(regions.starts, index) - 1
    while position >= 0 and regions.ends[position] <= index:
        position = regions.parents[position]
    parts = [base_module] if base_module else []
    if position >= 0:
        parts.append(regions.paths[position])
    return "::".join(parts)


def _innermost_braces(masked: str, delimiters: dict[int, int], indices: list[int]) -> dict[int, tuple[int, int]]:
    """Map each index to the innermost `{...}` pair strictly containing it.

    Brace pairs nest, so a single sweep over sorted pairs and sorted indices
    keeps the open chain on a stack. Each pair is pushed and popped once.
    """
    braces = sorted((start, end) for start, end in delimiters.items() if masked[start] == "{")
    innermost: dict[int, tuple[int, int]] = {}
    stack: list[tuple[int, int]] = []
    cursor = 0
    for index in sorted(set(indices)):
        while cursor < len(braces) and braces[cursor][0] < index:
            while stack and stack[-1][1] <= braces[cursor][0]:
                stack.pop()
            stack.append(braces[cursor])
            cursor += 1
        while stack and stack[-1][1] <= index:
            stack.pop()
        if stack:
            innermost[index] = stack[-1]
    return innermost


def _derive_list(masked: str, start: int, boundaries: list[int], attributes: list[re.Match[str]], attribute_starts: list[int]) -> list[str]:
    position = bisect_left(boundaries, start) - 1
    boundary = boundaries[position] if position >= 0 else -1
    derives = []
    for attribute in attributes[bisect_right(attribute_starts, boundary):bisect_left(attribute_starts, start)]:
        if attribute.end() > start:
            continue
        derives.extend(_compact_spaces(part) for part in _split_top_level(attribute.group(1)) if _compact_spaces(part))
    return derives


def _struct_fields(body: str) -> list[str]:
    fields = []
    for part in _split_top_level(body):
        item = re.sub(r"#\s*\[[^\]]*\]", " ", part, flags=re.DOTALL).strip()
        item = re.sub(r"^pub(?:\s*\([^)]*\))?\s+", "", item)
        match = re.match(r"(?:r#)?([A-Za-z_][A-Za-z0-9_]*)\s*:", item)
        if match:
            fields.append(match.group(1))
    return fields


def _parse_structs(masked: str, path: str, starts: list[int], test_ranges: list[tuple[int, int]], delimiters: dict[int, int], module_regions: _ModuleRegions, base_module: str, tables: _ScanTables) -> list[StructDef]:
    structs = []
    matches = list(STRUCT_RE.finditer(masked))
    attributes = list(DERIVE_RE.finditer(masked))
    attribute_starts = [attribute.start() for attribute in attributes]
    item_boundaries = sorted(
        [match.start() for match in re.finditer(r"[;{}]", masked)]
        + [match.start() + len("struct") - 1 for match in matches]
    )
    for position, match in enumerate(matches):
        if _inside_ranges(match.start(), test_ranges):
            continue
        next_struct = matches[position + 1].start() if position + 1 < len(matches) else len(masked)
        cursor = tables.next_struct_stop[match.end()]
        if cursor is None or cursor > next_struct:
            cursor = len(masked)
        fields: list[str] = []
        if cursor < len(masked) and masked[cursor] == "{":
            end = _matching_delimiter(masked, cursor, "{", "}", delimiters)
            if end is None:
                continue
            fields = _struct_fields(masked[cursor + 1:end])
        structs.append(StructDef(
            name=match.group(1),
            path=path,
            line=_line_at(starts, match.start()),
            fields=fields,
            derives=_derive_list(masked, match.start(), item_boundaries, attributes, attribute_starts),
            module=_module_at(module_regions, match.start(), base_module),
        ))
    return structs


def _skip_generics(masked: str, cursor: int, angle_pairs: dict[int, int]) -> int:
    while cursor < len(masked) and masked[cursor].isspace():
        cursor += 1
    if cursor >= len(masked) or masked[cursor] != "<":
        return cursor
    close = angle_pairs.get(cursor)
    return len(masked) if close is None else close + 1


def _split_parameter(part: str) -> tuple[str, str] | None:
    item = re.sub(r"#\s*\[[^\]]*\]", " ", part, flags=re.DOTALL).strip()
    if not item or item == "...":
        return None
    if re.fullmatch(r"(?:&\s*(?:" + LIFETIME_APOSTROPHE + r"[A-Za-z_][A-Za-z0-9_]*\s*)?)?(?:mut\s+)?self", item):
        return ("self", "Self")
    depth = 0
    colon = None
    for index, char in enumerate(item):
        if char in "(<[":
            depth += 1
        elif char in ")>]":
            depth = max(0, depth - 1)
        elif char == ":" and depth == 0:
            colon = index
            break
    if colon is None:
        name = _compact_spaces(item)
        return (name, "") if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name) else None
    name = _compact_spaces(item[:colon])
    name = re.sub(r"^(?:mut\s+)+", "", name)
    if not re.fullmatch(r"(?:r#)?[A-Za-z_][A-Za-z0-9_]*", name):
        return None
    type_text = _compact_spaces(item[colon + 1:])
    return (name.removeprefix("r#"), type_text.replace(LIFETIME_APOSTROPHE, "'"))


def _parse_params(text: str) -> list[tuple[str, str]]:
    params = []
    for part in _split_top_level(text):
        parsed = _split_parameter(part)
        if parsed is not None:
            params.append(parsed)
    return params


def _strip_leading_generics(header: str) -> str:
    cursor = 0
    while cursor < len(header) and header[cursor].isspace():
        cursor += 1
    if cursor >= len(header) or header[cursor] != "<":
        return header
    depth = 0
    while cursor < len(header):
        char = header[cursor]
        if char == "<":
            depth += 1
        elif char == ">" and (cursor == 0 or header[cursor - 1] != "-"):
            depth -= 1
            if depth == 0:
                return header[cursor + 1:]
        cursor += 1
    return header


def _impl_type(header: str) -> str | None:
    header = _strip_leading_generics(header)
    for_match = None
    for match in re.finditer(r"\bfor\b", header):
        for_match = match
    if for_match is not None:
        header = header[for_match.end():]
    match = re.search(r"([A-Za-z_][A-Za-z0-9_]*(?:::[A-Za-z_][A-Za-z0-9_]*)*)", header)
    if match is None:
        return None
    return match.group(1)


def _generic_names(header: str) -> tuple[str, ...]:
    text = header.strip()
    if not text.startswith("<"):
        return ()
    depth = 0
    end = None
    for index, char in enumerate(text):
        if char == "<":
            depth += 1
        elif char == ">":
            depth -= 1
            if depth == 0:
                end = index
                break
    if end is None:
        return ()
    inner = text[1:end]
    names = []
    for item in _split_top_level_commas(inner):
        tokens = item.split()
        if not tokens:
            continue
        first = tokens[0].strip().rstrip(":=").strip()
        if first.startswith("'"):
            continue
        if first == "const":
            if len(tokens) > 1 and not tokens[1].startswith("'"):
                names.append(tokens[1].strip())
            continue
        if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", first):
            names.append(first)
    return tuple(dict.fromkeys(names))


def _split_top_level_commas(text: str) -> list[str]:
    parts = []
    depth = 0
    start = 0
    index = 0
    while index < len(text):
        char = text[index]
        if char in "<([{":
            depth += 1
        elif char in ">)]}":
            depth = max(0, depth - 1)
        elif char == "," and depth == 0:
            parts.append(text[start:index])
            index += 1
            start = index
            continue
        index += 1
    parts.append(text[start:])
    return parts


def _impl_regions(masked: str, test_ranges: list[tuple[int, int]], delimiters: dict[int, int], tables: _ScanTables) -> list[tuple[int, int, str, tuple[str, ...]]]:
    regions = []
    matches = list(IMPL_RE.finditer(masked))
    for position, match in enumerate(matches):
        if _inside_ranges(match.start(), test_ranges):
            continue
        previous = _previous_non_space(masked, match.start())
        if previous >= 0 and (masked[previous] in "(:,=" or (masked[previous] == ">" and previous > 0 and masked[previous - 1] == "-")):
            continue
        brace = tables.signature_stops[match.end()]
        if brace is None or masked[brace] != "{":
            continue
        if position + 1 < len(matches) and matches[position + 1].start() < brace:
            continue
        end = _matching_delimiter(masked, brace, "{", "}", delimiters)
        if end is None:
            continue
        impl_type = _impl_type(masked[match.end():brace])
        if impl_type is not None:
            impl_generics = _generic_names(masked[match.end():brace])
            regions.append((brace, end, impl_type, impl_generics))
    return regions


def _normalize_dots(text: str) -> str:
    return re.sub(r"\s*\.\s*", ".", text.strip())


def _normalize_path(text: str) -> str:
    return re.sub(r"\s*::\s*", "::", text.strip())


def _extract_calls(body: str, path: str, starts: list[int], offset: int, excluded_ranges: list[tuple[int, int]]) -> list[CallSite]:
    calls = []
    seen = set()
    for match in CALL_RE.finditer(body):
        if _inside_ranges(offset + match.start(), excluded_ranges):
            continue
        if match.group("path"):
            call_path = _normalize_path(match.group("path"))
            name = call_path.rsplit("::", 1)[-1]
            receiver = None
        elif match.group("method"):
            name = match.group("method")
            receiver = _normalize_dots(match.group("receiver"))
            call_path = f"{receiver}.{name}"
        else:
            name = match.group("plain")
            receiver = None
            call_path = name
        if name in CONTROL_WORDS:
            continue
        line = _line_at(starts, offset + match.start())
        key = (name, receiver, line, offset + match.start())
        if key in seen:
            continue
        seen.add(key)
        calls.append(CallSite(name=name, path=path, line=line, receiver=receiver, call_path=call_path, offset=match.start()))
    return calls


def _parse_functions(masked: str, original: str, path: str, starts: list[int], test_ranges: list[tuple[int, int]], impl_regions: list[tuple[int, int, str, tuple[str, ...]]], delimiters: dict[int, int], module_regions: _ModuleRegions, base_module: str, tables: _ScanTables) -> list[FnDef]:
    functions = []
    active_function_ends = []
    ordered_impls = sorted(impl_regions)
    impl_cursor = 0
    open_impls: list[tuple[int, int, str, tuple[str, ...]]] = []
    for match in FN_RE.finditer(masked):
        while active_function_ends and match.start() > active_function_ends[-1]:
            active_function_ends.pop()
        if len(active_function_ends) >= MAX_FUNCTION_NESTING_DEPTH:
            continue
        if _inside_ranges(match.start(), test_ranges):
            continue
        fn_generics_raw = masked[match.end():_skip_generics(masked, match.end(), tables.angle_pairs)]
        cursor = _skip_generics(masked, match.end(), tables.angle_pairs)
        while cursor < len(masked) and masked[cursor].isspace():
            cursor += 1
        if cursor >= len(masked) or masked[cursor] != "(":
            continue
        params_end = _matching_delimiter(masked, cursor, "(", ")", delimiters)
        if params_end is None:
            continue
        brace = tables.signature_stops[params_end + 1]
        if brace is None or masked[brace] != "{":
            continue
        end = _matching_delimiter(masked, brace, "{", "}", delimiters)
        if end is None:
            continue
        while impl_cursor < len(ordered_impls) and ordered_impls[impl_cursor][0] < match.start():
            region = ordered_impls[impl_cursor]
            while open_impls and open_impls[-1][1] <= region[0]:
                open_impls.pop()
            open_impls.append(region)
            impl_cursor += 1
        while open_impls and open_impls[-1][1] <= match.start():
            open_impls.pop()
        impl_type = open_impls[-1][2] if open_impls else None
        impl_generics: tuple[str, ...] = ()
        if open_impls:
            impl_generics = open_impls[-1][3]
        body_masked = masked[brace + 1:end]
        active_function_ends.append(end)
        functions.append(FnDef(
            name=match.group(1),
            impl_type=impl_type,
            path=path,
            line=_line_at(starts, match.start()),
            end_line=_line_at(starts, end),
            params=_parse_params(masked[cursor + 1:params_end]),
            body_text=original[brace + 1:end],
            calls=_extract_calls(body_masked, path, starts, brace + 1, test_ranges),
            module=_module_at(module_regions, match.start(), base_module),
            body_offset=brace + 1,
            generics=tuple(dict.fromkeys(list(_generic_names(fn_generics_raw)) + list(impl_generics))),
        ))
    return functions


def _compact_use_tree(text: str) -> str:
    compact = re.sub(r"\s*::\s*", "::", text.strip())
    compact = re.sub(r"\s*,\s*", ",", compact)
    return re.sub(r"\s+", " ", compact).strip()


def _split_top_level_spans(text: str, start: int, end: int, separator: str = ",") -> list[tuple[int, int]]:
    spans = []
    part_start = start
    round_depth = 0
    square_depth = 0
    curly_depth = 0
    angle_depth = 0
    for index in range(start, end):
        char = text[index]
        if char == "(":
            round_depth += 1
        elif char == ")":
            round_depth = max(0, round_depth - 1)
        elif char == "[":
            square_depth += 1
        elif char == "]":
            square_depth = max(0, square_depth - 1)
        elif char == "{":
            curly_depth += 1
        elif char == "}":
            curly_depth = max(0, curly_depth - 1)
        elif char == "<":
            angle_depth += 1
        elif char == ">" and (index == 0 or text[index - 1] != "-"):
            angle_depth = max(0, angle_depth - 1)
        elif char == separator and round_depth == square_depth == curly_depth == angle_depth == 0:
            spans.append((part_start, index))
            part_start = index + 1
    spans.append((part_start, end))
    return spans


def _split_top_level(text: str, separator: str = ",") -> list[str]:
    return [text[start:end] for start, end in _split_top_level_spans(text, 0, len(text), separator)]


def _trim_span(text: str, start: int, end: int) -> tuple[int, int]:
    while start < end and text[start].isspace():
        start += 1
    while end > start and text[end - 1].isspace():
        end -= 1
    return start, end


def _use_tree_entries(masked: str, start: int, end: int, delimiters: dict[int, int], prefix: str = "", depth: int = 0) -> list[tuple[str, str, int]]:
    if depth > 16:
        return []
    start, end = _trim_span(masked, start, end)
    if start >= end:
        return []
    brace = masked.find("{", start, end)
    if brace != -1:
        close = _matching_delimiter(masked, brace, "{", "}", delimiters)
        if close is not None and close < end and not masked[close + 1:end].strip():
            base = _compact_use_tree(masked[start:brace])
            entries = []
            for part_start, part_end in _split_top_level_spans(masked, brace + 1, close):
                entries.extend(_use_tree_entries(masked, part_start, part_end, delimiters, prefix + base, depth + 1))
            return entries
    leaf = _compact_use_tree(masked[start:end])
    alias_match = re.match(r"(.+?)\s+as\s+([A-Za-z_][A-Za-z0-9_]*)$", leaf)
    if alias_match:
        target = prefix + alias_match.group(1).strip()
        alias = alias_match.group(2)
        alias_matches = list(re.finditer(r"\bas\s+(" + re.escape(alias) + r")\b", masked[start:end]))
        alias_index = start + alias_matches[-1].start(1) if alias_matches else start
    else:
        target = prefix + leaf
        alias = target.rstrip(":").rsplit("::", 1)[-1]
        found = masked.rfind(alias, start, end)
        alias_index = found if found != -1 else start
    target = target.strip()
    if not target or target.endswith("::*") or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", alias):
        return []
    return [(alias, target, alias_index)]


def _parse_use_bindings(masked: str, pattern: re.Pattern[str], path: str, starts: list[int], test_ranges: list[tuple[int, int]], delimiters: dict[int, int], module_regions: _ModuleRegions, base_module: str) -> list[UseBinding]:
    bindings = []
    matches = [match for match in pattern.finditer(masked) if not _inside_ranges(match.start(), test_ranges)]
    scopes = _innermost_braces(masked, delimiters, [match.start() for match in matches])
    for match in matches:
        end = masked.find(";", match.end())
        if end == -1:
            continue
        scope = scopes.get(match.start())
        scope_start, scope_end = (None, None) if scope is None else (_line_at(starts, scope[0]), _line_at(starts, scope[1]))
        module = _module_at(module_regions, match.start(), base_module)
        for alias, target, index in _use_tree_entries(masked, match.end(), end, delimiters):
            bindings.append(UseBinding(
                alias=alias,
                target=target,
                path=path,
                line=_line_at(starts, index),
                scope_start_line=scope_start,
                scope_end_line=scope_end,
                module=module,
                scope_start_offset=None if scope is None else scope[0],
                scope_end_offset=None if scope is None else scope[1],
            ))
    return bindings


def parse_rust_source(text: str, path: str) -> RustFile:
    if len(text.encode("utf-8")) > SIZE_CAP_BYTES:
        raise RustAstError(f"cannot parse Rust file {path}: input exceeds {SIZE_CAP_BYTES} bytes")
    masked = _mask_rust(text)
    starts = _line_starts(text)
    delimiters = _delimiter_pairs(masked)
    test_ranges = cfg_test_item_ranges(masked, delimiters)
    excluded_ranges = _merge_ranges(test_ranges + _macro_regions(masked, delimiters))
    tables = _scan_tables(masked, delimiters)
    impl_regions = _impl_regions(masked, excluded_ranges, delimiters, tables)
    module_regions = _inline_module_regions(masked, excluded_ranges, delimiters, path)
    base_module = module_path_for_file(path)
    return RustFile(
        path=path,
        structs=_parse_structs(masked, path, starts, excluded_ranges, delimiters, module_regions, base_module, tables),
        functions=_parse_functions(masked, text, path, starts, excluded_ranges, impl_regions, delimiters, module_regions, base_module, tables),
        reexports=_parse_use_bindings(masked, PUB_USE_RE, path, starts, excluded_ranges, delimiters, module_regions, base_module),
        imports=_parse_use_bindings(masked, USE_RE, path, starts, excluded_ranges, delimiters, module_regions, base_module),
    )


def _crate_from_manifest(manifest: Path) -> str | None:
    try:
        data = tomllib.loads(manifest.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError):
        return None
    lib = data.get("lib")
    if isinstance(lib, dict) and isinstance(lib.get("name"), str):
        return lib["name"].replace("-", "_")
    package = data.get("package")
    if isinstance(package, dict) and isinstance(package.get("name"), str):
        return package["name"].replace("-", "_")
    return None


def _crate_for_source(path: Path, root: Path, cache: dict[Path, str | None]) -> str | None:
    current = path.parent
    while current.is_relative_to(root):
        manifest = current / "Cargo.toml"
        if manifest in cache:
            crate = cache[manifest]
        else:
            crate = _crate_from_manifest(manifest) if manifest.is_file() else None
            cache[manifest] = crate
        if crate:
            return crate
        if current == root:
            break
        current = current.parent
    return None


def _read_rust_file(path: Path, relative: str, crate: str | None = None) -> RustFile:
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as exc:
        raise RustAstError(f"cannot read Rust file {relative}: {exc}") from exc
    try:
        metadata = os.fstat(descriptor)
        if not stat.S_ISREG(metadata.st_mode):
            raise RustAstError(f"cannot read Rust file {relative}: not a regular file")
        with os.fdopen(descriptor, "rb") as handle:
            descriptor = -1
            data = handle.read(SIZE_CAP_BYTES + 1)
    finally:
        if descriptor != -1:
            os.close(descriptor)
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise RustAstError(f"cannot read Rust file {relative}: invalid UTF-8 ({exc})") from exc
    return replace(parse_rust_source(text, relative), crate=crate)


def scan_rust_tree(scan_root: Path, excluded: Callable[[str], bool] | None = None) -> list[RustFile]:
    root = scan_root.resolve()
    found = []
    errors = []

    def record(error: OSError) -> None:
        errors.append(error)

    try:
        walker = os.walk(root, followlinks=False, onerror=record)
        for directory, dirnames, filenames in walker:
            dirnames[:] = sorted(
                name for name in dirnames
                if name not in IGNORED_DIRECTORIES and not (Path(directory) / name).is_symlink()
            )
            for filename in sorted(filenames):
                if not filename.endswith(".rs"):
                    continue
                candidate = Path(directory) / filename
                relative = candidate.relative_to(root).as_posix()
                if candidate.is_symlink() or is_test_path(relative) or (excluded is not None and excluded(relative)):
                    continue
                try:
                    metadata = candidate.stat()
                    if stat.S_ISREG(metadata.st_mode) and metadata.st_size <= SIZE_CAP_BYTES and candidate.resolve().is_relative_to(root):
                        found.append(candidate)
                except OSError as exc:
                    errors.append(exc)
    except OSError as exc:
        errors.append(exc)
    if errors:
        raise RustAstError("cannot discover Rust files under {}: {}".format(root, "; ".join(str(error) for error in errors)))
    ordered = sorted(found, key=lambda path: path.relative_to(root).as_posix())
    crate_cache: dict[Path, str | None] = {}
    return [
        _read_rust_file(path, path.relative_to(root).as_posix(), _crate_for_source(path, root, crate_cache))
        for path in ordered
    ]
