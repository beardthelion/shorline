from __future__ import annotations

import os
import re
import stat
from bisect import bisect_right
from dataclasses import dataclass, field
from pathlib import Path

from shorline.test_scope import CFG_TEST, _mask_strings_and_comments, is_test_path

SIZE_CAP_BYTES = 1024 * 1024
MAX_NESTING_DEPTH = 256
MAX_FUNCTION_NESTING_DEPTH = 4
CFG_TEST_SCAN_CAP = 4096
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


@dataclass(frozen=True)
class CallSite:
    name: str
    path: str
    line: int
    receiver: str | None = None
    call_path: str | None = None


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


@dataclass(frozen=True)
class ReExport:
    alias: str
    target: str
    path: str
    line: int


@dataclass(frozen=True)
class RustFile:
    path: str
    structs: list[StructDef] = field(default_factory=list)
    functions: list[FnDef] = field(default_factory=list)
    reexports: list[ReExport] = field(default_factory=list)


STRUCT_RE = re.compile(r"\bstruct\s+(?:r#)?([A-Za-z_][A-Za-z0-9_]*)")
FN_RE = re.compile(r"\bfn\s+(?:r#)?([A-Za-z_][A-Za-z0-9_]*)")
IMPL_RE = re.compile(r"\bimpl\b")
PUB_USE_RE = re.compile(r"\bpub\s+use\b")
DERIVE_RE = re.compile(r"#\s*\[\s*derive\s*\((.*?)\)\s*\]", re.DOTALL)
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


def _split_top_level(text: str, separator: str = ",") -> list[str]:
    parts = []
    start = 0
    round_depth = 0
    square_depth = 0
    curly_depth = 0
    angle_depth = 0
    for index, char in enumerate(text):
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
        elif (
            char == separator
            and round_depth == square_depth == curly_depth == angle_depth == 0
        ):
            parts.append(text[start:index])
            start = index + 1
    parts.append(text[start:])
    return parts


def _compact_spaces(text: str) -> str:
    return re.sub(r"\s+", " ", text).strip()


def _inside_ranges(index: int, ranges: list[tuple[int, int]]) -> bool:
    return any(start <= index <= end for start, end in ranges)


def _skip_attribute(masked: str, cursor: int) -> int:
    while cursor < len(masked) and masked[cursor].isspace():
        cursor += 1
    if not re.match(r"#\s*\[", masked[cursor:]):
        return cursor
    end = masked.find("]", cursor)
    return len(masked) if end == -1 else end + 1


def _cfg_test_ranges(masked: str, delimiters: dict[int, int]) -> list[tuple[int, int]]:
    ranges = []
    item_start = re.compile(
        r"(?:(?:pub(?:\s*\([^)]*\))?|async|unsafe|const)\s+)*(?:mod|fn|struct|enum|impl|trait|const|static|type|use)\b"
    )
    for attribute in CFG_TEST.finditer(masked):
        cursor = attribute.end()
        while True:
            next_cursor = _skip_attribute(masked, cursor)
            if next_cursor == cursor:
                break
            cursor = next_cursor
        while cursor < len(masked) and masked[cursor].isspace():
            cursor += 1
        if not item_start.match(masked, cursor):
            continue
        scan = cursor
        scan_end = min(len(masked), cursor + CFG_TEST_SCAN_CAP)
        end = None
        while scan < scan_end:
            if masked[scan] == ";":
                end = scan
                break
            if masked[scan] == "{":
                end = _matching_delimiter(masked, scan, "{", "}", delimiters)
                if end is None:
                    end = len(masked) - 1
                break
            scan += 1
        if end is not None:
            ranges.append((attribute.start(), end))
    return ranges


def _derive_list(masked: str, start: int) -> list[str]:
    boundary = max(masked.rfind(";", 0, start), masked.rfind("{", 0, start), masked.rfind("}", 0, start))
    prefix = masked[boundary + 1:start]
    derives = []
    for attribute in DERIVE_RE.finditer(prefix):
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


def _parse_structs(masked: str, path: str, starts: list[int], test_ranges: list[tuple[int, int]], delimiters: dict[int, int]) -> list[StructDef]:
    structs = []
    for match in STRUCT_RE.finditer(masked):
        if _inside_ranges(match.start(), test_ranges):
            continue
        cursor = match.end()
        while cursor < len(masked) and masked[cursor] not in "{();":
            cursor += 1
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
            derives=_derive_list(masked, match.start()),
        ))
    return structs


def _skip_generics(masked: str, cursor: int) -> int:
    while cursor < len(masked) and masked[cursor].isspace():
        cursor += 1
    if cursor >= len(masked) or masked[cursor] != "<":
        return cursor
    depth = 0
    while cursor < len(masked):
        char = masked[cursor]
        if char == "<":
            depth += 1
        elif char == ">" and (cursor == 0 or masked[cursor - 1] != "-"):
            depth -= 1
            if depth == 0:
                return cursor + 1
        cursor += 1
    return cursor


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


def _signature_brace(masked: str, cursor: int) -> int | None:
    round_depth = 0
    square_depth = 0
    while cursor < len(masked):
        char = masked[cursor]
        if char == "(":
            round_depth += 1
        elif char == ")":
            round_depth = max(0, round_depth - 1)
        elif char == "[":
            square_depth += 1
        elif char == "]":
            square_depth = max(0, square_depth - 1)
        elif char == ";" and round_depth == square_depth == 0:
            return None
        elif char == "{" and round_depth == square_depth == 0:
            return cursor
        cursor += 1
    return None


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


def _impl_regions(masked: str, test_ranges: list[tuple[int, int]], delimiters: dict[int, int]) -> list[tuple[int, int, str]]:
    regions = []
    for match in IMPL_RE.finditer(masked):
        if _inside_ranges(match.start(), test_ranges):
            continue
        prefix = masked[:match.start()].rstrip()
        if prefix.endswith("->") or (prefix and prefix[-1] in "(:,="):
            continue
        brace = _signature_brace(masked, match.end())
        if brace is None:
            continue
        end = _matching_delimiter(masked, brace, "{", "}", delimiters)
        if end is None:
            continue
        impl_type = _impl_type(masked[match.end():brace])
        if impl_type is not None:
            regions.append((brace, end, impl_type))
    return regions


def _normalize_dots(text: str) -> str:
    return re.sub(r"\s*\.\s*", ".", text.strip())


def _normalize_path(text: str) -> str:
    return re.sub(r"\s*::\s*", "::", text.strip())


def _extract_calls(body: str, path: str, starts: list[int], offset: int) -> list[CallSite]:
    calls = []
    seen = set()
    for match in CALL_RE.finditer(body):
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
        calls.append(CallSite(name=name, path=path, line=line, receiver=receiver, call_path=call_path))
    return calls


def _parse_functions(masked: str, original: str, path: str, starts: list[int], test_ranges: list[tuple[int, int]], impl_regions: list[tuple[int, int, str]], delimiters: dict[int, int]) -> list[FnDef]:
    functions = []
    active_function_ends = []
    for match in FN_RE.finditer(masked):
        while active_function_ends and match.start() > active_function_ends[-1]:
            active_function_ends.pop()
        if len(active_function_ends) >= MAX_FUNCTION_NESTING_DEPTH:
            continue
        if _inside_ranges(match.start(), test_ranges):
            continue
        cursor = _skip_generics(masked, match.end())
        while cursor < len(masked) and masked[cursor].isspace():
            cursor += 1
        if cursor >= len(masked) or masked[cursor] != "(":
            continue
        params_end = _matching_delimiter(masked, cursor, "(", ")", delimiters)
        if params_end is None:
            continue
        brace = _signature_brace(masked, params_end + 1)
        if brace is None:
            continue
        end = _matching_delimiter(masked, brace, "{", "}", delimiters)
        if end is None:
            continue
        impl_type = None
        for impl_start, impl_end, candidate in sorted(impl_regions, reverse=True):
            if impl_start < match.start() < impl_end:
                impl_type = candidate
                break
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
            calls=_extract_calls(body_masked, path, starts, brace + 1),
        ))
    return functions


def _compact_use_tree(text: str) -> str:
    compact = re.sub(r"\s*::\s*", "::", text.strip())
    compact = re.sub(r"\s*,\s*", ",", compact)
    return re.sub(r"\s+", " ", compact).strip()


def _split_top_level_spans(text: str, start: int, end: int) -> list[tuple[int, int]]:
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
        elif char == "," and round_depth == square_depth == curly_depth == angle_depth == 0:
            spans.append((part_start, index))
            part_start = index + 1
    spans.append((part_start, end))
    return spans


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


def _parse_reexports(masked: str, path: str, starts: list[int], test_ranges: list[tuple[int, int]], delimiters: dict[int, int]) -> list[ReExport]:
    reexports = []
    for match in PUB_USE_RE.finditer(masked):
        if _inside_ranges(match.start(), test_ranges):
            continue
        end = masked.find(";", match.end())
        if end == -1:
            continue
        for alias, target, index in _use_tree_entries(masked, match.end(), end, delimiters):
            reexports.append(ReExport(alias=alias, target=target, path=path, line=_line_at(starts, index)))
    return reexports


def parse_rust_source(text: str, path: str) -> RustFile:
    if len(text.encode("utf-8")) > SIZE_CAP_BYTES:
        raise RustAstError(f"cannot parse Rust file {path}: input exceeds {SIZE_CAP_BYTES} bytes")
    masked = _mask_rust(text)
    starts = _line_starts(text)
    delimiters = _delimiter_pairs(masked)
    test_ranges = _cfg_test_ranges(masked, delimiters)
    impl_regions = _impl_regions(masked, test_ranges, delimiters)
    return RustFile(
        path=path,
        structs=_parse_structs(masked, path, starts, test_ranges, delimiters),
        functions=_parse_functions(masked, text, path, starts, test_ranges, impl_regions, delimiters),
        reexports=_parse_reexports(masked, path, starts, test_ranges, delimiters),
    )


def _read_rust_file(path: Path, relative: str) -> RustFile:
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise RustAstError(f"cannot read Rust file {relative}: {exc}") from exc
    return parse_rust_source(text, relative)


def parse_rust_file(path: Path, scan_root: Path | None = None) -> RustFile:
    candidate = path if scan_root is None else Path(scan_root) / path
    root = Path(scan_root).resolve() if scan_root is not None else candidate.resolve().parent
    absolute = candidate.resolve()
    if scan_root is not None and not absolute.is_relative_to(root):
        raise RustAstError(f"cannot read Rust file {path}: outside scan root")
    relative = absolute.relative_to(root).as_posix() if absolute.is_relative_to(root) else absolute.as_posix()
    try:
        metadata = candidate.stat()
    except OSError as exc:
        raise RustAstError(f"cannot read Rust file {relative}: {exc}") from exc
    if candidate.is_symlink() or not stat.S_ISREG(metadata.st_mode):
        raise RustAstError(f"cannot read Rust file {relative}: not a regular file")
    if metadata.st_size > SIZE_CAP_BYTES:
        raise RustAstError(f"cannot read Rust file {relative}: input exceeds {SIZE_CAP_BYTES} bytes")
    return _read_rust_file(candidate, relative)


def scan_rust_tree(scan_root: Path) -> list[RustFile]:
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
                if candidate.is_symlink() or is_test_path(relative):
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
    return [_read_rust_file(path, path.relative_to(root).as_posix()) for path in ordered]
