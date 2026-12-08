from __future__ import annotations

import re
from bisect import bisect_right
from functools import lru_cache
from pathlib import Path

CFG_TEST = re.compile(r"#\s*\[\s*cfg\s*\(\s*test\s*\)\s*\]")


def _mask_strings_and_comments(text: str) -> str:
    chars = list(text)
    index = 0
    state = "code"
    block_depth = 0
    raw_hashes = 0
    while index < len(chars):
        char = chars[index]
        nxt = chars[index + 1] if index + 1 < len(chars) else ""
        if state == "code":
            if char == "/" and nxt == "/":
                chars[index] = chars[index + 1] = " "
                state = "line_comment"
                index += 2
                continue
            if char == "/" and nxt == "*":
                chars[index] = chars[index + 1] = " "
                state = "block_comment"
                block_depth = 1
                index += 2
                continue
            if char == "r" and nxt in {'"', "#"}:
                start = index
                cursor = index + 1
                while cursor < len(chars) and chars[cursor] == "#":
                    cursor += 1
                if cursor < len(chars) and chars[cursor] == '"':
                    raw_hashes = cursor - index - 1
                    for position in range(start, cursor + 1):
                        chars[position] = " "
                    state = "raw_string"
                    index = cursor + 1
                    continue
            if char == '"':
                chars[index] = " "
                state = "string"
                index += 1
                continue
            if char == "'" and nxt and nxt != " ":
                closing = text.find("'", index + 1, min(len(text), index + 8))
                if closing != -1 and "\n" not in text[index : closing + 1]:
                    chars[index] = " "
                    state = "char"
                    index += 1
                    continue
        elif state == "line_comment":
            if char == "\n":
                state = "code"
            else:
                chars[index] = " "
        elif state == "block_comment":
            if char == "/" and nxt == "*":
                chars[index] = chars[index + 1] = " "
                block_depth += 1
                index += 2
                continue
            if char == "*" and nxt == "/":
                chars[index] = chars[index + 1] = " "
                block_depth -= 1
                index += 2
                if block_depth == 0:
                    state = "code"
                continue
            if char != "\n":
                chars[index] = " "
        elif state == "string":
            if char == "\\":
                chars[index] = " "
                if index + 1 < len(chars) and chars[index + 1] != "\n":
                    chars[index + 1] = " "
                index += 2
                continue
            if char == '"':
                chars[index] = " "
                state = "code"
            elif char != "\n":
                chars[index] = " "
        elif state == "raw_string":
            if char == '"' and chars[index + 1 : index + 1 + raw_hashes] == ["#"] * raw_hashes:
                for position in range(index, index + 1 + raw_hashes):
                    chars[position] = " "
                index += 1 + raw_hashes
                state = "code"
                continue
            if char != "\n":
                chars[index] = " "
        elif state == "char":
            if char == "\\":
                chars[index] = " "
                if index + 1 < len(chars) and chars[index + 1] != "\n":
                    chars[index + 1] = " "
                index += 2
                continue
            if char == "'":
                chars[index] = " "
                state = "code"
            elif char != "\n":
                chars[index] = " "
        index += 1
    return "".join(chars)

CFG_TEST_SCAN_CAP = 4096


def _merge_ranges(ranges: list[tuple[int, int]]) -> list[tuple[int, int]]:
    merged = []
    for start, end in sorted(ranges):
        if merged and start <= merged[-1][1] + 1:
            merged[-1] = (merged[-1][0], max(merged[-1][1], end))
        else:
            merged.append((start, end))
    return merged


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


def _skip_attribute(masked: str, cursor: int) -> int:
    while cursor < len(masked) and masked[cursor].isspace():
        cursor += 1
    if not re.match(r"#\s*\[", masked[cursor:]):
        return cursor
    end = masked.find("]", cursor)
    return len(masked) if end == -1 else end + 1


def cfg_test_item_ranges(masked: str, delimiters: dict[int, int] | None = None) -> list[tuple[int, int]]:
    if delimiters is None:
        delimiters = _delimiter_pairs(masked)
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
            if masked[scan] in "([" and scan in delimiters:
                scan = delimiters[scan] + 1
                continue
            if masked[scan] == ";":
                end = scan
                break
            if masked[scan] == "{":
                end = delimiters.get(scan)
                if end is None:
                    end = len(masked) - 1
                break
            scan += 1
        if end is not None:
            ranges.append((attribute.start(), end))
    return _merge_ranges(ranges)


def test_line_ranges(text: str) -> list[tuple[int, int]]:
    masked = _mask_strings_and_comments(text)
    line_starts = [0]
    for index, char in enumerate(text):
        if char == "\n":
            line_starts.append(index + 1)

    return [
        (bisect_right(line_starts, start), bisect_right(line_starts, end))
        for start, end in cfg_test_item_ranges(masked)
    ]


@lru_cache(maxsize=512)
def _cached_test_line_ranges(path: str, _mtime_ns: int) -> tuple[tuple[int, int], ...]:
    return tuple(test_line_ranges(Path(path).read_text(encoding="utf-8")))


def is_test_path(relative_path: str) -> bool:
    parts = Path(relative_path).parts
    name = parts[-1] if parts else ""
    if "tests" in parts or "test" in parts or "__tests__" in parts or name in {"tests.rs", "test.rs", "test_support.rs"}:
        return True
    if name.endswith("_test.go") or (name.startswith("test_") and name.endswith(".py")) or name.endswith("_test.py"):
        return True
    stem, dot, ext = name.rpartition(".")
    return bool(dot) and ext in {"js", "ts", "jsx", "tsx", "mjs", "cjs"} and (stem.endswith(".test") or stem.endswith(".spec"))


def is_test_location(scan_root: Path, relative_path: str, line: int) -> bool:
    if is_test_path(relative_path):
        return True
    try:
        full_path = scan_root / relative_path
        if not full_path.is_file():
            return False
        ranges = _cached_test_line_ranges(str(full_path), full_path.stat().st_mtime_ns)
    except (OSError, UnicodeDecodeError):
        return False
    return any(start <= line <= end for start, end in ranges)
