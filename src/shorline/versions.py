from __future__ import annotations


def parse_version(value: str | None) -> tuple[int, int, int] | None:
    if not value:
        return None
    cleaned = value.strip().lstrip("^~")
    if cleaned.startswith((">=", "<=", ">", "<", "=")):
        cleaned = cleaned.lstrip(">=< ")
    if len(cleaned) > 1 and cleaned[0] in {"v", "V"} and cleaned[1].isdigit():
        cleaned = cleaned[1:]
    parts = cleaned.split(".")
    try:
        return (
            int(parts[0]),
            int(parts[1]) if len(parts) > 1 else 0,
            int(parts[2].split("-")[0].split("+")[0]) if len(parts) > 2 else 0,
        )
    except (ValueError, IndexError):
        return None
