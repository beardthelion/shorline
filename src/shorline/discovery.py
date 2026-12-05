from __future__ import annotations

import os
from pathlib import Path


def discover_named_files(scan_root: Path, names: set[str], ignored: set[str] | None = None, description: str = "files") -> list[Path]:
    root = scan_root.resolve()
    ignored = ignored or {".git", "target", "node_modules", ".venv", "venv", "__pycache__"}
    found: list[Path] = []
    errors: list[OSError] = []

    def record(error: OSError) -> None:
        errors.append(error)

    for directory, dirnames, filenames in os.walk(root, followlinks=False, onerror=record):
        dirnames[:] = sorted(
            name for name in dirnames
            if name not in ignored and not (Path(directory) / name).is_symlink()
        )
        for filename in sorted(filenames):
            if filename not in names:
                continue
            candidate = Path(directory) / filename
            if not candidate.is_symlink() and candidate.resolve().is_relative_to(root):
                found.append(candidate)
    if errors:
        raise ValueError("cannot discover {} under {}: {}".format(description, root, "; ".join(str(error) for error in errors)))
    return sorted(found, key=lambda path: path.relative_to(root).as_posix())
