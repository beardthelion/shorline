from __future__ import annotations

import shutil
from pathlib import Path

from shorline import TAXONOMY_VERSION, __version__
from shorline.models import ScanResult


class OperationalError(Exception):
    pass


def require_semgrep() -> str:
    semgrep = shutil.which("semgrep")
    if semgrep is None:
        raise OperationalError("semgrep is required on PATH but was not found")
    return semgrep


def scan_target(scan_root: Path) -> ScanResult:
    require_semgrep()
    return ScanResult(
        versions={
            "tool": __version__,
            "taxonomy": TAXONOMY_VERSION,
            "registry": "0.1.0",
            "catalog": "0.1.0",
        },
        scan_root=str(scan_root),
    )
