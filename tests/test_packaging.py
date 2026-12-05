from __future__ import annotations

import os
import subprocess
import sys
import zipfile
import shutil
from pathlib import Path


def test_wheel_contains_runtime_data_and_scans_empty_tree(tmp_path):
    repo = Path(__file__).resolve().parents[1]
    wheelhouse = tmp_path / "wheelhouse"
    try:
        import setuptools  # noqa: F401
        python = sys.executable
    except ModuleNotFoundError:
        python = shutil.which("python3") or sys.executable
    build = subprocess.run(
        [python, "-m", "pip", "wheel", "--no-deps", "--no-build-isolation", str(repo), "-w", str(wheelhouse)],
        capture_output=True,
        text=True,
    )
    assert build.returncode == 0, build.stderr
    wheels = list(wheelhouse.glob("shorline-*.whl"))
    assert len(wheels) == 1

    with zipfile.ZipFile(wheels[0]) as wheel:
        names = set(wheel.namelist())
        assert "shorline/data/registry.toml" in names
        assert "shorline/data/catalog.toml" in names
        assert "shorline/rules/rust/q1_classical_weak.yaml" in names
        install = tmp_path / "install"
        wheel.extractall(install)

    target = tmp_path / "target"
    target.mkdir()
    env = dict(os.environ)
    env["PYTHONPATH"] = str(install)
    scan = subprocess.run(
        [python, "-m", "shorline.cli", "scan", str(target), "--json"],
        capture_output=True,
        text=True,
        env=env,
    )
    assert scan.returncode == 0, scan.stderr
    assert '"schema": "shorline/result/0"' in scan.stdout
