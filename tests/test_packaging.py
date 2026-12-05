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
    (target / "main.rs").write_text("pub fn f() { let _ = sha2::Sha256::new(); }\n", encoding="utf-8")
    (target / "main.go").write_text("package main\nimport \"crypto/sha256\"\nfunc f() { _ = sha256.New() }\n", encoding="utf-8")
    (target / "app.js").write_text("crypto.createHash('sha256');\n", encoding="utf-8")
    (target / "app.py").write_text("import hashlib\nhashlib.sha256(b'x')\n", encoding="utf-8")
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
    for rule_id in (
        "shl.rust.q0.sha256_constructor",
        "shl.go.q0.sha256_new",
        "shl.js.q0.node_sha256",
        "shl.python.q0.sha256",
    ):
        assert rule_id in scan.stdout


def test_packaged_data_and_rules_match_top_level():
    repo = Path(__file__).resolve().parents[1]
    for rel_dir in ("data", "rules/rust", "rules/go", "rules/js", "rules/python"):
        top_dir = repo / rel_dir
        pkg_dir = repo / "src" / "shorline" / rel_dir
        top_files = sorted(p.relative_to(top_dir) for p in top_dir.rglob("*") if p.is_file())
        pkg_files = sorted(p.relative_to(pkg_dir) for p in pkg_dir.rglob("*") if p.is_file())
        assert pkg_files == top_files, f"file list mismatch under {rel_dir}"
        for rel in top_files:
            assert (pkg_dir / rel).read_bytes() == (top_dir / rel).read_bytes(), (
                f"packaged {rel_dir}/{rel} drifted from top-level copy"
            )
