from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
import sys

import pytest

from shorline.cli import main


def write_scan_tree(tmp_path):
    src = tmp_path / "src"
    src.mkdir()
    (src / "lib.rs").write_text(
        "pub fn object_id() {\n    let mut digest = sha1::Sha1::new();\n}\n",
        encoding="utf-8",
    )
    (tmp_path / "build.rs").write_text(
        'fn main() { std::fs::write("executed-marker", "no").unwrap(); }\n',
        encoding="utf-8",
    )


def scan_native(tmp_path, capsys):
    rc = main(["scan", str(tmp_path), "--json"])
    assert rc == 0
    return capsys.readouterr().out


def test_scan_never_executes_build_rs(tmp_path, capsys):
    write_scan_tree(tmp_path)

    scan_native(tmp_path, capsys)

    assert not (tmp_path / "executed-marker").exists()


def test_scan_output_is_identical_with_python_sockets_disabled(tmp_path, capsys, monkeypatch):
    write_scan_tree(tmp_path)
    baseline = scan_native(tmp_path, capsys)

    def deny_socket(*args, **kwargs):
        raise AssertionError("scanner opened a network-capable socket")

    monkeypatch.setattr(socket, "socket", deny_socket)
    offline = scan_native(tmp_path, capsys)

    assert offline == baseline
    assert json.loads(offline)["schema"] == "shorline/result/0"


def test_two_scans_are_byte_identical(tmp_path, capsys):
    write_scan_tree(tmp_path)

    first = scan_native(tmp_path, capsys)
    second = scan_native(tmp_path, capsys)

    assert first == second


def test_test_file_paths_are_test_scope():
    from shorline.test_scope import is_test_path

    assert is_test_path("crates/node/src/api/status/tests.rs")
    assert is_test_path("tests/integration.rs")
    assert is_test_path("src/test_support.rs")
    assert not is_test_path("src/attestation.rs")
    assert is_test_path("server/handler_test.go")
    assert is_test_path("web/crypto.test.ts")
    assert is_test_path("web/__tests__/crypto.js")
    assert is_test_path("test_crypto.py")
    assert is_test_path("crypto_test.py")
    assert not is_test_path("crypto.py")


def _unshare_net_available() -> bool:
    if shutil.which("unshare") is None:
        return False
    probe = subprocess.run(["unshare", "-rn", "true"], capture_output=True)
    return probe.returncode == 0


@pytest.mark.skipif(not _unshare_net_available(), reason="unshare -rn not permitted in this environment")
def test_scan_output_is_identical_in_isolated_network_namespace(tmp_path, capsys):
    write_scan_tree(tmp_path)
    baseline = scan_native(tmp_path, capsys)

    env = dict(os.environ)
    env["PYTHONPATH"] = str(os.path.join(os.path.dirname(__file__), "..", "src"))
    isolated = subprocess.run(
        ["unshare", "-rn", sys.executable, "-m", "shorline.cli", "scan", str(tmp_path), "--json"],
        capture_output=True,
        text=True,
        env=env,
    )
    assert isolated.returncode == 0, isolated.stderr
    assert isolated.stdout == baseline
