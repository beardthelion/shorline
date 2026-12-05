from pathlib import Path

from shorline.lockfile_python import scan_python_lockfiles
from shorline.scanner import load_scan_data


def test_requirements_pinned_and_normalized_names(tmp_path):
    (tmp_path / "requirements.txt").write_text('cryptography==44.0.0\nPyJWT==2.10.1\n')
    evidence = scan_python_lockfiles(tmp_path, load_scan_data()[1])
    assert [item.crate_name for item in evidence] == ["cryptography", "pyjwt"]
    assert all(item.ecosystem == "pypi" for item in evidence)


def test_uv_and_poetry_lock_packages(tmp_path):
    for name in ("uv.lock", "poetry.lock"):
        (tmp_path / name).write_text('''[[package]]
name = "cryptography"
version = "44.0.0"
''')
        evidence = scan_python_lockfiles(tmp_path, load_scan_data()[1])
        assert evidence[0].crate_name == "cryptography"
        assert evidence[0].crate_version == "44.0.0"
        (tmp_path / name).unlink()

def test_pyproject_optional_dependency_is_runtime_scoped(tmp_path):
    (tmp_path / "requirements.txt").write_text("pyjwt==2.10.1\ncryptography==44.0.0\n")
    (tmp_path / "pyproject.toml").write_text("""[project]
name = "demo"
version = "0.1.0"

[project.optional-dependencies]
test = ["pyjwt"]
""")
    evidence = scan_python_lockfiles(tmp_path, load_scan_data()[1])
    scopes = {item.crate_name: item.scope for item in evidence}
    assert scopes == {"cryptography": "normal", "pyjwt": "normal"}


def test_requirements_extras_are_normalized_to_base_package(tmp_path):
    (tmp_path / "requirements.txt").write_text("PyJWT[crypto]==2.10.1\n")
    evidence = scan_python_lockfiles(tmp_path, load_scan_data()[1])
    assert [item.crate_name for item in evidence] == ["pyjwt"]


def test_dependency_group_remains_dev_scoped(tmp_path):
    (tmp_path / "requirements.txt").write_text("pyjwt==2.10.1\n")
    (tmp_path / "pyproject.toml").write_text('''[dependency-groups]
dev = ["pyjwt"]
''')
    evidence = scan_python_lockfiles(tmp_path, load_scan_data()[1])
    assert evidence[0].scope == "dev"


def test_pyproject_symlink_is_not_read_for_scope(tmp_path):
    outside = tmp_path.parent / "outside-pyproject.toml"
    outside.write_text('''[dependency-groups]
dev = ["pyjwt"]
''')
    (tmp_path / "requirements.txt").write_text("pyjwt==2.10.1\n")
    (tmp_path / "pyproject.toml").symlink_to(outside)
    evidence = scan_python_lockfiles(tmp_path, load_scan_data()[1])
    assert evidence[0].scope == "normal"


def test_requirements_bare_and_range_entries_use_unknown_version(tmp_path):
    (tmp_path / "requirements.txt").write_text("cryptography>=44\nPyJWT\n")
    evidence = scan_python_lockfiles(tmp_path, load_scan_data()[1])
    by_name = {item.crate_name: item for item in evidence}
    assert by_name["cryptography"].crate_version == "unknown"
    assert by_name["cryptography"].line == 1
    assert by_name["pyjwt"].crate_version == "unknown"
    assert by_name["pyjwt"].line == 2
