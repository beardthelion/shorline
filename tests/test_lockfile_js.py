import json
from pathlib import Path

from shorline.lockfile_js import scan_js_lockfiles
from shorline.scanner import load_scan_data


def test_package_lock_v3_and_dev_scope(tmp_path):
    (tmp_path / "package.json").write_text(json.dumps({"dependencies": {"jose": "^5"}, "devDependencies": {"jsonwebtoken": "^9"}}))
    (tmp_path / "package-lock.json").write_text(json.dumps({
        "lockfileVersion": 3,
        "packages": {
            "node_modules/jose": {"version": "5.9.6"},
            "node_modules/jsonwebtoken": {"version": "9.0.2"},
        },
    }))
    evidence = scan_js_lockfiles(tmp_path, load_scan_data()[1])
    by_name = {item.crate_name: item for item in evidence}
    assert by_name["jose"].ecosystem == "npm"
    assert by_name["jose"].scope == "normal"
    assert by_name["jsonwebtoken"].scope == "dev"


def test_pnpm_lock_packages(tmp_path):
    (tmp_path / "pnpm-lock.yaml").write_text('''lockfileVersion: '9.0'
packages:
  /jose@5.9.6:
    resolution: {integrity: abc}
''')
    evidence = scan_js_lockfiles(tmp_path, load_scan_data()[1])
    assert [item.crate_name for item in evidence] == ["jose"]
    assert evidence[0].crate_version == "5.9.6"


def test_malformed_package_lock_fails_closed(tmp_path):
    import pytest
    from shorline.lockfile import LockfileParseError
    (tmp_path / "package-lock.json").write_text("not json")
    with pytest.raises(LockfileParseError):
        scan_js_lockfiles(tmp_path, load_scan_data()[1])


def test_pnpm_lock_snapshots_are_accepted(tmp_path):
    (tmp_path / "pnpm-lock.yaml").write_text("""lockfileVersion: '9.0'
snapshots:
  /jose@5.9.6: {}
""")
    evidence = scan_js_lockfiles(tmp_path, load_scan_data()[1])
    assert [item.crate_name for item in evidence] == ["jose"]


def test_package_lock_workspace_nested_copies_and_lines(tmp_path):
    lock = {
        "lockfileVersion": 3,
        "packages": {
            "": {"name": "root"},
            "node_modules/jose": {"version": "5.9.6"},
            "apps/web/node_modules/jose": {"version": "5.9.6"},
            "apps/api/node_modules/jose": {"version": "5.8.0"},
        },
    }
    (tmp_path / "package-lock.json").write_text(json.dumps(lock, indent=2))
    evidence = scan_js_lockfiles(tmp_path, load_scan_data()[1])
    versions = sorted(item.crate_version for item in evidence if item.crate_name == "jose")
    assert versions == ["5.8.0", "5.9.6", "5.9.6"]
    lines = sorted(item.line for item in evidence if item.crate_name == "jose")
    assert lines[0] > 1
    assert len(set(lines)) == 3


def test_lockfile_locations_point_after_line_one(tmp_path):
    (tmp_path / "package-lock.json").write_text('''{
  "lockfileVersion": 3,
  "packages": {
    "": {"name": "root"},
    "node_modules/jose": {"version": "5.9.6"}
  }
}
''')
    evidence = scan_js_lockfiles(tmp_path, load_scan_data()[1])
    assert evidence[0].line == 5

    (tmp_path / "package-lock.json").unlink()
    (tmp_path / "pnpm-lock.yaml").write_text('''lockfileVersion: '9.0'
packages:
  /jsonwebtoken@9.0.2: {}
  /jose@5.9.6:
    resolution: {integrity: abc}
''')
    evidence = scan_js_lockfiles(tmp_path, load_scan_data()[1])
    by_name = {item.crate_name: item for item in evidence}
    assert by_name["jose"].line == 4
