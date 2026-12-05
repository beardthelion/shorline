from pathlib import Path

from shorline.lockfile_go import parse_go_mod, scan_go_lockfiles
from shorline.scanner import load_scan_data

ROOT = Path(__file__).resolve().parents[1]


def catalog():
    return load_scan_data()[1]


def test_go_mod_parses_single_and_block_requires(tmp_path):
    path = tmp_path / "go.mod"
    path.write_text('''module example.com/x

go 1.24

require github.com/golang-jwt/jwt/v5 v5.2.1

require (
 golang.org/x/crypto v0.35.0
 github.com/cloudflare/circl v1.6.1 // indirect
)
''')
    mod = parse_go_mod(path)
    assert mod.go_version == "1.24"
    assert mod.requires["golang.org/x/crypto"] == ("v0.35.0", 8)
    assert mod.requires["github.com/golang-jwt/jwt/v5"] == ("v5.2.1", 5)


def test_go_catalog_evidence_and_tls_provider_flip(tmp_path):
    (tmp_path / "main.go").write_text('package main\nimport _ "crypto/tls"\n')
    for version, expected in (("1.22", "Q3"), ("1.24", "Q4")):
        (tmp_path / "go.mod").write_text(f'''module example.com/x

go {version}

require golang.org/x/crypto v0.35.0
''')
        evidence, providers = scan_go_lockfiles(tmp_path, catalog())
        assert evidence[0].crate_name == "golang.org/x/crypto"
        assert evidence[0].ecosystem == "go"
        assert providers[0].class_name == expected


def test_go_sum_supplements_catalog_versions(tmp_path):
    (tmp_path / "go.sum").write_text("golang.org/x/crypto v0.35.0 h1:abc\ngithub.com/golang-jwt/jwt/v5 v5.2.1/go.mod h1:def\n")
    evidence, providers = scan_go_lockfiles(tmp_path, catalog())
    assert [item.crate_name for item in evidence] == ["github.com/golang-jwt/jwt/v5", "golang.org/x/crypto"]
    assert providers == []


def test_tls_comment_does_not_create_provider_evidence(tmp_path):
    (tmp_path / "go.mod").write_text("module example.com/x\n\ngo 1.24\n")
    (tmp_path / "main.go").write_text('package main\n// import _ "crypto/tls"\n')
    evidence, providers = scan_go_lockfiles(tmp_path, catalog())
    assert evidence == []
    assert providers == []


def test_malformed_go_mod_require_fails_closed(tmp_path):
    import pytest
    from shorline.lockfile import LockfileParseError
    (tmp_path / "go.mod").write_text("module example.com/x\n\nrequire (\n not-a-module\n)\n")
    with pytest.raises(LockfileParseError, match="malformed require"):
        scan_go_lockfiles(tmp_path, catalog())


def test_go_evidence_preserves_canonical_module_version(tmp_path):
    (tmp_path / "go.mod").write_text("module example.com/x\n\ngo 1.24\n\nrequire golang.org/x/crypto v0.35.0\n")
    evidence, providers = scan_go_lockfiles(tmp_path, catalog())
    assert evidence[0].crate_version == "v0.35.0"


def test_go_tls_detection_is_module_scoped_and_excludes_tests(tmp_path):
    first = tmp_path / "first"
    second = tmp_path / "second"
    first.mkdir()
    second.mkdir()
    (first / "go.mod").write_text("module example.com/first\n\ngo 1.24\n")
    (second / "go.mod").write_text("module example.com/second\n\ngo 1.24\n")
    (first / "main_test.go").write_text('package first\nimport _ "crypto/tls"\n')
    evidence, providers = scan_go_lockfiles(tmp_path, catalog())
    assert providers == []
    (first / "main.go").write_text('package first\nimport _ "crypto/tls"\n')
    evidence, providers = scan_go_lockfiles(tmp_path, catalog())
    assert len(providers) == 1
    assert providers[0].manifest_path == "first/go.mod"
