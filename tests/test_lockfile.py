from pathlib import Path

from shorline.catalog import load_catalog
import pytest

from shorline.lockfile import DependencyEvidence, LockfileParseError, discover_lockfiles, parse_lockfile, scan_lockfiles
from shorline.registry import load_registry

ROOT = Path(__file__).resolve().parents[1]


def write_lock(path: Path, version: int = 3, extra_packages: str = "") -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        f'''
version = {version}

[[package]]
name = "demo"
version = "0.1.0"
dependencies = [
 "ring",
]

[[package]]
name = "ring"
version = "0.17.14"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "aabbcc"
{extra_packages}
''',
        encoding="utf-8",
    )


def registry_and_catalog():
    return load_registry(ROOT / "data" / "registry.toml"), load_catalog(ROOT / "data" / "catalog.toml")


def test_parse_lockfile_v3_and_v4(tmp_path):
    for version in (3, 4):
        path = tmp_path / f"v{version}" / "Cargo.lock"
        write_lock(path, version=version)

        lockfile = parse_lockfile(path)

        assert lockfile.version == version
        ring = lockfile.packages["ring"]
        assert ring.version == "0.17.14"
        assert ring.source == "registry+https://github.com/rust-lang/crates.io-index"
        assert lockfile.graph["demo"] == ["ring"]


def test_parse_git_and_path_sources(tmp_path):
    path = tmp_path / "Cargo.lock"
    write_lock(
        path,
        extra_packages='''
[[package]]
name = "git-crate"
version = "0.2.0"
source = "git+https://example.com/repo.git?rev=abc#abc123"

[[package]]
name = "local-crate"
version = "0.3.0"
''',
    )

    lockfile = parse_lockfile(path)

    assert lockfile.packages["git-crate"].source.startswith("git+")
    assert lockfile.packages["local-crate"].source is None


def test_discover_lockfiles_recurses_without_leaving_root(tmp_path):
    write_lock(tmp_path / "Cargo.lock")
    write_lock(tmp_path / "member" / "Cargo.lock")
    outside = tmp_path.parent / f"{tmp_path.name}-outside"
    write_lock(outside / "Cargo.lock")
    (tmp_path / "escape").symlink_to(outside, target_is_directory=True)

    found = discover_lockfiles(tmp_path)

    assert tmp_path / "Cargo.lock" in found
    assert tmp_path / "member" / "Cargo.lock" in found
    assert outside / "Cargo.lock" not in found


def test_dependency_evidence_emits_q10_low_confidence(tmp_path):
    write_lock(tmp_path / "Cargo.lock")
    registry, catalog = registry_and_catalog()

    evidence = scan_lockfiles(tmp_path, registry, catalog)

    assert len(evidence) == 1
    item = evidence[0]
    assert isinstance(item, DependencyEvidence)
    assert item.crate_name == "ring"
    assert item.crate_version == "0.17.14"
    assert item.class_name == "Q10"
    assert item.confidence == "low"
    assert item.source == "D1"
    assert "x25519" in item.capabilities
    assert item.lockfile_path == "Cargo.lock"


def test_empty_lockfile_produces_no_dependency_evidence(tmp_path):
    (tmp_path / "Cargo.lock").write_text("version = 3\n", encoding="utf-8")
    registry, catalog = registry_and_catalog()

    assert scan_lockfiles(tmp_path, registry, catalog) == []


def test_multiple_lockfiles_have_deterministic_order(tmp_path):
    write_lock(tmp_path / "z-member" / "Cargo.lock")
    write_lock(tmp_path / "a-member" / "Cargo.lock")
    registry, catalog = registry_and_catalog()

    evidence = scan_lockfiles(tmp_path, registry, catalog)

    assert [item.lockfile_path for item in evidence] == ["a-member/Cargo.lock", "z-member/Cargo.lock"]


def test_discover_lockfiles_fails_closed_on_unreadable_directory(tmp_path):
    write_lock(tmp_path / "Cargo.lock")
    blocked = tmp_path / "blocked"
    blocked.mkdir()
    blocked.chmod(0)
    try:
        with pytest.raises(LockfileParseError, match="cannot discover lockfiles"):
            discover_lockfiles(tmp_path)
    finally:
        blocked.chmod(0o700)


def test_duplicate_locked_versions_each_produce_evidence(tmp_path):
    write_lock(
        tmp_path / "Cargo.lock",
        extra_packages='''
[[package]]
name = "ring"
version = "0.16.20"
source = "registry+https://github.com/rust-lang/crates.io-index"
''',
    )
    registry, catalog = registry_and_catalog()

    evidence = scan_lockfiles(tmp_path, registry, catalog)

    assert sorted(item.crate_version for item in evidence) == ["0.16.20", "0.17.14"]


def test_catalog_version_range_must_match_locked_version(tmp_path):
    write_lock(tmp_path / "Cargo.lock")
    registry, _catalog = registry_and_catalog()
    catalog_path = tmp_path / "catalog.toml"
    catalog_path.write_text(
        '''
version = "test"

[[crates]]
crate = "ring"
versions = ">=0.18"
provides = ["x25519"]
provider_role = "tls-backend"
hybrid_capable = false
audit_status = "unknown"
refs = ["https://example.com/ring"]
''',
        encoding="utf-8",
    )
    catalog = load_catalog(catalog_path)

    assert scan_lockfiles(tmp_path, registry, catalog) == []


def test_invalid_utf8_lockfile_is_parse_error(tmp_path):
    path = tmp_path / "Cargo.lock"
    path.write_bytes(b"\xff\xfe\x00")

    with pytest.raises(LockfileParseError):
        parse_lockfile(path)


def test_rust_dependency_note_retains_phase1_wording():
    from shorline.lockfile import DependencyEvidence
    from shorline.scanner import dependency_finding, load_scan_data

    evidence = DependencyEvidence(
        crate_name="ring",
        crate_version="0.17.14",
        lockfile_path="Cargo.lock",
        line=3,
        capabilities=["sha256"],
    )
    finding = dependency_finding(evidence, load_scan_data()[1])

    assert finding.note.startswith("cryptographic crate ring ")
