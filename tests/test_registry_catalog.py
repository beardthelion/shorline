from pathlib import Path

import pytest

from shorline.catalog import CatalogValidationError, load_catalog
from shorline.registry import RegistryValidationError, load_registry

ROOT = Path(__file__).resolve().parents[1]


def test_default_registry_and_catalog_load_cleanly():
    registry = load_registry(ROOT / "data" / "registry.toml")
    catalog = load_catalog(ROOT / "data" / "catalog.toml")

    assert registry.version
    assert catalog.version
    assert "ed25519" in registry.entries
    assert "x25519" in registry.entries
    assert "rustls" in catalog.entries
    assert "ed25519-dalek" in catalog.entries


def write_registry(tmp_path, quantum="shor-broken", function="signature", refs='["https://example.com"]'):
    path = tmp_path / "registry.toml"
    path.write_text(
        f'''
version = "0.1.0"

[[algorithms]]
id = "ed25519"
family = "EdDSA"
function = "{function}"
quantum = "{quantum}"
refs = {refs}
''',
        encoding="utf-8",
    )
    return path


def test_registry_rejects_unknown_quantum(tmp_path):
    with pytest.raises(RegistryValidationError, match="quantum"):
        load_registry(write_registry(tmp_path, quantum="sometimes-safe"))


def test_registry_rejects_unknown_function(tmp_path):
    with pytest.raises(RegistryValidationError, match="function"):
        load_registry(write_registry(tmp_path, function="vibes"))


def test_registry_rejects_missing_refs(tmp_path):
    with pytest.raises(RegistryValidationError, match="refs"):
        load_registry(write_registry(tmp_path, refs="[]"))


def test_registry_rejects_duplicate_ids(tmp_path):
    path = write_registry(tmp_path)
    with path.open("a", encoding="utf-8") as handle:
        handle.write(
            '''
[[algorithms]]
id = "ed25519"
family = "EdDSA"
function = "signature"
quantum = "shor-broken"
refs = ["https://example.com/duplicate"]
'''
        )

    with pytest.raises(RegistryValidationError, match="duplicate"):
        load_registry(path)


def test_catalog_rejects_missing_refs(tmp_path):
    path = tmp_path / "catalog.toml"
    path.write_text(
        '''
version = "0.1.0"

[[crates]]
crate = "rustls"
provides = ["x25519"]
provider_role = "tls-backend"
hybrid_capable = true
audit_status = "unknown"
refs = []
''',
        encoding="utf-8",
    )

    with pytest.raises(CatalogValidationError, match="refs"):
        load_catalog(path)


def test_catalog_user_override_replaces_default_entry(tmp_path):
    default = tmp_path / "catalog.toml"
    default.write_text(
        '''
version = "0.1.0"

[[crates]]
crate = "rustls"
provides = ["x25519"]
provider_role = "tls-backend"
hybrid_capable = false
audit_status = "unknown"
refs = ["https://example.com/default"]
''',
        encoding="utf-8",
    )
    override = tmp_path / "override.toml"
    override.write_text(
        '''
[[crates]]
crate = "rustls"
provides = ["x25519mlkem768"]
provider_role = "tls-backend"
hybrid_capable = true
audit_status = "audited"
refs = ["https://example.com/override"]
''',
        encoding="utf-8",
    )

    catalog = load_catalog(default, override)

    assert catalog.entries["rustls"].hybrid_capable is True
    assert catalog.entries["rustls"].audit_status == "audited"


def test_every_catalog_entry_has_a_lockfile_fixture():
    from shorline.lockfile import parse_lockfile

    catalog = load_catalog(ROOT / "data" / "catalog.toml")
    lockfile = parse_lockfile(ROOT / "tests" / "fixtures" / "catalog_lock" / "Cargo.lock")
    locked_names = {package.name for package in lockfile.packages.values()}

    assert {entry.crate for entry in catalog.entries.values() if entry.ecosystem == "rust"} <= locked_names

    go_mod = (ROOT / "tests" / "fixtures" / "go.mod").read_text(encoding="utf-8")
    package_lock = (ROOT / "tests" / "fixtures" / "package-lock.json").read_text(encoding="utf-8")
    requirements = (ROOT / "tests" / "fixtures" / "requirements.txt").read_text(encoding="utf-8")
    for entry in catalog.entries.values():
        if entry.ecosystem == "go":
            assert entry.crate in go_mod
        elif entry.ecosystem == "npm":
            assert f"node_modules/{entry.crate}" in package_lock
        elif entry.ecosystem == "pypi":
            assert f"{entry.crate}==" in requirements


def test_catalog_entries_are_ecosystem_scoped():
    catalog = load_catalog(ROOT / "data" / "catalog.toml")
    assert catalog.lookup("rustls", "rust") is not None
    assert catalog.lookup("jsonwebtoken", "rust") is not None
    assert catalog.lookup("jsonwebtoken", "npm") is not None
    assert catalog.lookup("jsonwebtoken", "npm").ecosystem == "npm"
    assert ("rust", "jsonwebtoken") in catalog.entries
    assert ("npm", "jsonwebtoken") in catalog.entries
    assert catalog.entries["rustls"].ecosystem == "rust"


def test_catalog_package_alias_remains_accepted_for_overrides(tmp_path):
    path = tmp_path / "catalog.toml"
    path.write_text('''version = "0.1.0"

[[crates]]
package = "jose"
ecosystem = "npm"
provides = ["ed25519"]
provider_role = "protocol"
hybrid_capable = false
audit_status = "unknown"
refs = ["https://example.com/jose"]
''')
    catalog = load_catalog(path)
    assert catalog.lookup("jose", "npm").crate == "jose"
