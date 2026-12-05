import json
from pathlib import Path

import pytest

from shorline.manifest import ManifestParseError, discover_manifests, load_cargo_metadata, parse_manifest, scan_manifests


def write_manifest(path: Path, body: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(body, encoding="utf-8")


def test_parse_manifest_dependencies_features_and_scopes(tmp_path):
    write_manifest(
        tmp_path / "Cargo.toml",
        '''
[package]
name = "demo"
version = "0.1.0"

[dependencies]
reqwest = { version = "0.12", default-features = false, features = ["rustls-tls"] }

[dev-dependencies]
ed25519-dalek = "3"

[build-dependencies]
sha2 = "0.11"
''',
    )

    manifest = parse_manifest(tmp_path / "Cargo.toml")

    reqwest = manifest.dependencies["reqwest"]
    assert reqwest.features == ["rustls-tls"]
    assert reqwest.default_features is False
    assert reqwest.scope == "normal"
    assert manifest.dependencies["ed25519-dalek"].scope == "dev"
    assert manifest.dependencies["sha2"].scope == "build"


def test_reqwest_012_rustls_tls_selects_ring_and_q3(tmp_path):
    write_manifest(
        tmp_path / "Cargo.toml",
        '''
[package]
name = "demo"
version = "0.1.0"

[dependencies]
reqwest = { version = "0.12", default-features = false, features = ["rustls-tls"] }
''',
    )

    evidence = scan_manifests(tmp_path)

    assert len(evidence) == 1
    item = evidence[0]
    assert item.crate_name == "reqwest"
    assert item.provider == "ring"
    assert item.class_name == "Q3"
    assert item.agility == ["A7"]
    assert item.scope == "normal"


def test_rustls_aws_lc_rs_with_post_quantum_preference_is_q4(tmp_path):
    write_manifest(
        tmp_path / "Cargo.toml",
        '''
[package]
name = "demo"
version = "0.1.0"

[dependencies]
rustls = { version = "0.23", default-features = false, features = ["aws_lc_rs", "prefer-post-quantum"] }
''',
    )

    evidence = scan_manifests(tmp_path)

    assert len(evidence) == 1
    assert evidence[0].class_name == "Q4"
    assert evidence[0].provider == "aws-lc-rs"
    assert evidence[0].algorithm == "x25519mlkem768"


def test_same_crate_flips_between_q3_and_q4_on_features(tmp_path):
    write_manifest(
        tmp_path / "classical" / "Cargo.toml",
        '''
[package]
name = "classical"
version = "0.1.0"

[dependencies]
rustls = { version = "0.23", default-features = false, features = ["ring"] }
''',
    )
    write_manifest(
        tmp_path / "hybrid" / "Cargo.toml",
        '''
[package]
name = "hybrid"
version = "0.1.0"

[dependencies]
rustls = { version = "0.23", default-features = false, features = ["aws_lc_rs", "prefer-post-quantum"] }
''',
    )

    evidence = scan_manifests(tmp_path)
    by_path = {item.manifest_path: item for item in evidence}

    assert by_path["classical/Cargo.toml"].class_name == "Q3"
    assert by_path["classical/Cargo.toml"].algorithm == "x25519"
    assert by_path["hybrid/Cargo.toml"].class_name == "Q4"
    assert by_path["hybrid/Cargo.toml"].algorithm == "x25519mlkem768"


def test_sqlx_rustls_ring_feature_is_a7(tmp_path):
    write_manifest(
        tmp_path / "Cargo.toml",
        '''
[package]
name = "demo"
version = "0.1.0"

[dependencies]
sqlx = { version = "0.9", features = ["tls-rustls-ring"] }
''',
    )

    evidence = scan_manifests(tmp_path)

    assert len(evidence) == 1
    assert evidence[0].provider == "ring"
    assert evidence[0].class_name == "Q3"
    assert evidence[0].agility == ["A7"]


def test_cargo_metadata_input_supplies_resolved_features(tmp_path):
    write_manifest(
        tmp_path / "Cargo.toml",
        '''
[package]
name = "demo"
version = "0.1.0"

[dependencies]
rustls = { version = "0.23", default-features = false }
''',
    )
    metadata = tmp_path / "metadata.json"
    metadata.write_text(
        json.dumps(
            {
                "packages": [{"name": "rustls", "version": "0.23.48", "id": "registry+rustls"}],
                "resolve": {"nodes": [{"id": "registry+rustls", "features": ["aws_lc_rs", "prefer-post-quantum"]}]},
            }
        ),
        encoding="utf-8",
    )

    evidence = scan_manifests(tmp_path, cargo_metadata_path=metadata)

    assert len(evidence) == 1
    assert evidence[0].class_name == "Q4"


def test_discover_manifests_recurses_without_leaving_root(tmp_path):
    write_manifest(tmp_path / "Cargo.toml", '[package]\nname = "root"\nversion = "0.1.0"\n')
    write_manifest(tmp_path / "member" / "Cargo.toml", '[package]\nname = "member"\nversion = "0.1.0"\n')
    outside = tmp_path.parent / f"{tmp_path.name}-outside-manifest"
    write_manifest(outside / "Cargo.toml", '[package]\nname = "outside"\nversion = "0.1.0"\n')
    (tmp_path / "escape").symlink_to(outside, target_is_directory=True)

    found = discover_manifests(tmp_path)

    assert tmp_path / "Cargo.toml" in found
    assert tmp_path / "member" / "Cargo.toml" in found
    assert outside / "Cargo.toml" not in found


def test_sqlx_runtime_tokio_rustls_expands_to_ring_provider(tmp_path):
    write_manifest(
        tmp_path / "Cargo.toml",
        '''
[package]
name = "demo"
version = "0.1.0"

[dependencies]
sqlx = { version = "0.8", features = ["postgres", "runtime-tokio-rustls"] }
''',
    )

    evidence = scan_manifests(tmp_path)

    assert len(evidence) == 1
    assert evidence[0].provider == "ring"
    assert evidence[0].class_name == "Q3"
    assert evidence[0].agility == ["A7"]


def test_libp2p_quic_is_hybrid_by_construction(tmp_path):
    write_manifest(
        tmp_path / "Cargo.toml",
        '''
[package]
name = "demo"
version = "0.1.0"

[dependencies]
libp2p-quic = { version = "0.14", features = ["tokio"] }
''',
    )

    evidence = scan_manifests(tmp_path)

    assert len(evidence) == 1
    assert evidence[0].class_name == "Q4"
    assert evidence[0].provider == "aws-lc-rs"
    assert evidence[0].algorithm == "x25519mlkem768"


def test_libp2p_tls_is_hybrid_by_construction(tmp_path):
    write_manifest(
        tmp_path / "Cargo.toml",
        '''
[package]
name = "demo"
version = "0.1.0"

[dependencies]
libp2p-tls = "0.7"
''',
    )

    evidence = scan_manifests(tmp_path)

    assert len(evidence) == 1
    assert evidence[0].class_name == "Q4"
    assert evidence[0].provider == "aws-lc-rs"
    assert evidence[0].algorithm == "x25519mlkem768"


def test_discover_manifests_fails_closed_on_unreadable_directory(tmp_path):
    write_manifest(tmp_path / "Cargo.toml", '[package]\nname = "root"\nversion = "0.1.0"\n')
    blocked = tmp_path / "blocked"
    blocked.mkdir()
    blocked.chmod(0)
    try:
        with pytest.raises(ManifestParseError, match="cannot discover manifests"):
            discover_manifests(tmp_path)
    finally:
        blocked.chmod(0o700)


def test_workspace_dependency_templates_are_not_active_dependencies(tmp_path):
    write_manifest(
        tmp_path / "Cargo.toml",
        '''
[workspace]
members = ["member"]

[workspace.dependencies]
rustls = { version = "0.23", default-features = false, features = ["aws_lc_rs", "prefer-post-quantum"] }
''',
    )
    write_manifest(tmp_path / "member" / "Cargo.toml", '[package]\nname = "member"\nversion = "0.1.0"\n')

    assert scan_manifests(tmp_path) == []


def test_workspace_inherited_dependency_uses_template_features(tmp_path):
    write_manifest(
        tmp_path / "Cargo.toml",
        '''
[workspace]
members = ["member"]

[workspace.dependencies]
rustls = { version = "0.23", default-features = false, features = ["aws_lc_rs", "prefer-post-quantum"] }
''',
    )
    write_manifest(
        tmp_path / "member" / "Cargo.toml",
        '''
[package]
name = "member"
version = "0.1.0"

[dependencies]
rustls.workspace = true
''',
    )

    evidence = scan_manifests(tmp_path)

    assert len(evidence) == 1
    assert evidence[0].manifest_path == "member/Cargo.toml"
    assert evidence[0].class_name == "Q4"


def test_rustls_defaults_before_hybrid_support_do_not_resolve_to_q4(tmp_path):
    write_manifest(
        tmp_path / "Cargo.toml",
        '''
[package]
name = "demo"
version = "0.1.0"

[dependencies]
rustls = "0.22"
''',
    )

    evidence = scan_manifests(tmp_path)

    assert len(evidence) == 1
    assert evidence[0].class_name == "Q3"
    assert evidence[0].algorithm == "x25519"


def test_invalid_utf8_manifest_is_parse_error(tmp_path):
    path = tmp_path / "Cargo.toml"
    path.write_bytes(b"\xff\xfe\x00")

    with pytest.raises(ManifestParseError):
        parse_manifest(path)


def test_structurally_malformed_cargo_metadata_is_parse_error(tmp_path):
    path = tmp_path / "metadata.json"
    path.write_text('{"packages": {"not": "a list"}}', encoding="utf-8")

    with pytest.raises(ManifestParseError):
        load_cargo_metadata(path)
