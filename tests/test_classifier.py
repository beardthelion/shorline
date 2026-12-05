

def test_q6_is_suppressed_when_q7_covers_same_call():
    from shorline.classifier import suppress_bounded_signature_overlap
    from shorline.models import Evidence, Finding, Location

    def finding(rule_id, class_name, line, end_line=None):
        return Finding(
            id=rule_id,
            rule_id=rule_id,
            class_name=class_name,
            agility=[],
            exposure="forgery-later",
            severity="medium",
            confidence="medium",
            algorithm="ed25519",
            function="signature",
            locations=[Location(path="src/lib.rs", line=line, end_line=end_line)],
            evidence=[Evidence(source="D3", location=f"src/lib.rs:{line}", note="sig")],
            context="undeclared",
            refs=[],
            note="sig",
        )

    q6 = finding("shl.rust.q6.ed25519_sign_longlived", "Q6", 305)
    q7 = finding("shl.rust.q7.ed25519_bounded_verify", "Q7", 288, 305)

    assert suppress_bounded_signature_overlap([q6, q7]) == [q7]


def test_dependency_evidence_attachment_terminates_when_matches_are_found():
    from types import SimpleNamespace

    from shorline.classifier import attach_dependency_evidence
    from shorline.models import Evidence, Finding, Location

    finding = Finding(
        id="finding",
        rule_id="rule",
        class_name="Q3",
        agility=[],
        exposure="hndl",
        severity="medium",
        confidence="medium",
        algorithm="x25519",
        function="key-establishment",
        locations=[Location(path="src/lib.rs", line=1)],
        evidence=[Evidence(source="D3", location="src/lib.rs:1", note="reqwest rustls tls")],
        context="undeclared",
        refs=[],
        note="tls",
    )
    dependency = SimpleNamespace(crate_name="reqwest", crate_version="0.12.28", lockfile_path="Cargo.lock", line=10)

    attach_dependency_evidence([finding], [dependency])

    assert len(finding.evidence) == 2
    assert finding.evidence[-1].source == "D1"


def test_same_rule_path_and_algorithm_merges_locations():
    from shorline.classifier import deduplicate_findings
    from shorline.models import Evidence, Finding, Location

    def finding(line):
        return Finding(
            id="same-stable-id",
            rule_id="shl.rust.q6.ed25519_sign_longlived",
            class_name="Q6",
            agility=[],
            exposure="forgery-later",
            severity="medium",
            confidence="low",
            algorithm="ed25519",
            function="signature",
            locations=[Location(path="src/cert.rs", line=line)],
            evidence=[Evidence(source="D3", location=f"src/cert.rs:{line}", note="sign")],
            context="undeclared",
            refs=[],
            note="sign",
        )

    merged = deduplicate_findings([finding(10), finding(20)])

    assert len(merged) == 1
    assert [location.line for location in merged[0].locations] == [10, 20]
    assert len(merged[0].evidence) == 2


def test_dependency_evidence_uses_rule_crate_metadata():
    from types import SimpleNamespace

    from shorline.classifier import attach_dependency_evidence, finding_from_match
    from shorline.registry import load_registry
    from shorline.semgrep_runner import SemgrepMatch
    from pathlib import Path

    registry = load_registry(Path("data/registry.toml"))
    match = SemgrepMatch(
        rule_id="shl.rust.q6.ed25519_sign_longlived",
        path="src/lib.rs",
        line=3,
        end_line=3,
        message="Ed25519 signing",
        metadata={"shl_class": "Q0", "shl_algorithm": "ed25519", "shl_crate": "ed25519-dalek"},
        snippet=None,
    )
    finding = finding_from_match(match, registry)
    dependency = SimpleNamespace(crate_name="ed25519-dalek", crate_version="2.0.0", lockfile_path="Cargo.lock", line=10)

    attach_dependency_evidence([finding], [dependency])

    assert any(item.source == "D1" for item in finding.evidence)


def test_q7_overlap_suppresses_only_overlapping_q6_locations():
    from shorline.classifier import suppress_bounded_signature_overlap
    from shorline.models import Evidence, Finding, Location

    def finding(rule_id, class_name, locations):
        return Finding(
            id=rule_id,
            rule_id=rule_id,
            class_name=class_name,
            agility=[],
            exposure="forgery-later",
            severity="medium",
            confidence="medium",
            algorithm="ed25519",
            function="signature",
            locations=locations,
            evidence=[Evidence(source="D3", location=f"src/lib.rs:{location.line}", note="sig") for location in locations],
            context="undeclared",
            refs=[],
            note="sig",
        )

    q6 = finding(
        "shl.rust.q6.ed25519_sign_longlived",
        "Q6",
        [Location(path="src/lib.rs", line=3), Location(path="src/lib.rs", line=8)],
    )
    q7 = finding("shl.rust.q7.ed25519_bounded_verify", "Q7", [Location(path="src/lib.rs", line=2, end_line=4)])

    suppressed = suppress_bounded_signature_overlap([q6, q7])

    assert len(suppressed) == 2
    retained = next(finding for finding in suppressed if finding.class_name == "Q6")
    assert [location.line for location in retained.locations] == [8]
    assert [item.location for item in retained.evidence] == ["src/lib.rs:8"]


def test_q7_overlap_does_not_suppress_different_path_or_algorithm():
    from shorline.classifier import suppress_bounded_signature_overlap
    from shorline.models import Evidence, Finding, Location

    def finding(rule_id, class_name, path="src/lib.rs", algorithm="ed25519", line=3, end_line=None):
        return Finding(
            id=f"{rule_id}-{path}-{algorithm}",
            rule_id=rule_id,
            class_name=class_name,
            agility=[],
            exposure="forgery-later",
            severity="medium",
            confidence="medium",
            algorithm=algorithm,
            function="signature",
            locations=[Location(path=path, line=line, end_line=end_line)],
            evidence=[Evidence(source="D3", location=f"{path}:{line}", note="sig")],
            context="undeclared",
            refs=[],
            note="sig",
        )

    q6 = finding("shl.rust.q6.ed25519_sign_longlived", "Q6", path="src/other.rs")
    q7 = finding("shl.rust.q7.ed25519_bounded_verify", "Q7", end_line=4)

    assert suppress_bounded_signature_overlap([q6, q7]) == [q6, q7]


def test_pure_agility_match_is_first_class_a_finding():
    from pathlib import Path

    from shorline.classifier import finding_from_match
    from shorline.registry import load_registry
    from shorline.semgrep_runner import SemgrepMatch

    registry = load_registry(Path("data/registry.toml"))
    match = SemgrepMatch(
        rule_id="shl.rust.a1.hardcoded_alg",
        path="src/lib.rs",
        line=3,
        end_line=3,
        snippet="alg = \"ed25519\"",
        message="hardcoded signature algorithm tag",
        metadata={
            "shl_class": "A1",
            "shl_algorithm": "unresolved-crypto",
            "shl_function": "other",
            "shl_agility": "A1",
            "shl_confidence": "medium",
            "shl_note": "hardcoded algorithm tag assumes one signature algorithm",
        },
    )

    finding = finding_from_match(match, registry)

    assert finding.class_name == "A1"
    assert finding.agility == ["A1"]
    assert finding.exposure == "none"


def test_rule_language_prefixes_map_to_package_ecosystems():
    from pathlib import Path

    from shorline.classifier import finding_from_match
    from shorline.registry import load_registry
    from shorline.semgrep_runner import SemgrepMatch

    registry = load_registry(Path("data/registry.toml"))
    for prefix, expected in (("rust", "rust"), ("go", "go"), ("js", "npm"), ("python", "pypi")):
        finding = finding_from_match(
            SemgrepMatch(
                rule_id=f"shl.{prefix}.q0.example",
                path="src/example",
                line=1,
                end_line=1,
                message="example",
                metadata={"shl_class": "Q0", "shl_algorithm": "sha256"},
                snippet=None,
            ),
            registry,
        )
        assert finding.ecosystem == expected


def test_dependency_attachment_is_ecosystem_scoped():
    from types import SimpleNamespace

    from shorline.classifier import attach_dependency_evidence, finding_from_match
    from shorline.registry import load_registry
    from shorline.semgrep_runner import SemgrepMatch
    from pathlib import Path

    registry = load_registry(Path("data/registry.toml"))
    finding = finding_from_match(
        SemgrepMatch(
            rule_id="shl.js.a1.jwt_fixed_algorithm",
            path="app.js",
            line=1,
            end_line=1,
            message="jsonwebtoken uses a fixed algorithm",
            metadata={"shl_class": "A1", "shl_algorithm": "unresolved-crypto"},
            snippet=None,
        ),
        registry,
    )
    rust_dependency = SimpleNamespace(crate_name="jsonwebtoken", crate_version="12.0.0", lockfile_path="Cargo.lock", line=10, ecosystem="rust")
    npm_dependency = SimpleNamespace(crate_name="jsonwebtoken", crate_version="9.0.2", lockfile_path="package-lock.json", line=1, ecosystem="npm")

    attach_dependency_evidence([finding], [rust_dependency, npm_dependency])

    d1 = [item for item in finding.evidence if item.source == "D1"]
    assert len(d1) == 1
    assert d1[0].location == "package-lock.json:1"
