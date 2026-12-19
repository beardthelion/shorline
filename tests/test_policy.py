from __future__ import annotations

from pathlib import Path

import pytest

from shorline.models import Evidence, Finding, Location, ScanResult
from shorline.policy import PolicyError, active_excludes, apply_policy, load_policy


def q2_finding(finding_id: str = "shl-aaaaaaaaaaaaaaaa", path: str = "src/encrypt.rs") -> Finding:
    return Finding(
        id=finding_id,
        rule_id="shl.rust.q2.crypto_box_seal",
        class_name="Q2",
        agility=[],
        exposure="hndl",
        severity="high",
        confidence="high",
        algorithm="x25519",
        function="key-establishment",
        locations=[Location(path=path, line=12)],
        evidence=[Evidence(source="D3", location=f"{path}:12", note="seal")],
        context="undeclared",
        refs=[],
        note="X25519 key wrap",
    )


def result_with(finding: Finding) -> ScanResult:
    return ScanResult(versions={"tool": "0.1.0", "taxonomy": "0", "registry": "0.1.0", "catalog": "0.1.0"}, scan_root=".", findings=[finding])


def write_policy(tmp_path: Path, text: str) -> Path:
    path = tmp_path / "shorline.toml"
    path.write_text(text, encoding="utf-8")
    return path


def test_undeclared_context_caps_confidence_at_medium(tmp_path):
    finding = q2_finding()

    apply_policy(result_with(finding), policy_path=None, baseline_path=None, as_of=None)

    assert finding.confidence == "medium"
    assert finding.context == "undeclared"


def test_default_gating_marks_high_confidence_q2(tmp_path):
    finding = q2_finding()

    apply_policy(result_with(finding), policy_path=None, baseline_path=None, as_of=None)

    assert finding.gating is True
    assert finding.suppressed is False


def test_baseline_with_future_expiry_suppresses_gating(tmp_path):
    finding = q2_finding()
    baseline = tmp_path / "baseline.toml"
    baseline.write_text(
        '[[entries]]\nid = "shl-aaaaaaaaaaaaaaaa"\nreason = "tracked migration"\nexpires = "2099-01-01"\n',
        encoding="utf-8",
    )

    apply_policy(result_with(finding), policy_path=None, baseline_path=baseline, as_of="2026-01-01")

    assert finding.suppressed is True
    assert finding.gating is False


def test_expired_baseline_stops_suppressing(tmp_path):
    finding = q2_finding()
    baseline = tmp_path / "baseline.toml"
    baseline.write_text(
        '[[entries]]\nid = "shl-aaaaaaaaaaaaaaaa"\nreason = "tracked migration"\nexpires = "2026-01-01"\n',
        encoding="utf-8",
    )

    apply_policy(result_with(finding), policy_path=None, baseline_path=baseline, as_of="2026-01-02")

    assert finding.suppressed is False
    assert finding.gating is True


@pytest.mark.parametrize(
    "entry",
    [
        'id = "shl-aaaaaaaaaaaaaaaa"\nexpires = "2099-01-01"\n',
        'id = "shl-aaaaaaaaaaaaaaaa"\nreason = "tracked"\n',
        'id = "shl-aaaaaaaaaaaaaaaa"\nreason = " "\nexpires = "2099-01-01"\n',
        'id = "shl-aaaaaaaaaaaaaaaa"\nreason = "tracked"\nexpires = "not-a-date"\n',
    ],
)
def test_baseline_requires_nonempty_reason_and_valid_expiry(tmp_path, entry):
    baseline = tmp_path / "baseline.toml"
    baseline.write_text(f"[[entries]]\n{entry}", encoding="utf-8")

    with pytest.raises(PolicyError):
        apply_policy(result_with(q2_finding()), policy_path=None, baseline_path=baseline, as_of=None)


def test_private_declared_surface_lowers_q2_and_avoids_default_gate(tmp_path):
    policy = write_policy(
        tmp_path,
        '[[surfaces]]\nname = "private-store"\npaths = ["src/encrypt.rs"]\nciphertext_exposure = "private"\n',
    )
    finding = q2_finding()
    result = result_with(finding)

    apply_policy(result, policy_path=policy, baseline_path=None, as_of=None)

    assert result.context_declared is True
    assert finding.context == "declared"
    assert finding.severity == "low"
    assert finding.gating is False


def test_public_declared_surface_keeps_q2_high_and_gating(tmp_path):
    policy = write_policy(
        tmp_path,
        '[[surfaces]]\nname = "public-blobs"\npaths = ["src/encrypt.rs"]\ndata_lifetime_years = 10\nciphertext_exposure = "public"\n',
    )
    finding = q2_finding()

    apply_policy(result_with(finding), policy_path=policy, baseline_path=None, as_of=None)

    assert finding.context == "declared"
    assert finding.severity == "high"
    assert finding.gating is True


def test_invalid_policy_exposure_fails_closed(tmp_path):
    policy = write_policy(
        tmp_path,
        '[[surfaces]]\nname = "bad"\npaths = ["src/encrypt.rs"]\nciphertext_exposure = "sometimes"\n',
    )

    with pytest.raises(PolicyError):
        apply_policy(result_with(q2_finding()), policy_path=policy, baseline_path=None, as_of=None)


def test_declared_q6_lifetime_raises_low_confidence_to_medium(tmp_path):
    policy = tmp_path / "shorline.toml"
    policy.write_text(
        '''
[[surfaces]]
name = "receipts"
paths = ["src/cert.rs"]
signature_lifetime_years = 10
''',
        encoding="utf-8",
    )
    finding = q2_finding(path="src/cert.rs")
    finding.class_name = "Q6"
    finding.severity = "medium"
    finding.confidence = "low"
    result = result_with(finding)

    apply_policy(result, policy, None, None)

    assert finding.confidence == "medium"


def test_dev_and_build_scope_never_gate_by_default(tmp_path):
    finding = q2_finding()
    finding.scope = "dev"

    apply_policy(result_with(finding), policy_path=None, baseline_path=None, as_of=None)

    assert finding.gating is False


def test_recursive_surface_globs_are_scan_root_anchored():
    from shorline.policy import Surface

    surface = Surface(name="source", paths=("src/**/*.rs",))

    assert surface.matches("src/x.rs")
    assert surface.matches("src/net/x.rs")
    assert not surface.matches("tests/fixtures/src/net/x.rs")
    assert not surface.matches("mysrc/net/x.rs")


def test_single_star_surface_globs_do_not_cross_directories_or_suffixes():
    from shorline.policy import Surface

    surface = Surface(name="source", paths=("src/*.rs",))

    assert surface.matches("src/x.rs")
    assert not surface.matches("src/net/x.rs")
    assert not surface.matches("src-other/x.rs")


@pytest.mark.parametrize(("scope", "gates"), [("test", False), ("normal", True)])
def test_policy_does_not_gate_test_scope(scope, gates):
    finding = q2_finding()
    finding.scope = scope
    result = result_with(finding)

    apply_policy(result, None, None, "2026-12-19")

    assert finding.gating is gates


VALID_EXCLUDE = {"paths": '["vendor/**"]', "reason": '"parser gap"', "expires": '"2027-01-01"'}


@pytest.mark.parametrize(
    "override",
    [
        {"reason": None},
        {"reason": '"   "'},
        {"expires": None},
        {"expires": '"not-a-date"'},
        {"paths": "[]"},
        {"paths": '"vendor/**"'},
        {"paths": '["/etc/**"]'},
        {"paths": '["../outside/**"]'},
    ],
)
def test_exclude_entry_requires_reason_and_expires(tmp_path, override):
    fields = {**VALID_EXCLUDE, **override}
    body = "[[exclude]]\n" + "".join(f"{key} = {value}\n" for key, value in fields.items() if value is not None)
    policy_path = tmp_path / "shorline.toml"
    policy_path.write_text(body)

    with pytest.raises(PolicyError):
        load_policy(policy_path)


def test_active_excludes_drop_expired_entries(tmp_path):
    policy_path = tmp_path / "shorline.toml"
    policy_path.write_text(
        '[[exclude]]\npaths = ["a/**"]\nreason = "r"\nexpires = "2026-12-31"\n'
        '[[exclude]]\npaths = ["b/**"]\nreason = "r"\nexpires = "2026-01-01"\n'
    )

    active = active_excludes(load_policy(policy_path), "2026-12-19")

    assert [item.paths for item in active] == [("a/**",)]
    assert active[0].matches("a/x/y.rs")
    assert not active[0].matches("b/y.rs")
