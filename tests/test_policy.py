from datetime import date

import pytest

from securepipe.models import Finding, Severity, severity_from_cvss
from securepipe.policy import DEFAULT_POLICY_YAML, Policy, parse_policy


def f(rule="SP-DF-001", sev=Severity.HIGH, file="Dockerfile", key="k", **kw):
    return Finding(
        scanner="dockerfile", rule_id=rule, title="t", severity=sev, file=file, key=key, **kw
    )


@pytest.mark.parametrize(
    "score,sev",
    [
        (10, "critical"),
        (9.0, "critical"),
        (8.9, "high"),
        (7.0, "high"),
        (6.9, "medium"),
        (4.0, "medium"),
        (3.9, "low"),
        (0.1, "low"),
        (0, "info"),
    ],
)
def test_cvss_bands(score, sev):
    assert severity_from_cvss(score).value == sev


def test_severity_parse_and_rank():
    assert Severity.parse("HIGH") is Severity.HIGH
    assert Severity.CRITICAL.rank > Severity.HIGH.rank > Severity.LOW.rank > Severity.INFO.rank
    with pytest.raises(ValueError, match="unknown severity"):
        Severity.parse("scary")


def test_fingerprint_is_stable_across_line_moves_but_not_subjects():
    a, b = f(line=3), f(line=99)
    assert a.fingerprint == b.fingerprint
    assert a.fingerprint != f(key="other").fingerprint
    assert a.fingerprint != f(file="sub/Dockerfile").fingerprint


def test_default_policy_yaml_parses_to_defaults():
    p = parse_policy(DEFAULT_POLICY_YAML)
    assert (
        p.fail_on is Severity.HIGH and p.enabled("dependencies") and p.secrets.max_commits == 5000
    )


@pytest.mark.parametrize(
    "text,fragment",
    [
        ("fail_on: scary", "fail_on"),
        ("fial_on: high", "Extra inputs"),
        ("scanners: {nope: true}", "unknown scanners"),
        ("allowlist: [{reason: why}]", "at least one of"),
        ("allowlist: [{rule: X, reason: ab}]", "reason"),
        ("min_score: 120", "min_score"),
        ("secrets: {max_commits: 0}", "max_commits"),
        ("- a list", "mapping"),
        ("a: [unclosed", "invalid YAML"),
    ],
)
def test_invalid_policies_rejected(text, fragment):
    with pytest.raises(ValueError, match=fragment):
        parse_policy(text)


def test_disable_override_ignore_and_waive():
    p = parse_policy(
        """
rules:
  disable: ["SP-K8S-*"]
  severity_overrides: {SP-DF-001: low}
ignore_paths: ["vendor/**"]
allowlist:
  - {rule: SP-DF-002, path: "docker/*", reason: "accepted risk"}
"""
    )
    items = [
        f("SP-K8S-001"),
        f("SP-DF-001"),
        f("SP-DF-003", file="vendor/x/Dockerfile"),
        f("SP-DF-002", file="docker/Dockerfile"),
        f("SP-DF-002", file="other/Dockerfile"),
    ]
    p.apply(items, today=date(2026, 1, 1))
    assert [x.rule_id for x in items] == ["SP-DF-001", "SP-DF-002", "SP-DF-002"]
    assert items[0].severity is Severity.LOW and items[0].original_severity is Severity.HIGH
    assert items[1].waived and items[1].waiver_reason == "accepted risk" and not items[2].waived


def test_expired_waivers_are_ignored_and_reported():
    p = parse_policy("allowlist: [{rule: SP-DF-001, reason: temporary, expires: 2026-01-01}]")
    items = [f()]
    notes = p.apply(items, today=date(2026, 6, 1))
    assert not items[0].waived and "expired" in notes[0]
    items = [f()]
    p.apply(items, today=date(2025, 12, 31))
    assert items[0].waived


def test_fingerprint_waiver_is_exact():
    target = f(key="a")
    p = parse_policy(f"allowlist: [{{fingerprint: {target.fingerprint}, reason: known issue}}]")
    items = [target, f(key="b")]
    p.apply(items)
    assert [x.waived for x in items] == [True, False]


def test_gate_thresholds():
    items = [f(sev=Severity.MEDIUM), f(sev=Severity.LOW)]
    assert Policy(fail_on=Severity.HIGH).evaluate(items, 90).passed
    g = Policy(fail_on=Severity.MEDIUM).evaluate(items, 90)
    assert not g.passed and "1 finding(s) at or above 'medium'" in g.reasons[0]
    g = Policy(fail_on=Severity.CRITICAL, max_findings={Severity.LOW: 0}).evaluate(items, 90)
    assert not g.passed and "exceed the limit" in g.reasons[0]
    assert not Policy(fail_on=Severity.CRITICAL, min_score=95).evaluate(items, 90).passed
    g = Policy(fail_on=Severity.CRITICAL, fail_on_regression=True).evaluate(
        items, 90, regression_new=2
    )
    assert not g.passed and "new finding" in g.reasons[0]


def test_waived_findings_do_not_fail_the_gate():
    w = f(sev=Severity.CRITICAL)
    w.waived = True
    assert Policy().evaluate([w], 100).passed
