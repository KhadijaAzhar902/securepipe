import json
from datetime import date
from pathlib import Path

import pytest

from securepipe import regression, scoring
from securepipe.engine import run_audit, sbom_for
from securepipe.models import Finding, Report, Severity
from securepipe.policy import Policy, parse_policy
from securepipe.sbom import build, purl
from securepipe.scanners.manifests import Component

PROJECT = Path(__file__).parent / "fixtures" / "project"


def fnd(rule="R", sev=Severity.HIGH, key="k", file="f"):
    return Finding(
        scanner="x", rule_id=rule, title="t", severity=sev, file=file, key=key, remediation="fix it"
    )


def test_score_monotonic_and_diminishing():
    assert scoring.score([]) == 100
    one = scoring.score([fnd(key="a")])
    two = scoring.score([fnd(key="a"), fnd(key="b")])
    assert 100 > one > two > 0 and (one - two) < (100 - one)
    assert scoring.score([fnd(sev=Severity.CRITICAL, rule=f"R{i}") for i in range(10)]) == 0


def test_waived_and_info_do_not_cost_points():
    w = fnd(sev=Severity.CRITICAL)
    w.waived = True
    assert scoring.score([w, fnd(sev=Severity.INFO)]) == 100
    assert scoring.counts([w])["waived"] == 1 and scoring.counts([w])["total"] == 0


@pytest.mark.parametrize(
    "v,g", [(100, "A"), (90, "A"), (89.9, "B"), (65, "C"), (50, "D"), (49, "F")]
)
def test_grades(v, g):
    assert scoring.grade(v) == g


def test_recommendations_ranked_by_impact():
    recs = scoring.recommendations([fnd("LOW1", Severity.LOW), fnd("CRIT", Severity.CRITICAL)])
    assert [r.rule_ids[0] for r in recs] == ["CRIT", "LOW1"]
    assert recs[0].priority == 1 and recs[0].impact == 25.0


def test_audit_fixture_end_to_end():
    rep = run_audit(PROJECT)
    assert {r.name for r in rep.scanners} == {
        "dependencies",
        "secrets",
        "dockerfile",
        "workflows",
        "infrastructure",
    }
    assert all(r.error is None for r in rep.scanners)
    assert rep.counts["critical"] > 0 and rep.grade == "F" and rep.score == 0
    assert not rep.gate.passed and rep.gate.threshold == "high"
    sevs = [f.severity.rank for f in rep.findings]
    assert sevs == sorted(sevs, reverse=True)
    assert rep.recommendations and rep.components


def test_disabled_scanner_and_clean_dir(tmp_path):
    rep = run_audit(
        PROJECT,
        parse_policy(
            "scanners: {dependencies: false, secrets: false, dockerfile: false, workflows: false}"
        ),
    )
    assert {r.name for r in rep.scanners} == {"infrastructure"}
    clean = run_audit(tmp_path)
    assert clean.score == 100 and clean.grade == "A" and clean.gate.passed


def test_missing_directory_raises(tmp_path):
    with pytest.raises(NotADirectoryError):
        run_audit(tmp_path / "nope")


def test_regression_new_fixed_worsened(tmp_path):
    (tmp_path / "Dockerfile").write_text("FROM alpine:3.19\nUSER app\nHEALTHCHECK NONE\n")
    base = run_audit(tmp_path)
    assert base.counts["total"] == 0
    (tmp_path / "Dockerfile").write_text("FROM alpine:latest\nUSER app\nHEALTHCHECK NONE\n")
    cur = run_audit(tmp_path, baseline=base)
    assert len(cur.regression.new) == 1 and cur.regression.score_delta < 0
    (tmp_path / "Dockerfile").write_text("FROM alpine:3.19\nUSER app\nHEALTHCHECK NONE\n")
    fixed = run_audit(tmp_path, baseline=cur)
    assert len(fixed.regression.fixed) == 1 and not fixed.regression.new


def test_fail_on_regression_gate(tmp_path):
    base = run_audit(tmp_path)
    (tmp_path / "Dockerfile").write_text("FROM alpine:latest\nUSER app\nHEALTHCHECK NONE\n")
    pol = Policy(fail_on=Severity.CRITICAL, fail_on_regression=True)
    cur = run_audit(tmp_path, pol, baseline=base)
    assert not cur.gate.passed and "new finding" in cur.gate.reasons[0]


def test_worsened_detected_via_policy_override(tmp_path):
    (tmp_path / "Dockerfile").write_text("FROM alpine:latest\nUSER app\nHEALTHCHECK NONE\n")
    base = run_audit(tmp_path, parse_policy("rules: {severity_overrides: {SP-DF-001: low}}"))
    cur = run_audit(tmp_path, baseline=base)
    assert len(cur.regression.worsened) == 1 and not cur.regression.new


def test_expired_waiver_noted(tmp_path):
    (tmp_path / "Dockerfile").write_text("FROM alpine:latest\nUSER app\nHEALTHCHECK NONE\n")
    pol = parse_policy("allowlist: [{rule: SP-DF-001, reason: temp, expires: 2020-01-01}]")
    rep = run_audit(tmp_path, pol, today=date(2026, 1, 1))
    assert any("expired" in n for n in rep.notes) and rep.counts["total"] == 1


def test_scanner_exception_is_isolated(tmp_path, monkeypatch):
    from securepipe.scanners import dockerfile

    def boom(ctx):
        raise RuntimeError("kaput")
        yield

    monkeypatch.setattr(dockerfile, "scan", boom)
    rep = run_audit(tmp_path)
    run = next(r for r in rep.scanners if r.name == "dockerfile")
    assert "kaput" in run.error and any("failed" in n for n in rep.notes)


def test_report_roundtrips_through_json():
    rep = run_audit(PROJECT)
    again = Report.model_validate_json(rep.model_dump_json())
    assert again.id == rep.id and len(again.findings) == len(rep.findings)
    assert regression.compare(rep, again).new == []


def test_sbom_structure():
    comps = [
        Component("PyPI", "Demo_Pkg", "1.0", source="r.txt"),
        Component("npm", "@scope/pkg", "2.0.0", source="package.json", dev=True),
        Component("PyPI", "ranged", None, ">=1", "r.txt"),
        Component("PyPI", "Demo_Pkg", "1.0", source="r.txt"),
    ]
    bom = build(comps, "proj")
    assert bom["bomFormat"] == "CycloneDX" and bom["specVersion"] == "1.5"
    assert bom["serialNumber"].startswith("urn:uuid:")
    refs = [c["bom-ref"] for c in bom["components"]]
    assert len(refs) == len(set(refs)) == 3
    assert purl(comps[0]) == "pkg:pypi/demo-pkg@1.0"
    assert purl(comps[1]) == "pkg:npm/%40scope/pkg@2.0.0"
    assert next(c for c in bom["components"] if c["name"] == "@scope/pkg")["scope"] == "optional"
    json.dumps(bom)


def test_sbom_from_report_is_deterministic():
    rep = run_audit(PROJECT)
    a, b = sbom_for(rep), sbom_for(rep)
    assert a["serialNumber"] == b["serialNumber"] and a["components"] == b["components"]
    assert any(c["name"] == "demo-http-lib" for c in a["components"])
