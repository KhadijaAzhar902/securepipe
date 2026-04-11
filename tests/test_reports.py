import json
from pathlib import Path

import pytest

from securepipe.engine import run_audit
from securepipe.models import Finding, Report, Severity
from securepipe.reports import render, to_html, to_sarif_dict

PROJECT = Path(__file__).parent / "fixtures" / "project"


@pytest.fixture(scope="module")
def report():
    return run_audit(PROJECT)


def test_sarif_structure(report):
    s = to_sarif_dict(report)
    assert s["version"] == "2.1.0" and s["$schema"].endswith("sarif-2.1.0.json")
    run = s["runs"][0]
    assert run["tool"]["driver"]["name"] == "SecurePipe"
    rules = run["tool"]["driver"]["rules"]
    ids = [r["id"] for r in rules]
    assert len(ids) == len(set(ids))
    assert len(run["results"]) == len(report.findings)
    for res in run["results"]:
        assert rules[res["ruleIndex"]]["id"] == res["ruleId"]
        assert res["level"] in {"error", "warning", "note"}
        uri = res["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        assert not uri.startswith("/") and "\\" not in uri
        assert res["partialFingerprints"]["securepipe/v1"]
    assert all(0 <= float(r["properties"]["security-severity"]) <= 10 for r in rules)
    json.dumps(s)


def test_sarif_marks_waived_as_suppressed():
    f = Finding(
        scanner="x",
        rule_id="R",
        title="t",
        severity=Severity.LOW,
        file="a",
        key="k",
        waived=True,
        waiver_reason="accepted",
    )
    rep = Report(id="1", target="t", created_at="now", findings=[f])
    res = to_sarif_dict(rep)["runs"][0]["results"][0]
    assert res["suppressions"][0]["justification"] == "accepted"
    assert "region" not in res["locations"][0]["physicalLocation"]


def test_html_is_escaped_and_self_contained():
    evil = '<script>alert(1)</script>"><img src=x onerror=alert(2)>'
    f = Finding(
        scanner="x",
        rule_id="R<1>",
        title=evil,
        severity=Severity.HIGH,
        file=evil,
        key="k",
        description=evil,
        remediation=evil,
    )
    rep = Report(id=evil, target=evil, created_at="now", findings=[f], notes=[evil])
    html = to_html(rep)
    assert "<script" not in html and "<img" not in html
    assert "&lt;script&gt;" in html
    assert "http://" not in html and "https://" not in html  # no external resources


def test_html_and_json_for_real_report(report):
    html = to_html(report)
    assert "SecurePipe security report" in html and "FAILED" in html
    body, mime = render(report, "json")
    assert mime == "application/json" and Report.model_validate_json(body).id == report.id


def test_unknown_format(report):
    with pytest.raises(ValueError, match="unknown format"):
        render(report, "pdf")


def test_no_secret_values_in_any_export(tmp_path):
    from tests.helpers import FAKE_AWS

    (tmp_path / "a.py").write_text(f'K = "{FAKE_AWS}"\n')
    rep = run_audit(tmp_path)
    for fmt in ("json", "html", "sarif"):
        assert FAKE_AWS not in render(rep, fmt)[0]
