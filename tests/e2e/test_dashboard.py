"""Real-browser checks of the SecurePipe dashboard (headless Chromium via Playwright)."""

import io
import json
import zipfile

import httpx
import pytest
from playwright.sync_api import expect

from tests.e2e.conftest import KEY

pytestmark = pytest.mark.e2e


def set_key(page, key=KEY):
    page.get_by_test_id("api-key").fill(key)
    page.get_by_test_id("api-key").press("Tab")
    expect(page.locator("#toast")).to_contain_text("API key set")


def run_scan(page, data, name="sample.zip", policy=None):
    page.get_by_test_id("nav-scan").click()
    expect(page.get_by_test_id("run-scan")).to_be_enabled()
    page.get_by_test_id("upload-file").set_input_files(
        {"name": name, "mimeType": "application/zip", "buffer": data}
    )
    if policy is not None:
        page.get_by_test_id("upload-policy").fill(policy)
    page.get_by_test_id("run-scan").click()


def open_app(page, server):
    page.goto(server)
    set_key(page)


def scan_and_wait(page, data, **kw):
    run_scan(page, data, **kw)
    expect(page.locator("#toast")).to_contain_text("Scan complete")
    expect(page.get_by_test_id("gauge")).to_be_visible()


def test_api_key_required_then_scan(page, server, project_zip):
    page.goto(server)
    run_scan(page, project_zip)
    expect(page.locator("#toast")).to_contain_text("API key required")
    set_key(page)
    page.get_by_test_id("run-scan").click()
    expect(page.locator("#toast")).to_contain_text("Scan complete")
    expect(page.get_by_test_id("gate-status")).to_have_text("FAILED")
    assert page.problems == []


def test_overview_matches_api(page, server, project_zip):
    open_app(page, server)
    scan_and_wait(page, project_zip, name="my-repo.zip")
    rep = httpx.get(f"{server}/api/scans", headers={"X-API-Key": KEY}).json()[0]
    detail = httpx.get(f"{server}/api/scans/{rep['id']}", headers={"X-API-Key": KEY}).json()
    assert page.get_by_test_id("risk-score").text_content() == str(detail["score"]).removesuffix(
        ".0"
    )
    for sev in ("critical", "high", "medium", "low", "info"):
        assert page.get_by_test_id(f"sev-count-{sev}").text_content() == str(detail["counts"][sev])
    expect(page.get_by_test_id("scanner-table")).to_contain_text("dependencies")
    expect(page.get_by_test_id("recs-table")).to_be_visible()
    expect(page.get_by_test_id("scan-state")).to_contain_text("my-repo")
    assert page.problems == []


def test_exports_download_valid_files(page, server, project_zip):
    open_app(page, server)
    scan_and_wait(page, project_zip)
    with page.expect_download() as d:
        page.get_by_test_id("download-sarif").click()
    sarif = json.loads(open(d.value.path(), encoding="utf-8").read())
    assert sarif["version"] == "2.1.0" and sarif["runs"][0]["results"]
    with page.expect_download() as d:
        page.get_by_test_id("download-sbom").click()
    assert json.loads(open(d.value.path(), encoding="utf-8").read())["bomFormat"] == "CycloneDX"
    with page.expect_download() as d:
        page.get_by_test_id("download-html").click()
    assert "SecurePipe security report" in open(d.value.path(), encoding="utf-8").read()
    assert page.problems == []


def test_findings_filter_search_and_detail(page, server, project_zip):
    open_app(page, server)
    scan_and_wait(page, project_zip)
    page.get_by_test_id("nav-findings").click()
    rows = page.get_by_test_id("finding-row")
    expect(rows.first).to_be_visible()
    total = rows.count()
    page.get_by_test_id("filter-severity").select_option("critical")
    expect(rows).not_to_have_count(total)
    for pill in page.locator("[data-testid=finding-row] .pill").all():
        assert pill.text_content() in ("critical",)
    page.get_by_test_id("filter-severity").select_option("")
    page.get_by_test_id("filter-scanner").select_option("dockerfile")
    page.get_by_test_id("filter-search").fill("root")
    expect(rows).to_have_count(1)
    rows.first.click()
    expect(page.get_by_test_id("finding-detail")).to_contain_text("non-root USER")
    page.get_by_test_id("filter-search").fill("zzz-no-such-thing")
    expect(page.get_by_text("No findings match")).to_be_visible()
    assert page.problems == []


def test_sbom_view_lists_components(page, server, project_zip):
    open_app(page, server)
    scan_and_wait(page, project_zip)
    page.get_by_test_id("nav-sbom").click()
    expect(page.get_by_test_id("sbom-table")).to_contain_text("demo-http-lib")
    expect(page.get_by_test_id("sbom-table")).to_contain_text("npm")
    assert page.problems == []


def test_regression_compare_flow(page, server, project_zip):
    open_app(page, server)
    scan_and_wait(page, project_zip, policy="scanners: {dockerfile: false}")
    scan_and_wait(page, project_zip)
    page.get_by_test_id("nav-compare").click()
    page.get_by_test_id("compare-run").click()
    summary = page.get_by_test_id("compare-summary")
    expect(summary).to_contain_text("new")
    assert not summary.text_content().startswith("0 new")
    expect(page.get_by_test_id("compare-result")).to_contain_text("SP-DF-001")
    assert page.problems == []


def test_baseline_selection_shows_regression_card(page, server, project_zip):
    open_app(page, server)
    scan_and_wait(page, project_zip)
    page.get_by_test_id("nav-scan").click()
    page.get_by_test_id("baseline-select").select_option(index=1)
    page.get_by_test_id("upload-file").set_input_files(
        {"name": "again.zip", "mimeType": "application/zip", "buffer": project_zip}
    )
    page.get_by_test_id("run-scan").click()
    expect(page.get_by_test_id("regression-summary")).to_contain_text("0 new")
    assert page.problems == []


def test_policy_validation_feedback(page, server):
    open_app(page, server)
    page.get_by_test_id("nav-policy").click()
    page.get_by_test_id("policy-validate").click()
    expect(page.get_by_test_id("policy-result")).to_contain_text("Valid policy")
    page.get_by_test_id("policy-editor").fill("fail_on: scary")
    page.get_by_test_id("policy-validate").click()
    expect(page.get_by_test_id("policy-result")).to_contain_text("fail_on")
    page.get_by_test_id("policy-editor").fill("bogus_key: 1")
    page.get_by_test_id("policy-validate").click()
    expect(page.get_by_test_id("policy-result")).to_contain_text("bogus_key")
    assert page.problems == []


def test_policy_threshold_changes_gate(page, server):
    z = io.BytesIO()
    with zipfile.ZipFile(z, "w") as zf:
        zf.writestr("Dockerfile", "FROM alpine:latest\nUSER app\nHEALTHCHECK NONE\n")
    open_app(page, server)
    scan_and_wait(page, z.getvalue(), policy="fail_on: high")
    expect(page.get_by_test_id("gate-status")).to_have_text("PASSED")
    scan_and_wait(page, z.getvalue(), policy="fail_on: medium")
    expect(page.get_by_test_id("gate-status")).to_have_text("FAILED")
    expect(page.get_by_test_id("gate-reasons")).to_contain_text("medium")


def test_history_open_and_delete(page, server, project_zip):
    open_app(page, server)
    scan_and_wait(page, project_zip, name="first.zip")
    scan_and_wait(page, project_zip, name="second.zip")
    page.get_by_test_id("nav-history").click()
    rows = page.get_by_test_id("history-row")
    expect(rows).to_have_count(2)
    expect(page.get_by_test_id("trend-chart")).to_be_visible()
    rows.nth(1).get_by_test_id("history-open").click()
    expect(page.get_by_test_id("scan-state")).to_contain_text("first")
    page.get_by_test_id("nav-history").click()
    page.get_by_test_id("history-row").nth(0).get_by_test_id("history-delete").click()
    expect(page.get_by_test_id("history-row")).to_have_count(1)
    assert page.problems == []


def test_hostile_content_is_rendered_as_text(page, server):
    z = io.BytesIO()
    with zipfile.ZipFile(z, "w") as zf:
        zf.writestr("Dockerfile", "FROM evil<img/src=x/onerror=window.__pwned=1>\n")
    open_app(page, server)
    scan_and_wait(page, z.getvalue(), name="<b>x.zip")
    page.get_by_test_id("nav-findings").click()
    page.get_by_test_id("finding-row").first.click()
    expect(page.get_by_test_id("finding-row").first).to_be_visible()
    page.get_by_test_id("filter-search").fill("")
    assert page.evaluate("window.__pwned") is None
    assert page.locator("#view img").count() == 0
    expect(page.get_by_test_id("scan-state")).to_contain_text("<b>x")
    assert page.problems == []


def test_csp_blocks_inline_script(page, server):
    page.goto(server)
    page.evaluate(
        "() => { const s = document.createElement('script');"
        " s.textContent = 'window.__inl=1'; document.body.append(s); }"
    )
    assert page.evaluate("window.__inl") is None
    page.problems.clear()  # the CSP violation itself is the expected console error


def test_responsive_layout_has_no_horizontal_overflow(page, server, project_zip):
    page.set_viewport_size({"width": 390, "height": 800})
    open_app(page, server)
    scan_and_wait(page, project_zip)
    assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth + 1")
    assert page.problems == []
