"""Drive the real dashboard in headless Chromium and save screenshots to docs/screenshots/.

Seeds a few scans of the bundled vulnerable fixture project (policy variants) so the
trend and compare views have data, then captures every view.
"""

from __future__ import annotations

import io
import socket
import tempfile
import threading
import time
import zipfile
from pathlib import Path

import httpx
import uvicorn
from playwright.sync_api import sync_playwright

from securepipe.api import create_app
from securepipe.config import Settings

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "tests" / "fixtures" / "project"
OUT = ROOT / "docs" / "screenshots"


def zip_fixture() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for p in sorted(FIXTURE.rglob("*")):
            if p.is_file():
                z.write(p, p.relative_to(FIXTURE).as_posix())
    return buf.getvalue()


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    tmp = tempfile.mkdtemp()
    settings = Settings(db_url=f"sqlite:///{Path(tmp, 's.db').as_posix()}")
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    srv = uvicorn.Server(uvicorn.Config(create_app(settings), port=port, log_level="warning"))
    threading.Thread(target=srv.run, daemon=True).start()
    while not srv.started:
        time.sleep(0.05)
    base = f"http://127.0.0.1:{port}"
    data = zip_fixture()

    def seed(name: str, policy: str) -> None:
        r = httpx.post(
            f"{base}/api/scans", files={"file": (name, data)}, data={"policy": policy}, timeout=60
        )
        r.raise_for_status()

    seed(
        "payments-api.zip", "scanners: {dockerfile: false, workflows: false, infrastructure: false}"
    )
    seed("payments-api.zip", "scanners: {workflows: false, infrastructure: false}")
    seed("payments-api.zip", "scanners: {infrastructure: false}")

    with sync_playwright() as p:
        browser = p.chromium.launch()
        page = browser.new_page(viewport={"width": 1440, "height": 900})

        def shot(name: str, height: int = 900) -> None:
            page.set_viewport_size({"width": 1440, "height": height})
            page.evaluate("document.querySelector('#toast').hidden = true")
            page.wait_for_timeout(250)
            page.screenshot(path=str(OUT / f"{name}.png"))
            print("saved", name)

        page.goto(base)
        page.wait_for_selector("[data-testid=run-scan]")
        shot("01-new-scan")
        page.get_by_test_id("baseline-select").select_option(index=1)
        page.get_by_test_id("upload-file").set_input_files(
            {"name": "payments-api.zip", "mimeType": "application/zip", "buffer": data}
        )
        page.get_by_test_id("upload-policy").fill(
            "fail_on: high\nallowlist:\n"
            "  - {rule: 'SP-DEMO-*', reason: 'upgrades scheduled for Q1'}\n"
            "  - {rule: 'SP-K8S-*', reason: 'legacy cluster being decommissioned'}\n"
            "  - {rule: 'SP-DC-*', reason: 'local dev compose only'}\n"
            "  - {rule: 'SP-TF-*', reason: 'sandbox account'}\n"
            "  - {rule: 'SP-GHA-*', reason: 'workflow rewrite in progress'}\n"
        )
        page.get_by_test_id("run-scan").click()
        page.wait_for_selector("[data-testid=gauge]")
        shot("02-overview", 1480)
        page.get_by_test_id("nav-findings").click()
        page.wait_for_selector("[data-testid=finding-row]")
        page.get_by_test_id("filter-severity").select_option("high")
        page.get_by_test_id("finding-row").nth(0).click()
        shot("03-findings")
        page.get_by_test_id("nav-sbom").click()
        page.wait_for_selector("[data-testid=sbom-table]")
        shot("04-sbom")
        page.get_by_test_id("nav-compare").click()
        page.wait_for_selector("[data-testid=compare-run]")
        page.get_by_test_id("compare-base").select_option(index=3)
        page.get_by_test_id("compare-head").select_option(index=0)
        page.get_by_test_id("compare-run").click()
        page.wait_for_selector("[data-testid=compare-summary]")
        shot("05-compare", 1000)
        page.get_by_test_id("nav-policy").click()
        page.wait_for_selector("[data-testid=policy-editor]")
        page.get_by_test_id("policy-editor").fill("fail_on: scary\n")
        page.get_by_test_id("policy-validate").click()
        page.wait_for_selector("[data-testid=policy-result].bad")
        shot("06-policy")
        page.get_by_test_id("nav-history").click()
        page.wait_for_selector("[data-testid=trend-chart]")
        shot("07-history")
        browser.close()
    srv.should_exit = True


if __name__ == "__main__":
    main()
