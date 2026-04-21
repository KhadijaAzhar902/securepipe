import socket
import threading
import time

import httpx
import pytest

pytest.importorskip("playwright.sync_api", reason="install the e2e extra: pip install -e .[e2e]")

import uvicorn  # noqa: E402
from playwright.sync_api import sync_playwright  # noqa: E402

from securepipe.api import create_app  # noqa: E402
from securepipe.config import Settings  # noqa: E402

KEY = "e2e-api-key"


@pytest.fixture(scope="session")
def server(tmp_path_factory):
    root = tmp_path_factory.mktemp("e2e")
    settings = Settings(db_url=f"sqlite:///{(root / 'e2e.db').as_posix()}", api_key=KEY)
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    srv = uvicorn.Server(uvicorn.Config(create_app(settings), port=port, log_level="warning"))
    thread = threading.Thread(target=srv.run, daemon=True)
    thread.start()
    for _ in range(100):
        if srv.started:
            break
        time.sleep(0.05)
    yield f"http://127.0.0.1:{port}"
    srv.should_exit = True
    thread.join(timeout=5)


@pytest.fixture(autouse=True)
def clean_history(server):
    """Every test starts with an empty scan history."""
    h = {"X-API-Key": KEY}
    for s in httpx.get(f"{server}/api/scans", headers=h).json():
        httpx.delete(f"{server}/api/scans/{s['id']}", headers=h)


@pytest.fixture(scope="session")
def browser():
    with sync_playwright() as p:
        b = p.chromium.launch()
        yield b
        b.close()


@pytest.fixture
def page(browser, server):
    ctx = browser.new_context(viewport={"width": 1440, "height": 900}, accept_downloads=True)
    pg = ctx.new_page()
    pg.problems = []

    def on_console(m):
        # 4xx/5xx responses are logged by Chromium itself; tests assert on them explicitly.
        if m.type in ("error", "warning") and "Failed to load resource" not in m.text:
            pg.problems.append(m.text)

    pg.on("console", on_console)
    pg.on("pageerror", lambda e: pg.problems.append(str(e)))
    yield pg
    ctx.close()
