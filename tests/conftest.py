import io
import zipfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from securepipe.api import create_app
from securepipe.config import Settings

FIXTURE_PROJECT = Path(__file__).parent / "fixtures" / "project"


def zip_dir(root: Path) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for p in sorted(root.rglob("*")):
            if p.is_file():
                z.write(p, p.relative_to(root).as_posix())
    return buf.getvalue()


@pytest.fixture(scope="session")
def project_zip() -> bytes:
    return zip_dir(FIXTURE_PROJECT)


@pytest.fixture
def settings(tmp_path) -> Settings:
    return Settings(
        db_url=f"sqlite:///{(tmp_path / 't.db').as_posix()}", allowed_roots=str(tmp_path)
    )


@pytest.fixture
def client(settings) -> TestClient:
    return TestClient(create_app(settings), raise_server_exceptions=False)


def pytest_collection_modifyitems(items):
    # Browser tests run last so they never share an event loop with async unit tests.
    items.sort(key=lambda item: "e2e" in item.keywords)
