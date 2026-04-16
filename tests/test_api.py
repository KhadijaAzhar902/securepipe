import io
import zipfile

import pytest
from fastapi.testclient import TestClient

from securepipe.api import create_app
from securepipe.config import Settings


def upload(client, data, name="proj.zip", **form):
    return client.post("/api/scans", files={"file": (name, data, "application/zip")}, data=form)


def test_health_and_security_headers(client):
    r = client.get("/api/health")
    assert r.status_code == 200 and r.json()["status"] == "ok"
    assert "default-src 'self'" in r.headers["content-security-policy"]
    assert r.headers["x-content-type-options"] == "nosniff"
    assert r.headers["x-frame-options"] == "DENY"
    assert r.headers["cache-control"] == "no-store"


def test_upload_scan_lifecycle(client, project_zip):
    r = upload(client, project_zip)
    assert r.status_code == 201
    rep = r.json()
    assert rep["target"] == "proj" and rep["counts"]["total"] > 0 and rep["gate"]["passed"] is False
    sid = rep["id"]
    assert client.get("/api/scans").json()[0]["id"] == sid
    assert client.get(f"/api/scans/{sid}").json()["id"] == sid
    for fmt, mime in (
        ("json", "application/json"),
        ("html", "text/html"),
        ("sarif", "application/sarif"),
    ):
        resp = client.get(f"/api/scans/{sid}/report.{fmt}")
        assert resp.status_code == 200 and resp.headers["content-type"].startswith(mime)
    assert (
        "default-src 'none'"
        in client.get(f"/api/scans/{sid}/report.html").headers["content-security-policy"]
    )
    assert client.get(f"/api/scans/{sid}/sbom").json()["bomFormat"] == "CycloneDX"
    assert client.delete(f"/api/scans/{sid}").status_code == 204
    assert client.get(f"/api/scans/{sid}").status_code == 404
    assert client.delete(f"/api/scans/{sid}").status_code == 404


def test_unknown_format_and_missing_scan(client):
    assert client.get("/api/scans/nope/report.json").status_code == 404
    assert client.get("/api/scans/nope").status_code == 404
    assert client.get("/api/scans/nope/sbom").status_code == 404


def test_policy_applied_to_scan(client, project_zip):
    policy = (
        "fail_on: critical\nscanners: {secrets: false, dependencies: false}\n"
        "rules: {disable: ['SP-K8S-*']}"
    )
    rep = upload(client, project_zip, policy=policy).json()
    assert {s["name"] for s in rep["scanners"]} == {"dockerfile", "workflows", "infrastructure"}
    assert not any(f["rule_id"].startswith("SP-K8S") for f in rep["findings"])


def test_invalid_policy_is_400(client, project_zip):
    r = upload(client, project_zip, policy="fail_on: scary")
    assert r.status_code == 400 and "invalid policy" in r.json()["detail"]


def test_compare_scans(client, project_zip):
    base = upload(client, project_zip, policy="scanners: {dockerfile: false}").json()["id"]
    head = upload(client, project_zip).json()["id"]
    r = client.get("/api/compare", params={"base": base, "head": head}).json()
    assert r["new"] and all(f["rule_id"].startswith("SP-DF") for f in r["new"]) and not r["fixed"]
    assert client.get("/api/compare", params={"base": "x", "head": head}).status_code == 404


def test_baseline_id_drives_regression(client, project_zip):
    base = upload(client, project_zip).json()["id"]
    rep = upload(client, project_zip, baseline_id=base).json()
    assert rep["regression"]["new"] == [] and rep["regression"]["baseline_id"] == base
    assert upload(client, project_zip, baseline_id="ghost").status_code == 400


@pytest.mark.parametrize("data", [b"", b"garbage", b"PK\x03\x04junk"])
def test_malformed_upload_is_400_not_500(client, data):
    r = upload(client, data)
    assert r.status_code == 400 and "zip" in r.json()["detail"]


def test_zip_slip_upload_rejected(client):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("../../escape.txt", "x")
    r = upload(client, buf.getvalue())
    assert r.status_code == 400 and "unsafe path" in r.json()["detail"]


def test_oversized_upload_413(tmp_path, project_zip):
    s = Settings(db_url=f"sqlite:///{(tmp_path / 'a.db').as_posix()}", max_upload_mb=1)
    c = TestClient(create_app(s), raise_server_exceptions=False)
    assert upload(c, b"0" * (1024 * 1024 + 10)).status_code == 413


def test_missing_file_field_422(client):
    assert client.post("/api/scans").status_code == 422


def test_path_scan_allowed_and_forbidden(client, settings, tmp_path):
    proj = tmp_path / "proj"
    proj.mkdir()
    (proj / "Dockerfile").write_text("FROM alpine:latest\n")
    r = client.post("/api/scans/path", json={"path": str(proj)})
    assert r.status_code == 201 and r.json()["target"] == "proj"
    outside = tmp_path.parent
    for bad in (
        str(outside),
        str(proj / ".." / ".."),
        str(proj / "missing"),
        str(proj / "Dockerfile"),
    ):
        r = client.post("/api/scans/path", json={"path": bad})
        assert r.status_code == 400, bad


def test_path_scan_disabled_without_roots(tmp_path):
    s = Settings(db_url=f"sqlite:///{(tmp_path / 'b.db').as_posix()}")
    c = TestClient(create_app(s), raise_server_exceptions=False)
    r = c.post("/api/scans/path", json={"path": str(tmp_path)})
    assert r.status_code == 400 and "disabled" in r.json()["detail"]


def test_policy_endpoints(client):
    assert "fail_on" in client.get("/api/policy/default").json()["policy"]
    assert client.post("/api/policy/validate", json={"policy": "fail_on: low"}).json() == {
        "valid": True,
        "fail_on": "low",
    }
    bad = client.post("/api/policy/validate", json={"policy": "bogus: 1"}).json()
    assert bad["valid"] is False and "bogus" in bad["error"]


def test_api_key_enforced(tmp_path, project_zip):
    s = Settings(db_url=f"sqlite:///{(tmp_path / 'k.db').as_posix()}", api_key="s3cret-key")
    c = TestClient(create_app(s), raise_server_exceptions=False)
    assert c.get("/api/health").status_code == 200
    assert c.get("/api/scans").status_code == 401
    assert c.get("/api/scans", headers={"X-API-Key": "wrong"}).status_code == 401
    assert c.get("/api/scans", headers={"X-API-Key": "s3cret-key"}).status_code == 200
    assert c.post("/api/scans", files={"file": ("a.zip", project_zip)}).status_code == 401


def test_errors_do_not_leak_internals(client, monkeypatch, project_zip):
    from securepipe import service

    def boom(*a, **k):
        raise RuntimeError("secret internal path C:/x/y")

    monkeypatch.setattr(service, "run_audit", boom)
    r = upload(client, project_zip)
    assert r.status_code == 500 and r.json() == {"detail": "internal error"}


def test_retention_prunes_oldest(tmp_path, project_zip):
    s = Settings(db_url=f"sqlite:///{(tmp_path / 'r.db').as_posix()}", max_scans=10)
    c = TestClient(create_app(s), raise_server_exceptions=False)
    tiny = io.BytesIO()
    with zipfile.ZipFile(tiny, "w") as z:
        z.writestr("a.txt", "x")
    for _ in range(13):
        assert upload(c, tiny.getvalue()).status_code == 201
    assert len(c.get("/api/scans").json()) == 10
