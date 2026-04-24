"""FastAPI application: REST API plus the static dashboard."""

from __future__ import annotations

import hmac
import json
from pathlib import Path
from typing import Annotated, Any

from fastapi import Depends, FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import FileResponse, JSONResponse, Response
from pydantic import BaseModel, Field

from securepipe import __version__, regression
from securepipe.config import Settings
from securepipe.engine import sbom_for
from securepipe.models import Report
from securepipe.policy import DEFAULT_POLICY_YAML
from securepipe.reports import FORMATS, render
from securepipe.service import Service, ServiceError

STATIC = Path(__file__).parent / "static"
CSP = (
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
    "connect-src 'self'; object-src 'none'; base-uri 'none'; "
    "frame-ancestors 'none'; form-action 'self'"
)
# Served reports are self-contained documents with inline CSS and no scripts at all.
REPORT_CSP = "default-src 'none'; style-src 'unsafe-inline'; sandbox"


class PathScan(BaseModel):
    path: str = Field(min_length=1, max_length=4096)
    policy: str | None = Field(None, max_length=100_000)
    baseline_id: str | None = Field(None, max_length=64)


class PolicyText(BaseModel):
    policy: str = Field(max_length=100_000)


def create_app(settings: Settings | None = None, service: Service | None = None) -> FastAPI:
    settings = settings or Settings()
    svc = service or Service(settings)
    app = FastAPI(
        title="SecurePipe",
        version=__version__,
        docs_url="/api/docs",
        openapi_url="/api/openapi.json",
    )
    app.state.service = svc

    def require_key(request: Request) -> None:
        if not settings.api_key:
            return
        given = request.headers.get("x-api-key", "")
        if not hmac.compare_digest(given.encode(), settings.api_key.encode()):
            raise HTTPException(401, "missing or invalid API key")

    auth = [Depends(require_key)]

    @app.middleware("http")
    async def headers(request: Request, call_next):
        resp = await call_next(request)
        resp.headers.setdefault("Content-Security-Policy", CSP)
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Referrer-Policy"] = "no-referrer"
        resp.headers["Cache-Control"] = "no-store"
        return resp

    @app.exception_handler(ServiceError)
    async def service_error(_: Request, exc: ServiceError) -> JSONResponse:
        return JSONResponse({"detail": str(exc)}, status_code=400)

    @app.exception_handler(Exception)
    async def unhandled(_: Request, exc: Exception) -> JSONResponse:
        return JSONResponse({"detail": "internal error"}, status_code=500)  # no internals leaked

    def load(scan_id: str) -> Report:
        rep = svc.store.get(scan_id)
        if rep is None:
            raise HTTPException(404, "scan not found")
        return rep

    @app.get("/api/health")
    def health() -> dict[str, Any]:
        return {
            "status": "ok",
            "version": __version__,
            "auth": bool(settings.api_key),
            "path_scans": bool(settings.roots()),
        }

    @app.post("/api/scans", dependencies=auth, status_code=201)
    def scan_upload(
        file: Annotated[UploadFile, File()],
        policy: Annotated[str | None, Form(max_length=100_000)] = None,
        baseline_id: Annotated[str | None, Form(max_length=64)] = None,
    ) -> Report:
        limit = settings.max_upload_mb * 1024 * 1024
        data = file.file.read(limit + 1)
        if len(data) > limit:
            raise HTTPException(413, f"upload exceeds {settings.max_upload_mb} MB")
        return svc.scan_archive(data, file.filename or "upload", policy, baseline_id)

    @app.post("/api/scans/path", dependencies=auth, status_code=201)
    def scan_path(body: PathScan) -> Report:
        return svc.scan_path(body.path, body.policy, body.baseline_id)

    @app.get("/api/scans", dependencies=auth)
    def list_scans(limit: int = 100) -> list[dict]:
        return svc.store.list(max(1, min(limit, 500)))

    @app.get("/api/scans/{scan_id}", dependencies=auth)
    def get_scan(scan_id: str) -> Report:
        return load(scan_id)

    @app.delete("/api/scans/{scan_id}", dependencies=auth, status_code=204)
    def delete_scan(scan_id: str) -> Response:
        if not svc.store.delete(scan_id):
            raise HTTPException(404, "scan not found")
        return Response(status_code=204)

    @app.get("/api/scans/{scan_id}/report.{fmt}", dependencies=auth)
    def export(scan_id: str, fmt: str) -> Response:
        if fmt not in FORMATS:
            raise HTTPException(404, f"unknown format '{fmt}'")
        body, mime = render(load(scan_id), fmt)
        headers = {"Content-Disposition": f'attachment; filename="securepipe-{scan_id}.{fmt}"'}
        if fmt == "html":
            headers["Content-Security-Policy"] = REPORT_CSP
        return Response(body, media_type=mime, headers=headers)

    @app.get("/api/scans/{scan_id}/sbom", dependencies=auth)
    def sbom(scan_id: str) -> Response:
        return Response(
            json.dumps(sbom_for(load(scan_id)), indent=2),
            media_type="application/json",
            headers={"Content-Disposition": f'attachment; filename="sbom-{scan_id}.cdx.json"'},
        )

    @app.get("/api/compare", dependencies=auth)
    def compare(base: str, head: str) -> dict[str, Any]:
        b, h = load(base), load(head)
        summary = regression.compare(h, b)
        by_fp = {f.fingerprint: f for f in h.findings} | {f.fingerprint: f for f in b.findings}
        pick = lambda fps: [  # noqa: E731
            {
                "fingerprint": fp,
                "rule_id": by_fp[fp].rule_id,
                "title": by_fp[fp].title,
                "severity": by_fp[fp].severity.value,
                "file": by_fp[fp].file,
            }
            for fp in sorted(fps, key=lambda x: -by_fp[x].severity.rank if x in by_fp else 0)
            if fp in by_fp
        ]
        return {
            "summary": summary.model_dump(),
            "new": pick(summary.new),
            "fixed": pick(summary.fixed),
            "worsened": pick(summary.worsened),
        }

    @app.get("/api/policy/default")
    def default_policy() -> dict[str, str]:
        return {"policy": DEFAULT_POLICY_YAML}

    @app.post("/api/policy/validate", dependencies=auth)
    def validate_policy(body: PolicyText) -> dict[str, Any]:
        try:
            p = svc.policy_from(body.policy)
        except ServiceError as exc:
            return {"valid": False, "error": str(exc)}
        return {"valid": True, "fail_on": p.fail_on.value}

    if STATIC.is_dir():

        @app.get("/", include_in_schema=False)
        def index() -> FileResponse:
            return FileResponse(STATIC / "index.html")

        @app.get("/static/{name}", include_in_schema=False)
        def static_file(name: str) -> FileResponse:
            p = (STATIC / name).resolve()
            if p.parent != STATIC.resolve() or not p.is_file():
                raise HTTPException(404, "not found")
            return FileResponse(p)

    return app
