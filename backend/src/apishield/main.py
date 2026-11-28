"""FastAPI application factory."""

from __future__ import annotations

import logging
import os
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint
from starlette.responses import Response

from apishield import __version__
from apishield.api.deps import api_limiter, client_ip
from apishield.api.routes import auth, dashboard, findings, reports, scans, targets, workspace
from apishield.core import database
from apishield.core.config import get_settings

log = logging.getLogger("apishield")

SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
}
API_CSP = "default-src 'none'; frame-ancestors 'none'"
UI_CSP = ("default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
          "img-src 'self' data:; connect-src 'self'; font-src 'self'; frame-ancestors 'none'; "
          "base-uri 'self'; form-action 'self'")


class SecurityMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        if request.url.path.startswith("/api/") and not api_limiter.hit(client_ip(request) or "-"):
            return JSONResponse({"detail": "Rate limit exceeded"}, status_code=429,
                                headers={"Retry-After": "60"})
        response = await call_next(request)
        for k, v in SECURITY_HEADERS.items():
            response.headers.setdefault(k, v)
        is_api = request.url.path.startswith("/api/")
        response.headers.setdefault("Content-Security-Policy", API_CSP if is_api else UI_CSP)
        if is_api:
            response.headers.setdefault("Cache-Control", "no-store")
        if request.url.scheme == "https":
            response.headers.setdefault("Strict-Transport-Security",
                                        "max-age=31536000; includeSubDomains")
        return response


def _check_production(settings_env: str) -> None:
    s = get_settings()
    if s.is_production:
        problems = []
        if len(s.secret_key) < 32 or "change-me" in s.secret_key:
            problems.append("APISHIELD_SECRET_KEY must be a long random value")
        if not s.encryption_key:
            problems.append("APISHIELD_ENCRYPTION_KEY must be set")
        if s.allow_private_targets:
            log.warning("APISHIELD_ALLOW_PRIVATE_TARGETS is enabled in production")
        if problems:
            raise RuntimeError("Unsafe production configuration: " + "; ".join(problems))
    elif not os.environ.get("APISHIELD_SECRET_KEY") and not s.encryption_key:
        log.warning("APISHIELD_SECRET_KEY is not set: a random key is used for this process, so "
                    "sessions and stored target credentials will not survive a restart. Copy "
                    ".env.example to .env and set it.")


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    from apishield.services.scans import recover_interrupted
    from apishield.workers import reset_worker

    s = get_settings()
    _check_production(s.env)
    if s.env != "test":
        from apishield.core.migrate import upgrade

        upgrade(s.database_url)
        if s.worker_mode == "local":
            n = recover_interrupted()
            if n:
                log.warning("Marked %d interrupted scans as failed", n)
    yield
    reset_worker()


def create_app() -> FastAPI:
    s = get_settings()
    app = FastAPI(
        title="APIShield", version=__version__, lifespan=lifespan,
        description="Scoped, evidence-based API security testing. Only test APIs you own or "
                    "are explicitly authorized to test.",
        docs_url="/api/docs", redoc_url=None, openapi_url="/api/openapi.json",
    )
    app.add_middleware(SecurityMiddleware)
    app.add_middleware(CORSMiddleware, allow_origins=s.cors_origins, allow_credentials=False,
                       allow_methods=["GET", "POST", "PATCH", "DELETE"],
                       allow_headers=["Authorization", "Content-Type", "X-API-Key",
                                      "X-APIShield-Client"])

    @app.exception_handler(RequestValidationError)
    async def validation_handler(request: Request, exc: RequestValidationError) -> JSONResponse:
        errors = [{"loc": e.get("loc"), "msg": e.get("msg"), "type": e.get("type")}
                  for e in exc.errors()]  # never echo submitted values (may contain secrets)
        return JSONResponse({"detail": errors}, status_code=422)

    @app.exception_handler(Exception)
    async def unhandled(request: Request, exc: Exception) -> JSONResponse:
        log.exception("Unhandled error on %s %s", request.method, request.url.path)
        return JSONResponse({"detail": "Internal server error"}, status_code=500)

    for r in (auth.router, targets.router, scans.router, findings.router, reports.router,
              dashboard.router, workspace.router):
        app.include_router(r, prefix="/api/v1")

    @app.get("/api/health", tags=["meta"])
    def health() -> dict[str, str]:
        from sqlalchemy import text

        with database.session_factory()() as db:
            db.execute(text("SELECT 1"))
        return {"status": "ok", "version": __version__}

    static = Path(__file__).parent / "static"
    if (static / "index.html").exists():  # built dashboard shipped with the package
        @app.get("/{path:path}", include_in_schema=False)
        def spa(path: str) -> FileResponse:
            if path.startswith("api/"):
                raise HTTPException(404)
            candidate = (static / path).resolve()
            if path and candidate.is_file() and static.resolve() in candidate.parents:
                return FileResponse(candidate)
            return FileResponse(static / "index.html")

    return app


app = create_app()
