"""RepoCooked FastAPI application entrypoint."""

from __future__ import annotations

import logging
import time
import uuid
from collections import deque
from contextlib import asynccontextmanager
from threading import Lock

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError

from app.api.routes import router as api_router
from app.core.config import get_settings
from app.core.database import engine, init_db
from app.core.logging_config import configure_logging


@asynccontextmanager
async def lifespan(_app: FastAPI):
    configure_logging()
    init_db()
    import asyncio

    from app.api import routes
    from app.engines.uploads import housekeeping
    from app.services.local_jobs import recover

    tasks = [asyncio.create_task(housekeeping())]
    if get_settings().app_env != "production":
        tasks.append(asyncio.create_task(recover(routes)))
    try:
        yield
    finally:
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)


def create_app(*, desktop: bool = False) -> FastAPI:
    cfg = get_settings()
    app = FastAPI(
        title="RepoCooked API",
        description=(
            "Multi-language codebase security and intelligence platform. "
            "Combines real static analyzers (Semgrep, Bandit, Ruff, Gitleaks, pip-audit, npm audit), "
            "Tree-sitter context extraction, explainable heuristic risk scoring, TF-IDF finding clustering, "
            "and Pydantic-validated AI explanations with strict secret redaction."
        ),
        version="0.6.1",
        license_info={
            "name": "GNU Affero General Public License v3.0 only",
            "identifier": "AGPL-3.0-only",
        },
        lifespan=lifespan,
        docs_url=None if cfg.app_env == "production" else "/docs",
        redoc_url=None if cfg.app_env == "production" else "/redoc",
    )

    if not desktop:
        app.add_middleware(
            CORSMiddleware,
            allow_origins=cfg.cors_origin_list,
            allow_credentials=False,
            allow_methods=["GET", "POST", "OPTIONS"],
            allow_headers=[
                "Content-Type",
                "Authorization",
                "X-Scan-Options",
                "X-Upload-ID",
            ],
        )

    writes = deque()
    mutex = Lock()

    @app.get("/api/ready", tags=["System"])
    def ready():
        try:
            with engine.connect() as conn:
                conn.execute(text("SELECT 1 FROM scans LIMIT 1"))
            return {"status": "ready"}
        except (SQLAlchemyError, OSError, RuntimeError):
            return JSONResponse({"status": "unavailable"}, 503)

    @app.middleware("http")
    async def add_security_headers(request: Request, call_next):
        start = time.monotonic()
        rid = uuid.uuid4().hex
        request.state.request_id = rid
        response = None
        if request.method in {
            "POST",
            "PUT",
            "DELETE",
            "PATCH",
        } and request.url.path.startswith("/api/"):
            if cfg.app_env != "production":
                with mutex:
                    while writes and writes[0] <= start - 60:
                        writes.popleft()
                    if len(writes) >= cfg.local_writes_per_minute:
                        response = JSONResponse(
                            {"detail": "Write rate exceeded."},
                            429,
                            headers={"Retry-After": "60"},
                        )
                    else:
                        writes.append(start)
            if response is None and not (
                request.method == "POST" and request.url.path == "/api/scans/zip"
            ):
                size = 0
                data = bytearray()
                async for block in request.stream():
                    size += len(block)
                    if size > 65536:
                        response = JSONResponse(
                            {"detail": "Request body too large."}, 413
                        )
                        break
                    data.extend(block)
                if response is None:
                    request._body = bytes(data)
        if response is None:
            response = await call_next(request)
        response.headers["X-Request-ID"] = rid
        # Skip routine successful reads at INFO to avoid synchronous disk I/O per poll.
        logger = logging.getLogger("app.http")
        level = (
            logging.DEBUG
            if request.method == "GET"
            and response.status_code < 400
            and time.monotonic() - start < 1
            else logging.INFO
        )
        logger.log(
            level,
            "request",
            extra={
                "fields": {
                    "request_id": rid,
                    "method": request.method,
                    "route": getattr(request.scope.get("route"), "path", "unknown"),
                    "status": response.status_code,
                    "duration_ms": round((time.monotonic() - start) * 1000, 2),
                }
            },
        )
        if request.url.path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Permissions-Policy"] = (
            "geolocation=(), camera=(), microphone=()"
        )
        return response

    @app.exception_handler(Exception)
    async def unhandled_exception_handler(_request: Request, _exc: Exception):
        return JSONResponse(
            headers={"X-Request-ID": getattr(_request.state, "request_id", "unknown")},
            status_code=500,
            content={"detail": "Internal server error."},
        )

    from app.core.production import install

    install(app)
    if cfg.app_env != "production":

        @app.get("/api/auth/me", include_in_schema=False)
        def local_session():
            return {"authenticated": False}

    app.include_router(api_router)
    from app.quantum.routes import router as quantum_router

    app.include_router(quantum_router)

    @app.get("/", tags=["System"])
    def root():
        if desktop:
            from fastapi.responses import RedirectResponse

            return RedirectResponse("/home")
        return {
            "service": "RepoCooked",
            "version": "0.6.1",
            "docs": "/docs",
            "health": "/api/health",
        }

    return app


app = create_app()
