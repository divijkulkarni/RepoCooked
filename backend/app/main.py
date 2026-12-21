"""RepoCooked FastAPI application entrypoint."""

from __future__ import annotations

from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app.api.routes import router as api_router
from app.core.config import get_settings
from app.core.database import init_db
from app.core.logging_config import configure_logging


@asynccontextmanager
async def lifespan(_app: FastAPI):
    configure_logging()
    init_db()
    yield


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
        version="0.4.3",
        lifespan=lifespan,
        docs_url=None if cfg.app_env == "production" else "/docs",
        redoc_url=None if cfg.app_env == "production" else "/redoc",
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=cfg.cors_origin_list,
        allow_credentials=False,
        allow_methods=["GET", "POST", "OPTIONS"],
        allow_headers=["Content-Type", "Authorization"],
    )

    @app.middleware("http")
    async def add_security_headers(request: Request, call_next):
        response = await call_next(request)
        if request.url.path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Permissions-Policy"] = "geolocation=(), camera=(), microphone=()"
        return response

    @app.exception_handler(Exception)
    async def unhandled_exception_handler(_request: Request, _exc: Exception):
        return JSONResponse(status_code=500, content={"detail": "Internal server error."})

    from app.core.production import install
    install(app)
    app.include_router(api_router)

    @app.get("/", tags=["System"])
    def root():
        if desktop:
            from fastapi.responses import RedirectResponse
            return RedirectResponse("/home")
        return {
            "service": "RepoCooked",
            "version": "0.4.3",
            "docs": "/docs",
            "health": "/api/health",
        }

    return app


app = create_app()
