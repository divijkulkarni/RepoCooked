"""Serve the built Vite application and its API together on loopback."""

import os
from pathlib import Path

from fastapi import HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from starlette.middleware.trustedhost import TrustedHostMiddleware

from app.main import create_app


def desktop_app(folder: Path):
    dist = folder.resolve()
    index = dist / "index.html"
    if not index.is_file():
        raise RuntimeError("Missing frontend build. Run python launch.py --rebuild.")
    application = create_app(desktop=True)
    application.add_middleware(
        TrustedHostMiddleware, allowed_hosts=["localhost", "127.0.0.1"]
    )

    # The desktop API has no login. Browser origins include the port, unlike
    # the host allowlist. A local service on another port is a separate origin.
    container = os.environ.get("RC_DESKTOP_CONTAINER") == "1"

    @application.middleware("http")
    async def local_only(request: Request, call_next):
        if not container and (
            request.client is None or request.client.host not in {"127.0.0.1", "::1"}
        ):
            return JSONResponse({"detail": "Loopback access required."}, 403)
        host = request.headers.get("host", "")
        expected_origin = "http://" + host
        origin = request.headers.get("origin")
        if origin is not None and origin != expected_origin:
            return JSONResponse({"detail": "Use the desktop origin."}, 403)
        if request.url.path.startswith("/api/"):
            fetch_site = (request.headers.get("sec-fetch-site") or "").lower()
            if fetch_site in {"cross-site", "same-site"}:
                return JSONResponse(
                    {"detail": "Cross-site or cross-port API requests are disabled."},
                    403,
                )
            if request.method not in {"GET", "HEAD", "OPTIONS"}:
                referer = request.headers.get("referer")
                if (
                    referer is not None
                    and referer != expected_origin
                    and not referer.startswith(expected_origin + "/")
                ):
                    return JSONResponse(
                        {"detail": "Invalid request referer origin."}, 403
                    )
        return await call_next(request)

    @application.get("/third-party-notices.txt", include_in_schema=False)
    def notices():
        return FileResponse(dist / "third-party-notices.txt", media_type="text/plain")

    application.mount(
        "/assets", StaticFiles(directory=dist / "assets"), name="ui-assets"
    )
    application.mount(
        "/review", StaticFiles(directory=dist / "review", html=True), name="review"
    )

    @application.get("/{route:path}", include_in_schema=False)
    def frontend(route: str):
        if route.split("/", 1)[0] not in {
            "home",
            "quantum",
            "dashboard",
            "scans",
            "scanner",
            "reports",
            "intelligence",
            "settings",
        }:
            raise HTTPException(status_code=404)
        return FileResponse(index, headers={"Cache-Control": "no-store"})

    return application


def start_desktop():
    return desktop_app(Path(__file__).resolve().parents[2] / "frontend" / "dist")
