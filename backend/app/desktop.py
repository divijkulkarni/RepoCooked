"""Serve the built Vite application and its API together on loopback."""
from pathlib import Path

from fastapi import HTTPException
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from starlette.middleware.trustedhost import TrustedHostMiddleware

from app.main import create_app


def desktop_app(folder: Path):
    dist = folder.resolve()
    index = dist / "index.html"
    if not index.is_file():
        raise RuntimeError("Missing frontend build. Run python launch.py --rebuild.")
    application = create_app(desktop=True)
    application.add_middleware(TrustedHostMiddleware,allowed_hosts=["localhost","127.0.0.1","testserver"])
    application.mount("/assets", StaticFiles(directory=dist/"assets"),name="ui-assets")
    application.mount("/review", StaticFiles(directory=dist/"review",html=True),name="review")

    @application.get("/{route:path}",include_in_schema=False)
    def frontend(route:str):
        if route.split("/",1)[0] not in {"home","dashboard","scans","scanner","reports","intelligence","settings"}:
            raise HTTPException(status_code=404)
        return FileResponse(index,headers={"Cache-Control":"no-store"})
    return application


def start_desktop():
    return desktop_app(Path(__file__).resolve().parents[2]/"frontend"/"dist")
