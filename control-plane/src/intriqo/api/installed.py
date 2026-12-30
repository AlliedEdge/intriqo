"""Serve the installed console and API from one origin."""

import os
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import HTTPException, Request
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from intriqo.api.app import create_app
from intriqo.api.installed_auth import router
from intriqo.config import get_settings

settings = get_settings()
if not settings.self_hosted_origin:
    raise RuntimeError("SELF_HOSTED_ORIGIN is required for the installed application")

ui = Path(os.environ.get("INTRIQO_UI_DIR", "/opt/intriqo/ui"))
app = create_app()
app.include_router(router)
app.mount("/assets", StaticFiles(directory=ui / "assets"), name="console-assets")

core_lifespan = app.router.lifespan_context


@asynccontextmanager
async def lifespan(application):
    from intriqo.auth.installed_credentials import credentials

    async with core_lifespan(application), credentials():
        yield


app.router.lifespan_context = lifespan


@app.middleware("http")
async def browser_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; connect-src 'self'; object-src 'none'; "
        "frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
    )
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    if settings.self_hosted_origin.startswith("https://"):
        response.headers["Strict-Transport-Security"] = "max-age=31536000"
    if request.url.path.startswith("/assets/") and response.status_code == 200:
        response.headers["Cache-Control"] = "public, max-age=31536000, immutable"
    else:
        response.headers["Cache-Control"] = "no-store"
    return response


@app.get("/{path:path}", include_in_schema=False)
async def console(path: str):
    if path == "api" or path.startswith("api/"):
        raise HTTPException(404, detail="API route not found")
    return FileResponse(ui / "index.html")
