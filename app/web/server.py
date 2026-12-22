"""The web application: boundary middleware, API routes and the static UI."""

from __future__ import annotations

from collections.abc import Callable
from contextlib import asynccontextmanager
from typing import TYPE_CHECKING

from fastapi import FastAPI
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from app import config
from app.web import middleware
from app.web.routes import ask, audit, session, status

if TYPE_CHECKING:
    from app.runtime import Runtime


def create_app(rt: Runtime, on_shutdown: Callable[[], None] | None = None) -> FastAPI:
    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        yield
        if on_shutdown:
            on_shutdown()

    # No /docs, /redoc or /openapi.json: Swagger UI would load assets from a CDN.
    app = FastAPI(title="Private AI Sandbox", docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)
    middleware.install(app, rt)
    for module in (session, ask, audit, status):
        app.include_router(module.build(rt))
    app.mount("/static", StaticFiles(directory=config.STATIC_DIR), name="static")

    @app.get("/")
    def index():
        return FileResponse(config.STATIC_DIR / "index.html")

    return app
