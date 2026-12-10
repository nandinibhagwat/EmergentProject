"""Shipgate API and web app entry point."""

import logging
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from starlette.middleware.trustedhost import TrustedHostMiddleware

from app.config import get_settings
from app.routers import auth, fix_jobs, fixes, health, projects, scans, teams
from app.security.middleware import CSRFMiddleware, RateLimiter, SecurityHeadersMiddleware

log = logging.getLogger("shipgate")

# The built web app (web/dist) is copied here in the Docker image.
WEB_DIST = Path(__file__).resolve().parent.parent / "web_dist"


def create_app() -> FastAPI:
    settings = get_settings()

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        pool = None
        if settings.run_worker and settings.env != "test":
            from app.scans.worker import WorkerPool

            pool = WorkerPool(settings.worker_threads)
            pool.start()
        yield
        if pool:
            pool.shutdown()

    app = FastAPI(
        lifespan=lifespan,
        title="Shipgate API",
        version="0.1.0",
        # Interactive docs only outside production.
        docs_url=None if settings.is_production else "/api/docs",
        redoc_url=None,
        openapi_url=None if settings.is_production else "/api/openapi.json",
    )
    app.state.auth_limiter = RateLimiter(settings.auth_rate_limit_per_minute)

    # Order matters: the last added runs first.
    app.add_middleware(CSRFMiddleware)
    app.add_middleware(SecurityHeadersMiddleware, hsts=settings.is_production)
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=settings.allowed_host_list)

    for router in (
        health.router,
        auth.router,
        teams.router,
        projects.router,
        scans.router,
        scans.ci,
        fixes.router,
        fix_jobs.router,
    ):
        app.include_router(router)

    @app.exception_handler(RequestValidationError)
    async def _validation_error(_req: Request, exc: RequestValidationError) -> JSONResponse:
        # Return field errors without echoing submitted values (passwords included).
        errors = [
            {"field": ".".join(str(p) for p in e["loc"][1:]), "message": e["msg"]}
            for e in exc.errors()
        ]
        return JSONResponse({"detail": "Invalid input", "errors": errors}, status_code=422)

    @app.exception_handler(Exception)
    async def _unhandled(_req: Request, exc: Exception) -> JSONResponse:
        log.exception("Unhandled error", exc_info=exc)
        return JSONResponse({"detail": "Something went wrong"}, status_code=500)

    _mount_web(app)
    return app


def _mount_web(app: FastAPI) -> None:
    """Serve the single-page web app from the same origin as the API."""
    if not (WEB_DIST / "index.html").is_file():
        return
    app.mount("/assets", StaticFiles(directory=WEB_DIST / "assets"), name="assets")
    index = WEB_DIST / "index.html"
    root = WEB_DIST.resolve()

    @app.get("/{path:path}", include_in_schema=False)
    async def spa(path: str) -> FileResponse:
        if path.startswith("api/"):
            raise HTTPException(404)
        candidate = (WEB_DIST / path).resolve()
        if path and candidate.is_file() and candidate.is_relative_to(root):
            return FileResponse(candidate)
        return FileResponse(index)


app = create_app()
