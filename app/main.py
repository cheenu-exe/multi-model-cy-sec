"""FastAPI application: authentication, rate limiting, errors, logging, routers."""

import fcntl
import time
from collections import deque
from contextlib import asynccontextmanager

from fastapi import APIRouter, Depends, FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as HTTPError

from app import __version__
from app.api import agents, evidence, findings, health, jobs, model, reports, system
from app.config import get_settings
from app.database.database import init_db
from app.orchestrator import manager
from app.security.audit import logger, setup_logging
from app.security.authentication import require_api_key
from app.workers.job_worker import worker

MAX_BODY = 64_000


def error(status: int, message, **extra):
    return JSONResponse({"error": {"code": status, "message": message, **extra}}, status_code=status)


def create_app(start_worker: bool = True) -> FastAPI:
    s = get_settings()

    @asynccontextmanager
    async def lifespan(app):
        setup_logging()
        s.data_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        with (s.data_dir / "server.lock").open("a") as handle:
            try:
                fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise RuntimeError("Another PARS instance owns this data folder") from None
            init_db()
            manager.register_agents()
            if start_worker:
                worker.start()
            try:
                yield
            finally:
                if start_worker:
                    worker.stop()

    app = FastAPI(
        title="PARS · Personal AI Red Team Server",
        version=__version__,
        lifespan=lifespan,
        docs_url="/docs" if s.docs_enabled else None,
        redoc_url=None,
        openapi_url="/openapi.json" if s.docs_enabled else None,
    )
    hits: dict[str, deque] = {}

    @app.middleware("http")
    async def guard(request: Request, call_next):
        started = time.monotonic()
        client = request.client.host if request.client else "?"
        length = request.headers.get("content-length")
        if request.method in ("POST", "PUT", "PATCH"):
            if length is None:
                return error(411, "Content-Length required")
            if length and (
                len(length) > 9 or not length.isascii() or not length.isdigit() or int(length) > MAX_BODY
            ):
                return error(413, "Request body too large")
        if request.url.path != "/health":
            if len(hits) > 5000:
                hits.clear()
            window = hits.setdefault(client, deque())
            while window and window[0] < started - 60:
                window.popleft()
            if len(window) >= s.rate_limit:
                return error(429, "Rate limit exceeded")
            window.append(started)
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Cache-Control"] = "no-store"
        logger.info(
            "request client=%s %s %r status=%s ms=%d",
            client,
            request.method,
            getattr(request.scope.get("route"), "path", "unknown"),
            response.status_code,
            (time.monotonic() - started) * 1000,
        )
        return response

    if s.cors_origins:
        app.add_middleware(
            CORSMiddleware,
            allow_origins=s.cors_origins,
            allow_methods=["GET", "POST"],
            allow_headers=["X-API-Key", "Authorization", "Content-Type"],
        )

    app.add_exception_handler(HTTPError, lambda r, e: error(e.status_code, e.detail))
    app.add_exception_handler(manager.JobError, lambda r, e: error(e.status_code, str(e)))
    app.add_exception_handler(
        RequestValidationError,
        lambda r, e: error(
            422,
            "Invalid request",
            details=[{"field": ".".join(map(str, x["loc"])), "message": x["msg"]} for x in e.errors()],
        ),
    )
    app.add_exception_handler(Exception, lambda r, e: error(500, "Internal server error"))

    app.include_router(health.router)
    api = APIRouter(prefix="/api/v1", dependencies=[Depends(require_api_key)])
    for module in (system, agents, jobs, findings, evidence, reports, model):
        api.include_router(module.router)
    app.include_router(api)
    return app


app = create_app()
