from __future__ import annotations

import logging
import threading
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Annotated
from uuid import uuid4

from fastapi import Depends, FastAPI, Request, Response
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint

from veridir import __version__
from veridir.auth import AuthService, Session
from veridir.errors import VeridirError
from veridir.jobs import JobQueue
from veridir.models import StrictModel
from veridir.settings import Settings
from veridir.store import SCHEMA_VERSION
from veridir.web.auth import api_principal, ui_session
from veridir.web.errors import error_response, install_error_handlers, public_error
from veridir.web.mutation_routes import router as mutation_router
from veridir.web.read_routes import CursorCodec
from veridir.web.read_routes import router as read_router
from veridir.web.routes import router

_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "X-Frame-Options": "DENY",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    "Content-Security-Policy": (
        "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; "
        "object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
    ),
}
logger = logging.getLogger("veridir.worker")


class Health(StrictModel):
    version: str


class Readiness(StrictModel):
    ready: bool
    schema_version: int


def create_app(settings: Settings) -> FastAPI:
    auth = AuthService(settings)
    auth._assert_bootstrapped()

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        if not settings.worker_enabled:
            try:
                yield
            finally:
                auth.close()
            return
        stop = threading.Event()

        last_expiry = 0.0

        def expire_if_due() -> None:
            nonlocal last_expiry
            now = settings.clock().timestamp()
            if now - last_expiry >= 60:
                auth.expire_sessions()
                last_expiry = now

        def work_once() -> None:
            app.state.queue.run_worker_once(stop_event=stop)
            expire_if_due()

        def work() -> None:
            while not stop.is_set():
                try:
                    work_once()
                except Exception as exc:
                    logger.error("job_worker_error exception_type=%s", type(exc).__name__)
                stop.wait(1.0)

        thread = threading.Thread(
            target=work,
            name="veridir-worker",
            daemon=False,
        )

        app.state.worker_stop = stop
        app.state.worker_tick = expire_if_due
        app.state.worker_work_once = work_once
        app.state.worker_thread = thread
        app.state.worker_queue = app.state.queue
        thread.start()
        try:
            yield
        finally:
            stop.set()
            thread.join()
            auth.close()

    app = FastAPI(
        title="VERIDIR",
        version=__version__,
        openapi_url=None,
        docs_url=None,
        redoc_url=None,
        lifespan=lifespan,
    )
    app.state.settings = settings
    app.state.auth = auth
    app.state.workspace = auth.workspace
    app.state.queue = JobQueue(auth.workspace)
    install_error_handlers(app)

    class CorrelationAndSecurityMiddleware(BaseHTTPMiddleware):
        async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
            request.state.http_request_id = str(uuid4())
            try:
                if request.url.path == "/v1" or request.url.path.startswith("/v1/"):
                    api_principal(request)
                elif request.url.path == "/ui" or request.url.path.startswith("/ui/"):
                    ui_session(request)
                response = await call_next(request)
            except Exception as exc:
                if isinstance(exc, (VeridirError, StarletteHTTPException)):
                    status, code, message = public_error(exc)
                    response = error_response(request, status, code, message)
                else:
                    logger.error(
                        "http_internal_error http_request_id=%s exception_type=%s",
                        request.state.http_request_id,
                        type(exc).__name__,
                        exc_info=False,
                    )
                    response = JSONResponse(
                        status_code=500,
                        content={
                            "error": {
                                "code": "internal_error",
                                "message": "Internal server error",
                                "http_request_id": request.state.http_request_id,
                            }
                        },
                    )
            for header, value in _HEADERS.items():
                response.headers[header] = value
            response.headers["X-Request-ID"] = request.state.http_request_id
            if request.url.path.startswith(("/v1", "/ui", "/login", "/logout")):
                response.headers["Cache-Control"] = "no-store"
            return response

    app.add_middleware(CorrelationAndSecurityMiddleware)
    app.include_router(router)
    app.state.pagination = CursorCodec(app.state.workspace)

    @app.get("/health", response_model=Health)
    def health() -> Health:
        return Health(version=__version__)

    @app.get("/ready", response_model=Readiness)
    def ready() -> Readiness:
        with auth.workspace.store.connect() as connection:
            connection.execute("SELECT 1").fetchone()
        return Readiness(ready=True, schema_version=SCHEMA_VERSION)

    @app.get("/ui/cases")
    def case_page(session: Annotated[Session, Depends(ui_session)]) -> dict[str, str]:
        assert session.raw_token is None
        return {"message": "No cases registered"}
    @app.get("/ui/operator")
    def operator(session: Annotated[Session, Depends(ui_session)]) -> dict[str, str]:
        assert session.raw_token is None
        return {"operator": "local"}

    app.include_router(mutation_router)
    app.include_router(read_router)
    api_routes = app.router.routes[-2:]
    del app.router.routes[-2:]
    app.router.routes[:0] = api_routes
    return app
