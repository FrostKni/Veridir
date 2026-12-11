from __future__ import annotations

import logging
import threading
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from uuid import uuid4

from fastapi import FastAPI, Request, Response
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint

from veridir import __version__
from veridir.auth import AuthService
from veridir.errors import VeridirError
from veridir.jobs import JobQueue
from veridir.models import StrictModel
from veridir.settings import Settings
from veridir.store import SCHEMA_VERSION
from veridir.web.auth import api_principal, ui_session
from veridir.web.benchmark_routes import router as benchmark_router
from veridir.web.comparison_routes import router as comparison_router
from veridir.web.errors import error_response, install_error_handlers, public_error
from veridir.web.feature_ui import router as feature_ui_router
from veridir.web.investigation_routes import router as investigation_router
from veridir.web.mutation_routes import router as mutation_router
from veridir.web.read_routes import CursorCodec
from veridir.web.read_routes import router as read_router
from veridir.web.routes import router, wants_html_login
from veridir.web.schedule_routes import router as schedule_router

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
        last_scheduled = 0.0

        def expire_if_due() -> None:
            nonlocal last_expiry
            now = settings.clock().timestamp()
            if now - last_expiry >= 60:
                auth.expire_sessions()
                last_expiry = now

        def work_once() -> None:
            nonlocal last_scheduled
            now = settings.clock()
            if now.timestamp() - last_scheduled >= 60:
                app.state.queue.run_scheduler_once(now=now)
                last_scheduled = now.timestamp()
            app.state.queue.run_worker_once(now=now, stop_event=stop)
            expire_if_due()

        def work() -> None:
            recovered = False
            while not stop.is_set():
                try:
                    if not recovered:
                        app.state.queue.recover()
                        recovered = True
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
    from veridir.agent_proposals import AgentProposalService, execute_agent_job

    app.state.agent_service = AgentProposalService(app.state.workspace, settings)
    app.state.queue.agent_service = app.state.agent_service
    app.state.queue.agent_executor = lambda queue, job: execute_agent_job(
        queue, job, app.state.agent_service
    )
    install_error_handlers(app)

    class CorrelationAndSecurityMiddleware(BaseHTTPMiddleware):
        async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
            request.state.http_request_id = str(uuid4())
            try:
                if request.url.path == "/v1" or request.url.path.startswith("/v1/"):
                    api_principal(request)
                elif (
                    request.url.path in {"/login", "/ui/login"}
                    and request.method == "POST"
                    and wants_html_login(request)
                ):
                    pass
                elif request.url.path == "/ui" or request.url.path.startswith("/ui/"):
                    ui_session(request)
                elif request.method == "POST" and request.url.path == "/logout":
                    from veridir.web.ui import prepare_auth_form

                    await prepare_auth_form(request)
                response = await call_next(request)
            except Exception as exc:
                if isinstance(exc, (VeridirError, StarletteHTTPException)):
                    status, code, message = public_error(exc)
                    if request.url.path == "/v1" or request.url.path.startswith("/v1/"):
                        response = error_response(request, status, code, message)
                    else:
                        from veridir.web.ui import render_error

                        response = render_error(request, status, message)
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
    from pathlib import Path

    from fastapi.staticfiles import StaticFiles

    from veridir.web.ui import router as ui_router

    static = Path(__file__).with_name("static")
    app.mount("/static", StaticFiles(directory=static), name="static")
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


    app.include_router(mutation_router)
    app.include_router(read_router)
    app.include_router(comparison_router)
    app.include_router(investigation_router)
    app.include_router(benchmark_router)
    app.include_router(schedule_router)
    app.include_router(feature_ui_router)
    from veridir.web.agent_routes import router as agent_router
    from veridir.web.agent_routes import ui_router as agent_ui_router

    app.include_router(agent_router)
    app.include_router(agent_ui_router)
    app.include_router(ui_router)
    return app
