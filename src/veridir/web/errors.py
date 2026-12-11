import logging
from uuid import uuid4

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from veridir.errors import VeridirError

_MESSAGES = {
    400: "Bad request",
    401: "Authentication required",
    403: "Request forbidden",
    404: "Resource not found",
    405: "Method not allowed",
    409: "Request conflicts with current state",
    413: "Request exceeds the configured limit",
    422: "Request validation failed",
    429: "Too many requests",
    500: "Internal server error",
    503: "Service unavailable",
}
_CODES = {
    400: "bad_request",
    401: "authentication_required",
    403: "forbidden",
    404: "not_found",
    405: "method_not_allowed",
    413: "request_too_large",
    409: "conflict",
    422: "validation_error",
    429: "rate_limited",
    500: "internal_error",
    503: "service_unavailable",
}
_NOT_FOUND = {
    "INPUT_NOT_FOUND",
    "INPUT_UNSAFE",
    "JOB_NOT_FOUND",
    "EVIDENCE_NOT_FOUND",
    "REPORT_NOT_FOUND",
    "RUN_NOT_FOUND",
    "CASE_NOT_FOUND",
    "SNAPSHOT_NOT_FOUND",
    "EVALUATION_NOT_FOUND",
    "FINDING_NOT_FOUND",
}
_CONFLICT = {
    "IDEMPOTENCY_KEY_REUSED",
    "JOB_IN_PROGRESS",
    "EVALUATION_CHANGED",
    "REPORT_IDENTITY_CONFLICT",
}
logger = logging.getLogger("veridir.http")


def error_response(request: Request, status: int, code: str, message: str) -> JSONResponse:
    correlation_id = getattr(request.state, "http_request_id", None) or str(uuid4())
    request.state.http_request_id = correlation_id
    response = JSONResponse(
        status_code=status,
        content={"error": {"code": code, "message": message, "http_request_id": correlation_id}},
    )
    response.headers["X-Request-ID"] = correlation_id
    if status in {401, 403, 429} or request.url.path.startswith(("/v1", "/ui")):
        response.headers["Cache-Control"] = "no-store"
    return response


def public_error(exc: VeridirError | StarletteHTTPException) -> tuple[int, str, str]:
    if isinstance(exc, StarletteHTTPException):
        status = exc.status_code if exc.status_code in _MESSAGES else 500
        return status, _CODES[status], _MESSAGES[status]
    if exc.code == "AUTHENTICATION_REQUIRED":
        status = 401
    elif exc.code in {
        "INVALID_EVIDENCE_COORDINATES",
        "INVALID_PAGINATION_CURSOR",
        "PAGINATION_CURSOR_INVALID",
    }:
        status = 400 if exc.code == "INVALID_EVIDENCE_COORDINATES" else 422
    elif exc.code in {"EVIDENCE_LIMIT_EXCEEDED", "WINDOW_TOO_LARGE", "REQUEST_TOO_LARGE"}:
        status = 413
    elif exc.code == "REPORT_INTEGRITY_ERROR":
        status = 409
    elif exc.code in _NOT_FOUND or exc.code.endswith("_NOT_FOUND"):
        status = 404
    elif exc.code == "CSRF_INVALID":
        status = 403
    elif exc.code == "LOGIN_INVALID":
        status = 422
    elif exc.code in _CONFLICT or exc.code in {
        "COMPARISON_CASE_MISMATCH",
        "AGENT_APPROVAL_REQUIRED",
        "AGENT_VERIFICATION_INVALID",
        "AGENT_DECISION_INVALID",
    }:
        status = 409
    elif exc.code in {"AGENT_UNAVAILABLE", "AGENT_CONFIG_CHANGED", "provider_unavailable"}:
        status = 503
    elif exc.code == "AGENT_PROPOSAL_INVALID":
        status = 422
    elif exc.code in {"SNAPSHOT_CAPTURE_UNAVAILABLE", "WORKSPACE_LOCKED"}:
        status = 503
    elif exc.code.endswith("RATE_LIMITED"):
        status = 429
    elif exc.code in {"provider_unavailable", "provider_timeout", "connection_failed"}:
        status = 503
    elif exc.code.endswith(("_UNAVAILABLE", "_TIMEOUT")):
        status = 503
    else:
        status = 422
    code = "authentication_required" if status == 401 else exc.code
    if exc.code == "INPUT_KIND_UNSUPPORTED":
        return status, code, "Capture volatile evidence into a Mulder database before registration"
    return status, code, _MESSAGES[status]


def install_error_handlers(app: FastAPI) -> None:
    @app.exception_handler(StarletteHTTPException)
    async def http_error(request: Request, exc: StarletteHTTPException) -> JSONResponse:
        status = exc.status_code if exc.status_code in _MESSAGES else 500
        response = error_response(request, status, _CODES[status], _MESSAGES[status])
        if status == 401:
            response.headers["WWW-Authenticate"] = "Bearer"
        return response

    @app.exception_handler(RequestValidationError)
    async def validation_error(request: Request, exc: RequestValidationError) -> JSONResponse:
        return error_response(request, 422, _CODES[422], _MESSAGES[422])

    @app.exception_handler(VeridirError)
    async def domain_error(request: Request, exc: VeridirError) -> JSONResponse:
        status, code, message = public_error(exc)
        return error_response(request, status, code, message)

    @app.exception_handler(Exception)
    async def internal_error(request: Request, exc: Exception) -> JSONResponse:
        correlation_id = getattr(request.state, "http_request_id", str(uuid4()))
        request.state.http_request_id = correlation_id
        logger.error(
            "http_internal_error http_request_id=%s exception_type=%s",
            correlation_id,
            type(exc).__name__,
            exc_info=False,
        )
        return error_response(request, 500, _CODES[500], _MESSAGES[500])
