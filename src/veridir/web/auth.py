from typing import Literal, cast

from fastapi import Request

from veridir.auth import SESSION_COOKIE, AuthService, Session
from veridir.errors import VeridirError


def api_principal(request: Request) -> Literal["local"]:
    authorization = request.headers.get("Authorization")
    if authorization is None or not authorization.startswith("Bearer "):
        raise VeridirError("AUTHENTICATION_REQUIRED", "Bearer authentication required")
    token = authorization.removeprefix("Bearer ")
    if not request.app.state.auth.verify_root_token(token):
        raise VeridirError("AUTHENTICATION_REQUIRED", "Bearer authentication required")
    return "local"


def ui_session(request: Request) -> Session:
    if request.headers.get("Authorization") is not None:
        raise VeridirError("AUTHENTICATION_REQUIRED", "Browser authentication required")
    raw_token = request.cookies.get(SESSION_COOKIE)
    session = (
        request.app.state.auth.authenticate_session(raw_token) if raw_token is not None else None
    )
    if session is None:
        raise VeridirError("AUTHENTICATION_REQUIRED", "Browser authentication required")
    request.state.session = session
    return cast(Session, session)


def require_csrf(request: Request, supplied: str | None = None) -> None:
    session = ui_session(request)
    token = supplied if supplied is not None else request.headers.get("X-CSRF-Token", "")
    if not token:
        prepared = getattr(request.state, "prepared_form", None)
        if prepared is not None:
            token = str(prepared.get("csrf_token", ""))
    if not token or not request.app.state.auth.validate_csrf(session, token):
        raise VeridirError("CSRF_INVALID", "CSRF validation failed")


def auth_service(request: Request) -> AuthService:
    return cast(AuthService, request.app.state.auth)
