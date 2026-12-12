from datetime import UTC, timedelta
from urllib.parse import parse_qs, unquote_to_bytes

from fastapi import APIRouter, Request
from fastapi.responses import RedirectResponse, Response

from veridir.auth import IDLE_SECONDS, SESSION_COOKIE, client_address
from veridir.errors import VeridirError
from veridir.models import StrictModel
from veridir.web.auth import require_csrf

router = APIRouter()


class LoginResponse(StrictModel):
    csrf_token: str


async def _form_token(request: Request) -> str:
    content_length = request.headers.get("Content-Length")
    if content_length is not None:
        try:
            if int(content_length) > 4096:
                raise ValueError
        except ValueError:
            raise VeridirError("LOGIN_INVALID", "Login request is invalid") from None
    chunks: list[bytes] = []
    length = 0
    async for chunk in request.stream():
        length += len(chunk)
        if length > 4096:
            raise VeridirError("LOGIN_INVALID", "Login request is invalid")
        chunks.append(chunk)
    try:
        decoded = unquote_to_bytes(b"".join(chunks)).decode("utf-8")
        form = parse_qs(
            decoded,
            keep_blank_values=True,
            strict_parsing=True,
            max_num_fields=2,
        )
    except (UnicodeDecodeError, ValueError):
        raise VeridirError("AUTHENTICATION_REQUIRED", "Login request is invalid") from None
    token = form.get("token", [])
    if len(token) != 1:
        raise VeridirError("LOGIN_INVALID", "Login request is invalid")
    return token[0]


def assert_login_origin(request: Request) -> None:
    origin = request.headers.get("Origin")
    settings = request.app.state.settings
    host = f"[{settings.host}]" if ":" in settings.host else settings.host
    allowed_origin = f"http://{host}:{settings.port}"
    same_origin_metadata = (
        origin == "null"
        and request.headers.get("Sec-Fetch-Site") == "same-origin"
        and request.headers.get("Sec-Fetch-Mode") == "navigate"
        and request.headers.get("Host") == host + f":{settings.port}"
        and request.client is not None
        and request.client.host in {"127.0.0.1", "::1"}
    )
    if origin is not None and origin.rstrip("/") != allowed_origin and not same_origin_metadata:
        raise VeridirError("CSRF_INVALID", "Login origin is not allowed")


def wants_html_login(request: Request) -> bool:
    for item in request.headers.get("Accept", "").split(","):
        kind, *parameters = item.split(";")
        if kind.strip().lower() != "text/html":
            continue
        quality = next(
            (p.split("=", 1)[1].strip() for p in parameters if p.strip().startswith("q=")), "1"
        )
        try:
            return 0 < float(quality) <= 1
        except ValueError:
            return False
    return False


@router.post("/login", response_model=LoginResponse)
async def login(request: Request) -> Response:
    if wants_html_login(request):
        from veridir.web.ui import login_submit

        return await login_submit(request)
    assert_login_origin(request)
    content_type = request.headers.get("Content-Type", "").partition(";")[0].strip().lower()
    if content_type != "application/x-www-form-urlencoded":
        raise VeridirError("LOGIN_INVALID", "Login request is invalid")
    token = await _form_token(request)
    session = request.app.state.auth.login(client_address(request), token)
    if session is None:
        raise VeridirError("AUTHENTICATION_REQUIRED", "Authentication failed")
    raw_token = session.raw_token
    assert raw_token is not None
    csrf = session.csrf_token
    response = Response(
        content=LoginResponse(csrf_token=csrf).model_dump_json(),
        media_type="application/json",
    )
    response.set_cookie(
        SESSION_COOKIE,
        raw_token,
        max_age=IDLE_SECONDS,
        expires=request.app.state.settings.clock().astimezone(UTC)
        + timedelta(seconds=IDLE_SECONDS),
        path="/",
        secure=False,
        httponly=True,
        samesite="strict",
    )
    response.headers["Cache-Control"] = "no-store"
    return response


@router.post("/logout", status_code=204)
def logout(request: Request) -> Response:
    require_csrf(request)
    request.app.state.auth.revoke_session(request.cookies[SESSION_COOKIE])
    response = (
        RedirectResponse("/login", status_code=303)
        if wants_html_login(request)
        else Response(status_code=204)
    )
    response.delete_cookie(SESSION_COOKIE, path="/", httponly=True, samesite="strict")
    response.headers["Cache-Control"] = "no-store"
    return response
