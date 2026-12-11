import logging
from pathlib import Path
from uuid import UUID

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient
from pydantic import BaseModel, StrictStr

from veridir.auth import AuthService
from veridir.errors import VeridirError
from veridir.settings import Settings
from veridir.web.app import create_app

SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "X-Frame-Options": "DENY",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    "Content-Security-Policy": (
        "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; "
        "object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
    ),
}


@pytest.fixture
def app(tmp_path: Path):
    settings = Settings(root=tmp_path / "control", operator_root=tmp_path, worker_enabled=False)
    with AuthService.create_workspace(settings) as auth:
        assert auth.bootstrap()
    return create_app(settings)


def test_http_correlation_matches_header_body(app) -> None:
    with TestClient(app) as client:
        response = client.get("/_does-not-exist")
    correlation = response.json()["error"]["http_request_id"]
    assert response.headers["X-Request-ID"] == correlation
    assert str(UUID(correlation)) == correlation
    assert response.json()["error"] == {
        "code": "not_found",
        "message": "Resource not found",
        "http_request_id": correlation,
    }


@pytest.mark.parametrize(
    ("code", "status", "public_code", "message"),
    [
        (401, 401, "authentication_required", "Authentication required"),
        (403, 403, "forbidden", "Request forbidden"),
        (404, 404, "not_found", "Resource not found"),
        (409, 409, "conflict", "Request conflicts with current state"),
        (429, 429, "rate_limited", "Too many requests"),
        (503, 503, "service_unavailable", "Service unavailable"),
    ],
)
def test_http_errors_have_fixed_envelope(app, code: int, status: int, public_code: str, message: str) -> None:  # noqa: E501
    @app.get(f"/_test-http-{code}")
    def fail() -> None:
        raise HTTPException(status_code=code, detail="do-not-echo-this-provider-value")

    with TestClient(app) as client:
        response = client.get(f"/_test-http-{code}")
    assert response.status_code == status
    assert response.json()["error"]["code"] == public_code
    assert response.json()["error"]["message"] == message
    assert "do-not-echo" not in response.text


@pytest.mark.parametrize(
    ("code", "status"),
    [
        ("INPUT_NOT_FOUND", 404),
        ("IDEMPOTENCY_KEY_REUSED", 409),
        ("EVALUATION_CHANGED", 409),
        ("PAGINATION_CURSOR_INVALID", 422),
        ("LOGIN_RATE_LIMITED", 429),
        ("provider_unavailable", 503),
    ],
)
def test_veridir_errors_map_without_leaking_details(app, code: str, status: int) -> None:
    @app.get("/_test-domain-error")


    def fail() -> None:
        raise VeridirError(code, "/secret/path and secret-provider-detail")

    with TestClient(app) as client:
        response = client.get("/_test-domain-error")
    assert response.status_code == status
    assert response.json()["error"]["code"] == code
    assert "secret" not in response.text


def test_validation_omits_invalid_secret_values(app) -> None:
    class Payload(BaseModel):
        name: StrictStr

    @app.post("/_test-validation")
    def validated(payload: Payload) -> Payload:
        return payload

    with TestClient(app) as client:
        response = client.post("/_test-validation", json={"name": 42, "secret": "bearer-secret"})
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "validation_error"
    assert response.json()["error"]["message"] == "Request validation failed"
    assert "bearer-secret" not in response.text
    assert "details" not in response.text and "input" not in response.text


def test_unknown_incident_logs_only_correlation_and_exception_type(app, caplog: pytest.LogCaptureFixture) -> None:  # noqa: E501
    @app.get("/_test-incident")
    def incident() -> None:
        raise RuntimeError("sensitive provider body and paths")


    caplog.set_level(logging.ERROR)
    with TestClient(app, raise_server_exceptions=False) as client:
        response = client.get("/_test-incident")
    assert response.status_code == 500
    assert response.json()["error"]["code"] == "internal_error"
    assert response.json()["error"]["message"] == "Internal server error"
    assert "sensitive" not in response.text
    assert "sensitive" not in caplog.text
    assert "Traceback" not in caplog.text
    assert "RuntimeError" in caplog.text
    assert response.headers["X-Request-ID"] in caplog.text


def test_security_headers_no_cors_no_hsts_on_every_response(app) -> None:
    with TestClient(app) as client:
        responses = [client.get("/health"), client.get("/no-such-resource")]
        authenticated = client.get("/v1/cases", headers={"Authorization": "Bearer " + str(app.state.auth.bootstrap() or "")})  # noqa: E501
        responses.append(authenticated)
    for response in responses:
        for header, expected in SECURITY_HEADERS.items():
            assert response.headers.get(header) == expected
        assert "Strict-Transport-Security" not in response.headers
        assert "Access-Control-Allow-Origin" not in response.headers
        assert response.headers["X-Request-ID"]
        if response.status_code == 401:
            assert response.headers["Cache-Control"] == "no-store"
    assert responses[0].headers.get("Cache-Control") != "no-store"
