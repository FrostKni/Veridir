import hashlib
import hmac
import json
from datetime import UTC, datetime, timedelta
from email.utils import parsedate_to_datetime
from pathlib import Path

import pytest
from click.testing import CliRunner
from fastapi import HTTPException
from fastapi.testclient import TestClient

from veridir.auth import AuthService
from veridir.cli import cli
from veridir.settings import Settings, default_root
from veridir.web.app import create_app


@pytest.fixture
def token_and_app(tmp_path: Path) -> tuple[str, object]:
    settings = Settings(root=tmp_path / "control", operator_root=tmp_path, worker_enabled=False)
    with AuthService.create_workspace(settings) as auth:
        token = auth.bootstrap()
    assert token is not None
    return token, create_app(settings)


def test_default_root_and_serve_settings(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.delenv("VERIDIR_HOME", raising=False)
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    assert default_root() == tmp_path / "state" / "veridir"
    monkeypatch.setenv("VERIDIR_HOME", str(tmp_path / "absolute-control"))
    assert default_root() == tmp_path / "absolute-control"
    monkeypatch.setenv("VERIDIR_HOME", "relative-control")
    with pytest.raises(ValueError, match="absolute"):
        default_root()
    settings = Settings(root=tmp_path / "control", operator_root=tmp_path)
    assert (settings.host, settings.port) == ("127.0.0.1", 8000)
    assert Settings(root=tmp_path / "control", host="::1").host == "::1"
    for host in ("localhost", "0.0.0.0", "192.0.2.1"):
        with pytest.raises(ValueError):
            Settings(root=tmp_path / "control", host=host)


def test_bootstrap_is_one_time_and_stores_only_argon2_hash(tmp_path: Path) -> None:
    settings = Settings(root=tmp_path / "control", operator_root=tmp_path, worker_enabled=False)
    with AuthService.create_workspace(settings) as auth:
        token = auth.bootstrap()
        assert token is not None and len(token) >= 32
    config_path = auth.workspace.root / "config.json"
    serialized = config_path.read_text()
    assert token not in serialized
    assert "root_token_argon2" in serialized
    assert "$argon2id$" in serialized
    assert config_path.stat().st_mode & 0o777 == 0o600
    assert auth.bootstrap() is None
    app = create_app(settings)
    assert isinstance(app.state.auth, AuthService)
    assert auth.workspace.root == settings.root


def test_startup_refuses_unconfigured_authentication(tmp_path: Path) -> None:
    with pytest.raises(RuntimeError, match="authentication is not configured"):
        create_app(Settings(root=tmp_path / "control", operator_root=tmp_path, worker_enabled=False))  # noqa: E501


def test_api_requires_bearer_and_never_accepts_browser_cookie(
    token_and_app: tuple[str, object],
) -> None:
    token, app = token_and_app
    with TestClient(app) as client:
        anonymous = client.get("/v1/cases")
        assert anonymous.status_code == 401
        client.cookies.set("veridir_session", token)
        cookie_only = client.get("/v1/cases")
        client.cookies.clear()
        assert cookie_only.status_code == 401
        malformed = client.get("/v1/cases", headers={"Authorization": f"Token {token}"})
        assert malformed.status_code == 401
        valid = client.get("/v1/cases", headers={"Authorization": f"Bearer {token}"})
        assert valid.status_code == 200
        assert valid.json() == {"cases": [], "next_after": None}
    expected = anonymous.json()
    expected["error"].pop("http_request_id")
    for response in (anonymous, cookie_only, malformed):
        body = response.json()
        body["error"].pop("http_request_id")
        assert body == expected
    assert anonymous.json()["error"]["code"] == "authentication_required"


def test_login_cookie_csrf_logout_and_strict_ui_boundary(
    token_and_app: tuple[str, object],
) -> None:
    token, app = token_and_app
    with TestClient(app) as client:
        denied = client.post("/login", data={"token": token}, headers={"Origin": "https://attacker.invalid"})  # noqa: E501
        assert denied.status_code == 403
        hostile_authority = client.post(
            "/login",
            data={"token": token},
            headers={"Host": "attacker.invalid", "Origin": "http://attacker.invalid"},
        )
        assert hostile_authority.status_code == 403
        spoofed_opaque = client.post(
            "/login",
            data={"token": token},
            headers={
                "Host": "attacker.invalid",
                "Origin": "null",
                "Sec-Fetch-Site": "same-origin",
            },
        )
        assert spoofed_opaque.status_code == 403
        same_origin = client.post(
            "/login",
            data={"token": token},
            headers={"Host": "attacker.invalid", "Origin": "http://127.0.0.1:8000"},
        )
        assert same_origin.status_code == 200
        client.cookies.clear()
        same_origin = client.post(
            "/login", data={"token": token}, headers={"Origin": "http://127.0.0.1:8000"}
        )
        assert same_origin.status_code == 200
        client.cookies.clear()
        assert client.post(
            "/login", content=token.encode(), headers={"Content-Type": "text/plain"}
        ).status_code == 422
        response = client.post("/login", data={"token": token})
        assert response.status_code == 200
        assert response.json()["csrf_token"]
        csrf = response.json()["csrf_token"]
        cookie = response.headers["set-cookie"].lower()
        assert "httponly" in cookie
        assert "samesite=strict" in cookie
        assert "path=/" in cookie
        assert "max-age=43200" in cookie
        assert "secure" not in cookie
        assert client.get("/ui/cases").status_code == 200
        client.cookies.clear()
        assert client.get("/ui/cases").status_code == 401
        assert client.get(
            "/ui/cases", headers={"Authorization": f"Bearer {token}"}
        ).status_code == 401
        assert client.post("/logout").status_code == 401
        response = client.post("/login", data={"token": token})
        csrf = response.json()["csrf_token"]
        assert client.post("/logout", headers={"X-CSRF-Token": "invalid"}).status_code == 403
        assert client.post("/logout", headers={"X-CSRF-Token": csrf}).status_code == 204
        assert client.get("/ui/cases").status_code == 401
        with client.stream("POST", "/login", content=b"token=" + token.encode() + b"&extra=" + b"x" * 5000) as too_large:  # noqa: E501
            assert too_large.status_code == 422
        assert client.get("/v1/cases", headers={"Authorization": f"Bearer {token}"}).status_code == 200  # noqa: E501
        wrong = client.get("/v1/cases", headers={"Authorization": "Bearer wrong"})
        assert wrong.status_code == 401
        assert wrong.json()["error"]["code"] == "authentication_required"
        assert "wrong" not in wrong.text


def test_login_failures_have_safe_uniform_errors(
    token_and_app: tuple[str, object],
) -> None:
    token, app = token_and_app
    with TestClient(app) as client:
        malformed = client.post("/login", data={"not_token": "anything"})
        wrong = client.post("/login", data={"token": "not-the-token"})
        empty = client.post("/login", data={"token": ""})
    assert malformed.status_code == 422
    assert wrong.status_code == empty.status_code == 401
    bodies = [response.json() for response in (wrong, empty)]
    for body in bodies:
        body["error"].pop("http_request_id")
    assert bodies[0] == bodies[1]
    assert "not-the-token" not in wrong.text


def test_malformed_credentials_never_escape_input_or_reach_internal_error(
    token_and_app: tuple[str, object], caplog: pytest.LogCaptureFixture
) -> None:
    token, app = token_and_app
    caplog.set_level("ERROR")
    with TestClient(app, raise_server_exceptions=False) as client:
        login = client.post(
            "/login",
            content=b"token=%FF",
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        api = client.get(
            "/v1/cases", headers={b"Authorization": b"Bearer " + bytes([255])}
        )
    assert login.status_code == 401
    assert api.status_code == 401
    assert login.json()["error"]["code"] == "authentication_required"
    assert api.json()["error"]["code"] == "authentication_required"
    assert "Traceback" not in caplog.text
    assert "do_not_echo" not in caplog.text


def test_every_unknown_api_and_ui_path_requires_correct_auth_scheme(
    token_and_app: tuple[str, object],
) -> None:
    token, app = token_and_app
    with TestClient(app) as client:
        assert client.get("/v1/not-a-route").status_code == 401
        assert client.get("/ui/not-a-route").status_code == 401
        authorized_not_found = client.post(
            "/v1/cases/not-a-route", headers={"Authorization": f"Bearer {token}"}
        )
        assert authorized_not_found.status_code == 404
        client.post("/login", data={"token": token})
        assert client.get("/ui/not-a-route").status_code == 404
        bearer_on_ui = client.get(
            "/ui/not-a-route", headers={"Authorization": f"Bearer {token}"}
        )
        assert bearer_on_ui.status_code == 401


def test_persistent_login_bucket_fifth_failure_locks_for_fifteen_minutes(tmp_path: Path) -> None:
    current = datetime(2026, 12, 11, tzinfo=UTC)
    settings = Settings(
        root=tmp_path / "control",
        operator_root=tmp_path,
        worker_enabled=False,
        clock=lambda: current,
    )
    with AuthService.create_workspace(settings) as auth:
        token = auth.bootstrap()
    assert token is not None
    with TestClient(create_app(settings)) as client:
        for expected in (401, 401, 401, 401, 429):
            assert client.post("/login", data={"token": "wrong"}).status_code == expected
        assert client.post("/login", data={"token": token}).status_code == 429
        current += timedelta(minutes=15, seconds=1)
        assert client.post("/login", data={"token": token}).status_code == 200


def test_session_expires_after_twelve_idle_hours_and_tokens_are_hashed(tmp_path: Path) -> None:
    current = datetime(2026, 12, 11, tzinfo=UTC)
    settings = Settings(root=tmp_path / "control", operator_root=tmp_path, worker_enabled=False, clock=lambda: current)  # noqa: E501
    with AuthService.create_workspace(settings) as auth:
        token = auth.bootstrap()
    assert token is not None
    with TestClient(create_app(settings)) as client:
        response = client.post("/login", data={"token": token})
        raw_expiry = response.headers["set-cookie"].split("expires=")[1].split(";")[0]
        expires = parsedate_to_datetime(raw_expiry)
        assert expires == current + timedelta(hours=12)
        csrf = response.json()["csrf_token"]
        raw_session = client.cookies["veridir_session"]
        with client.app.state.workspace.store.connect() as connection:
            row = connection.execute("SELECT * FROM sessions").fetchone()
        assert raw_session not in dict(row).values()
        assert csrf not in dict(row).values()
        assert hmac.compare_digest(
            row["token_sha256"], hashlib.sha256(raw_session.encode()).hexdigest()
        )
        current += timedelta(hours=11)
        assert client.get("/ui/cases").status_code == 200
        with client.app.state.workspace.store.connect() as connection:
            renewed = connection.execute("SELECT expires_at FROM sessions").fetchone()
        current = datetime.fromisoformat(renewed["expires_at"]) + timedelta(seconds=1)
        assert client.get("/ui/cases").status_code == 401
        assert hmac.compare_digest(row["csrf_sha256"], hashlib.sha256(csrf.encode()).hexdigest())


def test_serve_rejects_non_loopback_before_uvicorn_and_bootstraps_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import uvicorn

    import veridir.cli as cli_module

    calls: list[object] = []
    monkeypatch.setattr(uvicorn, "run", lambda *args, **kwargs: calls.append((args, kwargs)))
    monkeypatch.setattr(cli_module.webbrowser, "open", lambda url: calls.append(url))
    runner = CliRunner()
    for host in ("0.0.0.0", "localhost", "192.0.2.4"):
        rejected = runner.invoke(cli, ["serve", "--root", str(tmp_path / host), "--host", host])
        assert rejected.exit_code != 0
    assert calls == []
    result = runner.invoke(cli, ["serve", "--root", str(tmp_path / "control"), "--open"])
    assert result.exit_code == 0, result.output
    token = next(line for line in result.output.splitlines() if line.startswith("Bootstrap token: "))  # noqa: E501
    assert str(tmp_path) not in result.output
    assert "http://127.0.0.1:8000" in result.output
    assert len(calls) == 2
    assert calls[0] == "http://127.0.0.1:8000"
    kwargs = calls[1][1]
    assert kwargs["reload"] is False and kwargs["workers"] == 1
    first = json.loads((tmp_path / "control" / "config.json").read_text())["auth"]["root_token_argon2"]  # noqa: E501
    again = runner.invoke(cli, ["serve", "--root", str(tmp_path / "control")])
    assert again.exit_code == 0
    assert token not in again.output
    assert "Bootstrap token:" not in again.output
    assert json.loads((tmp_path / "control" / "config.json").read_text())["auth"]["root_token_argon2"] == first  # noqa: E501


def test_worker_uses_stop_event_and_revokes_expired_sessions_without_request(
    tmp_path: Path,
) -> None:
    current = datetime(2026, 12, 11, tzinfo=UTC)
    settings = Settings(
        root=tmp_path / "control",
        operator_root=tmp_path,
        worker_enabled=True,
        clock=lambda: current,
    )
    with AuthService.create_workspace(settings) as auth:
        token = auth.bootstrap()
        assert token is not None
    with TestClient(create_app(settings)) as client:
        client.post("/login", data={"token": token})
        current += timedelta(hours=13)
        client.app.state.worker_tick()
        with client.app.state.workspace.store.connect() as connection:
            assert connection.execute(
                "SELECT revoked_at FROM sessions WHERE revoked_at IS NULL"
            ).fetchone() is None
        assert client.get("/ui/cases").status_code == 401
        client.app.state.worker_stop.set()
        client.app.state.worker_thread.join(timeout=5)
        assert not client.app.state.worker_thread.is_alive()
        client.app.state.worker_stop.clear()
        tick_seen: list[bool] = []
        client.app.state.worker_queue.run_worker_once = lambda **kwargs: (
            tick_seen.append(kwargs["stop_event"].is_set())
        )
        client.app.state.worker_work_once()
        assert tick_seen == [False]
    assert client.app.state.queue.stop_event is None


def test_lifespan_starts_one_queue_worker_only_when_enabled(tmp_path: Path) -> None:
    settings = Settings(root=tmp_path / "control", operator_root=tmp_path, worker_enabled=True)
    with AuthService.create_workspace(settings) as auth:
        assert auth.bootstrap()
    with TestClient(create_app(settings)) as client:
        assert client.app.state.worker_thread.is_alive()
        assert client.app.state.queue is client.app.state.worker_queue
    assert not client.app.state.worker_thread.is_alive()


def test_health_and_ready_have_no_configuration_secrets(token_and_app: tuple[str, object]) -> None:
    token, app = token_and_app
    with TestClient(app) as client:
        assert client.get("/health").json() == {"version": "0.1.0"}
        assert client.get("/ready").json() == {"ready": True, "schema_version": 1}
        assert client.get("/docs").status_code == 404
        assert client.get("/openapi.json").status_code == 404
        # Task 4 test-only route avoids adding a real product endpoint.
        @client.app.get("/_test-forbidden", dependencies=[])
        def forbidden() -> None:
            raise HTTPException(status_code=403)
        assert client.get("/_test-forbidden").status_code == 403
