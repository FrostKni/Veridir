# ruff: noqa: F401, F811
import asyncio
from concurrent.futures import ThreadPoolExecutor

import httpx
from fastapi.testclient import TestClient

from tests.test_auth import token_and_app as auth_fixture
from veridir.auth import Session
from veridir.web.ui import case_parts


def test_html_form_logout_and_json_issued_csrf_remain_valid(auth_fixture) -> None:
    token, app = auth_fixture
    with TestClient(app) as client:
        response = client.post("/login", data={"token": token})
        csrf = response.json()["csrf_token"]
        assert client.get("/ui/cases").status_code == 200
        assert client.post("/logout", data={"csrf_token": csrf}).status_code == 204
        assert client.get("/ui/cases").status_code == 401
        csrf = client.post("/login", data={"token": token}).json()["csrf_token"]
        assert client.get("/ui/cases").status_code == 200
        assert client.post("/logout", headers={"X-CSRF-Token": csrf}).status_code == 204
        assert client.get("/ui/cases").status_code == 401
        csrf = client.post("/login", data={"token": token}).json()["csrf_token"]
        assert client.get("/ui/cases").status_code == 200
        logout = client.post(
            "/logout",
            data={"csrf_token": csrf},
            headers={"Accept": "text/html"},
            follow_redirects=False,
        )
        assert logout.status_code == 303 and logout.headers["location"] == "/login"
        assert client.get("/ui/cases").status_code == 401


def test_concurrent_fresh_html_csrf_render_is_single_token(auth_fixture) -> None:
    token, app = auth_fixture
    session = app.state.auth.login("127.0.0.1", token)
    assert session is not None
    from threading import Barrier

    from veridir.auth import _sha256

    app.state.auth._csrf_tokens.pop(session.id)

    with app.state.workspace.store.connect() as connection:
        connection.execute("UPDATE sessions SET csrf_sha256=?", (_sha256(""),))
    anonymous = Session(session.id, "")
    barrier = Barrier(4)

    def generate(_):
        barrier.wait(timeout=5)
        return app.state.auth.csrf_token(anonymous)

    with ThreadPoolExecutor(max_workers=4) as executor:
        tokens = list(executor.map(generate, range(4)))
    assert tokens == [tokens[0]] * 4
    assert app.state.auth.validate_csrf(session, tokens[0])


def test_json_login_rejected_html_accept_value_keeps_json(auth_fixture) -> None:
    token, app = auth_fixture
    with TestClient(app) as client:
        response = client.post(
            "/login",
            data={"token": token},
            headers={"Accept": "application/json, text/html;q=0"},
        )
        assert response.status_code == 200
        assert response.headers["content-type"].startswith("application/json")


def test_streamed_oversize_forms_rejected_before_auth_and_mutation_effects(auth_fixture) -> None:
    token, app = auth_fixture

    async def exercise():
        async def chunks():
            yield b"x=1"
            for _ in range(70):
                yield b"x" * 1024

        with TestClient(app) as client:
            transport = httpx.ASGITransport(client.app, raise_app_exceptions=False)
            async with httpx.AsyncClient(
                transport=transport, base_url="http://testserver"
            ) as browser:
                response = await browser.post(
                    "/logout",
                    content=chunks(),
                    headers={"Content-Type": "application/x-www-form-urlencoded"},
                )
                assert response.status_code == 413, response.text

    asyncio.run(exercise())


def test_cite_second_occurrence_by_typed_coordinates() -> None:
    from veridir.case_access import EvidenceWindow
    from veridir.models import EvidenceRef, WindowRecord

    reference = EvidenceRef.model_validate(
        {
            "finding_id": "f1",
            "tool_call_id": "t1",
            "source_id": 1,
            "window_id": 1,
            "start": 2,
            "end": 3,
            "quote": "a",
        }
    )
    window = EvidenceWindow(
        snapshot_id="sha256:" + "0" * 64,
        source_id=1,
        source_name="test",
        host_scope=None,
        extractor="test",
        window=WindowRecord(
            window_id=1,
            source_id=1,
            line_start=1,
            line_end=1,
            event_time=None,
            raw_text="abaa",
        ),
    )
    assert case_parts(window, reference) == {"before": "ab", "quote": "a", "after": "a"}
