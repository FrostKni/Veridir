from __future__ import annotations

from pathlib import Path
from uuid import UUID

from fastapi import FastAPI
from fastapi.testclient import TestClient

from tests.fixture_case import build_tiny_case
from veridir.auth import AuthService
from veridir.settings import Settings
from veridir.web.app import create_app


def make_app(tmp_path: Path) -> tuple[str, FastAPI, dict[str, Path], dict[str, str]]:
    settings = Settings(root=tmp_path / "control", operator_root=tmp_path, worker_enabled=False)
    with AuthService.create_workspace(settings) as auth:
        token = auth.bootstrap()
    paths = build_tiny_case(tmp_path / "source")
    import json
    import sqlite3

    manifest = json.loads(paths["manifest"].read_text())
    manifest["case_db_sha256"] = None
    manifest["audit_sha256"] = None
    paths["manifest"].write_text(json.dumps(manifest) + "\n")
    sqlite3.connect(paths["case"]).close()
    payload = {
        "label": "Tiny evidence docket",
        "case_db": str(paths["case"]),
        "audit_jsonl": str(paths["audit"]),
        "claims": str(paths["claims"]),
        "manifest": str(paths["manifest"]),
    }
    assert token is not None
    return token, create_app(settings), paths, payload


def login(client: TestClient, token: str) -> None:
    response = client.get("/login")
    assert response.status_code == 200
    assert 'name="token"' in response.text
    response = client.post(
        "/login",
        data={"token": token},
        headers={"Accept": "text/html"},
        follow_redirects=False,
    )
    assert response.status_code == 303
    assert response.headers["location"] == "/ui/cases"


def csrf(client: TestClient, path: str = "/ui/cases") -> str:
    from html.parser import HTMLParser

    class Token(HTMLParser):
        value = ""

        def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
            values = dict(attrs)
            if tag == "input" and values.get("name") == "csrf_token":
                self.value = values.get("value") or ""

    parser = Token()
    parser.feed(client.get(path).text)
    assert parser.value
    return parser.value


def register(client: TestClient, payload: dict[str, str]) -> tuple[UUID, str]:
    token = csrf(client)
    response = client.post(
        "/ui/cases/register",
        data={**payload, "csrf_token": token, "idempotency_key": "ui-registration-0001"},
        follow_redirects=False,
    )
    assert response.status_code == 303, response.text
    location = response.headers["location"]
    prefix, snapshot = location.rsplit("/snapshots/", 1)
    return UUID(prefix.rsplit("/", 1)[-1]), snapshot


def test_no_javascript_register_run_citation_and_review(tmp_path: Path) -> None:
    token, app, _, payload = make_app(tmp_path)
    with TestClient(app) as client:
        login(client, token)
        case_id, snapshot_id = register(client, payload)
        token_value = csrf(client, f"/ui/cases/{case_id}/snapshots/{snapshot_id}")
        response = client.post(
            f"/ui/cases/{case_id}/runs",
            data={
                "snapshot_id": snapshot_id,
                "csrf_token": token_value,
                "idempotency_key": "ui-verification-00001",
            },
            follow_redirects=False,
        )
        assert response.status_code == 303
        job_url = response.headers["location"]
        assert client.get(job_url).status_code == 200
        app.state.queue.run_worker_once()
        job_page = client.get(job_url)
        assert job_page.status_code == 200
        assert "degraded" in job_page.text
        run_url = job_page.text.split('href="')[1].split('"')[0]
        run_url = next(
            part.split('"')[0]
            for part in job_page.text.split('href="')[1:]
            if part.startswith(f"/ui/runs/{job_url.rsplit('/', 1)[-1]}")
            or part.startswith("/ui/runs/")
        )
        run_page = client.get(run_url)
        assert run_page.status_code == 200
        assert "grounded" in run_page.text
        from veridir.analysis import read_evaluations

        evaluation_url = next(
            f"{run_url}/evaluations/{entry.evaluation_id}"
            for entry in read_evaluations(app.state.workspace, UUID(run_url.rsplit("/", 1)[-1]))
            if entry.evaluation.verdict == "grounded"
        )
        evidence_url = evaluation_url + "?source_id=1&window_id=1"
        evidence_page = client.get(evidence_url)
        assert evidence_page.status_code == 200
        assert evidence_page.text.count("<mark>") == 1
        assert "Citation match" in evidence_page.text
        assert "Audit lineage" in evidence_page.text
        token_value = csrf(client, evidence_url)
        review = client.post(
            evaluation_url + "/reviews",
            data={
                "csrf_token": token_value,
                "idempotency_key": "ui-review-000000001",
                "expected_evaluation_digest": evidence_page.text.split(
                    'name="expected_evaluation_digest" value="'
                )[1].split('"')[0],
                "decision": "confirmed",
                "comment": "Checked exact stored evidence.",
                "author": "Local analyst",
            },
            follow_redirects=True,
        )
        assert review.status_code == 200
        assert "Checked exact stored evidence." in review.text
        assert "Review history" in review.text


def test_active_job_has_hx_poll_and_terminal_286_is_hx_only(tmp_path: Path) -> None:
    token, app, _, payload = make_app(tmp_path)
    with TestClient(app) as client:
        login(client, token)
        case_id, snapshot_id = register(client, payload)
        response = client.post(
            f"/ui/cases/{case_id}/runs",
            data={
                "snapshot_id": snapshot_id,
                "csrf_token": csrf(client, f"/ui/cases/{case_id}/snapshots/{snapshot_id}"),
                "idempotency_key": "ui-verification-00002",
            },
            follow_redirects=False,
        )
        url = response.headers["location"]
        page = client.get(url)
        assert page.status_code == 200
        assert 'hx-trigger="every 2s"' in page.text
        assert f'hx-get="{url}/status"' in page.text
        assert 'rel="refresh"' in page.text
        assert client.get(url + "/status").status_code == 200
        fragment = client.get(url + "/status", headers={"HX-Request": "true"})
        assert fragment.status_code == 200
        assert "<html" not in fragment.text
        app.state.queue.run_worker_once()
        final = client.get(url + "/status", headers={"HX-Request": "true"})
        assert final.status_code == 286
        assert "hx-trigger=" not in final.text
        assert client.get(url).status_code == 200


def test_login_and_csrf_errors_are_html(tmp_path: Path) -> None:
    token, app, _, payload = make_app(tmp_path)
    with TestClient(app) as client:
        origin = f"http://{app.state.settings.host}:{app.state.settings.port}"
        accepted = client.post(
            "/login",
            data={"token": token},
            headers={"Accept": "text/html", "Origin": origin},
            follow_redirects=False,
        )
        assert accepted.status_code == 303 and accepted.headers["location"] == "/ui/cases"
        hostile = client.post(
            "/login",
            data={"token": token},
            headers={"Accept": "text/html", "Origin": "https://example.test"},
            follow_redirects=False,
        )
        assert hostile.status_code == 403
        failed = client.post("/login", data={"token": "wrong"}, headers={"Accept": "text/html"})
        assert failed.status_code == 401
        assert "Authentication failed" in failed.text
        assert failed.headers["content-type"].startswith("text/html")
        login(client, token)
        denied = client.post(
            "/ui/cases/register",
            data={**payload, "csrf_token": "bad", "idempotency_key": "ui-registration-0002"},
        )
        assert denied.status_code == 403
        assert "CSRF validation failed" in denied.text
        assert denied.headers["content-type"].startswith("text/html")


def test_opaque_origin_same_origin_form_login_is_accepted(tmp_path: Path) -> None:
    token, app, _, _ = make_app(tmp_path)
    with TestClient(app, client=("127.0.0.1", 50000)) as client:
        accepted = client.post(
            "/login",
            data={"token": token},
            headers={
                "Accept": "text/html",
                "Origin": "null",
                "Sec-Fetch-Site": "same-origin",
                "Sec-Fetch-Mode": "navigate",
                "Host": f"{app.state.settings.host}:{app.state.settings.port}",
            },
            follow_redirects=False,
        )
        assert accepted.status_code == 303
        for origin in ("https://example.test", "null"):
            hostile = client.post(
                "/login",
                data={"token": token},
                headers={"Accept": "text/html", "Origin": origin},
                follow_redirects=False,
            )
            assert hostile.status_code == 403


def test_exact_case_parts_uses_only_typed_coordinates() -> None:
    from veridir.case_access import EvidenceWindow
    from veridir.models import EvidenceRef, WindowRecord
    from veridir.web.ui import case_parts

    reference = EvidenceRef.model_validate(
        {
            "finding_id": "f1",
            "tool_call_id": "t1",
            "source_id": 1,
            "window_id": 1,
            "start": 0,
            "end": 1,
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
            window_id=1, source_id=1, line_start=1, line_end=1, event_time=None, raw_text="abaa"
        ),
    )
    assert case_parts(window, reference) == {"before": "", "quote": "a", "after": "baa"}
    assert case_parts(
        window, reference.model_copy(update={"start": 2, "end": 3, "quote": "a"})
    ) == {
        "before": "ab",
        "quote": "a",
        "after": "a",
    }


def test_skip_link_target_is_keyboard_focusable(tmp_path: Path) -> None:
    token, app, _, _ = make_app(tmp_path)
    with TestClient(app) as client:
        login(client, token)
        assert '<main id="content" class="findings-column" tabindex="-1">' in client.get(
            "/ui/cases"
        ).text


def test_invalid_evidence_locator_explains_unavailability(tmp_path: Path) -> None:
    token, app, _, payload = make_app(tmp_path)
    with TestClient(app) as client:
        login(client, token)
        case_id, snapshot_id = register(client, payload)
        job = client.post(
            f"/ui/cases/{case_id}/runs",
            data={
                "snapshot_id": snapshot_id,
                "csrf_token": csrf(client, f"/ui/cases/{case_id}/snapshots/{snapshot_id}"),
                "idempotency_key": "ui-verification-00003",
            },
            follow_redirects=False,
        )
        app.state.queue.run_worker_once()
        run_id = app.state.queue.get(job.headers["location"].rsplit("/", 1)[-1]).resource_id
        entries = client.get(f"/ui/runs/{run_id}").text
        evaluation_id = next(
            part.split('"')[0].rsplit("/", 1)[-1]
            for part in entries.split('href="')[1:]
            if part.startswith(f"/ui/runs/{run_id}/evaluations/")
        )
        missing = client.get(
            f"/ui/runs/{run_id}/evaluations/{evaluation_id}?source_id=1&window_id=404"
        )
        assert missing.status_code == 200
        assert "Evidence unavailable" in missing.text
