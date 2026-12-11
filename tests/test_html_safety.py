from __future__ import annotations

import sqlite3
from pathlib import Path

from fastapi.testclient import TestClient

from tests.fixture_case import QUOTE
from tests.test_ui_routes import csrf, login, make_app, register


def prepared_run(tmp_path: Path):
    token, app, paths, payload = make_app(tmp_path)
    injected = '<script>alert("source")</script> & exact'
    with sqlite3.connect(paths["case"]) as connection:
        connection.execute(
            "UPDATE windows SET raw_text=? WHERE window_id=1", (QUOTE + "\n" + injected,)
        )
    with TestClient(app) as client:
        login(client, token)
        case_id, snapshot_id = register(client, payload)
        job = client.post(
            f"/ui/cases/{case_id}/runs",
            data={
                "snapshot_id": snapshot_id,
                "csrf_token": csrf(client, f"/ui/cases/{case_id}/snapshots/{snapshot_id}"),
                "idempotency_key": "ui-html-safety-00001",
            },
            follow_redirects=False,
        )
        app.state.queue.run_worker_once()
        run_id = app.state.queue.get(job.headers["location"].rsplit("/", 1)[-1]).resource_id
        from veridir.analysis import read_evaluations

        evaluation_id = next(
            entry.evaluation_id
            for entry in read_evaluations(app.state.workspace, run_id)
            if entry.evaluation.verdict == "grounded"
        )
        page = client.get(f"/ui/runs/{run_id}/evaluations/{evaluation_id}?source_id=1&window_id=1")
        return client, page, evaluation_id, run_id


def test_untrusted_evidence_and_author_are_escaped_and_quote_has_one_mark(
    tmp_path: Path,
) -> None:
    client, page, evaluation_id, run_id = prepared_run(tmp_path)
    assert page.status_code == 200
    assert page.text.count("<mark>") == 1
    assert "<script>alert" not in page.text
    assert "&lt;script&gt;alert(&#34;source&#34;)&lt;/script&gt; &amp; exact" in page.text
    posted = client.post(
        f"/ui/runs/{run_id}/evaluations/{evaluation_id}/reviews",
        data={
            "csrf_token": csrf(client, f"/ui/runs/{run_id}/evaluations/{evaluation_id}"),
            "idempotency_key": "ui-review-xss-000001",
            "expected_evaluation_digest": page.text.split(
                'name="expected_evaluation_digest" value="'
            )[1].split('"')[0],
            "decision": "questioned",
            "comment": '<img src=x onerror="alert(1)">',
            "author": '<script>alert("author")</script>',
        },
        follow_redirects=True,
    )
    assert "&lt;img src=x onerror=&#34;alert(1)&#34;&gt;" in posted.text
    assert '<script>alert("author")</script>' not in posted.text


def test_all_scripts_styles_and_frames_are_self_hosted(tmp_path: Path) -> None:
    token, app, _, _ = make_app(tmp_path)
    with TestClient(app) as client:
        response = client.get("/login")
        assert '<link rel="stylesheet" href="/static/app.css">' in response.text
        assert "style=" not in response.text
        assert "<style" not in response.text
        assert "<script src=" not in response.text
        assert response.headers["Content-Security-Policy"].startswith("default-src 'self'")
        assert client.get("/static/vendor/htmx.min.js").status_code == 200
        assert client.get("/static/vendor/LICENSE-htmx").status_code == 200


def test_stale_review_returns_readable_recovery_not_raw_input(tmp_path: Path) -> None:
    client, page, evaluation_id, run_id = prepared_run(tmp_path)
    stale = client.post(
        f"/ui/runs/{run_id}/evaluations/{evaluation_id}/reviews",
        data={
            "csrf_token": csrf(client, f"/ui/runs/{run_id}/evaluations/{evaluation_id}"),
            "idempotency_key": "ui-review-stale-00001",
            "expected_evaluation_digest": "0" * 64,
            "decision": "confirmed",
            "comment": "not reflected <b>bad</b>",
            "author": "analyst",
        },
    )
    assert stale.status_code == 409
    assert "Evaluation changed" in stale.text
    assert "Reload the evaluation" in stale.text
    assert "not reflected" not in stale.text
    assert "http_request_id" not in stale.text
