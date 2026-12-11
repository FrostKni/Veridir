from __future__ import annotations

import hashlib
from pathlib import Path
from uuid import UUID

from fastapi import FastAPI
from fastapi.testclient import TestClient

from tests.test_ui_routes import csrf, login, make_app, register


def fixture_app(tmp_path: Path) -> tuple[str, FastAPI, dict[str, str]]:
    token, app, _, payload = make_app(tmp_path)
    return token, app, payload


def _run(client: TestClient, app: FastAPI, case_id: UUID, snapshot_id: str, key: str) -> UUID:
    response = client.post(
        f"/ui/cases/{case_id}/runs",
        data={
            "snapshot_id": snapshot_id,
            "csrf_token": csrf(client, f"/ui/cases/{case_id}/snapshots/{snapshot_id}"),
            "idempotency_key": key,
        },
        follow_redirects=False,
    )
    assert response.status_code == 303
    assert app.state.queue.run_worker_once() is not None
    job_id = UUID(response.headers["location"].rsplit("/", 1)[-1])
    return app.state.queue.get(job_id).resource_id


def _token(client: TestClient, path: str) -> tuple[str, str]:
    from html.parser import HTMLParser

    class Values(HTMLParser):
        def __init__(self):
            super().__init__()
            self.values: dict[str, str] = {}

        def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
            if tag == "input":
                values = dict(attrs)
                name = values.get("name")
                if name in {"csrf_token", "idempotency_key"}:
                    self.values[name] = values.get("value", "")

    parser = Values()
    parser.feed(client.get(path).text)
    return parser.values["csrf_token"], parser.values["idempotency_key"]


def test_comparison_create_detail_and_cross_case_error(tmp_path: Path) -> None:
    token, app, payload = fixture_app(tmp_path)
    with TestClient(app) as client:
        login(client, token)
        case_id, snapshot_id = register(client, payload)
        left = _run(client, app, case_id, snapshot_id, "feature-left-00001")
        right = _run(client, app, case_id, snapshot_id, "feature-right-0001")
        page = client.get("/ui/comparisons")
        assert page.status_code == 200
        assert "accuracy" not in page.text
        token_value, key = _token(client, "/ui/comparisons")
        response = client.post(
            "/ui/comparisons",
            data={
                "left_run_id": str(left),
                "right_run_id": str(right),
                "csrf_token": token_value,
                "idempotency_key": key,
            },
            follow_redirects=False,
        )
        assert response.status_code == 303, response.text
        detail = client.get(response.headers["location"])
        assert detail.status_code == 200
        assert str(left) in detail.text and str(right) in detail.text
        assert "Unknown exclusions" in detail.text
        assert "Provider counters" in detail.text
        assert "No coverage fields changed" in detail.text
        assert "improved" not in detail.text
        assert str(left) != str(right)

        payload["label"] = "Different Mulder scope"
        response = client.post(
            "/ui/cases/register",
            data={
                **payload,
                "csrf_token": csrf(client),
                "idempotency_key": "ui-registration-other-scope",
            },
            follow_redirects=False,
        )
        other_snapshot = response.headers["location"].rsplit("/snapshots/", 1)[1]
        other_case = UUID(
            response.headers["location"].rsplit("/snapshots/", 1)[0].rsplit("/", 1)[1]
        )
        other_run = _run(client, app, other_case, other_snapshot, "feature-other-00001")
        token_value, key = _token(client, "/ui/comparisons")
        mismatch = client.get("/ui/comparisons", params={"case_id": str(case_id)})
        assert mismatch.status_code == 200
        response = client.post(
            "/ui/comparisons",
            data={
                "left_run_id": str(left),
                "right_run_id": str(other_run),
                "csrf_token": token_value + "x",
                "idempotency_key": key,
            },
        )
        assert response.status_code == 403
        with app.state.workspace.store.connect() as connection:
            comparison_count = connection.execute("SELECT count(*) FROM comparisons").fetchone()[0]
        assert comparison_count >= 1, comparison_count


def test_cross_case_message_directly(tmp_path: Path) -> None:
    token, app, payload = fixture_app(tmp_path)
    with TestClient(app) as client:
        login(client, token)
        case_id, snapshot_id = register(client, payload)
        run = _run(client, app, case_id, snapshot_id, "feature-single-run")
        payload["label"] = "Second scope for cross case"
        response = client.post(
            "/ui/cases/register",
            data={
                **payload,
                "csrf_token": csrf(client),
                "idempotency_key": "ui-registration-second-case",
            },
            follow_redirects=False,
        )
        assert response.status_code == 303
        other_case = UUID(response.headers["location"].split("/ui/cases/")[1].split("/")[0])
        other_snapshot = response.headers["location"].split("/snapshots/")[1]
        other_run = _run(client, app, other_case, other_snapshot, "feature-second-run")
        token_value, key = _token(client, "/ui/comparisons")
        mismatch = client.post(
            "/ui/comparisons",
            data={
                "left_run_id": str(run),
                "right_run_id": str(other_run),
                "csrf_token": token_value,
                "idempotency_key": key,
            },
        )
        assert mismatch.status_code == 409
        assert "Cases cannot be compared across different Mulder scopes" in mismatch.text


def test_investigation_query_paging_xss_and_no_provider(tmp_path: Path) -> None:
    token, app, payload = fixture_app(tmp_path)
    with TestClient(app) as client:
        login(client, token)
        case_id, snapshot_id = register(client, payload)
        response = client.get(
            "/ui/investigation",
            params={"case_id": str(case_id), "snapshot_id": snapshot_id},
        )
        assert response.status_code == 200
        assert "Offline investigation preview" in response.text
        assert "No model invoked" in response.text
        assert "resolved: True" in response.text
        assert "Coverage: complete" in response.text
        assert "Required source IDs:" in response.text
        selected = client.get(
            "/ui/investigation", params={"snapshot": f"{case_id}\r\n{snapshot_id}"}
        )
        assert selected.status_code == 200
        assert 'aria-labelledby="literal-heading"' in selected.text
        assert f'value="{case_id}"' in selected.text
        assert f'value="{snapshot_id}"' in selected.text
        search = client.get(
            "/ui/investigation",
            params={
                "case_id": str(case_id),
                "snapshot_id": snapshot_id,
                "query": "spinlock.exe",
                "case_sensitive": ["0", "1"],
                "source_ids": ["1"],
            },
        )
        assert search.status_code == 200
        assert search.text.count("spinlock.exe") > 0
        assert search.text.count("<mark>") == 3
        assert search.text.count("<h3>Source 1 same-alias.log") == 3
        assert "Next observed match page" not in search.text
        injection = '<script>alert("snapshot")</script>'
        escaped = client.get(
            "/ui/investigation",
            params={
                "case_id": str(case_id),
                "snapshot_id": snapshot_id,
                "query": injection,
            },
        )
        assert escaped.status_code == 200
        assert injection not in escaped.text
        assert "&lt;script&gt;" in escaped.text
        invalid_scope = client.get(
            "/ui/investigation",
            params={
                "case_id": str(case_id),
                "snapshot_id": snapshot_id,
                "query": "x",
                "source_ids": ["<script>"],
            },
        )
        assert invalid_scope.status_code == 422
        assert "<script>" not in invalid_scope.text
        with app.state.workspace.store.connect() as connection:
            assert connection.execute("SELECT count(*) FROM agent_previews").fetchone()[0] == 0


def test_schedule_composite_selection_and_disable(tmp_path: Path) -> None:
    token, app, payload = fixture_app(tmp_path)
    with TestClient(app) as client:
        login(client, token)
        case_id, snapshot_id = register(client, payload)
        payload["label"] = "Same bytes, distinct case"
        response = client.post(
            "/ui/cases/register",
            data={
                **payload,
                "csrf_token": csrf(client),
                "idempotency_key": "ui-registration-shared",
            },
            follow_redirects=False,
        )
        assert response.status_code == 303
        prefix, shared_snapshot = response.headers["location"].rsplit("/snapshots/", 1)
        other_case = UUID(prefix.rsplit("/", 1)[-1])
        assert other_case != case_id and shared_snapshot == snapshot_id
        token_value, key = _token(client, "/ui/schedules")
        selected = f"{case_id}\n{snapshot_id}"
        response = client.post(
            "/ui/schedules",
            data={
                "snapshot": selected,
                "interval_minutes": "5",
                "csrf_token": token_value,
                "idempotency_key": key,
            },
            follow_redirects=True,
        )
        assert response.status_code == 200, response.text
        assert "5 minutes" in response.text
        from veridir.schedules import ScheduleService

        with app.state.workspace.store.connect() as connection:
            rows = connection.execute("SELECT id,case_id FROM schedules").fetchall()
        assert len(rows) == 1 and rows[0]["case_id"] == str(case_id)
        schedule_id = UUID(rows[0]["id"])
        token_value, key = _token(client, "/ui/schedules")
        disabled = client.post(
            f"/ui/schedules/{schedule_id}/disable",
            data={"csrf_token": token_value, "idempotency_key": key},
            follow_redirects=True,
        )
        assert disabled.status_code == 200
        assert "Disabled" in disabled.text
        assert ScheduleService(app.state.workspace).get(schedule_id).enabled is False


def test_benchmark_missing_input_is_visible_and_not_saved(tmp_path: Path) -> None:
    token, app, _ = fixture_app(tmp_path)
    with TestClient(app) as client:
        login(client, token)
        token_value, key = _token(client, "/ui/benchmarks")
        response = client.post(
            "/ui/benchmarks",
            data={
                "spec_path": str(tmp_path / "missing-spec.json"),
                "csrf_token": token_value,
                "idempotency_key": key,
            },
        )
        assert response.status_code >= 400
        assert "request could not be completed" in response.text
        with app.state.workspace.store.connect() as connection:
            assert connection.execute("SELECT count(*) FROM benchmarks").fetchone()[0] == 0


def test_benchmark_real_corpus_persists_and_never_rewrites(tmp_path: Path) -> None:
    token, app, _ = fixture_app(tmp_path)
    root = Path(__file__).parent / "fixtures" / "benchmarks" / "tiny-v1"
    before = {
        path: hashlib.sha256(path.read_bytes()).hexdigest()
        for path in root.rglob("*")
        if path.is_file()
    }
    with TestClient(app) as client:
        login(client, token)
        token_value, key = _token(client, "/ui/benchmarks")
        response = client.post(
            "/ui/benchmarks",
            data={
                "spec_path": str(root / "spec.json"),
                "case_filter": "",
                "csrf_token": token_value,
                "idempotency_key": key,
            },
        )
        assert response.status_code == 200, response.text
        assert "Expected matches" in response.text or "expected matches" in response.text
        assert "incomplete-absence" in response.text
        assert "Expected unknown" in response.text
        assert "data-accuracy=" not in response.text
        with app.state.workspace.store.connect() as connection:
            assert connection.execute("SELECT count(*) FROM benchmarks").fetchone()[0] == 1
        replay = client.post(
            "/ui/benchmarks",
            data={
                "spec_path": str(root / "spec.json"),
                "case_filter": "",
                "csrf_token": token_value,
                "idempotency_key": key,
            },
        )
        assert replay.status_code == 200
        with app.state.workspace.store.connect() as connection:
            assert connection.execute("SELECT count(*) FROM benchmarks").fetchone()[0] == 1
        assert {
            path: hashlib.sha256(path.read_bytes()).hexdigest()
            for path in root.rglob("*")
            if path.is_file()
        } == before
