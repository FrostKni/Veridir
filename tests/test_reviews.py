from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from fastapi.testclient import TestClient

from tests.fixture_case import build_tiny_case
from veridir.analysis import read_evaluation
from veridir.auth import AuthService
from veridir.reviews import ReviewService
from veridir.settings import Settings
from veridir.web.app import create_app


def _completed(tmp_path: Path):
    settings = Settings(root=tmp_path / "control", operator_root=tmp_path, worker_enabled=False)
    with AuthService.create_workspace(settings) as auth:
        token = auth.bootstrap()
        paths = build_tiny_case(tmp_path / "source")
        manifest = json.loads(paths["manifest"].read_text())
        manifest["case_db_sha256"] = None
        manifest["audit_sha256"] = None
        paths["manifest"].write_text(json.dumps(manifest) + "\n")
        sqlite3.connect(paths["case"]).close()
        registration = auth.workspace.register_case(
            "tiny", paths["case"], paths["audit"], paths["claims"], paths["manifest"]
        )
        queue = auth.workspace
        from veridir.jobs import JobQueue
        from veridir.workspace import SnapshotRef

        jobs = JobQueue(queue)
        job = jobs.enqueue_verify(SnapshotRef(**registration.model_dump()), key="review-run-key-16")
        assert jobs.execute(jobs.claim_next()) is not None
    assert token is not None
    return token, create_app(settings), registration, job


def _headers(token: str, key: str | None = None):
    return {"Authorization": f"Bearer {token}", **({"Idempotency-Key": key} if key else {})}


def test_reviews_are_run_scoped_append_only_annotations(tmp_path: Path) -> None:
    from veridir.canonical import digest

    token, app, registration, job = _completed(tmp_path)
    entry = read_evaluation(app.state.workspace, job.resource_id, read_evaluation_entries(app, job))
    expected = digest({"kind": entry.kind, "evaluation": entry.evaluation.model_dump(mode="json")})
    assert expected == entry.evaluation_digest
    url = f"/v1/runs/{job.resource_id}/evaluations/{entry.evaluation_id}/reviews"
    body = {
        "expected_evaluation_digest": expected,
        "decision": "confirmed",
        "comment": "quote checked",
        "author": "analyst",
    }
    original_report = (
        app.state.workspace.root / "runs" / str(job.resource_id) / "report.json"
    ).read_bytes()
    with TestClient(app) as client:
        first = client.post(url, json=body, headers=_headers(token, "review-request-key"))
        assert first.status_code == 201
        assert set(first.json()) == {
            "id",
            "run_id",
            "evaluation_id",
            "evaluation_revision",
            "decision",
            "comment",
            "author",
            "created_at",
        }
        assert (
            first.json()["evaluation_revision"] == expected
            and first.json()["decision"] == "confirmed"
        )
        replay = client.post(url, json=body, headers=_headers(token, "review-request-key"))
        assert replay.status_code == 201 and replay.json() == first.json()
        changed = client.post(
            url, json=body | {"comment": "different"}, headers=_headers(token, "review-request-key")
        )
        assert (
            changed.status_code == 409
            and changed.json()["error"]["code"] == "IDEMPOTENCY_KEY_REUSED"
        )
        second = client.post(
            url,
            json=body | {"decision": "needs_work", "author": "second"},
            headers=_headers(token, "review-request-next"),
        )
        assert second.status_code == 201 and second.json()["id"] != first.json()["id"]
        history = client.get(url, headers=_headers(token))
        assert history.status_code == 200 and [
            item["id"] for item in history.json()["reviews"]
        ] == [first.json()["id"], second.json()["id"]]
        page = client.get(url, params={"limit": 1}, headers=_headers(token))
        assert page.status_code == 200 and page.json()["next_after"]
        followed = client.get(
            url, params={"limit": 1, "after": page.json()["next_after"]}, headers=_headers(token)
        )
        assert followed.status_code == 200 and followed.json()["reviews"] == [second.json()]
        assert followed.json()["next_after"] is None
        assert client.post(url, json=body, headers=_headers(token)).status_code == 422
        for decision in ("verified", "promoted"):
            wrong = client.post(
                url,
                json=body | {"decision": decision},
                headers=_headers(token, "review-invalid-" + decision),
            )
            assert wrong.status_code == 422
        assert (
            client.get(
                "/v1/runs/" + str(job.resource_id) + "/evaluations/sha256:" + "0" * 64 + "/reviews",
                headers=_headers(token),
            ).status_code
            == 404
        )
        # Simulate private legacy corruption; it cannot alter evidence or this new review.
        with app.state.workspace.store.transaction() as connection:
            connection.execute(
                "UPDATE reviews SET decision='questioned',comment='externally changed' WHERE id=?",
                (first.json()["id"],),
            )
        changed_history = client.get(url, headers=_headers(token)).json()["reviews"]
        assert changed_history[0]["decision"] == "questioned"
        assert client.get(
            f"/v1/runs/{job.resource_id}/evaluations/{entry.evaluation_id}", headers=_headers(token)
        ).json() == entry.model_dump(mode="json")
        stale = client.post(
            url,
            json=body | {"expected_evaluation_digest": "0" * 64},
            headers=_headers(token, "review-stale-key-16"),
        )
        assert stale.status_code == 409 and stale.json()["error"]["code"] == "EVALUATION_CHANGED"
        missing_digest = client.post(
            url,
            json={key: value for key, value in body.items() if key != "expected_evaluation_digest"},
            headers=_headers(token, "review-no-digest-16"),
        )
        assert missing_digest.status_code == 422
        with app.state.workspace.store.connect() as connection:
            assert (
                connection.execute(
                    "SELECT count(*) FROM reviews WHERE run_id=?", (str(job.resource_id),)
                ).fetchone()[0]
                == 2
            )
    assert (
        app.state.workspace.root / "runs" / str(job.resource_id) / "report.json"
    ).read_bytes() == original_report


def read_evaluation_entries(app, job):
    from veridir.analysis import read_evaluations

    return read_evaluations(app.state.workspace, job.resource_id)[0].evaluation_id


def test_same_body_in_second_run_has_distinct_review_namespace(tmp_path: Path) -> None:
    from veridir.jobs import JobQueue
    from veridir.workspace import SnapshotRef

    token, app, registration, job = _completed(tmp_path)
    owner = JobQueue(app.state.workspace)
    other = owner.enqueue_verify(SnapshotRef(**registration.model_dump()), key="review-second-run")
    assert other.resource_id != job.resource_id
    assert owner.execute(owner.claim_next()) is not None
    first = read_evaluation(app.state.workspace, job.resource_id, read_evaluation_entries(app, job))
    second = read_evaluation(
        app.state.workspace, other.resource_id, read_evaluation_entries(app, other)
    )
    assert first.evaluation_digest == second.evaluation_digest
    assert first.evaluation_id != second.evaluation_id
    with TestClient(app) as client:
        wrong_run = f"/v1/runs/{other.resource_id}/evaluations/{first.evaluation_id}/reviews"
        body = {
            "expected_evaluation_digest": first.evaluation_digest,
            "decision": "confirmed",
            "comment": "",
            "author": "analyst",
        }
        assert (
            client.post(
                wrong_run, json=body, headers=_headers(token, "wrong-namespace-16")
            ).status_code
            == 404
        )
        assert client.get(wrong_run, headers=_headers(token)).status_code == 404
        good = f"/v1/runs/{other.resource_id}/evaluations/{second.evaluation_id}/reviews"
        assert (
            client.post(good, json=body, headers=_headers(token, "right-namespace-16")).status_code
            == 201
        )
        assert client.get(good, headers=_headers(token)).json()["reviews"][0]["run_id"] == str(
            other.resource_id
        )


def test_concurrent_review_key_returns_one_row_and_first_response(tmp_path: Path) -> None:
    from concurrent.futures import ThreadPoolExecutor

    token, app, registration, job = _completed(tmp_path)
    entry = read_evaluation(app.state.workspace, job.resource_id, read_evaluation_entries(app, job))

    def append(_number: int):
        return ReviewService(app.state.workspace).append_for_id(
            job.resource_id,
            entry.evaluation_id,
            expected_evaluation_digest=entry.evaluation_digest,
            decision="confirmed",
            comment="checked",
            author="analyst",
            key="single-review-key",
        )

    with ThreadPoolExecutor(max_workers=4) as executor:
        reviews = list(executor.map(append, range(4)))
    assert reviews == [reviews[0]] * 4
    with app.state.workspace.store.connect() as connection:
        assert (
            connection.execute(
                "SELECT count(*) FROM reviews WHERE run_id=?", (str(job.resource_id),)
            ).fetchone()[0]
            == 1
        )
        assert (
            connection.execute(
                "SELECT count(*) FROM idempotency WHERE operation='evaluation.review'"
            ).fetchone()[0]
            == 1
        )


def test_missing_report_and_malformed_schema_do_not_append(tmp_path: Path) -> None:
    token, app, registration, job = _completed(tmp_path)
    entry = read_evaluation(app.state.workspace, job.resource_id, read_evaluation_entries(app, job))
    url = f"/v1/runs/{job.resource_id}/evaluations/{entry.evaluation_id}/reviews"
    with TestClient(app) as client:
        (app.state.workspace.root / "runs" / str(job.resource_id) / "report.json").unlink()
        response = client.post(
            url,
            json={
                "expected_evaluation_digest": entry.evaluation_digest,
                "decision": "confirmed",
                "comment": "",
                "author": "analyst",
            },
            headers=_headers(token, "no-report-key-16"),
        )
        assert response.status_code == 409
        assert client.get(url, headers=_headers(token)).status_code == 409
        with app.state.workspace.store.connect() as connection:
            assert connection.execute("SELECT count(*) FROM reviews").fetchone()[0] == 0
            assert (
                connection.execute(
                    "SELECT count(*) FROM idempotency WHERE operation='evaluation.review'"
                ).fetchone()[0]
                == 0
            )
