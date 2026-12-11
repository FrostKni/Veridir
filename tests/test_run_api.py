from __future__ import annotations

import hashlib
import json
import sqlite3
import time
from pathlib import Path

from fastapi import FastAPI
from fastapi.testclient import TestClient

from tests.fixture_case import build_tiny_case
from veridir.auth import AuthService
from veridir.jobs import JobQueue
from veridir.settings import Settings
from veridir.web.app import create_app


def _app(tmp_path: Path) -> tuple[str, FastAPI, dict[str, Path], dict[str, str]]:
    settings = Settings(root=tmp_path / "control", operator_root=tmp_path, worker_enabled=False)
    with AuthService.create_workspace(settings) as auth:
        token = auth.bootstrap()
        paths = build_tiny_case(tmp_path / "source")
        manifest = json.loads(paths["manifest"].read_text())
        manifest["case_db_sha256"] = None
        manifest["audit_sha256"] = None
        paths["manifest"].write_text(json.dumps(manifest) + "\n")
        sqlite3.connect(paths["case"]).close()
    assert token is not None
    return (
        token,
        create_app(settings),
        paths,
        {
            "label": "tiny",
            "case_db": str(paths["case"]),
            "audit_jsonl": str(paths["audit"]),
            "claims": str(paths["claims"]),
            "manifest": str(paths["manifest"]),
        },
    )


def _headers(token: str, key: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}", "Idempotency-Key": key}


def _register(client: TestClient, token: str, payload: dict[str, str], key: str):
    return client.post("/v1/cases", json=payload, headers=_headers(token, key))


def test_case_registration_is_scoped_atomic_and_source_preserving(tmp_path: Path) -> None:
    token, app, paths, payload = _app(tmp_path)
    original = {name: hashlib.sha256(path.read_bytes()).hexdigest() for name, path in paths.items()}
    with TestClient(app) as client:
        created = _register(client, token, payload, "registration-key-01")
        assert created.status_code == 201 and set(created.json()) == {"case_id", "snapshot_id"}
        replay = _register(client, token, payload, "registration-key-01")
        assert replay.status_code == 201 and replay.json() == created.json()
        reused = _register(client, token, payload | {"label": "other"}, "registration-key-01")
        assert (
            reused.status_code == 409 and reused.json()["error"]["code"] == "IDEMPOTENCY_KEY_REUSED"
        )
        other = _register(client, token, payload | {"label": "other"}, "registration-key-02")
        assert other.status_code == 201 and other.json()["case_id"] != created.json()["case_id"]
        assert other.json()["snapshot_id"] == created.json()["snapshot_id"]

        # The same content is a valid pair under both labels. A digest that belongs only
        # to the third label must not resolve against the first logical case.
        third = _register(
            client,
            token,
            payload | {"label": "third", "manifest": None},
            "registration-key-03",
        )
        assert third.status_code == 201 and third.json()["case_id"] != created.json()["case_id"]
        assert third.json()["snapshot_id"] != created.json()["snapshot_id"]
        cross = client.post(
            f"/v1/cases/{created.json()['case_id']}/runs",
            json={"snapshot_id": third.json()["snapshot_id"], "counterfactual": False},
            headers=_headers(token, "cross-case-run-key"),
        )
        assert cross.status_code == 404
        with app.state.workspace.store.connect() as connection:
            assert (
                connection.execute(
                    "SELECT count(*) FROM runs WHERE case_id=?", (created.json()["case_id"],)
                ).fetchone()[0]
                == 0
            )
        assert (
            client.post(
                f"/v1/cases/{created.json()['case_id']}/runs",
                json={"snapshot_id": "sha256:" + "0" * 64},
                headers=_headers(token, "unknown-snapshot-key"),
            ).status_code
            == 404
        )
        with app.state.workspace.store.connect() as connection:
            assert connection.execute("SELECT count(*) FROM cases").fetchone()[0] == 3
            assert connection.execute("SELECT count(*) FROM idempotency").fetchone()[0] == 3
        for relative in ("none/unknown.db", "missing.audit.jsonl"):
            bad = payload | {
                ("case_db" if relative.endswith("db") else "audit_jsonl"): str(tmp_path / relative)
            }
            response = _register(client, token, bad, "invalid-registration-" + relative[-1])
            assert response.status_code == 404 and str(tmp_path) not in response.text
        invalid = client.post(
            "/v1/cases",
            json=payload | {"provider": "openai"},
            headers=_headers(token, "invalid-registration-1"),
        )
        assert invalid.status_code == 422
        required = payload.copy()
        del required["manifest"]
        assert _register(client, token, required, "missing-manifest-field").status_code == 422
        for key in ("short", "printable\n-key-16"):
            assert _register(client, token, payload, key).status_code == 422
        non_ascii = client.post(
            "/v1/cases",
            json=payload,
            headers={
                "Authorization": f"Bearer {token}",
                "Idempotency-Key": "printable-key-\xff".encode("latin-1"),
            },
        )
        assert non_ascii.status_code == 422
        omitted = client.post(
            "/v1/cases", json=payload, headers={"Authorization": f"Bearer {token}"}
        )
        assert omitted.status_code == 422
    assert {
        name: hashlib.sha256(path.read_bytes()).hexdigest() for name, path in paths.items()
    } == original


def test_run_creation_job_status_and_active_or_completed_replay(tmp_path: Path) -> None:
    token, app, _, payload = _app(tmp_path)
    with TestClient(app) as client:
        registration = _register(client, token, payload, "registration-key-01").json()
        url = f"/v1/cases/{registration['case_id']}/runs"
        first = client.post(
            url,
            json={"snapshot_id": registration["snapshot_id"]},
            headers=_headers(token, "run-request-key-16"),
        )
        assert first.status_code == 202 and first.json() == {
            "job_id": first.json()["job_id"],
            "run_id": first.json()["run_id"],
            "state": "queued",
        }
        active = client.post(
            url,
            json={"snapshot_id": registration["snapshot_id"]},
            headers=_headers(token, "run-request-key-16"),
        )
        assert active.status_code == 409 and active.json()["error"]["code"] == "JOB_IN_PROGRESS"
        status = client.get(
            f"/v1/jobs/{first.json()['job_id']}", headers={"Authorization": f"Bearer {token}"}
        )
        assert status.status_code == 200
        assert status.json() == {
            "job_id": first.json()["job_id"],
            "run_id": first.json()["run_id"],
            "state": "queued",
            "error_code": None,
        }
        conflict = client.post(
            url,
            json={"snapshot_id": registration["snapshot_id"], "counterfactual": True},
            headers=_headers(token, "run-request-key-16"),
        )
        assert conflict.status_code == 409
        assert conflict.json()["error"]["code"] == "IDEMPOTENCY_KEY_REUSED"
        executor = JobQueue(app.state.workspace)
        job = executor.claim_next()
        assert executor.execute(job).state == "degraded"
        replay = client.post(
            url,
            json={"snapshot_id": registration["snapshot_id"]},
            headers=_headers(token, "run-request-key-16"),
        )
        assert replay.status_code == 202 and replay.json() == {
            "job_id": first.json()["job_id"],
            "run_id": first.json()["run_id"],
            "state": "degraded",
        }
        with app.state.workspace.store.connect() as connection:
            assert connection.execute("SELECT count(*) FROM runs").fetchone()[0] == 1
            assert connection.execute("SELECT count(*) FROM jobs").fetchone()[0] == 1
        new_intent = client.post(
            url,
            json={"snapshot_id": registration["snapshot_id"]},
            headers=_headers(token, "run-request-key-17"),
        )
        assert new_intent.status_code == 202
        assert new_intent.json()["run_id"] != first.json()["run_id"]
        assert (
            client.get(
                "/v1/jobs/not-a-uuid", headers={"Authorization": f"Bearer {token}"}
            ).status_code
            == 422
        )


def test_lifespan_worker_exposes_live_job_and_stops(tmp_path: Path) -> None:
    _, _, _, payload = _app(tmp_path)
    settings = Settings(root=tmp_path / "live-control", operator_root=tmp_path, worker_enabled=True)
    with AuthService.create_workspace(settings) as auth:
        live_token = auth.bootstrap()
    assert live_token is not None
    live_app = create_app(settings)
    with TestClient(live_app) as client:
        registration = _register(client, live_token, payload, "live-registration-key").json()
        created = client.post(
            f"/v1/cases/{registration['case_id']}/runs",
            json={"snapshot_id": registration["snapshot_id"]},
            headers=_headers(live_token, "live-run-request-key"),
        )
        assert created.status_code == 202
        for _attempt in range(100):
            job = client.get(
                f"/v1/jobs/{created.json()['job_id']}",
                headers={"Authorization": f"Bearer {live_token}"},
            )
            if job.json()["state"] != "queued":
                break
            time.sleep(0.02)
        assert job.status_code == 200
        assert job.json()["state"] in {"running", "publishing", "complete", "degraded"}
        assert job.json()["run_id"] == created.json()["run_id"]
        with live_app.state.workspace.store.connect() as connection:
            assert connection.execute("SELECT count(*) FROM runs").fetchone()[0] == 1
    assert live_app.state.worker_stop.is_set()
    assert not live_app.state.worker_thread.is_alive()


def test_registration_bad_paths_and_database_wal_never_modify_input(tmp_path: Path) -> None:
    token, app, paths, payload = _app(tmp_path)
    with TestClient(app) as client:
        link = tmp_path / "source" / "linked.db"
        link.symlink_to(paths["case"])
        response = _register(client, token, payload | {"case_db": str(link)}, "unsafe-registration")
        assert response.status_code == 404
        for field in ("case_db", "audit_jsonl"):
            relative_payload = payload | {
                field: paths["case" if field == "case_db" else "audit"].name
            }
            response = _register(client, token, relative_payload, "relative-path-key-" + field)
            assert response.status_code == 422
        binary = tmp_path / "source" / "memory.raw"
        binary.write_bytes(b"not a Mulder database")
        unsupported = _register(
            client, token, payload | {"case_db": str(binary)}, "binary-kind-key-16"
        )
        assert unsupported.status_code == 422
        assert unsupported.json()["error"]["code"] == "INPUT_KIND_UNSUPPORTED"
        assert "Mulder database" in unsupported.json()["error"]["message"]
        assert binary.name not in unsupported.json()["error"]["message"]
    wal = Path(str(paths["case"]) + "-wal")
    before = hashlib.sha256(paths["case"].read_bytes()).hexdigest()
    wal.write_bytes(b"test pending WAL")
    with TestClient(app) as client:
        response = _register(client, token, payload, "pending-wal-key-16")
        assert response.status_code == 503
        assert response.json()["error"]["code"] == "SNAPSHOT_CAPTURE_UNAVAILABLE"
    assert wal.read_bytes() == b"test pending WAL"
    assert hashlib.sha256(paths["case"].read_bytes()).hexdigest() == before
