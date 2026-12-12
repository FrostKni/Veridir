import json
import sqlite3
import threading
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import UUID, uuid5

import pytest

from tests.fixture_case import build_tiny_case
from veridir.errors import VeridirError
from veridir.jobs import JobQueue
from veridir.schedules import ScheduleService
from veridir.workspace import SnapshotRef, Workspace


def _workspace(tmp_path: Path) -> tuple[Workspace, SnapshotRef]:
    paths = build_tiny_case(tmp_path / "source")
    manifest = json.loads(paths["manifest"].read_text())
    manifest["case_db_sha256"] = None
    manifest["audit_sha256"] = None
    paths["manifest"].write_text(json.dumps(manifest) + "\n")
    sqlite3.connect(paths["case"]).close()
    workspace = Workspace(tmp_path / "home", operator_root=tmp_path)
    registration = workspace.register_case(
        "case", paths["case"], paths["audit"], paths["claims"], paths["manifest"]
    )
    return workspace, SnapshotRef(**registration.model_dump())


def _expected_run_id(schedule_id: UUID, scheduled_for: str) -> UUID:
    return uuid5(
        UUID(int=0x6BA7B8109DAD11D180B400C04FD430C8),
        f"veridir:scheduled:v1:{schedule_id}:{scheduled_for}",
    )


def test_create_resolves_unique_owner_and_replays_exact_response(tmp_path: Path) -> None:
    workspace, ref = _workspace(tmp_path)
    service = ScheduleService(workspace)
    now = datetime(2026, 1, 1, 0, 0, 0, 987654, tzinfo=UTC)
    created = service.create(
        ref.snapshot_id, 5, key="schedule-key-0001", now=now, http_request_id="http-1"
    )
    assert created.case_id == ref.case_id
    assert created.next_run_at == "2026-01-01T00:05:00Z"
    assert created.enabled is True
    assert created.counterfactual is False
    replay = service.create(
        ref.snapshot_id, 5, key="schedule-key-0001", now=now + timedelta(days=1)
    )
    assert replay == created
    with pytest.raises(VeridirError, match="IDEMPOTENCY_KEY_REUSED"):
        service.create(ref.snapshot_id, 6, key="schedule-key-0001", now=now)
    with workspace.store.connect() as connection:
        assert connection.execute("SELECT count(*) FROM schedules").fetchone()[0] == 1
    assert service.get(created.id).latest_run_id is None

    source = tmp_path / "source"
    registration = workspace.register_case(
        "second",
        source / "tiny.db",
        source / "tiny.audit.jsonl",
        source / "tiny.claims.json",
        source / "tiny.manifest.json",
    )
    assert registration.snapshot_id == ref.snapshot_id
    with pytest.raises(VeridirError, match="SNAPSHOT_OWNERSHIP_AMBIGUOUS"):
        service.create(
            ref.snapshot_id, 5, key="schedule-key-0002", now=now
        )


def test_interval_bounds_require_manual_mode(tmp_path: Path) -> None:
    workspace, ref = _workspace(tmp_path)
    service = ScheduleService(workspace)
    for interval in (4, 10081, True):
        with pytest.raises(VeridirError, match="SCHEDULE_INTERVAL_INVALID"):
            service.create(
                ref.snapshot_id,
                interval,
                key=f"schedule-key-{interval}",
                now=datetime.now(UTC),
            )
    with pytest.raises(VeridirError, match="COUNTERFACTUAL_UNSUPPORTED"):
        service.create(
            ref.snapshot_id, 5, counterfactual=True, key="schedule-key-cf01", now=datetime.now(UTC)
        )


def test_missed_intervals_coalesce_and_disable_cancels_pending(tmp_path: Path) -> None:
    workspace, ref = _workspace(tmp_path)
    queue = JobQueue(workspace)
    service = ScheduleService(workspace)
    created = service.create(
        ref.snapshot_id, 5, key="schedule-key-0001", now=datetime(2026, 1, 1, tzinfo=UTC)
    )
    now = datetime(2026, 1, 1, 0, 22, 10, tzinfo=UTC)
    first = queue.run_scheduler_once(now=now)
    assert first is not None
    assert first.dedupe_key == f"schedule:{created.id}:2026-01-01T00:05:00Z"
    assert first.resource_id == _expected_run_id(created.id, "2026-01-01T00:05:00Z")
    assert service.get(created.id).next_run_at == "2026-01-01T00:25:00Z"
    assert queue.run_scheduler_once(now=now) is None
    repeated = queue.enqueue_scheduled(
        ref, False, created.id, "2026-01-01T00:05:00Z"
    )
    assert repeated.id == first.id and repeated.input_digest == first.input_digest
    with workspace.store.connect() as connection:
        receipt = connection.execute(
            "SELECT * FROM receipts WHERE job_id=? AND step='schedule_dispatch'",
            (str(first.id),),
        ).fetchone()
        assert receipt["state"] == "schedule_catchup_coalesced"
        jobs = connection.execute("SELECT * FROM jobs WHERE kind='verify'").fetchall()
        assert len(jobs) == 1
        assert jobs[0]["lease_until"] is None
        assert jobs[0]["attempt"] == 0
    disabled = service.disable(created.id, now=now)
    assert disabled.enabled is False
    assert queue.get(first.id).state == "cancelled"
    assert queue.run_scheduler_once(now=datetime(2026, 1, 2, tzinfo=UTC)) is None
    assert queue.run_worker_once(now=now) is None


def test_disable_never_aborts_claimed_running_job(tmp_path: Path) -> None:
    workspace, ref = _workspace(tmp_path)
    queue = JobQueue(workspace)
    service = ScheduleService(workspace)
    created = service.create(
        ref.snapshot_id, 5, key="schedule-key-0001", now=datetime(2026, 1, 1, tzinfo=UTC)
    )
    due = queue.run_scheduler_once(now=datetime(2026, 1, 1, 0, 6, tzinfo=UTC))
    assert due is not None
    claimed = queue.claim_next(now=datetime(2026, 1, 1, 0, 6, 1, tzinfo=UTC))
    assert claimed is not None and claimed.attempt == 1
    service.disable(created.id)
    assert queue.get(due.id).state == "running"
    finished = queue.execute(claimed)
    assert finished.state == "degraded"
    assert queue.get(due.id).resource_id == due.resource_id
    assert queue.run_scheduler_once(now=datetime(2026, 1, 2, tzinfo=UTC)) is None
    with workspace.store.connect() as connection:
        assert connection.execute("SELECT count(*) FROM jobs").fetchone()[0] == 1


def test_same_interval_never_duplicates_after_restart(tmp_path: Path) -> None:
    workspace, ref = _workspace(tmp_path)
    queue = JobQueue(workspace)
    service = ScheduleService(workspace)
    created = service.create(
        ref.snapshot_id, 5, key="schedule-key-0001", now=datetime(2026, 1, 1, tzinfo=UTC)
    )
    due = datetime(2026, 1, 1, 0, 5, tzinfo=UTC)
    original = queue.run_scheduler_once(now=due)
    assert original is not None
    restarted = JobQueue(workspace)
    same = restarted.enqueue_scheduled(ref, False, created.id, "2026-01-01T00:05:00Z")
    assert same.id == original.id and same.resource_id == original.resource_id
    assert restarted.claim_next(now=due).id == original.id
    with workspace.store.transaction() as connection:
        connection.execute(
            "UPDATE jobs SET lease_until=0 WHERE id=? AND attempt=1", (str(original.id),)
        )
    recovered = restarted.recover(now=due + timedelta(minutes=6))
    assert [job.state for job in recovered] == ["queued"]
    completed = restarted.run_worker_once(now=due + timedelta(minutes=6))
    assert completed is not None and completed.state == "degraded"
    replay = restarted.enqueue_scheduled(ref, False, created.id, "2026-01-01T00:05:00Z")
    assert replay.id == original.id and replay.resource_id == original.resource_id
    with workspace.store.connect() as connection:
        rows = connection.execute("SELECT state,lease_until FROM jobs").fetchall()
        assert len(rows) == 1
        assert rows[0]["lease_until"] is not None
        assert completed.input_json["prompt_version"] == "manual/1"
    assert len(list((workspace.root / "runs").glob("*/report.json"))) == 1
    later = restarted.run_scheduler_once(now=due + timedelta(minutes=5))
    assert later.resource_id != original.resource_id
    assert later.dedupe_key == f"schedule:{created.id}:2026-01-01T00:10:00Z"


def test_concurrent_schedule_dispatch_commits_one_job(tmp_path: Path) -> None:
    workspace, ref = _workspace(tmp_path)
    service = ScheduleService(workspace)
    created = service.create(
        ref.snapshot_id, 10080, key="schedule-key-0001", now=datetime(2026, 1, 1, tzinfo=UTC)
    )
    queue = JobQueue(workspace)
    jobs = []
    barrier = threading.Barrier(3)

    def dispatch() -> None:
        barrier.wait()
        jobs.append(queue.run_scheduler_once(now=datetime(2026, 1, 8, tzinfo=UTC)))

    threads = [threading.Thread(target=dispatch) for _ in range(2)]
    for thread in threads:
        thread.start()
    barrier.wait()
    for thread in threads:
        thread.join()
    jobs = [job for job in jobs if job is not None]
    assert len(jobs) == 1
    with workspace.store.connect() as connection:
        assert connection.execute("SELECT count(*) FROM jobs").fetchone()[0] == 1
        assert connection.execute("SELECT count(*) FROM idempotency").fetchone()[0] == 2
        assert connection.execute(
            "SELECT count(*) FROM receipts WHERE input_digest=?", (jobs[0].input_digest,)
        ).fetchone()[0] == 1
    assert service.get(created.id).next_run_at == "2026-01-15T00:00:00Z"


def test_snapshot_mutation_blocks_scheduled_run(tmp_path: Path) -> None:
    workspace, ref = _workspace(tmp_path)
    queue = JobQueue(workspace)
    service = ScheduleService(workspace)
    created = service.create(
        ref.snapshot_id, 5, key="schedule-key-0001", now=datetime(2026, 1, 1, tzinfo=UTC)
    )
    audit = workspace.root / "snapshots" / str(ref.case_id) / ref.snapshot_id[7:] / "audit.jsonl"
    audit.write_bytes(b"changed")
    now = datetime(2026, 1, 1, 0, 6, tzinfo=UTC)
    failed = queue.run_scheduler_once(now=now)
    assert failed is not None
    assert failed.dedupe_key == f"schedule:{created.id}:2026-01-01T00:05:00Z"
    assert failed.resource_id == _expected_run_id(created.id, "2026-01-01T00:05:00Z")
    assert failed.state == "failed"
    assert failed.error_code == "INPUT_CHANGED"
    assert failed.attempt == 0
    assert queue.run_worker_once(now=now) is None
    assert queue.run_scheduler_once(now=now) is None
    assert queue.enqueue_scheduled(ref, False, created.id, "2026-01-01T00:05:00Z").id == failed.id
    with workspace.store.connect() as connection:
        run = connection.execute(
            "SELECT * FROM runs WHERE id=?", (str(failed.resource_id),)
        ).fetchone()
        assert run["state"] == "failed"
        assert run["report_sha256"] is None
        assert run["snapshot_current"] == 0
        assert connection.execute("SELECT count(*) FROM jobs").fetchone()[0] == 1
        assert connection.execute(
            "SELECT count(*) FROM receipts WHERE job_id=?", (str(failed.id),)
        ).fetchone()[0] == 1
    assert service.get(created.id).next_run_at == "2026-01-01T00:10:00Z"
    assert not list((workspace.root / "runs").glob("*/report.json"))
    next_due = queue.run_scheduler_once(now=datetime(2026, 1, 1, 0, 10, tzinfo=UTC))
    assert next_due is not None
    assert next_due.id != failed.id
    assert next_due.resource_id != failed.resource_id
    assert next_due.state == "failed"
    assert next_due.error_code == "INPUT_CHANGED"


def test_stale_schedule_does_not_fail_existing_publishing_run(tmp_path: Path) -> None:
    workspace, ref = _workspace(tmp_path)
    queue = JobQueue(workspace)
    created = ScheduleService(workspace).create(
        ref.snapshot_id, 5, key="schedule-key-0001", now=datetime(2026, 1, 1, tzinfo=UTC)
    )
    due = queue.run_scheduler_once(now=datetime(2026, 1, 1, 0, 6, tzinfo=UTC))
    assert due is not None
    claimed = queue.claim_next(now=datetime(2026, 1, 1, 0, 6, 1, tzinfo=UTC))
    with workspace.store.transaction() as connection:
        connection.execute(
            "UPDATE jobs SET state='publishing' WHERE id=?", (str(claimed.id),)
        )
        connection.execute(
            "UPDATE runs SET state='publishing' WHERE id=?", (str(claimed.resource_id),)
        )
    audit = workspace.root / "snapshots" / str(ref.case_id) / ref.snapshot_id[7:] / "audit.jsonl"
    audit.write_bytes(b"changed after report publication")
    with workspace.store.transaction() as connection:
        connection.execute(
            "UPDATE schedules SET next_run_at='2026-01-01T00:05:00Z' WHERE id=?",
            (str(created.id),),
        )
    failed = queue.run_scheduler_once(now=datetime(2026, 1, 1, 0, 10, tzinfo=UTC))
    assert failed is not None and failed.id == due.id
    with workspace.store.connect() as connection:
        run = connection.execute(
            "SELECT state FROM runs WHERE id=?", (str(claimed.resource_id),)
        ).fetchone()
    assert run["state"] == "publishing"


def test_schedule_bearer_api_requires_key_and_replays(tmp_path: Path) -> None:
    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    from veridir.auth import AuthService
    from veridir.settings import Settings
    from veridir.web.errors import install_error_handlers
    from veridir.web.schedule_routes import router

    workspace, ref = _workspace(tmp_path)
    settings = Settings(root=tmp_path / "unused", operator_root=tmp_path, worker_enabled=False)
    auth = AuthService(settings, workspace=workspace)
    token = auth.bootstrap()
    app = FastAPI()
    install_error_handlers(app)
    app.state.auth = auth
    app.state.workspace = workspace
    app.state.settings = settings
    app.include_router(router)

    def create(headers: dict[str, str], **overrides: object):
        body: dict[str, object] = {"snapshot_id": ref.snapshot_id, "interval_minutes": 5}
        return client.post("/v1/schedules", json=body | overrides, headers=headers)

    with TestClient(app, raise_server_exceptions=False) as client:
        assert create({}).status_code == 401
        bearer = {"Authorization": f"Bearer {token}"}
        missing = client.post(
            f"/v1/schedules/{UUID(int=0)}/disable", headers=bearer
        )
        assert missing.status_code == 404
        assert create(bearer).status_code == 422
        bearer_key = bearer | {"Idempotency-Key": "schedule-key-api1"}
        invalid = create(bearer_key, interval_minutes=4)
        assert invalid.status_code == 422
        cf = create(bearer_key, counterfactual=True)
        assert cf.status_code == 422 and cf.json()["error"]["code"] == "COUNTERFACTUAL_UNSUPPORTED"
        first = create(bearer_key)
        assert first.status_code == 201
        assert set(first.json()) == {
            "id", "case_id", "snapshot_id", "interval_minutes", "counterfactual", "enabled",
            "next_run_at", "created_at", "updated_at", "latest_run_id", "latest_run_state",
        }
        extra_scope = create(
            bearer | {"Idempotency-Key": "schedule-key-api2"}, case_id=str(ref.case_id)
        )
        assert extra_scope.status_code == 422
        replay = create(bearer_key)
        assert replay.status_code == 201 and replay.json() == first.json()
        conflict = create(bearer_key, interval_minutes=10)
        assert conflict.status_code == 409
        schedule_id = first.json()["id"]
        disabled = client.post(f"/v1/schedules/{schedule_id}/disable", headers=bearer)
        assert disabled.status_code == 200
        assert disabled.json()["enabled"] is False
        assert client.delete("/v1/schedules/" + schedule_id, headers=bearer).status_code == 404
        client.post(
            "/v1/schedules", json={"snapshot_id": "sha256:" + "0" * 64, "interval_minutes": 5},
            headers=bearer | {"Idempotency-Key": "schedule-key-api3"},
        )
    auth.close()


def test_scheduled_completion_log_keeps_run_and_request_separate(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    import logging

    workspace, ref = _workspace(tmp_path)
    queue = JobQueue(workspace)
    service = ScheduleService(workspace)
    service.create(
        ref.snapshot_id, 5, key="schedule-key-0001", now=datetime(2026, 1, 1, tzinfo=UTC)
    )
    now = datetime(2026, 1, 1, 0, 5, tzinfo=UTC)
    job = queue.run_scheduler_once(now=now)
    with caplog.at_level(logging.INFO, logger="veridir.worker"):
        completed = queue.run_worker_once(now=now)
    assert completed is not None
    record = caplog.records[-1]
    assert record.event == "job_degraded"
    assert record.job_id == str(job.id)
    assert record.run_id == str(job.resource_id)
    assert record.entry_point == "scheduler"
    assert not hasattr(record, "request_id")
    assert record.http_request_id is None
    assert "tiny.db" not in record.getMessage()
    assert f"job_id={job.id}" in record.getMessage()
    assert f"run_id={job.resource_id}" in record.getMessage()
    assert "entry_point=scheduler" in record.getMessage()


def test_concurrent_create_replays_committed_idempotency(tmp_path: Path) -> None:
    workspace, ref = _workspace(tmp_path)
    service = ScheduleService(workspace)
    schedules = []
    barrier = threading.Barrier(3)
    now = datetime(2026, 1, 1, tzinfo=UTC)

    def create(index: int) -> None:
        barrier.wait()
        schedules.append(
            service.create(
                ref.snapshot_id, 5, key="schedule-key-shared", now=now + timedelta(days=index)
            )
        )

    threads = [threading.Thread(target=create, args=(index,)) for index in range(2)]
    for thread in threads:
        thread.start()
    barrier.wait()
    for thread in threads:
        thread.join()
    assert len({schedule.id for schedule in schedules}) == 1
    with workspace.store.connect() as connection:
        assert connection.execute("SELECT count(*) FROM schedules").fetchone()[0] == 1
        assert connection.execute("SELECT count(*) FROM idempotency").fetchone()[0] == 1
