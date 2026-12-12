import hashlib
import json
import sqlite3
import threading
from datetime import UTC, datetime
from pathlib import Path

import pytest

from tests.fixture_case import build_tiny_case
from veridir.errors import VeridirError
from veridir.jobs import Job, JobQueue
from veridir.report import SubmittedReport
from veridir.workspace import SnapshotRef, Workspace


def _queue(tmp_path: Path, label: str = "case") -> tuple[JobQueue, SnapshotRef]:
    paths = build_tiny_case(tmp_path / "source")
    manifest = json.loads(paths["manifest"].read_text())
    manifest["case_db_sha256"] = None
    manifest["audit_sha256"] = None
    paths["manifest"].write_text(json.dumps(manifest) + "\n")
    sqlite3.connect(paths["case"]).close()
    workspace = Workspace(tmp_path / "home", operator_root=tmp_path)
    registered = workspace.register_case(
        label, paths["case"], paths["audit"], paths["claims"], paths["manifest"]
    )
    ref = SnapshotRef(**registered.model_dump())
    return JobQueue(workspace), ref


def _report_paths(queue: JobQueue) -> list[Path]:
    return list((queue.workspace.root / "runs").glob("*/report.json"))


def test_concurrent_enqueue_claims_once(tmp_path: Path) -> None:
    queue, ref = _queue(tmp_path)
    jobs = []

    def enqueue() -> None:
        jobs.append(queue.enqueue_verify(ref, key="0123456789abcdef"))

    threads = [threading.Thread(target=enqueue) for _ in range(4)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert {job.id for job in jobs} == {jobs[0].id}
    queue_two = JobQueue(queue.workspace)
    claimed = queue.claim_next(now=datetime.now(UTC))
    assert claimed is not None
    assert claimed.attempt == 1 and claimed.version == 1
    assert queue_two.claim_next(now=datetime.now(UTC)) is None
    with queue.workspace.store.connect() as connection:
        assert connection.execute("SELECT count(*) FROM jobs").fetchone()[0] == 1
        assert connection.execute("SELECT count(*) FROM idempotency").fetchone()[0] == 1


def test_duplicate_delivery_reuses_exact_report(tmp_path: Path) -> None:
    queue, ref = _queue(tmp_path)
    queued = queue.enqueue_verify(ref, key="0123456789abcdef")
    first = queue.execute(queue.claim_next())
    replay = queue.enqueue_verify(ref, key="0123456789abcdef")
    second = queue.execute(queue.claim_next())
    assert replay.id == queued.id
    assert first.state == "degraded"
    assert first.resource_id == queued.resource_id
    assert second is None
    assert len(_report_paths(queue)) == 1
    original = _report_paths(queue)[0].read_bytes()
    assert queue.execute(queue.get(queued.id)).result_json == first.result_json
    assert _report_paths(queue)[0].read_bytes() == original


class InjectedProcessDeath(BaseException):
    pass


def _crash_once() -> BaseException:
    return InjectedProcessDeath("injected process fault")


def test_restart_reconciles_lease_without_unknown_provider_replay(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    queue, ref = _queue(tmp_path)
    queue.enqueue_verify(ref, key="0123456789abcdef")
    assert queue.recover() == []

    def crash(*args: object, **kwargs: object) -> object:
        raise _crash_once()

    import veridir.case_jobs

    monkeypatch.setattr(veridir.case_jobs, "build_workspace_report", crash)
    claimed = queue.claim_next(now=datetime(2026, 1, 1, tzinfo=UTC))
    with pytest.raises(InjectedProcessDeath):
        queue.execute(claimed)
    # The following scenario is a durable lease left by a process, not a caught worker failure.
    expired = queue.enqueue_verify(ref, key="fedcba9876543210")
    now = datetime(2026, 1, 1, tzinfo=UTC)
    first = queue.claim_next(now=now)
    assert first is not None
    restarted = JobQueue(queue.workspace)
    assert restarted.claim_next(now=now) is None
    with queue.workspace.store.transaction() as connection:
        connection.execute(
            "UPDATE jobs SET lease_until=?,worker_id=? WHERE id=?",
            (0, "dead:1", str(expired.id)),
        )
    recovered = restarted.recover(now=now)
    assert [job.id for job in recovered] == [expired.id]
    assert recovered[0].state == "queued"
    with queue.workspace.store.transaction() as connection:
        connection.execute(
            "UPDATE jobs SET lease_until=NULL,worker_id=NULL WHERE id=? AND state='queued'",
            (str(expired.id),),
        )
    assert restarted.claim_next(now=now).id == expired.id

    import uuid

    with queue.workspace.store.transaction() as connection:
        connection.execute(
            "INSERT INTO jobs(id,kind,dedupe_key,resource_id,case_id,state,input_json,input_digest,"
            "attempt,version,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                str(uuid.uuid4()),
                "agent_proposal",
                "external:1",
                str(uuid.uuid4()),
                str(ref.case_id),
                "running",
                "{}",
                "bad",
                1,
                1,
                expired.created_at,
                expired.updated_at,
            ),
        )
    external = restarted.recover(now=now)
    assert [job.state for job in external] == ["interrupted"]
    assert all(job.kind == "agent_proposal" for job in external)
    assert restarted.claim_next(now=now) is None


def test_crash_before_publish_preserves_old_artifact(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    queue, ref = _queue(tmp_path)
    queued = queue.enqueue_verify(ref, key="0123456789abcdef")

    import veridir.case_jobs
    from veridir.report import build_workspace_report as real_build

    real_heartbeat = queue.heartbeat

    def crash_before_publish(*args: object, **kwargs: object) -> None:
        real_heartbeat(*args, **kwargs)
        raise _crash_once()

    monkeypatch.setattr(queue, "heartbeat", crash_before_publish)
    crashed_at = datetime.now(UTC)
    with pytest.raises(InjectedProcessDeath):
        queue.execute(queue.claim_next(now=crashed_at))
    assert queue.get(queued.id).state == "running"
    assert _report_paths(queue) == []
    monkeypatch.setattr(veridir.case_jobs, "build_workspace_report", real_build)
    restarted = JobQueue(queue.workspace)
    recovered = restarted.recover(now=datetime(2027, 1, 1, tzinfo=UTC))
    assert [job.state for job in recovered] == ["queued"]
    completed = restarted.execute(restarted.claim_next(now=datetime(2027, 1, 1, tzinfo=UTC)))
    assert completed.state == "degraded"
    assert completed.resource_id == queued.resource_id
    assert restarted.recover() == []


def test_crash_after_publish_reconciles_exact_job_tuple(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    queue, ref = _queue(tmp_path)
    queued = queue.enqueue_verify(ref, key="0123456789abcdef")
    real_commit = queue.workspace.commit_job

    def crash_after_write(*args: object, **kwargs: object) -> object:
        raise _crash_once()

    monkeypatch.setattr(queue.workspace, "commit_job", crash_after_write)
    committed = queue.claim_next(now=datetime.now(UTC))
    with pytest.raises(InjectedProcessDeath):
        queue.execute(committed)
    assert queue.get(queued.id).state == "publishing"
    committed = queue.get(queued.id)
    paths = _report_paths(queue)
    assert len(paths) == 1
    original = paths[0].read_bytes()
    monkeypatch.setattr(queue.workspace, "commit_job", real_commit)
    restarted = JobQueue(queue.workspace)
    recovered = restarted.recover(now=datetime(2027, 1, 1, tzinfo=UTC))
    assert [job.state for job in recovered] == ["degraded"]
    assert recovered[0].version > committed.version
    assert paths[0].read_bytes() == original
    assert len(_report_paths(queue)) == 1
    assert restarted.recover() == []


def test_recovery_honors_cancel_requested_before_crash(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    queue, ref = _queue(tmp_path)
    queued = queue.enqueue_verify(ref, key="0123456789abcdef")
    def crash_after_write(*args: object, **kwargs: object) -> object:
        raise _crash_once()

    monkeypatch.setattr(queue.workspace, "commit_job", crash_after_write)
    claimed = queue.claim_next(now=datetime.now(UTC))
    with pytest.raises(InjectedProcessDeath):
        queue.execute(claimed)
    queue.cancel(queued.id)
    assert queue.get(queued.id).state == "cancel_requested"
    recovered = JobQueue(queue.workspace).recover(now=datetime(2027, 1, 1, tzinfo=UTC))
    assert [job.state for job in recovered] == ["cancelled"]
    with queue.workspace.store.connect() as connection:
        assert connection.execute(
            "SELECT state FROM runs WHERE id=?", (str(queued.resource_id),)
        ).fetchone()["state"] == "cancelled"


def test_crash_after_commit_requires_no_second_artifact(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    queue, ref = _queue(tmp_path)
    queued = queue.enqueue_verify(ref, key="0123456789abcdef")
    real_commit = queue.workspace.commit_job
    committed = []

    def crash_after_commit(*args: object, **kwargs: object) -> object:
        result = real_commit(*args, **kwargs)
        committed.append(result)
        raise _crash_once()

    monkeypatch.setattr(queue.workspace, "commit_job", crash_after_commit)
    with pytest.raises(InjectedProcessDeath):
        queue.execute(queue.claim_next(now=datetime.now(UTC)))
    assert len(committed) == 1
    original = _report_paths(queue)[0].read_bytes()
    restarted = JobQueue(queue.workspace)
    assert restarted.recover() == []
    result = restarted.enqueue_verify(ref, key="0123456789abcdef")
    assert result.state == "degraded"
    assert result.id == queued.id
    assert _report_paths(queue)[0].read_bytes() == original
    assert len(_report_paths(queue)) == 1


def test_orphan_identity_conflicts_interrupted_without_overwrite(tmp_path: Path) -> None:
    queue, ref = _queue(tmp_path)
    queued = queue.enqueue_verify(ref, key="0123456789abcdef")
    claimed = queue.claim_next()
    from veridir.report import build_workspace_report

    report = build_workspace_report(
        queue.workspace, ref, counterfactual=False, run_id=str(queued.resource_id)
    )
    from veridir.canonical import canonical_bytes, digest

    bound = {
        **claimed.input_json,
        "core_request_id": report.data["request_id"],
        "report_sha256": hashlib.sha256(canonical_bytes(report.data) + b"\n").hexdigest(),
        "report_semantic_digest": queue.workspace.semantic_digest(report.data),
    }
    with queue.workspace.store.transaction() as connection:
        connection.execute(
            "UPDATE jobs SET state='publishing',input_json=?,input_digest=?,"
            "version=version+1 WHERE id=?",
            (canonical_bytes(bound).decode(), digest(bound), str(queued.id)),
        )
    current = queue.get(queued.id)
    path = queue.workspace.publish_new_artifact(
        current.id,
        expected_job_version=current.version,
        expected_worker_id=claimed.worker_id,
        expected_run_id=current.resource_id,
        expected_request_id=report.data["request_id"],
        report=report,
    )
    original = path.read_bytes()
    for field in ("request_id", "input", "counterfactual", "runtime"):
        changed = dict(report.data)
        if field == "request_id":
            changed[field] = "0" * 64
        elif field == "input":
            changed[field] = {**changed[field], "case_db_sha256": "0" * 64}
        elif field == "counterfactual":
            changed[field] = {"evaluated": True}
        else:
            changed[field] = {**changed[field], "sqlite": "wrong"}
        path.write_text(json.dumps(changed) + "\n")
        path.chmod(0o600)
        recovered = JobQueue(queue.workspace).recover(now=datetime(2027, 1, 1, tzinfo=UTC))[0]
        assert recovered.state == "interrupted"
        assert recovered.error_code == "REPORT_IDENTITY_CONFLICT"
        assert path.read_bytes() != original or field == "counterfactual"
        path.write_bytes(original)
        with queue.workspace.store.transaction() as connection:
            connection.execute(
                "UPDATE jobs SET state='publishing',lease_until=0,version=version+1 WHERE id=?",
                (str(queued.id),),
            )
    recovered = JobQueue(queue.workspace).recover(now=datetime(2027, 1, 1, tzinfo=UTC))[0]
    assert recovered.state == "degraded"
    assert path.read_bytes() == original


def test_stale_worker_cannot_publish_or_commit(tmp_path: Path) -> None:
    queue, ref = _queue(tmp_path)
    queued = queue.enqueue_verify(ref, key="0123456789abcdef")
    claimed = queue.claim_next()
    from veridir.canonical import canonical_bytes, digest
    from veridir.report import build_workspace_report

    report = build_workspace_report(
        queue.workspace, ref, counterfactual=False, run_id=str(queued.resource_id)
    )

    bound = {
        **claimed.input_json,
        "core_request_id": report.data["request_id"],
        "report_sha256": hashlib.sha256(canonical_bytes(report.data) + b"\n").hexdigest(),
        "report_semantic_digest": queue.workspace.semantic_digest(report.data),
    }
    with queue.workspace.store.transaction() as connection:
        connection.execute(
            "UPDATE jobs SET state='publishing',input_json=?,input_digest=?,"
            "version=version+1 WHERE id=?",
            (canonical_bytes(bound).decode(), digest(bound), str(queued.id)),
        )
    published = queue.get(queued.id)
    with queue.workspace.store.transaction() as connection:
        connection.execute(
            "UPDATE jobs SET worker_id='new-worker',version=version+1 WHERE id=?", (str(queued.id),)
        )
    with pytest.raises(VeridirError, match="JOB_OWNERSHIP_LOST"):
        queue.workspace.publish_new_artifact(
            published.id,
            expected_job_version=published.version,
            expected_worker_id=claimed.worker_id,
            expected_run_id=published.resource_id,
            expected_request_id=report.data["request_id"],
            report=report,
        )
    assert _report_paths(queue) == []


def test_scheduler_populates_dedupe_and_stable_run_id(tmp_path: Path) -> None:
    queue, ref = _queue(tmp_path)
    scheduled_for = datetime(2026, 1, 1, tzinfo=UTC)
    from uuid import uuid4

    schedule_id = uuid4()
    queued = queue.enqueue_scheduled(ref, False, schedule_id, scheduled_for)
    repeated = JobQueue(queue.workspace).enqueue_scheduled(ref, False, schedule_id, scheduled_for)
    assert repeated.resource_id == queued.resource_id
    assert queued.dedupe_key == f"schedule:{schedule_id}:2026-01-01T00:00:00Z"
    completed = queue.execute(queue.claim_next(now=datetime.now(UTC)))
    assert completed.state == "degraded"
    assert completed.version > 0
    restarted = JobQueue(queue.workspace)
    replay = restarted.enqueue_scheduled(ref, False, schedule_id, scheduled_for)
    assert replay.id == queued.id and replay.resource_id == queued.resource_id
    with queue.workspace.store.connect() as connection:
        run = connection.execute(
            "SELECT * FROM runs WHERE id=?", (str(queued.resource_id),)
        ).fetchone()
        assert run["state"] == "degraded"
        assert run["snapshot_current"] == 1
    assert len(_report_paths(queue)) == 1


def test_orphan_changed_snapshot_recovers_historical_artifact_as_stale(tmp_path: Path) -> None:
    queue, ref = _queue(tmp_path)
    queued = queue.enqueue_verify(ref, key="0123456789abcdef")
    claimed = queue.claim_next()
    from veridir.report import build_workspace_report

    report = build_workspace_report(
        queue.workspace, ref, counterfactual=False, run_id=str(queued.resource_id)
    )
    # Use the real transition; file publication occurs before the simulated process loss.
    from veridir.canonical import canonical_bytes, digest

    bound = {
        **claimed.input_json,
        "core_request_id": report.data["request_id"],
        "report_sha256": hashlib.sha256(canonical_bytes(report.data) + b"\n").hexdigest(),
        "report_semantic_digest": queue.workspace.semantic_digest(report.data),
    }
    with queue.workspace.store.transaction() as connection:
        connection.execute(
            "UPDATE jobs SET state='publishing',input_json=?,input_digest=?,"
            "version=version+1 WHERE id=?",
            (canonical_bytes(bound).decode(), digest(bound), str(queued.id)),
        )
    current = queue.get(queued.id)
    queue.workspace.publish_new_artifact(
        current.id,
        expected_job_version=current.version,
        expected_worker_id=claimed.worker_id,
        expected_run_id=current.resource_id,
        expected_request_id=report.data["request_id"],
        report=report,
    )
    archive = (
        queue.workspace.root
        / "snapshots"
        / str(ref.case_id)
        / ref.snapshot_id.removeprefix("sha256:")
    )
    (archive / "claims.json").write_bytes((archive / "claims.json").read_bytes() + b"\n")
    result = JobQueue(queue.workspace).recover(now=datetime(2027, 1, 1, tzinfo=UTC))[0]
    assert result.state == "degraded"
    with queue.workspace.store.connect() as connection:
        run = connection.execute(
            "SELECT * FROM runs WHERE id=?", (str(queued.resource_id),)
        ).fetchone()
        assert run["snapshot_current"] == 0
        assert run["stale_reason"] == "vault_changed_after_publication"


def test_orphan_recovery_does_not_assert_current_snapshot(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    queue, ref = _queue(tmp_path)
    queued = queue.enqueue_verify(ref, key="0123456789abcdef")
    claimed = queue.claim_next()
    report = _publish_only(queue, claimed)
    path = queue.workspace.root / "runs" / str(queued.resource_id) / "report.json"
    archive = (
        queue.workspace.root
        / "snapshots"
        / str(ref.case_id)
        / ref.snapshot_id.removeprefix("sha256:")
    )
    (archive / "claims.json").write_bytes((archive / "claims.json").read_bytes() + b"tampered")

    def forbidden(_ref: SnapshotRef) -> None:
        raise AssertionError("Historical orphan recovery called freshness guard")

    monkeypatch.setattr(queue.workspace, "assert_snapshot_current", forbidden)
    # Any attempted evaluator invocation remains blocked by its own spy below.
    import veridir.case_jobs

    monkeypatch.setattr(
        veridir.case_jobs,
        "build_workspace_report",
        lambda *args, **kwargs: (_ for _ in ()).throw(AssertionError("evaluation attempted")),
    )
    result = queue.recover(now=datetime(2027, 1, 1, tzinfo=UTC))[0]
    assert result.state == "degraded"
    assert report.data["request_id"] in path.read_text()


def _publish_only(queue: JobQueue, claimed: Job) -> SubmittedReport:
    from veridir.report import build_workspace_report

    report = build_workspace_report(
        queue.workspace,
        SnapshotRef(
            case_id=claimed.case_id,
            snapshot_id=claimed.input_json["ref"]["snapshot_id"],
        ),
        counterfactual=False,
        run_id=str(claimed.resource_id),
    )
    from veridir.canonical import canonical_bytes, digest

    bound = {
        **claimed.input_json,
        "core_request_id": report.data["request_id"],
        "report_sha256": hashlib.sha256(canonical_bytes(report.data) + b"\n").hexdigest(),
        "report_semantic_digest": queue.workspace.semantic_digest(report.data),
    }
    with queue.workspace.store.transaction() as connection:
        connection.execute(
            "UPDATE jobs SET state='publishing',input_json=?,input_digest=?,"
            "version=version+1 WHERE id=?",
            (canonical_bytes(bound).decode(), digest(bound), str(claimed.id)),
        )
    current = queue.get(claimed.id)
    queue.workspace.publish_new_artifact(
        current.id,
        expected_job_version=current.version,
        expected_worker_id=claimed.worker_id,
        expected_run_id=current.resource_id,
        expected_request_id=report.data["request_id"],
        report=report,
    )
    return report


def test_existing_artifact_adopts_only_generated_timestamp_change(tmp_path: Path) -> None:
    queue, ref = _queue(tmp_path)
    queue.enqueue_verify(ref, key="0123456789abcdef")
    claimed = queue.claim_next()
    report = _publish_only(queue, claimed)
    path = _report_paths(queue)[0]
    original = path.read_bytes()
    job = queue.get(claimed.id)
    reused = report.__class__(
        data={**report.data, "generated_at": "2099-01-01T00:00:00+00:00"}, status=report.status
    )
    result = queue.workspace.publish_new_artifact(
        job.id,
        expected_job_version=job.version,
        expected_worker_id=claimed.worker_id,
        expected_run_id=job.resource_id,
        expected_request_id=report.data["request_id"],
        report=reused,
    )
    assert result.read_bytes() == original
    changed = report.__class__(
        data={**report.data, "claims": report.data["claims"][:1]}, status=report.status
    )
    with pytest.raises(VeridirError, match="REPORT_IDENTITY_CONFLICT"):
        queue.workspace.publish_new_artifact(
            job.id,
            expected_job_version=job.version,
            expected_worker_id=claimed.worker_id,
            expected_run_id=job.resource_id,
            expected_request_id=report.data["request_id"],
            report=changed,
        )
    assert path.read_bytes() == original


def test_stop_event_heartbeat_and_cooperative_cancel_close_bundle(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from threading import Event

    queue, ref = _queue(tmp_path)
    queued = queue.enqueue_verify(ref, key="0123456789abcdef")
    claimed = queue.claim_next(now=datetime(2026, 1, 1, tzinfo=UTC))
    assert queue.cancel(queued.id).state == "cancel_requested"
    assert queue.run_worker_once(now=datetime(2026, 1, 2, tzinfo=UTC)) is None
    assert queue.execute(claimed).state == "cancelled"
    assert _report_paths(queue) == []

    ref_two = ref
    other = queue.enqueue_verify(ref_two, key="fedcba9876543210")
    stop_event = Event()
    calls = 0
    waits: list[float] = []
    original_wait = stop_event.wait

    def record_wait(timeout: float | None = None) -> bool:
        if timeout:
            waits.append(timeout)
        return original_wait(0)

    monkeypatch.setattr(stop_event, "wait", record_wait)

    import veridir.case_jobs

    real = veridir.case_jobs.build_workspace_report

    def report_and_cancel(*args: object, **kwargs: object) -> object:
        nonlocal calls
        calls += 1
        result = real(*args, **kwargs)
        queue.cancel(other.id)
        stop_event.set()
        return result

    monkeypatch.setattr(veridir.case_jobs, "build_workspace_report", report_and_cancel)
    completed = queue.run_worker_once(now=datetime.now(UTC), stop_event=stop_event)
    assert completed.state == "cancelled"
    assert calls == 1
    assert waits == [30.0]


def test_unknown_kind_fails_without_secret_leakage(tmp_path: Path) -> None:
    queue, ref = _queue(tmp_path)
    queued = queue.enqueue_verify(ref, key="0123456789abcdef")
    claimed = queue.claim_next()
    with queue.workspace.store.transaction() as connection:
        connection.execute("UPDATE jobs SET kind='agent_proposal' WHERE id=?", (str(queued.id),))
    failed = queue.execute(claimed)
    assert failed.error_code == "JOB_KIND_UNSUPPORTED"
    assert "secret-provider-value" not in (failed.result_json or {}).get("message", "")


def test_orphan_with_stolen_lease_cannot_publish_or_commit(tmp_path: Path) -> None:
    queue, ref = _queue(tmp_path)
    queued = queue.enqueue_verify(ref, key="0123456789abcdef")
    claimed = queue.claim_next()
    _publish_only(queue, claimed)
    victim = queue.get(claimed.id)
    with queue.workspace.store.transaction() as connection:
        connection.execute(
            "UPDATE jobs SET worker_id='another-worker',version=version+1 WHERE id=?",
            (str(queued.id),),
        )
    result = queue.workspace.reconcile_orphan_artifact(
        queued.id,
        expected_job_version=victim.version,
        expected_worker_id=victim.worker_id,
    )
    assert result.state == "interrupted"
    assert result.version > victim.version
    assert queue.recover() == []
    assert len(_report_paths(queue)) == 1


def test_recovery_does_not_read_or_touch_foreign_artifact_paths(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    queue, ref = _queue(tmp_path)
    queued = queue.enqueue_verify(ref, key="0123456789abcdef")
    claimed = queue.claim_next()
    _publish_only(queue, claimed)
    victim = queue.get(claimed.id)
    with queue.workspace.store.transaction() as connection:
        connection.execute(
            "UPDATE jobs SET worker_id='another-worker',version=version+1 WHERE id=?",
            (str(queued.id),),
        )

    def reject(_path: Path, **kwargs: object) -> bytes:
        raise AssertionError("Recovery read an unowned path using stale identity")

    monkeypatch.setattr(queue.workspace, "_read", reject)
    result = queue.workspace.reconcile_orphan_artifact(
        queued.id,
        expected_job_version=victim.version,
        expected_worker_id=victim.worker_id,
    )
    assert result.version > victim.version


def test_orphan_rejects_modified_claim_verdict(tmp_path: Path) -> None:
    queue, ref = _queue(tmp_path)
    queued = queue.enqueue_verify(ref, key="0123456789abcdef")
    report = _publish_only(queue, queue.claim_next())
    path = _report_paths(queue)[0]
    original = path.read_bytes()
    changed = dict(report.data)
    changed["claims"] = [dict(item) for item in report.data["claims"]]
    for claim in changed["claims"]:
        claim["verdict"] = "grounded"
    path.write_bytes(json.dumps(changed).encode() + b"\n")
    path.chmod(0o600)
    recovered = queue.recover(now=datetime(2027, 1, 1, tzinfo=UTC))[0]
    assert recovered.state == "interrupted"
    assert recovered.error_code == "REPORT_IDENTITY_CONFLICT"
    path.write_bytes(original)
    restored = queue.get(queued.id)
    assert restored.state == "interrupted"
    assert queue.recover() == []


def test_recovery_skips_live_leases_and_preserves_terminal_runs(tmp_path: Path) -> None:
    queue, ref = _queue(tmp_path)
    queued = queue.enqueue_verify(ref, key="0123456789abcdef")
    now = datetime(2026, 1, 1, tzinfo=UTC)
    queue.claim_next(now=now)
    live_until = now.timestamp() * 1000 + 300_000
    from uuid import uuid4

    with queue.workspace.store.transaction() as connection:
        connection.execute("UPDATE jobs SET state='publishing' WHERE id=?", (str(queued.id),))
        connection.execute(
            "UPDATE jobs SET id=?,dedupe_key=?,state='interrupted' WHERE id=?",
            (str(uuid4()), f"foreign:{uuid4()}", str(queued.id)),
        )
        lease = connection.execute(
            "SELECT lease_until,state FROM jobs WHERE resource_id=?", (str(queued.resource_id),)
        ).fetchone()
    assert queue.recover(now=now) == []
    assert lease["lease_until"] == live_until
    assert lease["state"] == "interrupted"


def test_manually_interrupted_job_does_not_flip_committed_run(tmp_path: Path) -> None:
    queue, ref = _queue(tmp_path)
    queued = queue.enqueue_verify(ref, key="0123456789abcdef")
    completed = queue.execute(queue.claim_next())
    assert completed.state == "degraded"
    victim = queue.get(queued.id)
    with queue.workspace.store.transaction() as connection:
        before = dict(
            connection.execute(
                "SELECT * FROM runs WHERE id=?", (str(queued.resource_id),)
            ).fetchone()
        )
    with queue.workspace.store.transaction() as connection:
        queue.workspace._interrupt_row(connection, victim, "STALE_RECOVERY")
    assert queue.get(queued.id).state == "degraded"
    with queue.workspace.store.connect() as connection:
        assert (
            dict(
                connection.execute(
                    "SELECT * FROM runs WHERE id=?", (str(queued.resource_id),)
                ).fetchone()
            )
            == before
        )


def test_expired_manual_no_artifact_requeues_same_identity_and_completes(tmp_path: Path) -> None:
    queue, ref = _queue(tmp_path)
    queued = queue.enqueue_verify(ref, key="0123456789abcdef")
    queue.claim_next(now=datetime(2026, 1, 1, tzinfo=UTC))
    recovered = JobQueue(queue.workspace).recover(now=datetime(2026, 1, 1, minute=6, tzinfo=UTC))
    assert recovered[0].state == "queued"
    assert recovered[0].resource_id == queued.resource_id
    assert recovered[0].id == queued.id
    assert recovered[0].worker_id is None
    completed = queue.execute(queue.claim_next(now=datetime(2026, 1, 1, minute=7, tzinfo=UTC)))
    assert completed.state == "degraded"
    assert queue.enqueue_verify(ref, key="0123456789abcdef").id == queued.id
    assert len(_report_paths(queue)) == 1


def test_heartbeat_uses_live_clock_when_not_injected(tmp_path: Path) -> None:
    queue, ref = _queue(tmp_path)
    queued = queue.enqueue_verify(ref, key="0123456789abcdef")
    early = datetime(2026, 1, 1, tzinfo=UTC)
    queue.claim_next(now=early)
    current = datetime.now(UTC)
    queue.heartbeat(queue.get(queued.id))
    renewed = queue.get(queued.id)
    assert renewed.lease_until > early.timestamp() * 1000 + 300_000
    assert renewed.lease_until >= int(current.timestamp() * 1000) + 300_000


def test_wait_heartbeat_uses_actual_remaining_lease_deadline(tmp_path: Path) -> None:
    queue, ref = _queue(tmp_path)
    queued = queue.enqueue_verify(ref, key="0123456789abcdef")
    queue.claim_next(now=datetime(2026, 1, 1, tzinfo=UTC))
    now_ms = int(datetime.now(UTC).timestamp() * 1000)
    with queue.workspace.store.transaction() as connection:
        connection.execute(
            "UPDATE jobs SET lease_until=? WHERE id=?",
            (now_ms + 5_000, str(queued.id)),
        )

    class Stop:
        def __init__(self) -> None:
            self.waits: list[float] = []

        def wait(self, timeout: float | None = None) -> bool:
            if timeout is not None:
                self.waits.append(timeout)
            return True

    stop = Stop()
    queue._now = datetime(2026, 1, 1, tzinfo=UTC)
    before_ms = int(datetime.now(UTC).timestamp() * 1000)
    queue.stop_event = stop
    completed = queue.execute(queue.get(queued.id))
    queue.stop_event = None
    assert completed.state == "degraded"
    assert len(stop.waits) == 1
    assert 0 < stop.waits[0] <= 5 / 3 + 0.1
    assert queue.get(queued.id).lease_until >= before_ms + 300_000


def test_heartbeat_can_renew_publishing_lease(tmp_path: Path) -> None:
    queue, ref = _queue(tmp_path)
    queued = queue.enqueue_verify(ref, key="0123456789abcdef")
    report = _publish_only(queue, queue.claim_next())
    claimed = queue.get(queued.id)
    queue.heartbeat(claimed)
    renewed = queue.get(queued.id)
    assert renewed.state == "publishing"
    assert renewed.lease_until > claimed.lease_until
    assert report.data["request_id"]


def test_idempotency_rejects_changed_body_and_cancel_before_claim(tmp_path: Path) -> None:
    queue, ref = _queue(tmp_path)
    queued = queue.enqueue_verify(ref, key="0123456789abcdef")
    with pytest.raises(VeridirError, match="IDEMPOTENCY_KEY_REUSED"):
        queue.enqueue_verify(ref, counterfactual=True, key="0123456789abcdef")
    assert queue.cancel(queued.id).state == "cancelled"
    assert queue.claim_next(now=datetime.now(UTC)) is None
    assert _report_paths(queue) == []
