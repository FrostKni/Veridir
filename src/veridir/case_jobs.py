from __future__ import annotations

from datetime import UTC, datetime
from typing import TYPE_CHECKING
from uuid import UUID

from veridir.canonical import canonical_bytes, digest
from veridir.errors import VeridirError
from veridir.jobs import _row_job
from veridir.report import SubmittedReport, build_workspace_report
from veridir.workspace import SnapshotRef

if TYPE_CHECKING:
    from veridir.jobs import Job, JobQueue


def _now() -> str:
    from veridir.jobs import _now

    return _now()


def _fail(queue: JobQueue, job: Job, code: str) -> Job:
    with queue.workspace.store.transaction() as connection:
        changed = connection.execute(
            "UPDATE jobs SET state='failed',error_code=?,version=version+1,updated_at=? "
            "WHERE id=? AND worker_id=? AND version=? AND state NOT IN ('cancelled')",
            (code, _now(), str(job.id), queue.worker_id, job.version),
        )
        if changed.rowcount != 1:
            return queue.get(job.id)
        connection.execute(
            "UPDATE runs SET state='failed',updated_at=? WHERE id=?",
            (_now(), str(job.resource_id)),
        )
    return queue.get(job.id)


def _cancel(queue: JobQueue, job: Job) -> Job:
    with queue.workspace.store.transaction() as connection:
        changed = connection.execute(
            "UPDATE jobs SET state='cancelled',version=version+1,updated_at=? "
            "WHERE id=? AND worker_id=? AND version=? AND cancel_requested=1 "
            "AND state IN ('running','cancel_requested')",
            (_now(), str(job.id), queue.worker_id, job.version),
        )
        if changed.rowcount != 1:
            return queue.get(job.id)
        connection.execute(
            "UPDATE runs SET state='cancelled',updated_at=? WHERE id=?",
            (_now(), str(job.resource_id)),
        )
    return queue.get(job.id)


def execute_job(queue: JobQueue, job: Job) -> Job:
    current = queue.get(job.id)
    if current.state in {"complete", "degraded", "cancelled"}:
        return current
    if current.cancel_requested:
        return _cancel(queue, current)
    if current.kind == "agent_proposal":
        return _fail(queue, current, "JOB_KIND_UNSUPPORTED")
    if current.kind != "verify":
        return _fail(queue, current, "JOB_KIND_UNSUPPORTED")
    ref = SnapshotRef(
        case_id=UUID(current.input_json["ref"]["case_id"]),
        snapshot_id=current.input_json["ref"]["snapshot_id"],
    )
    try:
        candidate = current.input_json.get("candidate_claim")
        from veridir.canonical import digest
        from veridir.models import Claim

        if candidate is not None and digest(candidate) != current.input_json["candidate_digest"]:
            raise VeridirError("REPORT_IDENTITY_CONFLICT", "Candidate binding changed")
        report = build_workspace_report(
            queue.workspace,
            ref,
            counterfactual=current.input_json["counterfactual"],
            run_id=str(current.resource_id),
            candidate_claim=Claim.model_validate(candidate) if candidate is not None else None,
        )
        if queue.stop_event is not None:
            remaining_ms = (current.lease_until or 0) - int(datetime.now(UTC).timestamp() * 1000)
            queue.heartbeat_interval = min(max(remaining_ms / 3000, 0.0), 30.0)
            queue.stop_event.wait(queue.heartbeat_interval)
        queue.heartbeat(current)
        if queue.get(current.id).cancel_requested:
            return _cancel(queue, current)
        return _publish(queue, current, report)
    except VeridirError as error:
        failed = _fail(queue, current, error.code)
        candidate_id = current.input_json.get("candidate_id")
        if candidate_id is not None and queue.agent_service is not None:
            queue.agent_service.fail_verification(UUID(candidate_id), error.code)
        return failed
    except Exception:
        # Keep the traceback on the caller's exception path in logs, never in persisted results.
        return _fail(queue, current, "INTERNAL_ERROR")


def _publish(queue: JobQueue, job: Job, report: SubmittedReport) -> Job:
    with queue.workspace.store.transaction() as connection:
        from hashlib import sha256

        bound_input = {
            **job.input_json,
            "core_request_id": report.data["request_id"],
            "report_sha256": sha256(canonical_bytes(report.data) + b"\n").hexdigest(),
            "report_semantic_digest": queue.workspace.semantic_digest(report.data),
        }
        changed = connection.execute(
            "UPDATE jobs SET state='publishing',input_json=?,input_digest=?,"
            "version=version+1,updated_at=? "
            "WHERE id=? AND state='running' AND worker_id=? AND version=? AND input_digest=?",
            (
                canonical_bytes(bound_input).decode(),
                digest(bound_input),
                _now(),
                str(job.id),
                queue.worker_id,
                job.version,
                job.input_digest,
            ),
        )
        if changed.rowcount != 1:
            raise VeridirError("JOB_OWNERSHIP_LOST", "Publishing ownership was lost")
        updated = connection.execute(
            "UPDATE runs SET state='publishing',request_id=?,updated_at=? "
            "WHERE id=? AND state='running'",
            (report.data["request_id"], _now(), str(job.resource_id)),
        )
        if updated.rowcount != 1:
            raise VeridirError("JOB_OWNERSHIP_LOST", "Run publishing ownership was lost")
        published = _row_job(
            connection.execute("SELECT * FROM jobs WHERE id=?", (str(job.id),)).fetchone()
        )
    queue.heartbeat(published)
    try:
        path = queue.workspace.publish_new_artifact(
            published.id,
            expected_job_version=published.version,
            expected_worker_id=queue.worker_id,
            expected_run_id=published.resource_id,
            expected_request_id=report.data["request_id"],
            report=report,
        )
    except VeridirError as error:
        with queue.workspace.store.transaction() as connection:
            queue.workspace._interrupt_row(connection, published, error.code)
        return queue.get(job.id)
    queue.heartbeat(published)
    committed = queue.workspace.commit_job(
        published.id,
        expected_job_version=published.version,
        expected_worker_id=queue.worker_id,
        expected_run_id=published.resource_id,
        expected_request_id=report.data["request_id"],
        report=report,
        path=path,
    )
    candidate_id = published.input_json.get("candidate_id")
    if candidate_id is not None:
        from uuid import UUID

        if queue.agent_service is None:
            raise VeridirError("AGENT_UNAVAILABLE", "Candidate settlement is not configured")
        queue.agent_service.settle_verification(UUID(candidate_id), published.resource_id)
    return committed
