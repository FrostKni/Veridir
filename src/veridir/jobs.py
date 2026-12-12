from __future__ import annotations

import logging
import os
import sqlite3
from contextlib import nullcontext
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any, Protocol, cast

if TYPE_CHECKING:
    from veridir.agent_proposals import AgentProposalService
from uuid import UUID, uuid4, uuid5

from veridir import __version__
from veridir.canonical import canonical_bytes, digest
from veridir.clock import format_timestamp, parse_rfc3339
from veridir.errors import VeridirError
from veridir.models import StrictModel
from veridir.providers.base import ClaimBatch
from veridir.workspace import SnapshotRef, Workspace

logger = logging.getLogger("veridir.worker")


class StopEvent(Protocol):
    def wait(self, timeout: float | None = None) -> bool: ...


class Job(StrictModel):
    id: UUID
    kind: str
    dedupe_key: str
    resource_id: UUID
    case_id: UUID | None
    state: str
    input_json: dict[str, Any]
    input_digest: str
    attempt: int
    worker_id: str | None
    lease_until: int | None
    result_json: dict[str, Any] | None
    error_code: str | None
    version: int
    cancel_requested: bool
    created_at: str
    updated_at: str


def _now() -> str:
    return format_timestamp(datetime.now(UTC))


def _key(value: str) -> None:
    if not isinstance(value, str) or not 16 <= len(value) <= 128:
        raise VeridirError("IDEMPOTENCY_KEY_INVALID", "Idempotency key must be 16-128 characters")
    if any(not 32 <= ord(character) <= 126 for character in value):
        raise VeridirError("IDEMPOTENCY_KEY_INVALID", "Idempotency key must be printable ASCII")


def _row_job(row: sqlite3.Row) -> Job:
    from veridir.strict_json import loads_value

    return Job(
        id=UUID(row["id"]),
        kind=row["kind"],
        dedupe_key=row["dedupe_key"],
        resource_id=UUID(row["resource_id"]),
        case_id=UUID(row["case_id"]) if row["case_id"] else None,
        state=row["state"],
        input_json=loads_value(row["input_json"]),
        input_digest=row["input_digest"],
        attempt=row["attempt"],
        worker_id=row["worker_id"],
        lease_until=row["lease_until"],
        result_json=loads_value(row["result_json"]) if row["result_json"] else None,
        error_code=row["error_code"],
        version=row["version"],
        cancel_requested=bool(row["cancel_requested"]),
        created_at=row["created_at"],
        updated_at=row["updated_at"],
    )


class JobQueue:
    """Database-owned durable jobs; one workspace lock still admits only one worker."""

    def __init__(self, workspace: Workspace) -> None:
        self.workspace = workspace
        self.worker_id = f"{uuid4()}:{os.getpid()}"
        self.stop_event: StopEvent | None = None
        self.heartbeat_interval = 30.0
        self._now = datetime.now(UTC)
        self.agent_executor: Any = None
        self.agent_service: AgentProposalService | None = None

    def _candidate_is_approved(self, input_json: dict[str, Any]) -> bool:
        if input_json.get("candidate_id") is None:
            return True
        from veridir.workspace import assert_candidate_approval

        with self.workspace.store.connect() as connection:
            assert_candidate_approval(connection, input_json)
        return True

    def get(self, job_id: UUID | str) -> Job:
        with self.workspace.store.connect() as connection:
            row = connection.execute("SELECT * FROM jobs WHERE id=?", (str(job_id),)).fetchone()
        if row is None:
            raise VeridirError("JOB_NOT_FOUND", "Job does not exist")
        return _row_job(row)

    def _input(self, ref: SnapshotRef, counterfactual: bool, run_id: UUID) -> dict[str, Any]:
        stored = self.workspace._row(ref)
        schema_digest = digest(ClaimBatch.model_json_schema())
        artifacts = {
            name: value
            for name, value in stored.artifacts.items()
            if name
            in {
                "case.db",
                "audit.jsonl",
                "claims.json",
                "manifest.json",
                "portable-manifest.json",
            }
        }
        return {
            "schema": "veridir.job/1",
            "run_id": str(run_id),
            "ref": ref.model_dump(mode="json"),
            "counterfactual": counterfactual,
            "artifact_digests": artifacts,
            "candidate_id": None,
            "candidate_digest": None,
            "schema_version": "veridir.report/1",
            "prompt_version": "manual/1",
            "schema_digest": schema_digest,
            "package_version": __version__,
            "sqlite_version": sqlite3.sqlite_version,
            "tool_version": __version__,
        }

    def _enqueue(
        self,
        ref: SnapshotRef,
        counterfactual: bool,
        key: str,
        run_id: UUID,
        operation: str,
        dedupe_key: str,
        reject_active_replay: bool = False,
        connection: sqlite3.Connection | None = None,
        now: datetime | None = None,
    ) -> Job:
        _key(key)
        input_data = self._input(ref, counterfactual, run_id)
        # The authorization intent excludes run_id: a replay must not manufacture a new body.
        request = {"operation": operation, **input_data}
        request.pop("run_id")
        request_digest = digest(request)
        job_id = uuid4()
        stamp = format_timestamp(now or datetime.now(UTC))
        try:
            transaction = (
                nullcontext(connection)
                if connection is not None
                else self.workspace.store.transaction()
            )
            with transaction as connection:
                assert connection is not None
                # Resolve scoped membership while holding the write lock.
                self.workspace._row(ref)
                existing = connection.execute(
                    "SELECT request_digest, resource_id FROM idempotency "
                    "WHERE operation=? AND key=?",
                    (operation, key),
                ).fetchone()
                if existing is not None:
                    if existing["request_digest"] != request_digest:
                        raise VeridirError(
                            "IDEMPOTENCY_KEY_REUSED", "Idempotency key has a different request"
                        )
                    row = connection.execute(
                        "SELECT * FROM jobs WHERE id=?", (existing["resource_id"],)
                    ).fetchone()
                    if row is None:
                        raise VeridirError(
                            "REPORT_IDENTITY_CONFLICT", "Idempotency resource missing"
                        )
                    if reject_active_replay and (
                        row["state"]
                        not in {"complete", "degraded", "failed", "interrupted", "cancelled"}
                    ):
                        raise VeridirError("JOB_IN_PROGRESS", "Verification job is still active")
                    return _row_job(row)
                scheduled = connection.execute(
                    "SELECT * FROM jobs WHERE kind='verify' AND dedupe_key=?", (dedupe_key,)
                ).fetchone()
                if scheduled is not None:
                    existing = _row_job(scheduled)
                    if {
                        key: value
                        for key, value in existing.input_json.items()
                        if key
                        not in {
                            "run_id",
                            "core_request_id",
                            "report_sha256",
                            "report_semantic_digest",
                        }
                    } != {key: value for key, value in input_data.items() if key != "run_id"}:
                        raise VeridirError(
                            "IDEMPOTENCY_KEY_REUSED", "Scheduled identity has different input"
                        )
                    return existing
                connection.execute(
                    "INSERT INTO runs(id,case_id,snapshot_id,state,request_id,report_name,"
                    "created_at,updated_at) "
                    "VALUES (?,?,?,?,?,?,?,?)",
                    (
                        str(run_id),
                        str(ref.case_id),
                        ref.snapshot_id,
                        "queued",
                        "",
                        "report.json",
                        stamp,
                        stamp,
                    ),
                )
                connection.execute(
                    "INSERT INTO jobs(id,kind,dedupe_key,resource_id,case_id,state,input_json,"
                    "input_digest,attempt,worker_id,lease_until,result_json,error_code,version,"
                    "cancel_requested,created_at,updated_at) "
                    "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (
                        str(job_id),
                        "verify",
                        dedupe_key,
                        str(run_id),
                        str(ref.case_id),
                        "queued",
                        canonical_bytes(input_data).decode(),
                        digest(input_data),
                        0,
                        None,
                        None,
                        None,
                        None,
                        0,
                        0,
                        stamp,
                        stamp,
                    ),
                )
                connection.execute(
                    "INSERT INTO idempotency(operation,key,request_digest,resource_id,"
                    "response_json,created_at) "
                    "VALUES (?,?,?,?,?,?)",
                    (operation, key, request_digest, str(job_id), None, stamp),
                )
                return _row_job(
                    connection.execute("SELECT * FROM jobs WHERE id=?", (str(job_id),)).fetchone()
                )
        except sqlite3.IntegrityError:
            if connection is not None:
                raise
            # Concurrent idempotent enqueues resolve to the committed job.
            with self.workspace.store.connect() as connection:
                row = connection.execute(
                    "SELECT jobs.* FROM jobs JOIN idempotency ON idempotency.resource_id=jobs.id "
                    "WHERE idempotency.operation=? AND idempotency.key=? "
                    "AND idempotency.request_digest=?",
                    (operation, key, request_digest),
                ).fetchone()
            if row is None:
                raise VeridirError(
                    "IDEMPOTENCY_KEY_REUSED", "Idempotency key has a different request"
                ) from None
            if reject_active_replay and (
                row["state"] not in {"complete", "degraded", "failed", "interrupted", "cancelled"}
            ):
                raise VeridirError("JOB_IN_PROGRESS", "Verification job is still active") from None
            return _row_job(row)
        raise AssertionError("unreachable")

    def enqueue_verify(
        self,
        ref: SnapshotRef,
        counterfactual: bool = False,
        *,
        key: str,
        reject_active_replay: bool = False,
    ) -> Job:
        return self._enqueue(
            ref, counterfactual, key, uuid4(), "verify", f"verify:{key}", reject_active_replay
        )

    def enqueue_candidate(
        self,
        ref: SnapshotRef,
        candidate: Any,
        *,
        proposal_id: UUID,
        candidate_digest: str,
        key: str,
    ) -> Job:
        """Use the ordinary publisher with the candidate bound before publication."""
        return self._enqueue_candidate(ref, candidate, proposal_id, candidate_digest, key)

    def _enqueue_candidate(
        self,
        ref: SnapshotRef,
        candidate: Any,
        proposal_id: UUID,
        candidate_digest: str,
        key: str,
    ) -> Job:
        assert candidate is not None
        _key(key)
        run_id = uuid4()
        input_data = self._input(ref, False, run_id)
        input_data.update(
            candidate_id=str(proposal_id),
            candidate_digest=candidate_digest,
            candidate_claim=candidate.model_dump(mode="json"),
        )
        request = {
            "operation": "agent.verify",
            "proposal_id": str(proposal_id),
            "candidate_digest": candidate_digest,
        }
        request_digest = digest(request)
        job_id = uuid4()
        stamp = _now()
        try:
            with self.workspace.store.transaction() as connection:
                existing = connection.execute(
                    "SELECT request_digest,resource_id FROM idempotency "
                    "WHERE operation=? AND key=?",
                    ("agent.verify", key),
                ).fetchone()
                if existing is not None:
                    if existing["request_digest"] != request_digest:
                        raise VeridirError("IDEMPOTENCY_KEY_REUSED", "Verification key was reused")
                    job = _row_job(
                        connection.execute(
                            "SELECT * FROM jobs WHERE id=?", (existing["resource_id"],)
                        ).fetchone()
                    )
                    self._candidate_is_approved(job.input_json)
                    if job.state in {"complete", "degraded"} and proposal_id is not None:
                        from veridir.agent_proposals import AgentProposalService
                        from veridir.settings import Settings

                        service = self.agent_service or AgentProposalService(
                            self.workspace, Settings(root=self.workspace.root)
                        )
                        service._settle_completed_candidate(
                            proposal_id, job.resource_id, connection=connection
                        )
                    return job
                connection.execute(
                    "INSERT INTO runs(id,case_id,snapshot_id,state,request_id,"
                    "report_name,created_at,updated_at)"
                    " VALUES (?,?,?,?,?,?,?,?)",
                    (
                        str(run_id),
                        str(ref.case_id),
                        ref.snapshot_id,
                        "queued",
                        "",
                        "report.json",
                        stamp,
                        stamp,
                    ),
                )
                connection.execute(
                    "INSERT INTO jobs VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (
                        str(job_id),
                        "verify",
                        f"agent-verify:{key}",
                        str(run_id),
                        str(ref.case_id),
                        "queued",
                        canonical_bytes(input_data).decode(),
                        digest(input_data),
                        0,
                        None,
                        None,
                        None,
                        None,
                        0,
                        0,
                        stamp,
                        stamp,
                    ),
                )
                connection.execute(
                    "INSERT INTO idempotency VALUES (?,?,?,?,?,?)",
                    ("agent.verify", key, request_digest, str(job_id), None, stamp),
                )
                return _row_job(
                    connection.execute("SELECT * FROM jobs WHERE id=?", (str(job_id),)).fetchone()
                )
        except sqlite3.IntegrityError:
            with self.workspace.store.connect() as connection:
                row = connection.execute(
                    "SELECT jobs.* FROM jobs JOIN idempotency ON idempotency.resource_id=jobs.id "
                    "WHERE operation='agent.verify' AND key=? AND request_digest=?",
                    (key, request_digest),
                ).fetchone()
            if row is None:
                raise VeridirError(
                    "IDEMPOTENCY_KEY_REUSED", "Verification key was reused"
                ) from None
            return _row_job(row)

    def enqueue_scheduled(
        self,
        ref: SnapshotRef,
        counterfactual: bool,
        schedule_id: UUID | str,
        scheduled_for: datetime | str,
        *,
        connection: sqlite3.Connection | None = None,
        now: datetime | None = None,
    ) -> Job:
        text = (
            format_timestamp(parse_rfc3339(scheduled_for))
            if isinstance(scheduled_for, str)
            else format_timestamp(scheduled_for)
        )
        run_id = uuid5(
            UUID(int=0x6BA7B8109DAD11D180B400C04FD430C8),
            f"veridir:scheduled:v1:{schedule_id}:{text}",
        )
        dedupe_key = f"schedule:{schedule_id}:{text}"
        return self._enqueue(
            ref,
            counterfactual,
            dedupe_key,
            run_id,
            "schedule",
            dedupe_key,
            connection=connection,
            now=now,
        )

    def run_scheduler_once(self, *, now: datetime) -> Job | None:
        from veridir.schedules import run_scheduler_once

        return run_scheduler_once(self, now=now)

    def claim_next(self, *, now: datetime | None = None) -> Job | None:
        current = now or datetime.now(UTC)
        epoch_ms = int(current.timestamp() * 1000)
        lease = epoch_ms + 300_000
        with self.workspace.store.transaction() as connection:
            row = connection.execute(
                "SELECT * FROM jobs WHERE state='queued' AND cancel_requested=0 "
                "AND (lease_until IS NULL OR lease_until<=?) ORDER BY created_at,id LIMIT 1",
                (epoch_ms,),
            ).fetchone()
            if row is None:
                return None
            changed = connection.execute(
                "UPDATE jobs SET state='running',worker_id=?,lease_until=?,attempt=attempt+1,"
                "version=version+1,updated_at=? WHERE id=? AND state='queued' AND version=?",
                (self.worker_id, lease, _now(), row["id"], row["version"]),
            )
            if changed.rowcount != 1:
                return None
            connection.execute(
                "UPDATE runs SET state='running',updated_at=? WHERE id=?",
                (_now(), row["resource_id"]),
            )
        return self.get(row["id"])

    def execute(self, job: Job | None) -> Job | None:
        from veridir.case_jobs import execute_job

        if job is not None and job.kind == "agent_proposal":
            if self.agent_executor is None:
                return execute_job(self, job)
            return cast(Job | None, self.agent_executor(self, job))
        return None if job is None else execute_job(self, job)

    def log_result(
        self, job: Job, *, entry_point: str = "cli", http_request_id: str | None = None
    ) -> None:
        event = {
            "complete": "job_completed",
            "degraded": "job_degraded",
            "failed": "job_failed",
            "cancelled": "job_cancelled",
        }.get(job.state)
        if event is None:
            return
        fields = {
            "event": event,
            "job_id": str(job.id),
            "run_id": str(job.resource_id),
            "entry_point": entry_point,
            "http_request_id": http_request_id,
        }
        logger.info(
            "%s job_id=%s run_id=%s entry_point=%s http_request_id=%s",
            event,
            job.id,
            job.resource_id,
            entry_point,
            http_request_id,
            extra=fields,
        )

    def run_worker_once(
        self, *, now: datetime | None = None, stop_event: StopEvent | None = None
    ) -> Job | None:
        self.stop_event = stop_event
        current = now or datetime.now(UTC)
        self._now = current
        try:
            if stop_event is not None:
                stop_event.wait(0)
            result = self.execute(self.claim_next(now=current))
            if result is not None:
                entry_point = "scheduler" if result.dedupe_key.startswith("schedule:") else "cli"
                self.log_result(result, entry_point=entry_point)
            return result
        finally:
            self.stop_event = None
            self.heartbeat_interval = 30.0

    def heartbeat(self, job: Job, *, now: datetime | None = None) -> None:
        epoch_ms = int((now or datetime.now(UTC)).timestamp() * 1000)
        with self.workspace.store.transaction() as connection:
            changed = connection.execute(
                "UPDATE jobs SET lease_until=?,updated_at=? WHERE id=? "
                "AND state IN ('running','publishing','cancel_requested') "
                "AND worker_id=? AND version=?",
                (epoch_ms + 300_000, _now(), str(job.id), self.worker_id, job.version),
            )
            if changed.rowcount != 1:
                raise VeridirError("JOB_OWNERSHIP_LOST", "Job lease is no longer owned")

    def recover(self, *, now: datetime | None = None) -> list[Job]:
        epoch_ms = int((now or datetime.now(UTC)).timestamp() * 1000)
        with self.workspace.store.connect() as connection:
            rows = connection.execute(
                "SELECT jobs.* FROM jobs "
                "WHERE state IN ('publishing','running','cancel_requested') "
                "OR (state='interrupted' AND lease_until IS NOT NULL) "
                "OR (kind='verify' AND state IN ('complete','degraded') AND EXISTS ("
                "SELECT 1 FROM proposals WHERE proposals.id=jobs.input_json->>'candidate_id' "
                "AND proposals.state='approved')) "
                "ORDER BY CASE state WHEN 'publishing' THEN 0 ELSE 1 END,created_at,id"
            ).fetchall()
        jobs = [_row_job(row) for row in rows]
        recovered: list[Job] = []
        for job in jobs:
            if job.cancel_requested:
                with self.workspace.store.transaction() as connection:
                    connection.execute(
                        "UPDATE jobs SET state='cancelled',version=version+1,updated_at=? "
                        "WHERE id=? AND version=? AND cancel_requested=1",
                        (_now(), str(job.id), job.version),
                    )
                    connection.execute(
                        "UPDATE runs SET state='cancelled',updated_at=? WHERE id=?",
                        (_now(), str(job.resource_id)),
                    )
                recovered.append(self.get(job.id))
                continue
            if job.state in {"complete", "degraded"}:
                from veridir.agent_proposals import AgentProposalService
                from veridir.settings import Settings

                proposal_id = job.input_json.get("candidate_id")
                if proposal_id is None:
                    raise VeridirError("REPORT_IDENTITY_CONFLICT", "Completed candidate is unbound")
                service = self.agent_service or AgentProposalService(
                    self.workspace, Settings(root=self.workspace.root)
                )
                service._settle_completed_candidate(UUID(proposal_id), job.resource_id)
                recovered.append(job)
                continue
            if job.lease_until is not None and job.lease_until > epoch_ms:
                continue
            if job.kind == "agent_proposal":
                if job.state != "interrupted":
                    with self.workspace.store.transaction() as connection:
                        self.workspace._interrupt_row(connection, job, "AGENT_PROVIDER_INTERRUPTED")
                    recovered.append(self.get(job.id))
                continue
            if job.kind != "verify":
                if job.state != "interrupted":
                    with self.workspace.store.transaction() as connection:
                        self.workspace._interrupt_row(connection, job, "JOB_KIND_UNSUPPORTED")
                    recovered.append(self.get(job.id))
                continue
            # Expired manual jobs with an orphan may recover historical bytes only according
            # to their pre-publication binding. Never probe the report path before this boundary.
            if job.state in {"publishing", "running", "interrupted"}:
                recovered.append(
                    self.workspace.reconcile_orphan_artifact(
                        job.id,
                        expected_job_version=job.version,
                        expected_worker_id=job.worker_id,
                    )
                )
        return recovered

    def cancel(self, job_id: UUID | str) -> Job:
        with self.workspace.store.transaction() as connection:
            row = connection.execute("SELECT * FROM jobs WHERE id=?", (str(job_id),)).fetchone()
            if row is None:
                raise VeridirError("JOB_NOT_FOUND", "Job does not exist")
            state = row["state"]
            if state == "queued":
                connection.execute(
                    "UPDATE jobs SET state='cancelled',cancel_requested=1,version=version+1,"
                    "updated_at=? WHERE id=?",
                    (_now(), str(job_id)),
                )
                connection.execute(
                    "UPDATE runs SET state='cancelled',updated_at=? WHERE id=?",
                    (_now(), row["resource_id"]),
                )
            elif state not in {"complete", "degraded", "failed", "interrupted", "cancelled"}:
                connection.execute(
                    "UPDATE jobs SET state='cancel_requested',cancel_requested=1,"
                    "updated_at=? WHERE id=?",
                    (_now(), str(job_id)),
                )
        return self.get(job_id)
