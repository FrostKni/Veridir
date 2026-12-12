from __future__ import annotations

import logging
import sqlite3
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING
from uuid import UUID, uuid4

from veridir.clock import format_timestamp, parse_rfc3339
from veridir.errors import VeridirError
from veridir.models import StrictModel
from veridir.reviews import claim_idempotency, idempotent_response
from veridir.workspace import SnapshotRef, Workspace

if TYPE_CHECKING:
    from veridir.jobs import Job, JobQueue

logger = logging.getLogger("veridir.worker")


class Schedule(StrictModel):
    id: UUID
    case_id: UUID
    snapshot_id: str
    interval_minutes: int
    counterfactual: bool
    enabled: bool
    next_run_at: str
    created_at: str
    updated_at: str
    latest_run_id: UUID | None
    latest_run_state: str | None


def _second(value: datetime) -> datetime:
    if value.tzinfo is None or value.utcoffset() is None:
        raise VeridirError("SCHEDULE_TIME_INVALID", "Schedule time must include a timezone")
    return value.astimezone(UTC).replace(microsecond=0)


def _row_schedule(row: sqlite3.Row) -> Schedule:
    fields = dict(row)
    latest_run_id = fields.pop("latest_run_id", None)
    latest_run_state = fields.pop("latest_run_state", None)
    fields["enabled"] = bool(fields["enabled"])
    fields["counterfactual"] = bool(fields["counterfactual"])
    fields["id"] = UUID(fields["id"])
    fields["case_id"] = UUID(fields["case_id"])
    return Schedule(
        **fields,
        latest_run_id=UUID(latest_run_id) if latest_run_id is not None else None,
        latest_run_state=latest_run_state,
    )


class ScheduleService:
    def __init__(self, workspace: Workspace) -> None:
        self.workspace = workspace

    def get(self, schedule_id: UUID) -> Schedule:
        with self.workspace.store.connect() as connection:
            row = connection.execute(
                "SELECT schedules.*,runs.id AS latest_run_id,runs.state AS latest_run_state "
                "FROM schedules LEFT JOIN runs ON runs.id=(SELECT jobs.resource_id FROM jobs "
                "WHERE jobs.kind='verify' AND jobs.dedupe_key LIKE "
                "('schedule:' || schedules.id || ':%') "
                "ORDER BY jobs.created_at DESC,jobs.id DESC LIMIT 1) WHERE schedules.id=?",
                (str(schedule_id),),
            ).fetchone()
        if row is None:
            raise VeridirError("SCHEDULE_NOT_FOUND", "Schedule does not exist")
        return _row_schedule(row)

    def create(
        self,
        snapshot_id: str,
        interval_minutes: int,
        *,
        counterfactual: bool = False,
        key: str,
        now: datetime | None = None,
        http_request_id: str | None = None,
    ) -> Schedule:
        if (
            not isinstance(interval_minutes, int)
            or isinstance(interval_minutes, bool)
            or not 5 <= interval_minutes <= 10080
        ):
            raise VeridirError("SCHEDULE_INTERVAL_INVALID", "Interval must be 5 to 10080 minutes")
        if counterfactual is not False:
            raise VeridirError(
                "COUNTERFACTUAL_UNSUPPORTED", "Scheduled verification is manual only"
            )
        current = _second(now or datetime.now(UTC))
        request = {
            "snapshot_id": snapshot_id,
            "interval_minutes": interval_minutes,
            "counterfactual": False,
        }
        replay = idempotent_response(self.workspace, "schedule.create", key, request)
        if replay is not None:
            return Schedule.model_validate(replay, strict=False)
        schedule_id = uuid4()
        stamp = format_timestamp(current)
        next_run_at = format_timestamp(current + timedelta(minutes=interval_minutes))
        with self.workspace.store.transaction() as connection:
            persisted = connection.execute(
                "SELECT request_digest,response_json FROM idempotency WHERE operation=? AND key=?",
                ("schedule.create", key),
            ).fetchone()
            if persisted is not None:
                replay = idempotent_response(self.workspace, "schedule.create", key, request)
                assert replay is not None
                return Schedule.model_validate(replay, strict=False)
            rows = connection.execute(
                "SELECT case_id FROM snapshots WHERE id=?", (snapshot_id,)
            ).fetchall()
            if not rows:
                raise VeridirError("SNAPSHOT_NOT_FOUND", "Snapshot does not exist")
            if len(rows) != 1:
                raise VeridirError(
                    "SNAPSHOT_OWNERSHIP_AMBIGUOUS", "Snapshot has more than one case owner"
                )
            case_id = UUID(rows[0]["case_id"])
            ref = SnapshotRef(case_id=case_id, snapshot_id=snapshot_id)
            self.workspace.assert_snapshot_current(ref)
            schedule = Schedule(
                id=schedule_id,
                case_id=case_id,
                snapshot_id=snapshot_id,
                interval_minutes=interval_minutes,
                counterfactual=False,
                enabled=True,
                next_run_at=next_run_at,
                created_at=stamp,
                updated_at=stamp,
                latest_run_id=None,
                latest_run_state=None,
            )
            connection.execute(
                "INSERT INTO schedules(id,case_id,snapshot_id,interval_minutes,counterfactual,"
                "enabled,next_run_at,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?,?)",
                (
                    str(schedule_id), str(case_id), snapshot_id, interval_minutes, 0, 1,
                    next_run_at, stamp, stamp,
                ),
            )
            claim_idempotency(
                connection, "schedule.create", key, request, str(schedule_id),
                schedule.model_dump(mode="json"),
            )
        logger.info(
            "schedule_created schedule_id=%s http_request_id=%s entry_point=api",
            schedule_id, http_request_id,
        )
        return schedule

    def disable(self, schedule_id: UUID, *, now: datetime | None = None) -> Schedule:
        stamp = format_timestamp(_second(now or datetime.now(UTC)))
        prefix = f"schedule:{schedule_id}:"
        cancelled: list[str] = []
        with self.workspace.store.transaction() as connection:
            changed = connection.execute(
                "UPDATE schedules SET enabled=0,updated_at=? WHERE id=?",
                (stamp, str(schedule_id)),
            )
            if changed.rowcount != 1:
                raise VeridirError("SCHEDULE_NOT_FOUND", "Schedule does not exist")
            pending = connection.execute(
                "SELECT id,resource_id FROM jobs WHERE kind='verify' AND dedupe_key LIKE ? "
                "AND state='queued' AND cancel_requested=0 AND attempt=0",
                (prefix + "%",),
            ).fetchall()
            for job in pending:
                connection.execute(
                    "UPDATE jobs SET state='cancelled',cancel_requested=1,version=version+1,"
                    "updated_at=? WHERE id=? AND state='queued' AND attempt=0",
                    (stamp, job["id"]),
                )
                connection.execute(
                    "UPDATE runs SET state='cancelled',updated_at=? WHERE id=?",
                    (stamp, job["resource_id"]),
                )
                cancelled.append(job["id"])
        logger.info(
            "job_cancelled schedule_id=%s job_count=%s entry_point=api",
            schedule_id, len(cancelled),
        )
        return self.get(schedule_id)


def run_scheduler_once(queue: JobQueue, *, now: datetime) -> Job | None:
    current = _second(now)
    stamp = format_timestamp(current)
    dispatched: UUID | None = None
    with queue.workspace.store.transaction() as connection:
        row = connection.execute(
            "SELECT * FROM schedules WHERE enabled=1 AND next_run_at<=? "
            "ORDER BY next_run_at,id LIMIT 1",
            (stamp,),
        ).fetchone()
        if row is None:
            return None
        schedule_id = UUID(row["id"])
        ref = SnapshotRef(case_id=UUID(row["case_id"]), snapshot_id=row["snapshot_id"])
        scheduled_for = row["next_run_at"]
        failure: VeridirError | None = None
        try:
            queue.workspace.assert_snapshot_current(ref)
        except VeridirError as exc:
            if exc.code not in {"INPUT_CHANGED", "SNAPSHOT_CAPTURE_UNAVAILABLE"}:
                raise
            failure = exc
        interval = timedelta(minutes=row["interval_minutes"])
        next_due = parse_rfc3339(scheduled_for) + interval
        coalesced = next_due <= current
        if coalesced:
            missed = int((current - next_due) / interval) + 1
            next_due += missed * interval
        assert next_due > current
        job = queue.enqueue_scheduled(
            ref, bool(row["counterfactual"]), schedule_id, scheduled_for,
            connection=connection, now=current,
        )
        if failure is not None:
            result = {"state": "failed", "error_code": failure.code, "run_id": str(job.resource_id)}
            from veridir.canonical import canonical_bytes

            connection.execute(
                "UPDATE jobs SET state='failed',result_json=?,error_code=?,updated_at=? "
                "WHERE id=? AND attempt=0 AND state='queued'",
                (canonical_bytes(result).decode(), failure.code, stamp, str(job.id)),
            )
            connection.execute(
                "UPDATE runs SET state='failed',snapshot_current=0,stale_reason=?,updated_at=? "
                "WHERE id=? AND state='queued'",
                ("snapshot_input_changed", stamp, str(job.resource_id)),
            )
        connection.execute(
            "UPDATE schedules SET next_run_at=?,updated_at=? WHERE id=?",
            (format_timestamp(next_due), stamp, str(schedule_id)),
        )
        state = (
            "scheduled_failed" if failure is not None
            else "schedule_catchup_coalesced" if coalesced else "scheduled"
        )
        connection.execute(
            "INSERT INTO receipts(job_id,step,state,actor,input_digest,payload_digest,created_at)"
            " VALUES (?,?,?,?,?,?,?)",
            (str(job.id), "schedule_dispatch", state, "scheduler", job.input_digest, None, stamp),
        )
        dispatched = job.id
    assert dispatched is not None
    job = queue.get(dispatched)
    logger.info(
        "job_started schedule_id=%s job_id=%s run_id=%s entry_point=scheduler state=%s",
        schedule_id, job.id, job.resource_id, state,
    )
    return job
