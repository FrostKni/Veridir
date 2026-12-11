from __future__ import annotations

import hashlib
from typing import Any, Literal
from uuid import UUID

from pydantic import Field, ValidationError

from veridir.absence import AbsenceResult
from veridir.canonical import canonical_bytes, digest
from veridir.errors import VeridirError
from veridir.models import ClaimEvaluation, StrictModel
from veridir.strict_json import loads_value
from veridir.workspace import SnapshotRef, Workspace


class RunRecord(StrictModel):
    id: UUID
    case_id: UUID
    snapshot_id: str
    state: Literal[
        "queued",
        "running",
        "publishing",
        "complete",
        "degraded",
        "failed",
        "interrupted",
        "cancel_requested",
        "cancelled",
    ]
    request_id: str = Field(pattern=r"^(|[0-9a-f]{64})$")
    result_id: str | None
    report_name: Literal["report.json"]
    report_sha256: str | None
    report_semantic_digest: str | None
    snapshot_current: bool
    stale_reason: str | None
    status: Literal[0, 1] | None
    created_at: str
    updated_at: str


class EvaluationKey(StrictModel):
    evaluation_id: str
    evaluation_digest: str


class EvaluationEntry(StrictModel):
    kind: Literal["claim", "absence"]
    finding_id: str | None
    claim_id: str
    evaluation: ClaimEvaluation | AbsenceResult
    evaluation_id: str
    evaluation_digest: str


class StoredReport(StrictModel):
    raw: bytes
    report_sha256: str
    report_semantic_digest: str
    run_id: UUID
    snapshot_id: str
    case_id: UUID
    request_id: str = Field(pattern=r"^[0-9a-f]{64}$")
    result_id: str | None
    generated_at: str
    run_status: Literal["complete", "degraded"]
    input: dict[str, Any]
    claims: list[ClaimEvaluation]
    absence_findings: list[AbsenceResult]


class StoredRunReport(StrictModel):
    run: RunRecord
    report: StoredReport
    raw: bytes
    report_sha256: str
    report_semantic_digest: str


def _not_found() -> VeridirError:
    return VeridirError("RUN_NOT_FOUND", "Run does not exist")


def _integrity(exc: Exception | None = None) -> VeridirError:
    error = VeridirError("REPORT_INTEGRITY_ERROR", "Stored report failed integrity validation")
    if exc is not None:
        error.__cause__ = exc
    return error


def read_run(workspace: Workspace, run_id: UUID) -> RunRecord:
    with workspace.store.connect() as connection:
        row = connection.execute("SELECT * FROM runs WHERE id=?", (str(run_id),)).fetchone()
    if row is None:
        raise _not_found()
    data = dict(row)
    if data["snapshot_current"] not in {0, 1}:
        raise _integrity()
    data.update(
        id=UUID(data["id"]),
        case_id=UUID(data["case_id"]),
        snapshot_current=data["snapshot_current"] == 1,
    )
    try:
        run = RunRecord.model_validate(data)
    except ValidationError as exc:
        raise _integrity(exc) from exc
    if run.state in {"complete", "degraded"} and len(run.request_id) != 64:
        raise _integrity()
    if run.state not in {"complete", "degraded"} and run.request_id:
        raise _integrity()
    if (run.state in {"complete", "degraded"}) != (
        run.status is not None
        and run.report_sha256 is not None
        and run.report_semantic_digest is not None
        and run.result_id is not None
    ):
        raise _integrity()
    if run.state == "complete" and run.status != 0:
        raise _integrity()
    if run.state == "degraded" and run.status != 1:
        raise _integrity()
    if run.state not in {"complete", "degraded"} and (
        run.status not in {None, 0}
        or any(
            value not in {None, ""}
            for value in (
                run.result_id,
                run.report_sha256,
                run.report_semantic_digest,
            )
        )
    ):
        raise _integrity()
    return run


def _evaluation_entries(stored: StoredReport) -> list[EvaluationEntry]:
    entries: list[EvaluationEntry] = []
    identities: set[tuple[str, str]] = set()
    raw_groups: list[
        tuple[Literal["claim", "absence"], list[ClaimEvaluation] | list[AbsenceResult]]
    ] = [("claim", stored.claims), ("absence", stored.absence_findings)]
    for kind, evaluations in raw_groups:
        for evaluation in evaluations:
            identity = (kind, evaluation.claim_id)
            if identity in identities:
                raise VeridirError("REPORT_IDENTITY_CONFLICT", "Duplicate evaluation identity")
            identities.add(identity)
            body = evaluation.model_dump(mode="json")
            evaluation_id = (
                "sha256:"
                + hashlib.sha256(
                    f"{stored.run_id}\n{kind}\n".encode() + canonical_bytes(body)
                ).hexdigest()
            )
            entries.append(
                EvaluationEntry(
                    kind=kind,
                    finding_id=evaluation.finding_id,
                    claim_id=evaluation.claim_id,
                    evaluation=evaluation,
                    evaluation_id=evaluation_id,
                    evaluation_digest=digest({"kind": kind, "evaluation": body}),
                )
            )
    return sorted(
        entries,
        key=lambda item: (
            0 if item.kind == "claim" else 1,
            item.finding_id or "",
            item.claim_id,
            item.evaluation_digest,
        ),
    )


def read_report(workspace: Workspace, run_id: UUID) -> StoredRunReport:
    run = read_run(workspace, run_id)
    if run.state not in {"complete", "degraded"}:
        raise VeridirError("REPORT_NOT_FOUND", "Run report is not available")
    try:
        # The fixed application-owned name comes from the write-side publication contract.
        with (workspace.root / "runs" / str(run.id) / run.report_name).open("rb") as stream:
            raw = stream.read(256 * 1024 * 1024 + 1)
        if len(raw) > 256 * 1024 * 1024:
            raise _integrity()
        assert run.report_sha256 is not None
        assert run.report_semantic_digest is not None
        assert run.result_id is not None
        if hashlib.sha256(raw).hexdigest() != run.report_sha256:
            raise _integrity()
        data = loads_value(raw.decode("utf-8"))
        if (
            not isinstance(data, dict)
            or workspace.semantic_digest(data) != run.report_semantic_digest
        ):
            raise _integrity()
        if (
            data.get("schema_version") != "veridir.report/1"
            or data.get("run_id") != str(run.id)
            or data.get("request_id") != run.request_id
            or data.get("result_id") != run.result_id
            or data.get("run_status") != run.state
            or data.get("run_status") not in {"complete", "degraded"}
            or run.status != int(data["run_status"] == "degraded")
            or not isinstance(data.get("input"), dict)
            or not isinstance(data.get("generated_at"), str)
            or not isinstance(data.get("claims"), list)
            or not isinstance(data.get("absence_findings"), list)
        ):
            raise _integrity()
        ref = SnapshotRef(case_id=run.case_id, snapshot_id=run.snapshot_id)
        registered = workspace._row(ref)
        input_data = data["input"]
        if (
            input_data.get("case_db_sha256") != registered.database_sha256
            or input_data.get("audit_sha256") != registered.audit_sha256
            or input_data.get("manifest_sha256") != registered.manifest_sha256
            or not isinstance(input_data.get("logical_case_digest"), str)
            or not input_data["logical_case_digest"]
        ):
            raise _integrity()
        with workspace.open_snapshot(ref) as context:
            if context.bundle.case_id != data.get("case_id"):
                raise _integrity()
            # Registration consumed and validated this full window set during ingestion.
            # Reproduce its input digest without rerunning verdicts or report generation.
            for source_id in sorted(context.bundle.sources):
                for _window in context.bundle.windows([source_id]):
                    pass
            context.bundle.update_case_digest()
            if input_data["logical_case_digest"] != context.bundle.logical_case_digest:
                raise _integrity()
        stored = StoredReport(
            raw=raw,
            report_sha256=run.report_sha256,
            report_semantic_digest=run.report_semantic_digest,
            run_id=run.id,
            snapshot_id=run.snapshot_id,
            case_id=run.case_id,
            request_id=run.request_id,
            result_id=run.result_id,
            generated_at=data["generated_at"],
            run_status=data["run_status"],
            input=input_data,
            claims=[ClaimEvaluation.model_validate(value) for value in data["claims"]],
            absence_findings=[
                AbsenceResult.model_validate(value) for value in data["absence_findings"]
            ],
        )
        _evaluation_entries(stored)
        return StoredRunReport(
            run=run,
            report=stored,
            raw=raw,
            report_sha256=run.report_sha256,
            report_semantic_digest=run.report_semantic_digest,
        )
    except VeridirError as exc:
        if exc.code in {"REPORT_NOT_FOUND", "REPORT_IDENTITY_CONFLICT", "REPORT_INTEGRITY_ERROR"}:
            raise
        raise _integrity(exc) from exc
    except (OSError, ValueError, TypeError, KeyError, UnicodeError, ValidationError) as exc:
        raise _integrity(exc) from exc


def read_evaluations(
    workspace: Workspace, run_id: UUID, stored: StoredRunReport | None = None
) -> list[EvaluationEntry]:
    return _evaluation_entries((stored or read_report(workspace, run_id)).report)


def read_evaluation(workspace: Workspace, run_id: UUID, evaluation_id: str) -> EvaluationEntry:
    for entry in _evaluation_entries(read_report(workspace, run_id).report):
        if entry.evaluation_id == evaluation_id:
            return entry
    raise VeridirError("EVALUATION_NOT_FOUND", "Evaluation does not exist")
