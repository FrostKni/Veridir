from __future__ import annotations

import asyncio
import base64
import binascii
import hashlib
import hmac
import os
import secrets
from typing import Annotated, Any, Literal, cast
from uuid import UUID

from fastapi import APIRouter, Depends, Query, Request, Response
from pydantic import ValidationError

from veridir.analysis import (
    EvaluationEntry,
    read_evaluation,
    read_evaluations,
    read_report,
    read_run,
)
from veridir.canonical import canonical_bytes
from veridir.case_access import CaseReader, Coverage, EvidenceWindow, FindingLineage
from veridir.errors import VeridirError
from veridir.models import FindingRecord, StrictModel
from veridir.strict_json import loads_value
from veridir.web.auth import api_principal
from veridir.workspace import SnapshotRef, Workspace

router = APIRouter()
Principal = Annotated[Literal["local"], Depends(api_principal)]
After = Annotated[str | None, Query(max_length=2048)]
Limit = Annotated[int, Query(ge=1, le=50)]


class CaseRecord(StrictModel):
    id: UUID
    mulder_case_id: str
    label: str
    created_at: str


class CasePage(StrictModel):
    cases: list[CaseRecord]
    next_after: str | None


class SnapshotRecord(StrictModel):
    case_id: UUID
    snapshot_id: str
    database_sha256: str
    audit_sha256: str
    claims_sha256: str | None
    manifest_sha256: str | None
    created_at: str


class SnapshotPage(StrictModel):
    snapshots: list[SnapshotRecord]
    next_after: str | None


class FindingPage(StrictModel):
    findings: list[FindingRecord]
    next_after: str | None


class EvaluationPage(StrictModel):
    evaluations: list[EvaluationEntry]
    next_after: str | None


def workspace_of(request: Request) -> Workspace:
    return cast(Workspace, request.app.state.workspace)


class CursorCodec:
    def __init__(self, workspace: Workspace) -> None:
        root = workspace.root
        path = root / "control-secret"
        try:
            descriptor = os.open(path, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        except FileExistsError:
            pass
        else:
            try:
                os.write(descriptor, secrets.token_bytes(32))
                os.fsync(descriptor)
            finally:
                os.close(descriptor)
        self.workspace = workspace

    def _secret(self) -> bytes:
        value = self.workspace._read(self.workspace.root / "control-secret", limit=64)
        if len(value) != 32:
            raise VeridirError("WORKSPACE_UNSAFE", "Pagination key is invalid")
        return value

    def encode(self, payload: dict[str, Any]) -> str:
        body = canonical_bytes(payload)
        signature = hmac.new(self._secret(), body, hashlib.sha256).hexdigest()
        return base64.urlsafe_b64encode(body + b"." + signature.encode()).rstrip(b"=").decode()

    def decode(self, value: str, expected: dict[str, Any]) -> dict[str, Any]:
        try:
            if not value or len(value) > 2048:
                raise ValueError
            raw = base64.b64decode(value + "=" * (-len(value) % 4), altchars=b"-_", validate=True)
            body, encoded_signature = raw.rsplit(b".", 1)
            signature = hmac.new(self._secret(), body, hashlib.sha256).hexdigest().encode()
            if not hmac.compare_digest(encoded_signature, signature):
                raise ValueError
            payload = loads_value(body.decode())
            if not isinstance(payload, dict) or any(
                payload.get(key) != item or type(payload.get(key)) is not type(item)
                for key, item in expected.items()
            ):
                raise ValueError
            return payload
        except (ValueError, TypeError, UnicodeError, binascii.Error, VeridirError) as exc:
            raise VeridirError("PAGINATION_CURSOR_INVALID", "Pagination cursor is invalid") from exc


def _snapshot_row(row: Any) -> SnapshotRecord:
    return SnapshotRecord(
        case_id=UUID(row["case_id"]),
        snapshot_id=row["id"],
        database_sha256=row["database_sha256"],
        audit_sha256=row["audit_sha256"],
        claims_sha256=row["claims_sha256"],
        manifest_sha256=row["manifest_sha256"],
        created_at=row["created_at"],
    )


def _case_record(row: Any) -> CaseRecord:
    return CaseRecord(
        id=UUID(row["id"]),
        mulder_case_id=row["mulder_case_id"],
        label=row["label"],
        created_at=row["created_at"],
    )


@router.get("/v1/cases", response_model=CasePage)
async def list_cases(
    request: Request,
    principal: Principal,
    after: After = None,
    limit: Limit = 50,
    mulder_case_id: Annotated[str | None, Query(min_length=1, max_length=1000)] = None,
) -> CasePage:
    assert principal == "local"
    codec: CursorCodec = request.app.state.pagination
    cursor = (
        None
        if after is None
        else codec.decode(after, {"v": 1, "filter": {"mulder_case_id": mulder_case_id}})
    )

    def read() -> CasePage:
        sql = "SELECT * FROM cases"
        parameters: list[Any] = []
        conditions: list[str] = []
        if mulder_case_id is not None:
            conditions.append("mulder_case_id=?")
            parameters.append(mulder_case_id)
        if cursor is not None:
            try:
                keys = cursor["sort"]
                if (
                    not isinstance(keys, list)
                    or len(keys) != 2
                    or not all(isinstance(item, str) for item in keys)
                ):
                    raise ValueError
            except (KeyError, ValueError) as exc:
                raise VeridirError(
                    "PAGINATION_CURSOR_INVALID", "Pagination cursor is invalid"
                ) from exc
            conditions.append("(mulder_case_id>? OR (mulder_case_id=? AND id>?))")
            parameters.extend([keys[0], keys[0], keys[1]])
        if conditions:
            sql += " WHERE " + " AND ".join(conditions)
        sql += " ORDER BY mulder_case_id,id LIMIT ?"
        parameters.append(limit + 1)
        with workspace_of(request).store.connect() as connection:
            rows = connection.execute(sql, tuple(parameters)).fetchmany(limit + 1)
        records = [_case_record(row) for row in rows[:limit]]
        following = None
        if len(rows) > limit and records:
            last = records[-1]
            following = codec.encode(
                {
                    "v": 1,
                    "sort": [last.mulder_case_id, str(last.id)],
                    "filter": {"mulder_case_id": mulder_case_id},
                }
            )
        return CasePage(cases=records, next_after=following)

    return await asyncio.to_thread(read)


@router.get("/v1/cases/{case_id}/snapshots", response_model=SnapshotPage)
async def list_snapshots(
    request: Request,
    case_id: UUID,
    principal: Principal,
    after: After = None,
    limit: Limit = 50,
) -> SnapshotPage:
    assert principal == "local"
    codec: CursorCodec = request.app.state.pagination
    cursor = None if after is None else codec.decode(after, {"v": 1, "case_id": str(case_id)})

    def read() -> SnapshotPage:
        parameters: list[Any] = [str(case_id)]
        sql = "SELECT * FROM snapshots WHERE case_id=?"
        if cursor is not None:
            try:
                keys = cursor["sort"]
                if (
                    not isinstance(keys, list)
                    or len(keys) != 2
                    or not all(isinstance(item, str) for item in keys)
                ):
                    raise ValueError
            except (KeyError, ValueError) as exc:
                raise VeridirError(
                    "PAGINATION_CURSOR_INVALID", "Pagination cursor is invalid"
                ) from exc
            sql += " AND (created_at>? OR (created_at=? AND id>?))"
            parameters.extend([keys[0], keys[0], keys[1]])
        sql += " ORDER BY created_at,id LIMIT ?"
        parameters.append(limit + 1)
        with workspace_of(request).store.connect() as connection:
            if (
                connection.execute("SELECT 1 FROM cases WHERE id=?", (str(case_id),)).fetchone()
                is None
            ):
                raise VeridirError("CASE_NOT_FOUND", "Case does not exist")
            rows = connection.execute(sql, tuple(parameters)).fetchmany(limit + 1)
        records = [_snapshot_row(row) for row in rows[:limit]]
        following = None
        if len(rows) > limit and records:
            last = records[-1]
            following = codec.encode(
                {"v": 1, "sort": [last.created_at, last.snapshot_id], "case_id": str(case_id)}
            )
        return SnapshotPage(snapshots=records, next_after=following)

    return await asyncio.to_thread(read)


def _snapshot_ref(case_id: UUID, snapshot_id: str) -> SnapshotRef:
    try:
        return SnapshotRef(case_id=case_id, snapshot_id=snapshot_id)
    except ValidationError as exc:
        raise VeridirError("SNAPSHOT_NOT_FOUND", "Snapshot does not belong to this case") from exc


def _reader(request: Request, case_id: UUID, snapshot_id: str) -> CaseReader:
    return CaseReader(workspace_of(request), _snapshot_ref(case_id, snapshot_id))


@router.get("/v1/cases/{case_id}/snapshots/{snapshot_id}", response_model=SnapshotRecord)
async def get_snapshot(
    request: Request, case_id: UUID, snapshot_id: str, principal: Principal
) -> SnapshotRecord:
    assert principal == "local"

    def read() -> SnapshotRecord:
        workspace = workspace_of(request)
        stored = workspace._row(_snapshot_ref(case_id, snapshot_id))
        # Optional artifacts are keyed by registered identity, never client filenames.
        with workspace.store.connect() as connection:
            row = connection.execute(
                "SELECT * FROM snapshots WHERE case_id=? AND id=?",
                (str(case_id), snapshot_id),
            ).fetchone()
        assert row is not None
        assert stored.database_sha256 == row["database_sha256"]
        return _snapshot_row(row)

    return await asyncio.to_thread(read)


@router.get("/v1/cases/{case_id}/snapshots/{snapshot_id}/coverage", response_model=Coverage)
async def get_coverage(
    request: Request, case_id: UUID, snapshot_id: str, principal: Principal
) -> Coverage:
    assert principal == "local"
    return await asyncio.to_thread(_reader(request, case_id, snapshot_id).coverage)


@router.get("/v1/cases/{case_id}/snapshots/{snapshot_id}/findings", response_model=FindingPage)
async def get_findings(
    request: Request,
    case_id: UUID,
    snapshot_id: str,
    principal: Principal,
    after: Annotated[str | None, Query(min_length=1, max_length=1000)] = None,
    limit: Limit = 50,
) -> FindingPage:
    assert principal == "local"
    findings = await asyncio.to_thread(_reader(request, case_id, snapshot_id).findings)
    selected = [finding for finding in findings if after is None or finding.finding_id > after]
    page = selected[:limit]
    return FindingPage(
        findings=page,
        next_after=page[-1].finding_id if len(selected) > limit else None,
    )


@router.get(
    "/v1/cases/{case_id}/snapshots/{snapshot_id}/findings/{finding_id}/lineage",
    response_model=FindingLineage,
)
async def get_lineage(
    request: Request, case_id: UUID, snapshot_id: str, finding_id: str, principal: Principal
) -> FindingLineage:
    assert principal == "local"
    return await asyncio.to_thread(
        _reader(request, case_id, snapshot_id).finding_lineage, finding_id
    )


@router.get(
    "/v1/cases/{case_id}/snapshots/{snapshot_id}/sources/{source_id}/windows/{window_id}",
    response_model=EvidenceWindow,
)
async def get_window(
    request: Request,
    case_id: UUID,
    snapshot_id: str,
    source_id: str,
    window_id: str,
    principal: Principal,
) -> EvidenceWindow:
    assert principal == "local"
    try:
        source = int(source_id)
        window = int(window_id)
    except ValueError as exc:
        raise VeridirError(
            "INVALID_EVIDENCE_COORDINATES", "Evidence coordinates are invalid"
        ) from exc
    return await asyncio.to_thread(
        _reader(request, case_id, snapshot_id).read_window, source, window
    )


@router.get("/v1/runs/{run_id}")
async def get_run(request: Request, run_id: UUID, principal: Principal) -> dict[str, Any]:
    assert principal == "local"
    run = await asyncio.to_thread(read_run, workspace_of(request), run_id)
    return run.model_dump(mode="json")


@router.get("/v1/runs/{run_id}/report")
async def get_report(request: Request, run_id: UUID, principal: Principal) -> Response:
    assert principal == "local"
    stored = await asyncio.to_thread(read_report, workspace_of(request), run_id)
    return Response(content=stored.raw, media_type="application/json")


def _evaluation_key(item: EvaluationEntry) -> tuple[int, str, str, str]:
    return (
        0 if item.kind == "claim" else 1,
        item.finding_id or "",
        item.claim_id,
        item.evaluation_digest,
    )


@router.get("/v1/runs/{run_id}/evaluations", response_model=EvaluationPage)
async def get_evaluations(
    request: Request, run_id: UUID, principal: Principal, after: After = None, limit: Limit = 50
) -> EvaluationPage:
    assert principal == "local"
    report = await asyncio.to_thread(read_report, workspace_of(request), run_id)
    entries = read_evaluations(workspace_of(request), run_id, report)
    codec: CursorCodec = request.app.state.pagination
    cursor = (
        None
        if after is None
        else codec.decode(
            after,
            {
                "v": 1,
                "run_id": str(run_id),
                "report_semantic_digest": report.report_semantic_digest,
            },
        )
    )
    if cursor is not None:
        try:
            if (
                not isinstance(cursor["kind_index"], int)
                or isinstance(cursor["kind_index"], bool)
                or cursor["kind_index"] not in {0, 1}
            ):
                raise ValueError
            if not all(
                isinstance(cursor[key], str)
                for key in ("finding_id", "claim_id", "evaluation_digest")
            ):
                raise ValueError
            key = (
                cursor["kind_index"],
                cursor["finding_id"],
                cursor["claim_id"],
                cursor["evaluation_digest"],
            )
        except (KeyError, ValueError) as exc:
            raise VeridirError("PAGINATION_CURSOR_INVALID", "Pagination cursor is invalid") from exc
        entries = [entry for entry in entries if _evaluation_key(entry) > key]
    records = entries[:limit]
    following = None
    if len(entries) > limit and records:
        last = records[-1]
        following = codec.encode(
            {
                "v": 1,
                "run_id": str(run_id),
                "report_semantic_digest": report.report_semantic_digest,
                "kind_index": 0 if last.kind == "claim" else 1,
                "finding_id": last.finding_id or "",
                "claim_id": last.claim_id,
                "evaluation_digest": last.evaluation_digest,
            }
        )
    return EvaluationPage(evaluations=records, next_after=following)


@router.get("/v1/runs/{run_id}/evaluations/{evaluation_id}", response_model=EvaluationEntry)
async def get_evaluation(
    request: Request, run_id: UUID, evaluation_id: str, principal: Principal
) -> EvaluationEntry:
    assert principal == "local"
    return await asyncio.to_thread(read_evaluation, workspace_of(request), run_id, evaluation_id)


@router.get("/v1/openapi.json", include_in_schema=False)
def private_openapi(request: Request, principal: Principal) -> dict[str, Any]:
    assert principal == "local"
    return cast(dict[str, Any], request.app.openapi())
