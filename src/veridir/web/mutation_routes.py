from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Annotated, Literal, cast
from uuid import UUID

from fastapi import APIRouter, Depends, Header, Query, Request, status
from pydantic import Field, field_validator

from veridir.analysis import read_evaluation
from veridir.jobs import Job
from veridir.models import StrictModel
from veridir.reviews import Review, ReviewPage, ReviewService, idempotent_response, validate_key
from veridir.web.auth import api_principal
from veridir.web.read_routes import CursorCodec, workspace_of
from veridir.workspace import CaseRegistration, SnapshotRef

router = APIRouter()
Principal = Annotated[Literal["local"], Depends(api_principal)]
IdempotencyKey = Annotated[
    str | None, Header(alias="Idempotency-Key", min_length=16, max_length=128)
]
After = Annotated[str | None, Query(max_length=2048)]
Limit = Annotated[int, Query(ge=1, le=50)]


class CaseRequest(StrictModel):
    label: str = Field(min_length=1, max_length=200)
    case_db: str = Field(min_length=1, max_length=4096)
    audit_jsonl: str = Field(min_length=1, max_length=4096)
    claims: str | None = Field(min_length=1, max_length=4096)
    manifest: str | None = Field(min_length=1, max_length=4096)

    @field_validator("case_db", "audit_jsonl", "claims", "manifest")
    @classmethod
    def absolute_path(cls, value: str | None) -> str | None:
        if value is not None and ("://" in value or not Path(value).is_absolute()):
            raise ValueError("input paths must be absolute local filesystem paths")
        return value


class RunRequest(StrictModel):
    snapshot_id: str = Field(pattern=r"^sha256:[0-9a-f]{64}$")
    counterfactual: bool = False


class JobState(StrictModel):
    job_id: UUID
    run_id: UUID
    state: str
    error_code: str | None = None


class ReviewRequest(StrictModel):
    expected_evaluation_digest: str = Field(pattern=r"^[0-9a-f]{64}$")
    decision: Literal["confirmed", "needs_work", "questioned"]
    comment: str = Field(max_length=5000)
    author: str = Field(min_length=1, max_length=200)

    @field_validator("author")
    @classmethod
    def named_author(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("author must not be blank")
        return value


def _job_state(job: Job) -> dict[str, str]:
    return {"job_id": str(job.id), "run_id": str(job.resource_id), "state": job.state}


@router.post("/v1/cases", status_code=status.HTTP_201_CREATED, response_model=CaseRegistration)
async def register_case(
    request: Request, body: CaseRequest, principal: Principal, key: IdempotencyKey = None
) -> CaseRegistration:
    assert principal == "local"
    validate_key(key)
    assert key is not None
    payload = body.model_dump(mode="json")
    operation = "case.register"
    replay = idempotent_response(workspace_of(request), operation, key, payload)
    if replay is not None:
        return CaseRegistration.model_validate(replay, from_attributes=False, strict=False)
    from typing import Any

    from veridir.errors import VeridirError
    from veridir.reviews import claim_idempotency

    workspace = workspace_of(request)

    def register() -> CaseRegistration:
        with workspace._registration_lock:
            existing = idempotent_response(workspace, operation, key, payload)
            if existing is not None:
                return CaseRegistration.model_validate(existing, strict=False)
            error: dict[str, Any] = {}

            def record(connection: Any, registration: CaseRegistration) -> None:
                try:
                    claim_idempotency(
                        connection,
                        operation,
                        key,
                        payload,
                        str(registration.case_id),
                        registration.model_dump(mode="json"),
                    )
                except VeridirError as exc:
                    error["code"] = exc.code
                    raise

            try:
                return workspace.register_case(
                    body.label,
                    Path(body.case_db),
                    Path(body.audit_jsonl),
                    Path(body.claims) if body.claims is not None else None,
                    Path(body.manifest) if body.manifest is not None else None,
                    before_commit=record,
                )
            except VeridirError:
                if error.get("code") == "IDEMPOTENCY_KEY_REUSED":
                    # The competing registration is complete if its result was already committed.
                    # Recheck on replay; never map another body's stale response to this request.
                    replayed = idempotent_response(workspace, operation, key, payload)
                    if replayed is not None:
                        return CaseRegistration.model_validate(replayed, strict=False)
                raise

    return await asyncio.to_thread(register)


@router.post("/v1/cases/{case_id}/runs", status_code=status.HTTP_202_ACCEPTED)
async def create_run(
    request: Request,
    case_id: UUID,
    body: RunRequest,
    principal: Principal,
    key: IdempotencyKey = None,
) -> dict[str, str]:
    assert principal == "local"
    validate_key(key)
    assert key is not None
    ref = SnapshotRef.model_validate(
        {"case_id": str(case_id), "snapshot_id": body.snapshot_id}, strict=False
    )
    await asyncio.to_thread(workspace_of(request)._row, ref)
    job = await asyncio.to_thread(
        request.app.state.queue.enqueue_verify,
        ref,
        body.counterfactual,
        key=key,
        reject_active_replay=True,
    )
    return _job_state(job)


@router.get("/v1/jobs/{job_id}", response_model=JobState)
async def get_job(request: Request, job_id: UUID, principal: Principal) -> JobState:
    assert principal == "local"
    job = await asyncio.to_thread(request.app.state.queue.get, job_id)
    return JobState(
        job_id=job.id, run_id=job.resource_id, state=job.state, error_code=job.error_code
    )


@router.post(
    "/v1/runs/{run_id}/evaluations/{evaluation_id}/reviews",
    status_code=status.HTTP_201_CREATED,
    response_model=Review,
)
async def append_review(
    request: Request,
    run_id: UUID,
    evaluation_id: str,
    body: ReviewRequest,
    principal: Principal,
    key: IdempotencyKey = None,
) -> Review:
    assert principal == "local"
    validate_key(key)
    assert key is not None

    service = ReviewService(workspace_of(request))

    def append() -> Review:
        return service.append_for_id(
            run_id,
            evaluation_id,
            expected_evaluation_digest=body.expected_evaluation_digest,
            decision=body.decision,
            comment=body.comment,
            author=body.author,
            key=key,
        )

    return await asyncio.to_thread(append)


@router.get("/v1/runs/{run_id}/evaluations/{evaluation_id}/reviews", response_model=ReviewPage)
async def list_reviews(
    request: Request,
    run_id: UUID,
    evaluation_id: str,
    principal: Principal,
    after: After = None,
    limit: Limit = 50,
) -> ReviewPage:
    assert principal == "local"

    def history() -> ReviewPage:
        entry = read_evaluation(workspace_of(request), run_id, evaluation_id)
        cursor = None
        if after is not None:
            codec = cast(CursorCodec, request.app.state.pagination)
            payload = codec.decode(
                after,
                {
                    "v": 1,
                    "run_id": str(run_id),
                    "evaluation_id": evaluation_id,
                },
            )
            if not isinstance(payload.get("ordering"), str):
                from veridir.errors import VeridirError

                raise VeridirError("PAGINATION_CURSOR_INVALID", "Pagination cursor is invalid")
            cursor = payload["ordering"]
        result = ReviewService(workspace_of(request)).history(
            run_id, entry, after=cursor, limit=limit
        )
        if result.next_after is not None:
            cursor = result.next_after
            codec = cast(CursorCodec, request.app.state.pagination)
            return result.model_copy(
                update={
                    "next_after": codec.encode(
                        {
                            "v": 1,
                            "run_id": str(run_id),
                            "evaluation_id": evaluation_id,
                            "ordering": cursor,
                        }
                    )
                }
            )
        return result

    return await asyncio.to_thread(history)
