from __future__ import annotations

import asyncio
import secrets
from pathlib import Path
from typing import Annotated, Literal, cast
from uuid import UUID

from fastapi import APIRouter, Depends, Header, Query, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from pydantic import Field
from starlette.responses import Response
from starlette.templating import Jinja2Templates

from veridir.agent_proposals import (
    AgentProposalService,
    ContextPage,
    PreviewRecord,
    ProposalRecord,
)
from veridir.case_access import LiteralQuery
from veridir.errors import VeridirError
from veridir.jobs import Job
from veridir.models import StrictModel
from veridir.reviews import validate_key
from veridir.web.auth import api_principal, ui_session
from veridir.web.read_routes import _snapshot_ref
from veridir.web.ui import _form, _message, _mutation, _render
from veridir.workspace import SnapshotRef

api_router = APIRouter()
ui_router = APIRouter()
agent_ui_router = ui_router
templates = Jinja2Templates(directory=Path(__file__).with_name("templates"))
Principal = Annotated[Literal["local"], Depends(api_principal)]
IdempotencyKey = Annotated[
    str | None, Header(alias="Idempotency-Key", min_length=16, max_length=128)
]


class AgentPreviewRequest(StrictModel):
    question_id: str | None = None
    query: str | None = Field(default=None, min_length=1, max_length=1000)
    case_sensitive: bool = True
    source_ids: list[int] | None = None


class AgentApprovalRequest(StrictModel):
    context_digest: str = Field(pattern=r"^[0-9a-f]{64}$")
    acknowledge: Literal[True]


class AgentDecisionRequest(StrictModel):
    decision: Literal["approved", "rejected"]


class AgentJobResponse(StrictModel):
    job_id: UUID
    state: str
    error_code: str | None
    proposal_ids: list[UUID] | None = None


def service(request: Request) -> AgentProposalService:
    configured = getattr(request.app.state, "agent_service", None)
    if configured is not None:
        return cast(AgentProposalService, configured)
    return AgentProposalService(request.app.state.workspace, request.app.state.settings)


def _proposal_ids(job: Job) -> list[UUID]:
    if job.state != "complete" or job.result_json is None:
        return []
    raw = job.result_json.get("proposal_ids")
    if not isinstance(raw, list):
        raise VeridirError("REPORT_IDENTITY_CONFLICT", "Agent proposal result is invalid")
    if not all(isinstance(item, str) for item in raw):
        raise VeridirError("REPORT_IDENTITY_CONFLICT", "Agent proposal result is invalid")
    try:
        return [UUID(item) for item in raw]
    except (ValueError, TypeError) as exc:
        raise VeridirError("REPORT_IDENTITY_CONFLICT", "Agent proposal result is invalid") from exc


def _job(job: Job) -> AgentJobResponse:
    ids = _proposal_ids(job) if job.kind == "agent_proposal" and job.state == "complete" else []
    return AgentJobResponse(
        job_id=job.id, state=job.state, error_code=job.error_code, proposal_ids=ids or None
    )


def _validate_scope(body: AgentPreviewRequest) -> LiteralQuery | None:
    if body.query is None:
        return None
    return LiteralQuery(
        text=body.query,
        case_sensitive=body.case_sensitive,
        source_ids=body.source_ids,
    )


@api_router.post(
    "/v1/cases/{case_id}/snapshots/{snapshot_id}/investigation-proposals/preview",
    response_model=PreviewRecord,
    status_code=201,
)
async def create_preview(
    request: Request,
    case_id: UUID,
    snapshot_id: str,
    body: AgentPreviewRequest,
    principal: Principal,
    key: IdempotencyKey = None,
) -> PreviewRecord:
    assert principal == "local"
    validate_key(key)
    assert key is not None
    ref = _snapshot_ref(case_id, snapshot_id)
    return await asyncio.to_thread(
        service(request).preview,
        ref,
        question_id=body.question_id,
        query=_validate_scope(body),
        key=key,
    )


@api_router.get("/v1/agent-previews/{preview_id}/context", response_model=ContextPage)
async def preview_context(
    request: Request,
    preview_id: UUID,
    principal: Principal,
    offset: Annotated[int, Query(ge=0)] = 0,
    limit: Annotated[int, Query(ge=1, le=10)] = 10,
) -> ContextPage:
    assert principal == "local"
    return await asyncio.to_thread(service(request).context, preview_id, offset=offset, limit=limit)


@api_router.post(
    "/v1/agent-previews/{preview_id}/approvals", response_model=AgentJobResponse, status_code=202
)
async def approve_preview(
    request: Request,
    preview_id: UUID,
    body: AgentApprovalRequest,
    principal: Principal,
    key: IdempotencyKey = None,
) -> AgentJobResponse:
    assert principal == "local"
    validate_key(key)
    assert key is not None
    job = await asyncio.to_thread(
        service(request).approve, preview_id, body.context_digest, key=key
    )
    return _job(job)


@api_router.get("/v1/agent-jobs/{job_id}", response_model=AgentJobResponse)
async def get_agent_job(request: Request, job_id: UUID, principal: Principal) -> AgentJobResponse:
    assert principal == "local"
    from veridir.jobs import JobQueue

    job = await asyncio.to_thread(JobQueue(request.app.state.workspace).get, job_id)
    if job.kind != "agent_proposal":
        raise VeridirError("JOB_NOT_FOUND", "Job does not exist")
    return _job(job)


@api_router.get("/v1/investigation-proposals/{proposal_id}", response_model=ProposalRecord)
async def get_proposal(request: Request, proposal_id: UUID, principal: Principal) -> ProposalRecord:
    assert principal == "local"
    return await asyncio.to_thread(service(request).get, proposal_id)


@api_router.post(
    "/v1/investigation-proposals/{proposal_id}/decision", response_model=ProposalRecord
)
async def decide_proposal(
    request: Request,
    proposal_id: UUID,
    body: AgentDecisionRequest,
    principal: Principal,
    key: IdempotencyKey = None,
) -> ProposalRecord:
    assert principal == "local"
    validate_key(key)
    assert key is not None
    return await asyncio.to_thread(
        service(request).decide, proposal_id, body.decision, actor="local", key=key
    )


@api_router.post(
    "/v1/investigation-proposals/{proposal_id}/verify",
    response_model=AgentJobResponse,
    status_code=202,
)
async def verify_proposal(
    request: Request,
    proposal_id: UUID,
    principal: Principal,
    key: IdempotencyKey = None,
) -> AgentJobResponse:
    assert principal == "local"
    validate_key(key)
    assert key is not None
    return _job(await asyncio.to_thread(service(request).verify, proposal_id, key=key))


def _ui_ref(request: Request, case_id: UUID, snapshot_id: str) -> SnapshotRef:
    return _snapshot_ref(case_id, snapshot_id)


@agent_ui_router.post(
    "/ui/cases/{case_id}/snapshots/{snapshot_id}/investigation-proposals/preview",
    response_class=HTMLResponse,
)
async def ui_preview(request: Request, case_id: UUID, snapshot_id: str) -> HTMLResponse:
    form = await _form(request)
    await _mutation(request, form)
    body = AgentPreviewRequest(
        question_id=str(form.get("question_id") or "") or None,
        query=str(form.get("query") or "") or None,
        case_sensitive=str(form.get("case_sensitive", "true")) == "true",
        source_ids=[int(str(value)) for value in form.getlist("source_ids")] or None,
    )
    preview = service(request).preview(
        _ui_ref(request, case_id, snapshot_id),
        question_id=body.question_id,
        query=_validate_scope(body),
        key=str(form["idempotency_key"]),
    )
    return await ui_context(request, preview.preview_id, offset=0)


@agent_ui_router.get("/ui/agent-previews/{preview_id}/context", response_class=HTMLResponse)
async def ui_context(request: Request, preview_id: UUID, offset: int = 0) -> HTMLResponse:
    ui_session(request)
    record = service(request)._preview(preview_id)
    first = service(request).context(preview_id, offset=offset, limit=10)
    slices = list(first.slices)
    next_offset = first.next_offset
    while next_offset is not None:
        page = service(request).context(preview_id, offset=next_offset, limit=10)
        slices.extend(page.slices)
        next_offset = page.next_offset
    return _render(
        request,
        "proposal_preview.html",
        preview=record,
        question=first.question,
        query=first.query,
        slices=slices,
        case_id=record.case_id,
        snapshot_id=record.snapshot_id,
        idempotency_key=secrets.token_urlsafe(18),
    )


@agent_ui_router.post(
    "/ui/cases/{case_id}/snapshots/{snapshot_id}/investigation-proposals/approve",
    response_class=HTMLResponse,
)
async def ui_approve(
    request: Request, case_id: UUID, snapshot_id: str
) -> Response:
    form = await _form(request)
    await _mutation(request, form)
    preview_id = UUID(str(form["preview_id"]))
    expected = AgentApprovalRequest(
        context_digest=str(form["context_digest"]),
        acknowledge=cast(Literal[True], str(form.get("acknowledge")) == "true"),
    )
    try:
        job = service(request).approve(
            preview_id, expected.context_digest, key=str(form["idempotency_key"])
        )
    except VeridirError as exc:
        return _render(request, "error.html", 409, error=_message(exc.code))
    return RedirectResponse(f"/ui/agent-jobs/{job.id}", status_code=303)


@agent_ui_router.get("/ui/agent-jobs/{job_id}", response_class=HTMLResponse)
async def ui_agent_job(request: Request, job_id: UUID) -> HTMLResponse:
    ui_session(request)
    from veridir.jobs import JobQueue

    job = JobQueue(request.app.state.workspace).get(job_id)
    return _render(request, "proposal_job.html", job=job, proposal_ids=_proposal_ids(job))


@agent_ui_router.get("/ui/investigation-proposals/{proposal_id}", response_class=HTMLResponse)
async def ui_proposal(request: Request, proposal_id: UUID) -> HTMLResponse:
    ui_session(request)
    return _render(request, "proposal.html", proposal=service(request).get(proposal_id))


@agent_ui_router.post(
    "/ui/cases/{case_id}/snapshots/{snapshot_id}/investigation-proposals/{proposal_id}/verify",
    response_class=HTMLResponse,
)
async def ui_verify(
    request: Request, case_id: UUID, snapshot_id: str, proposal_id: UUID
) -> HTMLResponse:
    form = await _form(request)
    await _mutation(request, form)
    job = service(request).verify(proposal_id, key=str(form["idempotency_key"]))
    return _render(request, "proposal_job.html", job=job, proposal_ids=[])


router = api_router

__all__ = ["api_router", "agent_ui_router", "router", "ui_router"]
