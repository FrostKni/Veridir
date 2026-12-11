from __future__ import annotations

import asyncio
import secrets
from datetime import UTC, timedelta
from pathlib import Path
from typing import Any, cast
from uuid import UUID

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from starlette.datastructures import FormData
from starlette.formparsers import FormParser, MultiPartParser
from starlette.templating import Jinja2Templates

from veridir.analysis import read_evaluation, read_evaluations, read_report
from veridir.auth import IDLE_SECONDS, SESSION_COOKIE, client_address
from veridir.case_access import CaseReader, EvidenceWindow
from veridir.errors import VeridirError
from veridir.models import ClaimEvaluation, EvidenceRef
from veridir.reviews import ReviewService, validate_key
from veridir.web.errors import public_error
from veridir.web.mutation_routes import CaseRequest, ReviewRequest
from veridir.web.read_routes import _case_record, _snapshot_ref, _snapshot_row
from veridir.web.routes import _form_token
from veridir.workspace import SnapshotRef, Workspace

router = APIRouter()
templates = Jinja2Templates(directory=Path(__file__).with_name("templates"))
_TERMINAL = {"complete", "degraded", "failed", "interrupted", "cancelled"}


def render_error(request: Request, status: int, message: str) -> HTMLResponse:
    return _render(request, "error.html", status, error=message)


def case_parts(
    window: EvidenceWindow | None, reference: EvidenceRef | None
) -> dict[str, str] | None:
    """Split once at the typed citation; Jinja escapes each independent fragment."""
    if window is None or reference is None:
        return None
    text = window.window.raw_text
    if (
        reference.start < 0
        or reference.end > len(text)
        or text[reference.start : reference.end] != reference.quote
    ):
        return None
    start = reference.start
    end = start + len(reference.quote)
    return {"before": text[:start], "quote": reference.quote, "after": text[end:]}


def _render(request: Request, name: str, status: int = 200, **context: Any) -> HTMLResponse:
    session = getattr(request.state, "session", None)
    response = templates.TemplateResponse(
        request,
        name,
        {
            "csrf_token": request.app.state.auth.csrf_token(session) if session is not None else "",
            "idempotency_key": secrets.token_urlsafe(18),
            **context,
        },
        status_code=status,
    )
    return response


def _message(code: str) -> str:
    return {
        "CSRF_INVALID": "CSRF validation failed. Reload the page and submit the form again.",
        "EVALUATION_CHANGED": (
            "Evaluation changed. Reload the evaluation before submitting the review again."
        ),
        "JOB_IN_PROGRESS": (
            "Verification is already in progress. Open the existing job to view its state."
        ),
        "IDEMPOTENCY_KEY_REUSED": (
            "This form token was already used for different values. "
            "Reload and start a new operation."
        ),
        "LOGIN_RATE_LIMITED": "Too many login attempts. Wait 15 minutes before trying again.",
    }.get(code, "The request could not be completed. Check the values and try again.")


async def prepare_auth_form(request: Request) -> None:
    """Parse once so shared CSRF can use the form without losing its bound."""
    if request.url.path == "/logout":
        request.state.prepared_form = await _form(request)


async def _bounded_form_stream(request: Request) -> Any:
    """Bound both framed and chunked request bodies before parser allocation."""
    total = 0
    async for chunk in request.stream():
        total += len(chunk)
        if total > 65536:
            raise VeridirError("REQUEST_TOO_LARGE", "Form exceeds the local input bound")
        yield chunk


async def _form(request: Request) -> FormData:
    prepared = getattr(request.state, "prepared_form", None)
    if prepared is not None:
        return cast(FormData, prepared)
    length = request.headers.get("Content-Length")
    if length is not None and (not length.isdigit() or int(length) > 65536):
        raise VeridirError("REQUEST_TOO_LARGE", "Form exceeds the local input bound")
    # Parser receives the one bounded stream; no headers permit a larger body.
    content_type = request.headers.get("Content-Type", "").partition(";")[0].strip().lower()
    if content_type == "multipart/form-data":
        return await MultiPartParser(
            request.headers,
            _bounded_form_stream(request),
            max_part_size=65536,
        ).parse()
    return await FormParser(request.headers, _bounded_form_stream(request)).parse()


async def _mutation(request: Request, form: FormData) -> None:
    from veridir.web.auth import require_csrf

    require_csrf(request, str(form.get("csrf_token", "")))
    validate_key(str(form.get("idempotency_key", "")))


def _ref(run: Any) -> SnapshotRef:
    return SnapshotRef(case_id=run.case_id, snapshot_id=run.snapshot_id)


def _reader(request: Request, ref: SnapshotRef) -> CaseReader:
    return CaseReader(request.app.state.workspace, ref)


def _cookie(response: Response, request: Request, session: Any) -> None:
    response.set_cookie(
        SESSION_COOKIE,
        session.raw_token,
        max_age=IDLE_SECONDS,
        expires=request.app.state.settings.clock().astimezone(UTC)
        + timedelta(seconds=IDLE_SECONDS),
        path="/",
        secure=False,
        httponly=True,
        samesite="strict",
    )


@router.get("/login", response_class=HTMLResponse)
def login_page(request: Request) -> HTMLResponse:
    return _render(request, "login.html")


async def login_submit(request: Request) -> Response:
    origin = request.headers.get("Origin")
    settings = request.app.state.settings
    host = f"[{settings.host}]" if ":" in settings.host else settings.host
    allowed_origin = f"http://{host}:{settings.port}"
    try:
        if origin is not None and origin.rstrip("/") != allowed_origin:
            raise VeridirError("CSRF_INVALID", "Login origin is not allowed")
        content_type = request.headers.get("Content-Type", "").partition(";")[0].strip().lower()
        if content_type != "application/x-www-form-urlencoded":
            raise VeridirError("LOGIN_INVALID", "Login request is invalid")
        token = await _form_token(request)
        session = request.app.state.auth.login(client_address(request), token)
        if session is None:
            return _render(
                request,
                "login.html",
                401,
                error="Authentication failed. Check the operator token and try again.",
            )
        response = RedirectResponse("/ui/cases", status_code=303)
        _cookie(response, request, session)
        return response
    except VeridirError as exc:
        status, _, _ = public_error(exc)
        if status >= 500:
            raise
        return _render(request, "login.html", status, error=_message(exc.code))


@router.get("/ui", include_in_schema=False)
def ui_root() -> RedirectResponse:
    return RedirectResponse("/ui/cases", status_code=303)


def _cases(request: Request, after: str | None, limit: int = 20) -> dict[str, Any]:
    cursor = (
        None
        if after is None
        else request.app.state.pagination.decode(
            after, {"v": 1, "filter": {"mulder_case_id": None}}
        )
    )
    parameters: list[Any] = []
    sql = "SELECT * FROM cases"
    if cursor is not None:
        keys = cursor.get("sort")
        if (
            not isinstance(keys, list)
            or len(keys) != 2
            or not all(isinstance(x, str) for x in keys)
        ):
            raise VeridirError("PAGINATION_CURSOR_INVALID", "Pagination cursor is invalid")
        sql += " WHERE (mulder_case_id>? OR (mulder_case_id=? AND id>?))"
        parameters = [keys[0], keys[0], keys[1]]
    sql += " ORDER BY mulder_case_id,id LIMIT ?"
    parameters.append(limit + 1)
    with request.app.state.workspace.store.connect() as connection:
        rows = connection.execute(sql, tuple(parameters)).fetchmany(limit + 1)
    cases = [_case_record(row) for row in rows[:limit]]
    following = None
    if len(rows) > limit and cases:
        last = cases[-1]
        following = request.app.state.pagination.encode(
            {
                "v": 1,
                "sort": [last.mulder_case_id, str(last.id)],
                "filter": {"mulder_case_id": None},
            }
        )
    return {"cases": cases, "next_after": following}


@router.get("/ui/cases", response_class=HTMLResponse)
async def cases_page(request: Request, after: str | None = None) -> HTMLResponse:
    context = await asyncio.to_thread(_cases, request, after)
    return _render(request, "cases.html", **context)


@router.post("/ui/cases/register", response_class=HTMLResponse)
async def register_case(request: Request) -> Response:
    from veridir.reviews import claim_idempotency, idempotent_response

    form = await _form(request)
    try:
        await _mutation(request, form)
        payload = {
            "label": str(form.get("label", "")),
            "case_db": str(form.get("case_db", "")),
            "audit_jsonl": str(form.get("audit_jsonl", "")),
            "claims": str(form.get("claims", "")) or None,
            "manifest": str(form.get("manifest", "")) or None,
        }
        key = str(form.get("idempotency_key", ""))
        from pydantic import ValidationError

        try:
            payload = CaseRequest.model_validate(payload, strict=True).model_dump(mode="json")
        except ValidationError as exc:
            raise VeridirError("INPUT_SCHEMA_ERROR", "Registration form is invalid") from exc
        workspace: Workspace = request.app.state.workspace
        replay = idempotent_response(workspace, "case.register", key, payload)
        if replay is not None:
            registration = replay
        else:
            with workspace._registration_lock:
                replay = idempotent_response(workspace, "case.register", key, payload)
                if replay is not None:
                    registration = replay
                else:

                    def committed(connection: Any, result: Any) -> None:
                        claim_idempotency(
                            connection,
                            "case.register",
                            key,
                            payload,
                            str(result.case_id),
                            result.model_dump(mode="json"),
                        )

                    registration = workspace.register_case(
                        cast(str, payload["label"]),
                        Path(cast(str, payload["case_db"])),
                        Path(cast(str, payload["audit_jsonl"])),
                        Path(str(payload["claims"])) if payload["claims"] else None,
                        Path(str(payload["manifest"])) if payload["manifest"] else None,
                        before_commit=committed,
                    ).model_dump(mode="json")
        location = f"/ui/cases/{registration['case_id']}/snapshots/{registration['snapshot_id']}"
        return RedirectResponse(location, status_code=303)
    except VeridirError as exc:
        status, _, _ = public_error(exc)
        if status >= 500:
            raise
        return _render(
            request, "cases.html", status, error=_message(exc.code), **_cases(request, None)
        )


def _snapshots(request: Request, case_id: UUID) -> list[Any]:
    with request.app.state.workspace.store.connect() as connection:
        rows = connection.execute(
            "SELECT * FROM snapshots WHERE case_id=? ORDER BY created_at,id LIMIT 50",
            (str(case_id),),
        ).fetchall()
    if not rows:
        raise VeridirError("SNAPSHOT_NOT_FOUND", "Snapshot does not belong to this case")
    return [_snapshot_row(row) for row in rows]


@router.get("/ui/cases/{case_id}", response_class=HTMLResponse)
def case_snapshot_index(request: Request, case_id: UUID) -> HTMLResponse:
    return _render(
        request,
        "snapshot_index.html",
        case_id=case_id,
        snapshots=_snapshots(request, case_id),
    )


@router.get("/ui/cases/{case_id}/snapshots/{snapshot_id}", response_class=HTMLResponse)
async def snapshot_page(request: Request, case_id: UUID, snapshot_id: str) -> HTMLResponse:
    ref = _snapshot_ref(case_id, snapshot_id)

    def read() -> dict[str, Any]:
        workspace: Workspace = request.app.state.workspace
        stored = workspace._row(ref)
        snapshots = _snapshots(request, case_id)
        reader = CaseReader(workspace, ref)
        findings = reader.findings()[:50]
        lineages = {
            finding.finding_id: reader.finding_lineage(finding.finding_id) for finding in findings
        }
        with workspace.store.connect() as connection:
            runs = connection.execute(
                "SELECT id FROM runs WHERE case_id=? AND snapshot_id=? "
                "ORDER BY created_at,id DESC LIMIT 20",
                (str(case_id), snapshot_id),
            ).fetchall()
        return {
            "snapshots": snapshots,
            "snapshot": stored,
            "coverage": reader.coverage(),
            "findings": findings,
            "lineages": lineages,
            "run_ids": [row["id"] for row in runs],
            "case_id": case_id,
            "snapshot_id": snapshot_id,
        }

    return _render(request, "snapshot.html", **await asyncio.to_thread(read))


@router.post("/ui/cases/{case_id}/runs", response_class=HTMLResponse)
async def create_run(request: Request, case_id: UUID) -> Response:
    form = await _form(request)
    try:
        await _mutation(request, form)
        ref = _snapshot_ref(case_id, str(form.get("snapshot_id", "")))
        key = str(form["idempotency_key"])
        job = request.app.state.queue.enqueue_verify(ref, False, key=key, reject_active_replay=True)
        return RedirectResponse(f"/ui/jobs/{job.id}", status_code=303)
    except VeridirError as exc:
        status, _, _ = public_error(exc)
        if status >= 500:
            raise
        return _render(
            request,
            "cases.html",
            status,
            error=_message(exc.code),
            recovery="Return to the snapshot to start a new verification.",
            **_cases(request, None),
        )


def _job_context(request: Request, job_id: UUID) -> dict[str, Any]:
    return {"job": request.app.state.queue.get(job_id)}


@router.get("/ui/jobs/{job_id}", response_class=HTMLResponse)
def job_page(request: Request, job_id: UUID) -> HTMLResponse:
    return _render(request, "job.html", **_job_context(request, job_id))


@router.get("/ui/jobs/{job_id}/status", response_class=HTMLResponse)
def job_status(request: Request, job_id: UUID) -> HTMLResponse:
    active = request.headers.get("HX-Request") == "true"
    job = request.app.state.queue.get(job_id)
    return _render(
        request,
        "job.html" if not active else "partials/job.html",
        286 if active and job.state in _TERMINAL else 200,
        **_job_context(request, job_id),
    )


def _evaluations(request: Request, run_id: UUID, after: str | None) -> dict[str, Any]:
    stored = read_report(request.app.state.workspace, run_id)
    entries = read_evaluations(request.app.state.workspace, run_id, stored)
    cursor = (
        None
        if after is None
        else request.app.state.pagination.decode(
            after,
            {
                "v": 1,
                "run_id": str(run_id),
                "report_semantic_digest": stored.report_semantic_digest,
            },
        )
    )
    if cursor is not None:
        keys = (
            cursor.get("kind_index"),
            cursor.get("finding_id"),
            cursor.get("claim_id"),
            cursor.get("evaluation_digest"),
        )
        if (
            type(keys[0]) is not int
            or keys[0] not in {0, 1}
            or not all(isinstance(value, str) for value in keys[1:])
        ):
            raise VeridirError("PAGINATION_CURSOR_INVALID", "Pagination cursor is invalid")
        entries = [
            entry
            for entry in entries
            if (
                0 if entry.kind == "claim" else 1,
                entry.finding_id or "",
                entry.claim_id,
                entry.evaluation_digest,
            )
            > keys
        ]
    page = entries[:20]
    following = None
    if len(entries) > 20:
        last = page[-1]
        following = request.app.state.pagination.encode(
            {
                "v": 1,
                "run_id": str(run_id),
                "report_semantic_digest": stored.report_semantic_digest,
                "kind_index": 0 if last.kind == "claim" else 1,
                "finding_id": last.finding_id or "",
                "claim_id": last.claim_id,
                "evaluation_digest": last.evaluation_digest,
            }
        )
    return {
        "stored": stored,
        "run": stored.run,
        "evaluations": entries[:20],
        "next_after": following,
    }


@router.get("/ui/runs/{run_id}", response_class=HTMLResponse)
async def run_page(request: Request, run_id: UUID, after: str | None = None) -> HTMLResponse:
    context = await asyncio.to_thread(_evaluations, request, run_id, after)
    return _render(request, "run.html", **context)


def _evidence(
    request: Request, run_id: UUID, evaluation_id: str, source_id: str | None, window_id: str | None
) -> dict[str, Any]:
    stored = read_report(request.app.state.workspace, run_id)
    entries = read_evaluations(request.app.state.workspace, run_id, stored)
    entry = read_evaluation(request.app.state.workspace, run_id, evaluation_id)
    history = ReviewService(request.app.state.workspace).history(
        run_id, entry, after=None, limit=50
    )
    window: EvidenceWindow | None = None
    unavailable: str | None = None
    selected = (source_id is not None) or (window_id is not None)
    if selected:
        try:
            if source_id is None or window_id is None:
                raise ValueError
            source = int(source_id)
            window_number = int(window_id)
            window = _reader(request, _ref(stored.run)).read_window(source, window_number)
        except (ValueError, VeridirError) as exc:
            if isinstance(exc, VeridirError) and exc.code not in {
                "EVIDENCE_NOT_FOUND",
                "INVALID_EVIDENCE_COORDINATES",
                "EVIDENCE_UNREADABLE",
                "EVIDENCE_LIMIT_EXCEEDED",
            }:
                raise
            unavailable = "The selected source/window does not provide a readable evidence slice."
    reference: EvidenceRef | None = None
    if entry.kind == "claim" and isinstance(entry.evaluation, ClaimEvaluation):
        if selected and window is not None:
            reference = next(
                (
                    item
                    for item in entry.evaluation.references
                    if item.source_id == window.source_id
                    and item.window_id == window.window.window_id
                ),
                None,
            )
            if reference is None:
                unavailable = "The citation is not bound to the selected source and window."
                window = None
        elif not selected:
            reference = entry.evaluation.references[0] if entry.evaluation.references else None
            if reference is not None:
                try:
                    window = _reader(request, _ref(stored.run)).read_window(
                        reference.source_id, reference.window_id
                    )
                except VeridirError as exc:
                    if exc.code not in {
                        "EVIDENCE_NOT_FOUND",
                        "INVALID_EVIDENCE_COORDINATES",
                        "EVIDENCE_UNREADABLE",
                        "EVIDENCE_LIMIT_EXCEEDED",
                    }:
                        raise
                    window = None
        if window is not None and reference is not None and case_parts(window, reference) is None:
            unavailable = "The exact stored quote does not match the selected evidence locator."
            window = None
    else:
        unavailable = (
            "Absence evaluation has no positive evidence citation. "
            "Review its search scope and reasons."
        )
    if unavailable is None and reference is None and entry.kind == "claim":
        unavailable = "No exact citation locator is recorded for this evaluation."
    finding = None
    lineage = None
    if entry.finding_id:
        reader = _reader(request, _ref(stored.run))
        finding = next(
            (item for item in reader.findings() if item.finding_id == entry.finding_id), None
        )
        lineage = reader.finding_lineage(entry.finding_id)
    return {
        **({"stored": stored, "run": stored.run}),
        "evaluations": entries[:20],
        "entry": entry,
        "history": history.reviews,
        "window": window,
        "reference": reference,
        "parts": case_parts(window, reference),
        "unavailable": unavailable,
        "finding": finding,
        "lineage": lineage,
    }


@router.get("/ui/runs/{run_id}/evaluations/{evaluation_id}", response_class=HTMLResponse)
async def evaluation_page(
    request: Request,
    run_id: UUID,
    evaluation_id: str,
    source_id: str | None = None,
    window_id: str | None = None,
) -> HTMLResponse:
    context = await asyncio.to_thread(
        _evidence, request, run_id, evaluation_id, source_id, window_id
    )
    return _render(request, "evaluation.html", **context)


@router.post("/ui/runs/{run_id}/evaluations/{evaluation_id}/reviews", response_class=HTMLResponse)
async def review_submit(request: Request, run_id: UUID, evaluation_id: str) -> Response:
    form = await _form(request)
    try:
        await _mutation(request, form)
        from pydantic import ValidationError

        try:
            review = ReviewRequest.model_validate(
                {
                    "expected_evaluation_digest": str(form.get("expected_evaluation_digest", "")),
                    "decision": str(form.get("decision", "")),
                    "comment": str(form.get("comment", "")),
                    "author": str(form.get("author", "")),
                },
                strict=True,
            )
        except ValidationError as exc:
            raise VeridirError("INPUT_SCHEMA_ERROR", "Review form is invalid") from exc
        decision = review.decision
        comment = review.comment
        author = review.author
        expected = review.expected_evaluation_digest
        await asyncio.to_thread(
            ReviewService(request.app.state.workspace).append_for_id,
            run_id,
            evaluation_id,
            expected_evaluation_digest=expected,
            decision=decision,
            comment=comment,
            author=author,
            key=str(form.get("idempotency_key", "")),
        )
        return RedirectResponse(f"/ui/runs/{run_id}/evaluations/{evaluation_id}", status_code=303)
    except VeridirError as exc:
        status, _, _ = public_error(exc)
        if status >= 500:
            raise
        return _render(
            request,
            "evaluation.html",
            status,
            error=_message(exc.code),
            **_evidence(request, run_id, evaluation_id, None, None),
        )


@router.get("/ui/operator", response_class=HTMLResponse)
def operator_page(request: Request) -> HTMLResponse:
    return _render(request, "operator.html")
