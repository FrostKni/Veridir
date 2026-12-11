from __future__ import annotations

import asyncio
import os
import re
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import urlencode
from uuid import UUID, uuid4

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response

from veridir.benchmark import _read_spec, run_benchmark
from veridir.canonical import canonical_bytes
from veridir.case_access import CaseReader
from veridir.clock import format_timestamp
from veridir.comparisons import ComparisonService
from veridir.errors import VeridirError
from veridir.investigation import LiteralQuery, inspect_investigation
from veridir.reviews import claim_idempotency, idempotent_response
from veridir.schedules import Schedule, ScheduleService
from veridir.strict_json import loads_value
from veridir.web.benchmark_routes import _LOCK as benchmark_lock
from veridir.web.benchmark_routes import BenchmarkRequest
from veridir.web.errors import public_error
from veridir.web.read_routes import _snapshot_ref
from veridir.web.ui import _form, _mutation, _render
from veridir.web.ui import _message as shared_message
from veridir.workspace import SnapshotRef, Workspace

router = APIRouter()


def _message(code: str) -> str:
    messages = {
        "COMPARISON_CASE_MISMATCH": (
            "Cases cannot be compared across different Mulder scopes. "
            "Choose two runs from the same Mulder case."
        ),
        "SNAPSHOT_OWNERSHIP_AMBIGUOUS": (
            "Select the case that owns this snapshot. Shared snapshot bytes do not join cases."
        ),
        "SCHEDULE_INTERVAL_INVALID": "Choose an interval from 5 to 10080 minutes.",
        "EVIDENCE_SCOPE_ERROR": "Choose valid source IDs and a valid search cursor.",
        "QUESTION_NOT_FOUND": "The selected investigation question was not found.",
        "BENCHMARK_SCHEMA_ERROR": (
            "The benchmark specification is invalid. Check its authored inputs."
        ),
    }
    return messages.get(code, shared_message(code))


def _error(request: Request, page: str, exc: VeridirError, **context: Any) -> HTMLResponse:
    status, _, _ = public_error(exc)
    if status >= 500:
        raise exc
    return _render(request, page, status, error=_message(exc.code), **context)


def _identifier(value: object, code: str = "INPUT_SCHEMA_ERROR") -> UUID:
    try:
        return UUID(str(value))
    except (ValueError, AttributeError) as exc:
        raise VeridirError(code, "Identifier is invalid") from exc


def _choices(workspace: Workspace) -> list[dict[str, str]]:
    with workspace.store.connect() as connection:
        rows = connection.execute(
            "SELECT cases.id AS case_id,cases.label,cases.mulder_case_id,"
            "snapshots.id AS snapshot_id,"
            "snapshots.created_at FROM snapshots JOIN cases ON cases.id=snapshots.case_id "
            "ORDER BY cases.mulder_case_id,cases.id,snapshots.created_at,snapshots.id LIMIT 50"
        ).fetchall()
    return [
        {
            "case_id": row["case_id"],
            "snapshot_id": row["snapshot_id"],
            "value": row["case_id"] + "\n" + row["snapshot_id"],
            "label": row["label"],
            "mulder_case_id": row["mulder_case_id"],
            "created_at": row["created_at"],
        }
        for row in rows
    ]


def _selected_ref(form_value: object) -> SnapshotRef:
    parts = str(form_value).replace("\r\n", "\n").split("\n")
    if len(parts) != 2 or not re.fullmatch(r"sha256:[0-9a-f]{64}", parts[1]):
        raise VeridirError("SNAPSHOT_NOT_FOUND", "Selected snapshot was not found")
    return SnapshotRef(case_id=_identifier(parts[0], "CASE_NOT_FOUND"), snapshot_id=parts[1])


# Comparisons


def _comparison_context(request: Request, selected_case: str | None) -> dict[str, Any]:
    case_id = _identifier(selected_case) if selected_case is not None else None
    service = ComparisonService(request.app.state.workspace)
    page = service.list(case_id=case_id, limit=50)
    return {
        "comparisons": page.comparisons,
        "next_after": page.next_after,
        "selected_case": str(case_id) if case_id is not None else "",
    }


@router.get("/ui/comparisons", response_class=HTMLResponse)
async def comparisons_page(request: Request, case_id: str | None = None) -> Response:
    try:
        context = await asyncio.to_thread(_comparison_context, request, case_id)
    except VeridirError as exc:
        return _error(
            request,
            "comparisons.html",
            exc,
            comparisons=[],
            next_after=None,
            selected_case="",
        )
    return _render(request, "comparisons.html", **context)


@router.get("/ui/comparisons/{comparison_id}", response_class=HTMLResponse)
async def comparison_page(request: Request, comparison_id: str) -> Response:
    try:
        identifier = _identifier(comparison_id, "COMPARISON_NOT_FOUND")
        comparison = await asyncio.to_thread(
            ComparisonService(request.app.state.workspace).get, identifier
        )
    except VeridirError as exc:
        return _error(request, "error.html", exc)
    return _render(request, "comparison.html", comparison=comparison)


@router.post("/ui/comparisons", response_class=HTMLResponse)
async def create_comparison(request: Request) -> Response:
    form = await _form(request)
    try:
        await _mutation(request, form)
        left = _identifier(form.get("left_run_id"))
        right = _identifier(form.get("right_run_id"))
        created = await asyncio.to_thread(
            ComparisonService(request.app.state.workspace).create,
            left,
            right,
            key=str(form.get("idempotency_key", "")),
        )
        return RedirectResponse(f"/ui/comparisons/{created.id}", status_code=303)
    except VeridirError as exc:
        context = await asyncio.to_thread(_comparison_context, request, None)
        return _error(request, "comparisons.html", exc, **context)


# Offline investigation


def _investigation_context(
    request: Request,
    case_id: str | None,
    snapshot_id: str | None,
    query: str | None,
    case_sensitive: list[str] | None,
    source_ids: list[str] | None,
    after: str | None,
    question_id: str | None,
) -> dict[str, Any]:
    workspace: Workspace = request.app.state.workspace
    # Preserve repeated native checkbox values; lone scalars remain valid query inputs.
    source_ids = request.query_params.getlist("source_ids") or None
    case_sensitive = request.query_params.getlist("case_sensitive") or None
    context: dict[str, Any] = {
        "choices": _choices(workspace),
        "preview": None,
        "selected_case": case_id or "",
        "selected_snapshot": snapshot_id or "",
        "query": query or "",
        "case_sensitive": not case_sensitive or case_sensitive[-1] != "0",
        "selected_sources": source_ids or [],
        "next_query": None,
    }
    if case_id is None and snapshot_id is None:
        return context
    if case_id is None or snapshot_id is None:
        raise VeridirError("SNAPSHOT_NOT_FOUND", "A case and snapshot are required")
    ref = _snapshot_ref(_identifier(case_id), snapshot_id)
    if (
        case_sensitive is not None
        and (len(case_sensitive) > 2 or any(value not in {"0", "1"} for value in case_sensitive))
        or (source_ids is not None and not source_ids)
    ):
        raise VeridirError("EVIDENCE_SCOPE_ERROR", "Search options are invalid")
    sources: list[int] | None = None
    if source_ids is not None:
        if any(not re.fullmatch(r"[1-9][0-9]*", value) for value in source_ids):
            raise VeridirError("EVIDENCE_SCOPE_ERROR", "Source IDs must be positive integers")
        sources = [int(value) for value in source_ids]
    cursor = None
    if after is not None:
        if query is None or not re.fullmatch(r"[1-9][0-9]*:[1-9][0-9]*", after):
            raise VeridirError("EVIDENCE_SCOPE_ERROR", "Search cursor is invalid")
        first, second = after.split(":")
        cursor = (int(first), int(second))
    literal = (
        LiteralQuery(
            text=query,
            source_ids=sources,
            case_sensitive=not case_sensitive or case_sensitive[-1] != "0",
        )
        if query
        else None
    )
    preview = inspect_investigation(
        CaseReader(workspace, ref), question_id=question_id, query=literal, after=cursor, limit=50
    )
    context.update(preview=preview, ref=ref)
    if preview.search and preview.search.next_after:
        following: list[tuple[str, str | int]] = [
            ("case_id", str(ref.case_id)),
            ("snapshot_id", ref.snapshot_id),
            ("query", query or ""),
            ("case_sensitive", "0" if case_sensitive and case_sensitive[-1] == "0" else "1"),
            ("after", ":".join(str(value) for value in preview.search.next_after)),
        ]
        if question_id:
            following.append(("question_id", question_id))
        following.extend(("source_ids", value) for value in sources or [])
        context["next_query"] = urlencode(following)
    return context


@router.get("/ui/investigation", response_class=HTMLResponse)
async def investigation_page(
    request: Request,
    case_id: str | None = None,
    snapshot_id: str | None = None,
    snapshot: str | None = None,
    query: str | None = None,
    case_sensitive: list[str] | None = None,
    source_ids: list[str] | None = None,
    after: str | None = None,
    question_id: str | None = None,
) -> HTMLResponse:
    try:
        ref = _selected_ref(snapshot) if snapshot is not None else None
        if ref is not None:
            case_id = str(ref.case_id)
            snapshot_id = ref.snapshot_id
        context = await asyncio.to_thread(
            _investigation_context,
            request,
            case_id,
            snapshot_id,
            query,
            case_sensitive,
            source_ids,
            after,
            question_id,
        )
    except VeridirError as exc:
        empty = _investigation_context(request, None, None, None, None, None, None, None)
        return _error(request, "investigation.html", exc, **empty)
    return _render(request, "investigation.html", **context)


# Scheduled manual verification


def _schedules(workspace: Workspace) -> list[Schedule]:
    service = ScheduleService(workspace)
    with workspace.store.connect() as connection:
        rows = connection.execute(
            "SELECT id FROM schedules ORDER BY created_at,id LIMIT 50"
        ).fetchall()
    return [service.get(UUID(row["id"])) for row in rows]


def _schedule_context(request: Request) -> dict[str, Any]:
    workspace: Workspace = request.app.state.workspace
    return {"schedules": _schedules(workspace), "choices": _choices(workspace)}


def _create_owned_schedule(
    workspace: Workspace,
    ref: SnapshotRef,
    interval: int,
    *,
    key: str,
    now: datetime,
    http_request_id: str | None,
) -> Schedule:
    workspace._row(ref)
    with workspace.store.connect() as connection:
        owners = connection.execute(
            "SELECT case_id FROM snapshots WHERE id=?", (ref.snapshot_id,)
        ).fetchall()
    if len(owners) == 1:
        return ScheduleService(workspace).create(
            ref.snapshot_id,
            interval,
            key=key,
            now=now,
            http_request_id=http_request_id,
        )
    # The API intentionally rejects globally ambiguous IDs; this UI has a composite selection.
    if not 5 <= interval <= 10080:
        raise VeridirError("SCHEDULE_INTERVAL_INVALID", "Interval must be 5 to 10080 minutes")
    payload = {
        "snapshot_id": ref.snapshot_id,
        "interval_minutes": interval,
        "counterfactual": False,
    }
    replay = idempotent_response(workspace, "schedule.create", key, payload)
    if replay is not None:
        return Schedule.model_validate(replay, strict=False)
    current = now.astimezone(UTC).replace(microsecond=0)
    stamp = format_timestamp(current)
    schedule = Schedule(
        id=uuid4(),
        case_id=ref.case_id,
        snapshot_id=ref.snapshot_id,
        interval_minutes=interval,
        counterfactual=False,
        enabled=True,
        next_run_at=format_timestamp(current + timedelta(minutes=interval)),
        created_at=stamp,
        updated_at=stamp,
        latest_run_id=None,
        latest_run_state=None,
    )
    with workspace.store.transaction() as connection:
        replay = idempotent_response(workspace, "schedule.create", key, payload)
        if replay is not None:
            return Schedule.model_validate(replay, strict=False)
        connection.execute(
            "INSERT INTO schedules(id,case_id,snapshot_id,interval_minutes,counterfactual,enabled,"
            "next_run_at,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?,?)",
            (
                str(schedule.id),
                str(ref.case_id),
                ref.snapshot_id,
                interval,
                0,
                1,
                schedule.next_run_at,
                stamp,
                stamp,
            ),
        )
        claim_idempotency(
            connection,
            "schedule.create",
            key,
            payload,
            str(schedule.id),
            schedule.model_dump(mode="json"),
        )
    return schedule


@router.get("/ui/schedules", response_class=HTMLResponse)
async def schedules_page(request: Request) -> HTMLResponse:
    return _render(request, "schedules.html", **await asyncio.to_thread(_schedule_context, request))


@router.post("/ui/schedules", response_class=HTMLResponse)
async def create_schedule(request: Request) -> Response:
    form = await _form(request)
    try:
        await _mutation(request, form)
        value = str(form.get("interval_minutes", ""))
        if not value.isdecimal():
            raise VeridirError("SCHEDULE_INTERVAL_INVALID", "Interval must be 5 to 10080 minutes")
        selected = _selected_ref(form.get("snapshot"))
        ref = _snapshot_ref(selected.case_id, selected.snapshot_id)
        await asyncio.to_thread(
            _create_owned_schedule,
            request.app.state.workspace,
            ref,
            int(value),
            key=str(form.get("idempotency_key", "")),
            now=request.app.state.settings.clock(),
            http_request_id=getattr(request.state, "http_request_id", None),
        )
        return RedirectResponse("/ui/schedules", status_code=303)
    except VeridirError as exc:
        return _error(request, "schedules.html", exc, **_schedule_context(request))


@router.post("/ui/schedules/{schedule_id}/disable", response_class=HTMLResponse)
async def disable_schedule(request: Request, schedule_id: str) -> Response:
    form = await _form(request)
    try:
        await _mutation(request, form)
        identifier = _identifier(schedule_id, "SCHEDULE_NOT_FOUND")
        await asyncio.to_thread(
            ScheduleService(request.app.state.workspace).disable,
            identifier,
            now=request.app.state.settings.clock(),
        )
        return RedirectResponse("/ui/schedules", status_code=303)
    except VeridirError as exc:
        return _error(request, "schedules.html", exc, **_schedule_context(request))


# Independently authored benchmarks


def _run_ui_benchmark(workspace: Workspace, payload: dict[str, Any], key: str) -> dict[str, Any]:
    with benchmark_lock:
        replay = idempotent_response(workspace, "benchmark.run", key, payload)
        if replay is not None:
            return replay
        if payload["case_filter"] is not None:
            spec = _read_spec(Path(payload["spec_path"]))
            if payload["case_filter"] not in {case.id for case in spec.cases}:
                from veridir.errors import VeridirError

                raise VeridirError("BENCHMARK_SCHEMA_ERROR", "Benchmark case does not exist")
        identifier = uuid4()
        directory = workspace.root / "benchmarks" / str(identifier)
        directory.mkdir(mode=0o700)
        now = format_timestamp(datetime.now(UTC))
        result = run_benchmark(Path(payload["spec_path"]))
        if payload["case_filter"] is not None:
            result["case_results"] = {
                payload["case_filter"]: result["case_results"][payload["case_filter"]]
            }
        descriptor = os.open(
            directory / "benchmark.json",
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
            0o600,
        )
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(canonical_bytes(result) + b"\n")
            stream.flush()
            os.fsync(stream.fileno())
        with workspace.store.transaction() as connection:
            connection.execute(
                "INSERT INTO benchmarks(id,input_json,benchmark_json,state,created_at,updated_at)"
                " VALUES (?,?,?,?,?,?)",
                (
                    str(identifier),
                    canonical_bytes(payload).decode(),
                    canonical_bytes(result).decode(),
                    "complete",
                    now,
                    now,
                ),
            )
            claim_idempotency(connection, "benchmark.run", key, payload, str(identifier), result)
        return result


def _benchmark_context(request: Request, selected: UUID | None) -> dict[str, Any]:
    workspace: Workspace = request.app.state.workspace
    with workspace.store.connect() as connection:
        rows = connection.execute(
            "SELECT id,input_json,benchmark_json,created_at FROM benchmarks "
            "ORDER BY created_at DESC,id DESC LIMIT 50"
        ).fetchall()
    records = []
    result = None
    for row in rows:
        data = loads_value(row["benchmark_json"])
        if not isinstance(data, dict):
            raise VeridirError("REPORT_IDENTITY_CONFLICT", "Stored benchmark is invalid")
        record = {"id": row["id"], "created_at": row["created_at"], "result": data}
        records.append(record)
        if selected is not None and row["id"] == str(selected):
            result = data
    if selected is not None and result is None:
        raise VeridirError("BENCHMARK_NOT_FOUND", "Benchmark was not found")
    return {"benchmarks": records, "result": result}


@router.get("/ui/benchmarks", response_class=HTMLResponse)
async def benchmarks_page(request: Request, selected: str | None = None) -> HTMLResponse:
    try:
        context = await asyncio.to_thread(
            _benchmark_context, request, _identifier(selected) if selected else None
        )
    except VeridirError as exc:
        return _error(request, "benchmarks.html", exc, benchmarks=[], result=None)
    return _render(request, "benchmarks.html", **context)


@router.post("/ui/benchmarks", response_class=HTMLResponse)
async def create_benchmark(request: Request) -> Response:
    form = await _form(request)
    try:
        await _mutation(request, form)
        payload = BenchmarkRequest.model_validate(
            {
                "spec_path": str(form.get("spec_path", "")),
                "case_filter": str(form.get("case_filter", "")) or None,
            },
            strict=True,
        ).model_dump(mode="json")
        result = await asyncio.to_thread(
            _run_ui_benchmark,
            request.app.state.workspace,
            payload,
            str(form.get("idempotency_key", "")),
        )
        context = await asyncio.to_thread(_benchmark_context, request, None)
        context["result"] = result
        return _render(request, "benchmarks.html", **context)
    except (VeridirError, ValueError) as exc:
        if isinstance(exc, ValueError):
            exc = VeridirError("BENCHMARK_SCHEMA_ERROR", "Benchmark form is invalid")
        context = await asyncio.to_thread(_benchmark_context, request, None)
        return _error(request, "benchmarks.html", exc, **context)
