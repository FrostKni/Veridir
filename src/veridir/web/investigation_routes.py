from __future__ import annotations

import asyncio
import re
from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, Query, Request

from veridir.investigation import InvestigationPreview, LiteralQuery, inspect_investigation
from veridir.web.auth import api_principal
from veridir.web.read_routes import _reader

router = APIRouter()
Principal = Annotated[Literal["local"], Depends(api_principal)]
SourceIds = Annotated[list[int] | None, Query()]
Limit = Annotated[int, Query(ge=1, le=50)]
TextQuery = Annotated[str | None, Query(min_length=1, max_length=1000)]


@router.get(
    "/v1/cases/{case_id}/snapshots/{snapshot_id}/investigation-preview",
    response_model=InvestigationPreview,
)
async def preview(
    request: Request,
    case_id: UUID,
    snapshot_id: str,
    principal: Principal,
    query: TextQuery = None,
    case_sensitive: bool = True,
    source_ids: SourceIds = None,
    after: str | None = None,
    limit: Limit = 50,
    question_id: str | None = None,
) -> InvestigationPreview:
    assert principal == "local"
    if source_ids is not None:
        from veridir.errors import VeridirError

        if not source_ids or any(value < 1 for value in source_ids):
            raise VeridirError("EVIDENCE_SCOPE_ERROR", "Evidence source scope is invalid")
    if after is not None and query is None:
        from veridir.errors import VeridirError

        raise VeridirError("EVIDENCE_SCOPE_ERROR", "Search cursor requires a query")
    reader = _reader(request, case_id, snapshot_id)
    cursor = None
    if after is not None:
        parts = after.split(":")
        if len(parts) != 2 or not all(re.fullmatch(r"[1-9][0-9]*", part) for part in parts):
            from veridir.errors import VeridirError

            raise VeridirError("EVIDENCE_SCOPE_ERROR", "Evidence search cursor is invalid")
        cursor = (int(parts[0]), int(parts[1]))
    literal = (
        LiteralQuery(text=query, source_ids=source_ids, case_sensitive=case_sensitive)
        if query is not None
        else None
    )
    return await asyncio.to_thread(
        inspect_investigation,
        reader,
        question_id=question_id,
        query=literal,
        after=cursor,
        limit=limit,
    )
