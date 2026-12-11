from __future__ import annotations

import asyncio
from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, Query, Request, status
from pydantic import field_validator

from veridir.comparisons import (
    Comparison,
    ComparisonCreated,
    ComparisonPage,
    ComparisonService,
    Dashboard,
    dashboard,
)
from veridir.models import StrictModel
from veridir.reviews import validate_key
from veridir.web.auth import api_principal
from veridir.web.read_routes import _snapshot_ref, workspace_of

router = APIRouter()
Principal = Annotated[Literal["local"], Depends(api_principal)]
Limit = Annotated[int, Query(ge=1, le=50)]


class ComparisonRequest(StrictModel):
    left_run_id: UUID
    right_run_id: UUID

    @field_validator("left_run_id", "right_run_id", mode="before")
    @classmethod
    def parse_uuid(cls, value: object) -> object:
        return UUID(value) if isinstance(value, str) else value


@router.post(
    "/v1/comparisons", status_code=status.HTTP_201_CREATED, response_model=ComparisonCreated
)
async def create_comparison(
    request: Request,
    body: ComparisonRequest,
    principal: Principal,
) -> ComparisonCreated:
    assert principal == "local"
    key = validate_key(request.headers.get("Idempotency-Key"))
    return await asyncio.to_thread(
        ComparisonService(workspace_of(request)).create,
        body.left_run_id,
        body.right_run_id,
        key=key,
    )


@router.get("/v1/comparisons", response_model=ComparisonPage)
async def list_comparisons(
    request: Request,
    principal: Principal,
    case_id: UUID | None = None,
    limit: Limit = 50,
) -> ComparisonPage:
    assert principal == "local"
    return await asyncio.to_thread(
        ComparisonService(workspace_of(request)).list, case_id=case_id, limit=limit
    )


@router.get("/v1/comparisons/{comparison_id}", response_model=Comparison)
async def get_comparison(request: Request, comparison_id: UUID, principal: Principal) -> Comparison:
    assert principal == "local"
    return await asyncio.to_thread(ComparisonService(workspace_of(request)).get, comparison_id)


@router.get(
    "/v1/cases/{case_id}/snapshots/{snapshot_id}/dashboard",
    response_model=Dashboard,
)
async def get_dashboard(
    request: Request, case_id: UUID, snapshot_id: str, principal: Principal
) -> Dashboard:
    assert principal == "local"
    ref = _snapshot_ref(case_id, snapshot_id)
    return await asyncio.to_thread(dashboard, workspace_of(request), ref)
