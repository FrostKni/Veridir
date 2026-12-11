from __future__ import annotations

import asyncio
from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, Header, Request, status
from pydantic import Field, model_validator

from veridir.errors import VeridirError
from veridir.models import StrictModel
from veridir.reviews import validate_key
from veridir.schedules import Schedule, ScheduleService
from veridir.web.auth import api_principal

router = APIRouter()
Principal = Annotated[Literal["local"], Depends(api_principal)]
IdempotencyKey = Annotated[
    str | None, Header(alias="Idempotency-Key", min_length=16, max_length=128)
]


class ScheduleRequest(StrictModel):
    snapshot_id: str = Field(pattern=r"^sha256:[0-9a-f]{64}$")
    interval_minutes: int = Field(ge=5, le=10080)
    counterfactual: bool = False

    @model_validator(mode="after")
    def manual_only(self) -> ScheduleRequest:
        if self.counterfactual is not False:
            raise VeridirError(
                "COUNTERFACTUAL_UNSUPPORTED", "Scheduled verification is manual only"
            )
        return self


def _service(request: Request) -> ScheduleService:
    service = getattr(request.app.state, "schedules", None)
    if service is None:
        service = ScheduleService(request.app.state.workspace)
        request.app.state.schedules = service
    return service


@router.post("/v1/schedules", status_code=status.HTTP_201_CREATED, response_model=Schedule)
async def create_schedule(
    request: Request, body: ScheduleRequest, principal: Principal, key: IdempotencyKey = None
) -> Schedule:
    assert principal == "local"
    validate_key(key)
    assert key is not None
    return await asyncio.to_thread(
        _service(request).create,
        body.snapshot_id,
        body.interval_minutes,
        key=key,
        now=request.app.state.settings.clock(),
        http_request_id=getattr(request.state, "http_request_id", None),
    )


@router.post("/v1/schedules/{schedule_id}/disable", response_model=Schedule)
async def disable_schedule(
    request: Request, schedule_id: UUID, principal: Principal
) -> Schedule:
    assert principal == "local"
    return await asyncio.to_thread(
        _service(request).disable,
        schedule_id,
        now=request.app.state.settings.clock(),
    )
