from __future__ import annotations

import asyncio
import os
import threading
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated, Any, Literal
from uuid import uuid4

from fastapi import APIRouter, Depends, Header, Request, status
from pydantic import Field, field_validator

from veridir.benchmark import _read_spec, run_benchmark
from veridir.canonical import canonical_bytes
from veridir.clock import format_timestamp
from veridir.models import StrictModel
from veridir.reviews import claim_idempotency, idempotent_response, validate_key
from veridir.web.auth import api_principal
from veridir.web.read_routes import workspace_of

router = APIRouter()
_LOCK = threading.Lock()


class BenchmarkRequest(StrictModel):
    spec_path: str = Field(min_length=1, max_length=4096)
    case_filter: str | None = Field(default=None, min_length=1, max_length=200)

    @field_validator("spec_path")
    @classmethod
    def absolute_path(cls, value: str) -> str:
        if "://" in value or not Path(value).is_absolute():
            raise ValueError("spec_path must be an absolute local filesystem path")
        return value


@router.post("/v1/benchmarks", status_code=status.HTTP_201_CREATED)
async def create_benchmark(
    request: Request,
    body: BenchmarkRequest,
    principal: Annotated[Literal["local"], Depends(api_principal)],
    key: Annotated[
        str | None, Header(alias="Idempotency-Key", min_length=16, max_length=128)
    ] = None,
) -> dict[str, Any]:
    assert principal == "local"
    validate_key(key)
    assert key is not None
    workspace = workspace_of(request)
    payload = body.model_dump(mode="json")

    def execute() -> dict[str, Any]:
        with _LOCK:
            replay = idempotent_response(workspace, "benchmark.run", key, payload)
            if replay is not None:
                return replay
            if body.case_filter is not None:
                spec = _read_spec(Path(body.spec_path))
                if body.case_filter not in {case.id for case in spec.cases}:
                    from veridir.errors import VeridirError

                    raise VeridirError("BENCHMARK_SCHEMA_ERROR", "Benchmark case does not exist")
            identifier = uuid4()
            directory = workspace.root / "benchmarks" / str(identifier)
            directory.mkdir(mode=0o700)
            now = format_timestamp(datetime.now(UTC))
            result = run_benchmark(Path(body.spec_path))
            if body.case_filter is not None:
                result["case_results"] = {
                    body.case_filter: result["case_results"][body.case_filter]
                }
            path = directory / "benchmark.json"
            descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            with os.fdopen(descriptor, "wb") as stream:
                stream.write(canonical_bytes(result) + b"\n")
                stream.flush()
                os.fsync(stream.fileno())
            input_json = canonical_bytes(payload).decode()
            result_json = canonical_bytes(result).decode()
            with workspace.store.transaction() as connection:
                connection.execute(
                    "INSERT INTO benchmarks(id,input_json,benchmark_json,state,created_at,"
                    "updated_at)"
                    " VALUES (?,?,?,?,?,?)",
                    (str(identifier), input_json, result_json, "complete", now, now),
                )
                claim_idempotency(
                    connection, "benchmark.run", key, payload, str(identifier), result
                )
            return result

    return await asyncio.to_thread(execute)
