from __future__ import annotations

import hmac
import sqlite3
import threading
from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Literal
from uuid import UUID, uuid4

from veridir.analysis import EvaluationEntry, read_evaluation
from veridir.canonical import canonical_bytes, digest
from veridir.clock import format_timestamp
from veridir.errors import VeridirError
from veridir.models import StrictModel
from veridir.strict_json import loads_value
from veridir.workspace import Workspace


class Review(StrictModel):
    id: UUID
    run_id: UUID
    evaluation_id: str
    evaluation_revision: str
    decision: Literal["confirmed", "needs_work", "questioned"]
    comment: str
    author: str
    created_at: str


class ReviewPage(StrictModel):
    reviews: list[Review]
    next_after: str | None


def key_error() -> VeridirError:
    return VeridirError("IDEMPOTENCY_KEY_INVALID", "Idempotency key must be printable ASCII")


def validate_key(value: str | None) -> str:
    if value is None or not 16 <= len(value) <= 128:
        raise key_error()
    if any(not 32 <= ord(character) <= 126 for character in value):
        raise key_error()
    return value


def claim_idempotency(
    connection: sqlite3.Connection,
    operation: str,
    key: str,
    request: Mapping[str, object],
    resource_id: str,
    response: dict[str, object],
) -> None:
    """Bind response and resource while their owning transaction is still open."""
    stamp = format_timestamp(datetime.now(UTC))
    request_digest = digest(request)
    existing = connection.execute(
        "SELECT request_digest,response_json FROM idempotency WHERE operation=? AND key=?",
        (operation, key),
    ).fetchone()
    if existing is not None:
        if not hmac.compare_digest(existing["request_digest"], request_digest):
            raise VeridirError("IDEMPOTENCY_KEY_REUSED", "Idempotency key has a different request")
        return
    connection.execute(
        "INSERT INTO idempotency(operation,key,request_digest,resource_id,response_json,created_at)"
        " VALUES (?,?,?,?,?,?)",
        (operation, key, request_digest, resource_id, canonical_bytes(response).decode(), stamp),
    )


def idempotent_response(
    workspace: Workspace, operation: str, key: str, request: Mapping[str, object]
) -> dict[str, object] | None:
    with workspace.store.connect() as connection:
        row = connection.execute(
            "SELECT request_digest,response_json FROM idempotency WHERE operation=? AND key=?",
            (operation, key),
        ).fetchone()
    if row is None:
        return None
    if not hmac.compare_digest(row["request_digest"], digest(request)):
        raise VeridirError("IDEMPOTENCY_KEY_REUSED", "Idempotency key has a different request")
    if row["response_json"] is None:
        return None
    response = loads_value(row["response_json"])
    if not isinstance(response, dict):
        raise VeridirError("REPORT_IDENTITY_CONFLICT", "Stored operation response is invalid")
    return response


def _review(row: sqlite3.Row) -> Review:
    return Review(
        id=UUID(row["id"]),
        run_id=UUID(row["run_id"]),
        evaluation_id=row["evaluation_id"],
        evaluation_revision=row["evaluation_revision"],
        decision=row["decision"],
        comment=row["comment"],
        author=row["author"],
        created_at=row["created_at"],
    )


class ReviewService:
    _lock = threading.RLock()

    def __init__(self, workspace: Workspace) -> None:
        self.workspace = workspace

    def append(
        self,
        run_id: UUID,
        evaluation: EvaluationEntry,
        *,
        expected_evaluation_digest: str,
        decision: Literal["confirmed", "needs_work", "questioned"],
        comment: str,
        author: str,
        key: str,
    ) -> Review:
        request = {
            "run_id": str(run_id),
            "evaluation_id": evaluation.evaluation_id,
            "expected_evaluation_digest": expected_evaluation_digest,
            "decision": decision,
            "comment": comment,
            "author": author,
        }
        with self._lock:
            replay = idempotent_response(self.workspace, "evaluation.review", key, request)
            if replay is not None:
                return Review.model_validate(replay, strict=False)
            if not hmac.compare_digest(expected_evaluation_digest, evaluation.evaluation_digest):
                raise VeridirError("EVALUATION_CHANGED", "Evaluation body digest does not match")
            stamp = format_timestamp(datetime.now(UTC))
            review = Review(
                id=uuid4(),
                run_id=run_id,
                evaluation_id=evaluation.evaluation_id,
                evaluation_revision=evaluation.evaluation_digest,
                decision=decision,
                comment=comment,
                author=author,
                created_at=stamp,
            )
            with self.workspace.store.transaction() as connection:
                connection.execute(
                    "INSERT INTO reviews(id,run_id,evaluation_id,evaluation_revision,decision,"
                    "comment,author,created_at) VALUES (?,?,?,?,?,?,?,?)",
                    (
                        str(review.id),
                        str(run_id),
                        evaluation.evaluation_id,
                        review.evaluation_revision,
                        decision,
                        comment,
                        author,
                        stamp,
                    ),
                )
                claim_idempotency(
                    connection,
                    "evaluation.review",
                    key,
                    request,
                    str(review.id),
                    review.model_dump(mode="json"),
                )
            return review

    def append_for_id(
        self,
        run_id: UUID,
        evaluation_id: str,
        *,
        expected_evaluation_digest: str,
        decision: Literal["confirmed", "needs_work", "questioned"],
        comment: str,
        author: str,
        key: str,
    ) -> Review:
        with self._lock:
            # Resolve the live report before reading or writing an idempotency response.
            evaluation = read_evaluation(self.workspace, run_id, evaluation_id)
            return self.append(
                run_id,
                evaluation,
                expected_evaluation_digest=expected_evaluation_digest,
                decision=decision,
                comment=comment,
                author=author,
                key=key,
            )

    def history(
        self, run_id: UUID, evaluation: EvaluationEntry, *, after: str | None, limit: int
    ) -> ReviewPage:
        # Validate the evaluation each time so deleted/replaced reports cannot expose stale history.
        current = read_evaluation(self.workspace, run_id, evaluation.evaluation_id)
        query = "SELECT * FROM reviews WHERE run_id=? AND evaluation_id=?"
        parameters: list[object] = [str(run_id), current.evaluation_id]
        if after is not None:
            query += " AND created_at||id>?"
            parameters.append(after)
        query += " ORDER BY created_at,id LIMIT ?"
        parameters.append(limit + 1)
        with self.workspace.store.connect() as connection:
            rows = connection.execute(query, parameters).fetchall()
        records = [_review(row) for row in rows[:limit]]
        next_after = records[-1].created_at + str(records[-1].id) if len(rows) > limit else None
        return ReviewPage(reviews=records, next_after=next_after)
