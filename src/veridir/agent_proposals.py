"""Approval-gated provider proposals; persisted bytes are the only dispatch input."""

from __future__ import annotations

import hashlib
import hmac
import json
import sqlite3
import threading
from contextlib import nullcontext
from typing import TYPE_CHECKING, Any, Literal
from uuid import UUID, uuid4

from pydantic import Field

from veridir.canonical import canonical_bytes, digest
from veridir.case_access import CaseReader, LiteralQuery
from veridir.clock import format_timestamp
from veridir.errors import VeridirError
from veridir.models import Claim, StrictModel
from veridir.proposals import ProposalClient, ProposalDraft, ProposalPreview, ProposalWindow
from veridir.providers.base import canonical_claims
from veridir.references import validate_ref
from veridir.reviews import claim_idempotency, idempotent_response, validate_key
from veridir.workspace import SnapshotRef, Workspace

if TYPE_CHECKING:
    import httpx

    from veridir.jobs import Job, JobQueue
    from veridir.settings import Settings


def _now() -> str:
    from datetime import UTC, datetime

    return format_timestamp(datetime.now(UTC))


def provider_config_digest(settings: Settings) -> str:
    assert settings.provider_origin is not None
    assert settings.provider_model is not None
    assert settings.api_key is not None
    # This redacted binding is internal only; never serialize it in an API response.
    return digest(
        {
            "origin": settings.provider_origin,
            "model": settings.provider_model,
            "credential_sha256": hashlib.sha256(settings.api_key.encode()).hexdigest(),
        }
    )


def available(settings: Settings) -> bool:
    return all((settings.provider_origin, settings.provider_model, settings.api_key))


class ContextSlice(StrictModel):
    source_id: int
    window_id: int
    raw_text: str = Field(max_length=2000)


class DisclosedQuestion(StrictModel):
    id: str
    text: str


class ContextPage(StrictModel):
    preview_id: UUID
    offset: int
    slices: list[ContextSlice]
    next_offset: int | None
    question: DisclosedQuestion | None
    query: LiteralQuery | None


class PreviewRecord(StrictModel):
    preview_id: UUID
    case_id: UUID
    snapshot_id: str
    context_digest: str
    source_windows: list[dict[str, int]]
    context_bytes: int
    provider_origin: str
    model_name: str
    prompt_version: str


class PreviewMaterial(PreviewRecord):
    request_bytes: bytes


class ProposalRecord(StrictModel):
    id: UUID
    case_id: UUID
    snapshot_id: str
    draft: ProposalDraft
    state: str
    candidate_digest: str | None
    evaluation_id: str | None
    evaluation_status: str | None
    associated_run_id: UUID | None
    requested_model: str
    returned_model: str
    provider_attempts: int
    fulfilled: bool
    decision: str | None
    decision_actor: str | None
    decided_at: str | None
    created_at: str
    updated_at: str


class AgentProposalService:
    _DECISION_LOCK = threading.RLock()

    def __init__(
        self,
        workspace: Workspace,
        settings: Settings,
        *,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self.workspace = workspace
        self.settings = settings
        self.transport = transport
        self.clock = settings.clock

    def _client(self) -> ProposalClient:
        if not available(self.settings):
            raise VeridirError("AGENT_UNAVAILABLE", "Agent provider is not configured")
        assert self.settings.provider_origin is not None
        assert self.settings.provider_model is not None
        assert self.settings.api_key is not None
        return ProposalClient(
            self.settings.provider_origin,
            self.settings.provider_model,
            self.settings.api_key,
            transport=self.transport,
        )

    def preview(
        self,
        ref: SnapshotRef,
        *,
        question_id: str | None = None,
        query: LiteralQuery | None,
        key: str,
    ) -> PreviewMaterial:
        validate_key(key)
        payload = {
            "case_id": str(ref.case_id),
            "snapshot_id": ref.snapshot_id,
            "question_id": question_id,
            "query": query.model_dump(mode="json") if query else None,
        }
        replay = idempotent_response(self.workspace, "agent.preview", key, payload)
        if replay is not None:
            return self._preview(UUID(str(replay["preview_id"])), include_bytes=True)
        client = self._client()
        reader = CaseReader(self.workspace, ref)
        offline = reader.inspect_investigation(question_id=question_id, query=query, limit=10)
        question = (
            offline.questions[0].question
            if question_id is not None and len(offline.questions) == 1
            else None
        )
        windows = [
            ProposalWindow(
                source_id=item.window.source_id,
                window_id=item.window.window.window_id,
                raw_text=item.window.window.raw_text[:2000],
            )
            for item in (offline.search.windows if offline.search else [])
        ]
        prepared = client.prepare(
            case_id=ref.case_id,
            snapshot_id=ref.snapshot_id,
            windows=windows,
            question_id=question_id,
            question=question,
            query=query,
        )
        preview_id = uuid4()
        record = {
            "preview_id": str(preview_id),
            "case_id": str(ref.case_id),
            "snapshot_id": ref.snapshot_id,
            "context_digest": prepared.context_digest,
            "source_windows": [
                {"source_id": item.source_id, "window_id": item.window_id} for item in windows
            ],
            "context_bytes": len(prepared.request_bytes),
            "provider_origin": client.provider_origin,
            "model_name": prepared.model_name,
            "prompt_version": prepared.prompt_version,
        }
        stored = {
            **record,
            "request_bytes": prepared.request_bytes.decode("utf-8"),
            "endpoint": prepared.endpoint,
            "input": payload,
            "provider_config_digest": provider_config_digest(self.settings),
            "provider_model": self.settings.provider_model,
        }
        with self.workspace.store.transaction() as connection:
            existing = connection.execute(
                "SELECT request_digest FROM idempotency WHERE operation='agent.preview' AND key=?",
                (key,),
            ).fetchone()
            if existing is not None:
                if not hmac.compare_digest(existing["request_digest"], digest(payload)):
                    raise VeridirError("IDEMPOTENCY_KEY_REUSED", "Preview key was reused")
                replay = idempotent_response(self.workspace, "agent.preview", key, payload)
                if replay is not None:
                    return self._preview(UUID(str(replay["preview_id"])), include_bytes=True)
                raise VeridirError("JOB_IN_PROGRESS", "Preview creation is still in progress")
            connection.execute(
                "INSERT INTO agent_previews VALUES (?,?,?,?,?,?,?)",
                (
                    str(preview_id),
                    str(ref.case_id),
                    ref.snapshot_id,
                    canonical_bytes(payload).decode(),
                    json.dumps(stored),
                    prepared.context_digest,
                    _now(),
                ),
            )
            claim_idempotency(connection, "agent.preview", key, payload, str(preview_id), record)
        return self._preview(preview_id, include_bytes=True)

    def _stored_preview(self, preview_id: UUID) -> tuple[sqlite3.Row, dict[str, Any]]:
        with self.workspace.store.connect() as connection:
            row = connection.execute(
                "SELECT * FROM agent_previews WHERE id=?", (str(preview_id),)
            ).fetchone()
        if row is None:
            raise VeridirError("AGENT_PREVIEW_NOT_FOUND", "Agent preview was not found")
        data = json.loads(row["context_json"])
        if hashlib.sha256(data["request_bytes"].encode()).hexdigest() != row["context_digest"]:
            raise VeridirError("AGENT_APPROVAL_REQUIRED", "Saved disclosure bytes are invalid")
        return row, data

    def _preview(self, preview_id: UUID, *, include_bytes: bool = False) -> PreviewMaterial:
        row, data = self._stored_preview(preview_id)
        return PreviewMaterial(
            preview_id=UUID(row["id"]),
            case_id=UUID(row["case_id"]),
            snapshot_id=row["snapshot_id"],
            context_digest=row["context_digest"],
            source_windows=data["source_windows"],
            context_bytes=data["context_bytes"],
            provider_origin=data["provider_origin"],
            model_name=data["model_name"],
            prompt_version=data["prompt_version"],
            request_bytes=data["request_bytes"].encode() if include_bytes else b"",
        )

    def context(self, preview_id: UUID, *, offset: int, limit: int) -> ContextPage:
        if offset < 0 or not 1 <= limit <= 10:
            raise VeridirError("EVIDENCE_SCOPE_ERROR", "Context pagination is invalid")
        _, data = self._stored_preview(preview_id)
        slices = data["request_bytes"]
        import json as json_module

        request = json_module.loads(slices)
        context = json_module.loads(request["messages"][1]["content"])
        windows = context["untrusted_evidence"]
        selected = windows[offset : offset + limit]
        return ContextPage(
            preview_id=preview_id,
            offset=offset,
            slices=[ContextSlice.model_validate(item) for item in selected],
            next_offset=offset + len(selected) if offset + len(selected) < len(windows) else None,
            question=DisclosedQuestion.model_validate(context["question"])
            if context["question"] is not None
            else None,
            query=LiteralQuery.model_validate(context["query"])
            if context["query"] is not None
            else None,
        )

    def approve(
        self, preview_id: UUID, context_digest: str, *, key: str, actor: str = "local"
    ) -> Job:
        validate_key(key)
        payload = {"preview_id": str(preview_id), "context_digest": context_digest}
        existing_job = self._approved_job(preview_id)
        if existing_job is not None:
            # A preview approval is single-use across new idempotency keys and process restarts.
            replay = idempotent_response(self.workspace, "agent.approve", key, payload)
            if replay is not None:
                return existing_job
            raise VeridirError("JOB_IN_PROGRESS", "This disclosure already has an approval")
        replay = idempotent_response(self.workspace, "agent.approve", key, payload)
        if replay is not None:
            from veridir.jobs import JobQueue

            return JobQueue(self.workspace).get(UUID(str(replay["job_id"])))
        if not available(self.settings):
            raise VeridirError("AGENT_UNAVAILABLE", "Agent provider is not configured")
        row, data = self._stored_preview(preview_id)
        if not hmac.compare_digest(row["context_digest"], context_digest):
            raise VeridirError("AGENT_APPROVAL_REQUIRED", "Reload the changed proposal disclosure")
        if not hmac.compare_digest(
            data["provider_config_digest"], provider_config_digest(self.settings)
        ):
            raise VeridirError(
                "AGENT_CONFIG_CHANGED", "Provider configuration changed; reload preview"
            )
        from veridir.jobs import JobQueue

        job_id = uuid4()
        body = {
            "schema": "veridir.agent-job/1",
            "preview_id": str(preview_id),
            "ref": {"case_id": row["case_id"], "snapshot_id": row["snapshot_id"]},
            "provider_config_digest": data["provider_config_digest"],
            "provider_origin": self.settings.provider_origin,
            "provider_model": self.settings.provider_model,
        }
        with self.workspace.store.transaction() as connection:
            if self._approved_job(preview_id, connection=connection) is not None:
                raise VeridirError("JOB_IN_PROGRESS", "This disclosure already has an approval")
            # Record the operator decision before making any provider capability reachable.
            existing = connection.execute(
                "SELECT request_digest,resource_id,response_json FROM idempotency "
                "WHERE operation='agent.approve' AND key=?",
                (key,),
            ).fetchone()
            if existing is not None:
                if existing["request_digest"] != digest(payload):
                    raise VeridirError("IDEMPOTENCY_KEY_REUSED", "Approval key was reused")
                if existing["resource_id"] is not None:
                    return JobQueue(self.workspace).get(UUID(existing["resource_id"]))
            connection.execute(
                "INSERT INTO jobs VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    str(job_id),
                    "agent_proposal",
                    f"agent:{job_id}",
                    str(job_id),
                    row["case_id"],
                    "queued",
                    canonical_bytes(body).decode(),
                    digest(body),
                    0,
                    None,
                    None,
                    None,
                    None,
                    0,
                    0,
                    _now(),
                    _now(),
                ),
            )
            connection.execute(
                "INSERT INTO receipts(job_id,step,state,actor,input_digest,"
                "payload_digest,created_at)"
                " VALUES (?,?,?,?,?,?,?)",
                (
                    str(job_id),
                    "agent_preview_approved",
                    "approved",
                    actor,
                    row["context_digest"],
                    data["provider_config_digest"],
                    _now(),
                ),
            )
            claim_idempotency(
                connection,
                "agent.approve",
                key,
                payload,
                str(job_id),
                {"job_id": str(job_id), "state": "queued"},
            )
        return JobQueue(self.workspace).get(job_id)

    def _approved_job(
        self, preview_id: UUID, *, connection: sqlite3.Connection | None = None
    ) -> Job | None:
        from veridir.jobs import _row_job

        context = (
            self.workspace.store.transaction()
            if connection is None
            else __import__("contextlib").nullcontext(connection)
        )
        with context as current:
            row = current.execute(
                "SELECT jobs.* FROM jobs JOIN receipts ON receipts.job_id=jobs.id "
                "WHERE jobs.kind='agent_proposal' AND receipts.step='agent_preview_approved' "
                "AND jobs.input_json LIKE '%' || ? || '%' "
                "AND receipts.input_digest=(SELECT context_digest FROM agent_previews WHERE id=?) "
                "LIMIT 1",
                (str(preview_id), str(preview_id)),
            ).fetchone()
        return _row_job(row) if row is not None else None

    def saved_preview(self, job: Job) -> tuple[ProposalPreview, dict[str, Any]]:
        _, data = self._stored_preview(UUID(job.input_json["preview_id"]))
        if not hmac.compare_digest(
            data["provider_config_digest"], job.input_json["provider_config_digest"]
        ) or not hmac.compare_digest(
            data["provider_config_digest"], provider_config_digest(self.settings)
        ):
            raise VeridirError("AGENT_CONFIG_CHANGED", "Provider configuration changed")
        return (
            ProposalPreview(
                provider_origin=data["provider_origin"],
                endpoint=data["endpoint"],
                model_name=data["model_name"],
                context_digest=hashlib.sha256(data["request_bytes"].encode()).hexdigest(),
                request_bytes=data["request_bytes"].encode(),
            ),
            data,
        )

    def save_validated(
        self,
        preview_id: UUID,
        drafts: list[ProposalDraft],
        *,
        requested_model: str,
        returned_model: str,
        connection: sqlite3.Connection | None = None,
    ) -> list[UUID]:
        row, _ = self._stored_preview(preview_id)
        ref = SnapshotRef(case_id=UUID(row["case_id"]), snapshot_id=row["snapshot_id"])
        valid: list[ProposalDraft] = []
        with self.workspace.open_snapshot(ref) as context:
            try:
                for draft in drafts:
                    candidate = draft.candidate_claim
                    known_scopes = {
                        source.host_scope
                        for source in context.bundle.sources.values()
                        if source.host_scope
                    }
                    if context.manifest is not None:
                        known_scopes.update(context.manifest.hosts)
                    if candidate is not None:
                        for entity in (candidate.subject, candidate.object):
                            if (
                                entity is not None
                                and entity.host_scope is not None
                                and entity.host_scope not in known_scopes
                            ):
                                raise VeridirError(
                                    "AGENT_PROPOSAL_INVALID", "Model-invented host scope"
                                )
                        if not draft.citations:
                            raise VeridirError(
                                "AGENT_PROPOSAL_INVALID", "Hypothesis has no citation"
                            )
                    for citation in draft.citations:
                        reason, _ = validate_ref(context.bundle, citation)
                        if reason:
                            raise VeridirError("AGENT_PROPOSAL_INVALID", "Citation is not exact")
                        source = context.bundle.sources.get(citation.source_id)
                        if source is None:
                            raise VeridirError("AGENT_PROPOSAL_INVALID", "Unknown evidence source")
                        citation_host = source.host_scope
                        if candidate is not None and any(
                            entity is not None
                            and entity.host_scope is not None
                            and entity.host_scope != citation_host
                            for entity in (candidate.subject, candidate.object)
                        ):
                            raise VeridirError(
                                "AGENT_PROPOSAL_INVALID", "Candidate host scope differs"
                            )
                    if candidate is not None:
                        canonical_claims([candidate], context.bundle, require_resolved_refs=True)
                    valid.append(draft)
            except VeridirError as exc:
                raise VeridirError(
                    "AGENT_PROPOSAL_INVALID", "Provider output failed evidence validation"
                ) from exc
        if not valid:
            raise VeridirError("AGENT_PROPOSAL_INVALID", "Provider returned no valid proposals")
        self.workspace.assert_snapshot_current(ref)
        ids: list[UUID] = []
        transaction = (
            nullcontext(connection)
            if connection is not None
            else self.workspace.store.transaction()
        )
        with transaction as connection:
            assert connection is not None
            for draft in valid:
                proposal_id = uuid4()
                ids.append(proposal_id)
                candidate = draft.candidate_claim.identified() if draft.candidate_claim else None
                connection.execute(
                    "INSERT INTO proposals VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (
                        str(proposal_id),
                        row["case_id"],
                        row["snapshot_id"],
                        canonical_bytes(draft.model_dump(mode="json")).decode(),
                        canonical_bytes(candidate.model_dump(mode="json")).decode()
                        if candidate
                        else None,
                        canonical_bytes(draft.query.model_dump(mode="json")).decode()
                        if draft.query
                        else None,
                        digest(candidate.model_dump(mode="json")) if candidate else None,
                        canonical_bytes(
                            [item.model_dump(mode="json") for item in draft.citations]
                        ).decode(),
                        canonical_bytes(
                            {
                                "snapshot_id": row["snapshot_id"],
                                "retrieved_citations": len(draft.citations),
                            }
                        ).decode(),
                        canonical_bytes(
                            {"requested_model": requested_model, "returned_model": returned_model}
                        ).decode(),
                        "draft",
                        None,
                        None,
                        None,
                        _now(),
                        _now(),
                    ),
                )
        return ids

    def _row(
        self, proposal_id: UUID, *, connection: sqlite3.Connection | None = None
    ) -> sqlite3.Row:
        context = (
            nullcontext(connection) if connection is not None else self.workspace.store.connect()
        )
        with context as current:
            assert current is not None
            row = current.execute(
                "SELECT * FROM proposals WHERE id=?", (str(proposal_id),)
            ).fetchone()
        if row is None:
            raise VeridirError("AGENT_PROPOSAL_NOT_FOUND", "Proposal was not found")
        from typing import cast

        return cast(sqlite3.Row, row)

    def get(
        self, proposal_id: UUID, *, connection: sqlite3.Connection | None = None
    ) -> ProposalRecord:
        row = self._row(proposal_id, connection=connection)
        config = json.loads(row["config_json"])
        context = (
            nullcontext(connection) if connection is not None else self.workspace.store.connect()
        )
        with context as connection:
            assert connection is not None
            decision = connection.execute(
                "SELECT state,actor,created_at FROM receipts WHERE payload_digest=? "
                "AND step='proposal_decision' ORDER BY sequence DESC LIMIT 1",
                (str(proposal_id),),
            ).fetchone()
            attempts = connection.execute(
                "SELECT count(*) FROM receipts WHERE payload_digest=? AND step='provider_proposed'",
                (str(proposal_id),),
            ).fetchone()[0]
        return ProposalRecord(
            id=UUID(row["id"]),
            case_id=UUID(row["case_id"]),
            snapshot_id=row["snapshot_id"],
            draft=ProposalDraft.model_validate(json.loads(row["proposal_json"])),
            state=row["state"],
            candidate_digest=row["candidate_digest"],
            evaluation_id=row["evaluation_id"],
            evaluation_status=row["evaluation_status"],
            associated_run_id=UUID(row["associated_run_id"]) if row["associated_run_id"] else None,
            requested_model=config["requested_model"],
            returned_model=config["returned_model"],
            provider_attempts=attempts,
            fulfilled=row["state"] in {"grounded", "inferred"},
            decision=decision["state"] if decision else None,
            decision_actor=decision["actor"] if decision else None,
            decided_at=decision["created_at"] if decision else None,
            created_at=row["created_at"],
            updated_at=row["updated_at"],
        )

    def decide(
        self,
        proposal_id: UUID,
        decision: Literal["approved", "rejected"],
        *,
        actor: str,
        key: str,
    ) -> ProposalRecord:
        validate_key(key)
        payload = {"proposal_id": str(proposal_id), "decision": decision}
        with self._DECISION_LOCK:
            replay = idempotent_response(self.workspace, "agent.decision", key, payload)
            if replay is not None:
                return ProposalRecord.model_validate(replay, strict=False)
            row = self._row(proposal_id)
            if row["state"] not in {"draft", "approved"}:
                raise VeridirError("AGENT_DECISION_INVALID", "Proposal decision is already settled")
            if decision != "rejected" and row["state"] != "draft":
                raise VeridirError("AGENT_DECISION_INVALID", "Proposal is already approved")
            with self.workspace.store.transaction() as connection:
                changed = connection.execute(
                    "UPDATE proposals SET state=?,updated_at=? WHERE id=? AND state=?",
                    (decision, _now(), str(proposal_id), row["state"]),
                )
                if changed.rowcount != 1:
                    raise VeridirError("AGENT_DECISION_INVALID", "Proposal decision changed")
                connection.execute(
                    "INSERT INTO receipts(job_id,step,state,actor,input_digest,"
                    "payload_digest,created_at)"
                    " VALUES (NULL,'proposal_decision',?,?,?,?,?)",
                    (decision, actor, row["candidate_digest"], str(proposal_id), _now()),
                )
                result = self.get(proposal_id, connection=connection).model_dump(mode="json")
                claim_idempotency(
                    connection, "agent.decision", key, payload, str(proposal_id), result
                )
            return ProposalRecord.model_validate(result, strict=False)

    def verify(self, proposal_id: UUID, *, key: str) -> Job:
        validate_key(key)
        row = self._row(proposal_id)
        if row["state"] != "approved" or row["candidate_claim_json"] is None:
            raise VeridirError(
                "AGENT_VERIFICATION_INVALID", "Only approved hypotheses are verified"
            )
        from veridir.jobs import JobQueue

        queue = JobQueue(self.workspace)
        ref = SnapshotRef(case_id=UUID(row["case_id"]), snapshot_id=row["snapshot_id"])
        return queue.enqueue_candidate(
            ref,
            Claim.model_validate(json.loads(row["candidate_claim_json"])),
            proposal_id=proposal_id,
            candidate_digest=row["candidate_digest"],
            key=key,
        )

    def _settle_completed_candidate(
        self,
        proposal_id: UUID,
        run_id: UUID,
        *,
        connection: sqlite3.Connection | None = None,
    ) -> None:
        from veridir.jobs import _row_job
        from veridir.models import ClaimEvaluation
        from veridir.strict_json import loads_value
        from veridir.workspace import settle_candidate_report

        # Recovery validates archived provenance, not current snapshot bytes. Historical
        # reports explicitly remain readable after vault changes; do not rerun candidate claims.
        with self.workspace.store.connect() as connection:
            row = connection.execute(
                "SELECT * FROM jobs WHERE resource_id=?", (str(run_id),)
            ).fetchone()
        if row is None:
            raise VeridirError("REPORT_IDENTITY_CONFLICT", "Candidate job is not unique")
        historical_job = _row_job(row)
        raw = self.workspace._read(
            self.workspace.root / "runs" / str(run_id) / "report.json", limit=256 * 1024 * 1024
        )
        report = loads_value(raw.decode())
        if historical_job.state not in {"complete", "degraded"}:
            raise VeridirError("REPORT_IDENTITY_CONFLICT", "Candidate report is not complete")
        self.workspace._check_provenance(historical_job.input_json, report)
        if not isinstance(report.get("claims"), list) or len(report["claims"]) != 1:
            raise VeridirError("REPORT_IDENTITY_CONFLICT", "Candidate evaluation is not unique")
        evaluation = ClaimEvaluation.model_validate(report["claims"][0]).model_dump(mode="json")
        transaction = (
            nullcontext(connection)
            if connection is not None
            else self.workspace.store.transaction()
        )
        with transaction as current:
            assert current is not None
            job_rows = current.execute(
                "SELECT * FROM jobs WHERE kind='verify' AND resource_id=?", (str(run_id),)
            ).fetchall()
            if len(job_rows) != 1:
                raise VeridirError("REPORT_IDENTITY_CONFLICT", "Candidate job is not unique")
            job = _row_job(job_rows[0])
            if (
                job is None
                or str(proposal_id) != job.input_json.get("candidate_id")
                or job.state not in {"complete", "degraded"}
                or job.state != report["run_status"]
            ):
                raise VeridirError("REPORT_IDENTITY_CONFLICT", "Candidate job identity differs")
            proposal = current.execute(
                "SELECT candidate_digest FROM proposals WHERE id=?", (str(proposal_id),)
            ).fetchone()
            if proposal is None:
                raise VeridirError("REPORT_IDENTITY_CONFLICT", "Candidate proposal is missing")
            settle_candidate_report(
                current,
                proposal_id,
                run_id,
                evaluation,
                candidate_digest=proposal["candidate_digest"],
            )

    def settle_verification(
        self,
        proposal_id: UUID,
        run_id: UUID,
        *,
        connection: sqlite3.Connection | None = None,
    ) -> None:
        from veridir.analysis import read_evaluations
        from veridir.workspace import settle_candidate_report

        self._row(proposal_id)
        matching = [
            item for item in read_evaluations(self.workspace, run_id) if item.kind == "claim"
        ]
        if len(matching) != 1:
            raise VeridirError("REPORT_IDENTITY_CONFLICT", "Candidate evaluation is not unique")
        evaluation = matching[0].evaluation.model_dump(mode="json")
        transaction = (
            nullcontext(connection)
            if connection is not None
            else self.workspace.store.transaction()
        )
        with transaction as current:
            assert current is not None
            settle_candidate_report(current, proposal_id, run_id, evaluation, candidate_digest=None)

    def fail_verification(self, proposal_id: UUID, code: str) -> None:
        with self.workspace.store.transaction() as connection:
            connection.execute(
                "UPDATE proposals SET evaluation_status='failed',evaluation_id=?,updated_at=? "
                "WHERE id=? AND state='approved'",
                (code, _now(), str(proposal_id)),
            )


def execute_agent_job(queue: JobQueue, job: Job, service: AgentProposalService) -> Job:
    """Run exactly one saved body. Recovery never calls this path."""
    from veridir.case_jobs import _fail

    current = queue.get(job.id)
    if current.state in {"complete", "degraded", "failed", "interrupted", "cancelled"}:
        return current
    if current.cancel_requested:
        from veridir.case_jobs import _cancel

        return _cancel(queue, current)
    try:
        preview, data = service.saved_preview(current)
        result = service._client().complete(preview, approved_context_digest=preview.context_digest)
        with queue.workspace.store.transaction() as connection:
            ids = service.save_validated(
                UUID(current.input_json["preview_id"]),
                result.proposals,
                requested_model=result.requested_model,
                returned_model=result.returned_model,
                connection=connection,
            )
            changed = connection.execute(
                "UPDATE jobs SET state='complete',result_json=?,version=version+1,updated_at=? "
                "WHERE id=? AND state='running' AND version=?",
                (
                    canonical_bytes({"proposal_ids": [str(item) for item in ids]}).decode(),
                    _now(),
                    str(current.id),
                    current.version,
                ),
            )
            if changed.rowcount != 1:
                raise VeridirError("JOB_OWNERSHIP_LOST", "Agent result ownership changed")
            for draft in result.proposals:
                connection.execute(
                    "INSERT INTO receipts VALUES "
                    "(NULL,?,'provider_proposed','draft','local',?,?,?)",
                    (
                        str(current.id),
                        current.input_digest,
                        digest(draft.model_dump(mode="json")),
                        _now(),
                    ),
                )
            connection.execute(
                "UPDATE idempotency SET response_json=? "
                "WHERE operation='agent.approve' AND resource_id=?",
                (
                    canonical_bytes({"job_id": str(current.id), "state": "complete"}).decode(),
                    str(current.id),
                ),
            )
        return queue.get(current.id)
    except VeridirError as exc:
        import httpx

        if isinstance(exc.__cause__, httpx.TimeoutException):
            with queue.workspace.store.transaction() as connection:
                queue.workspace._interrupt_row(connection, current, "AGENT_PROVIDER_INTERRUPTED")
            return queue.get(current.id)
        code = "AGENT_PROPOSAL_INVALID" if exc.code == "provider_invalid" else exc.code
        return _fail(queue, current, code)
    except Exception:
        return _fail(queue, current, "INTERNAL_ERROR")
