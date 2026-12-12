from __future__ import annotations

import json
import sqlite3
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from tests.fixture_case import QUOTE, build_tiny_case
from tests.support import locator
from veridir.agent_proposals import AgentProposalService
from veridir.case_access import LiteralQuery
from veridir.errors import VeridirError
from veridir.jobs import JobQueue
from veridir.proposals import ProposalDraft
from veridir.settings import Settings
from veridir.workspace import SnapshotRef, Workspace


def workspace(tmp_path: Path) -> tuple[Workspace, SnapshotRef, Settings]:
    paths = build_tiny_case(tmp_path / "source")
    manifest = json.loads(paths["manifest"].read_text())
    manifest["case_db_sha256"] = None
    manifest["audit_sha256"] = None
    paths["manifest"].write_text(json.dumps(manifest))
    sqlite3.connect(paths["case"]).close()
    root = tmp_path / "control"
    with sqlite3.connect(root.parent / "unused.db"):
        pass
    store = Workspace(root, operator_root=tmp_path)
    registration = store.register_case(
        "tiny", paths["case"], paths["audit"], paths["claims"], paths["manifest"]
    )
    with store.store.transaction() as connection:
        connection.execute(
            "INSERT INTO investigation_questions VALUES (?,?,?,?,?,?,?)",
        ) if False else None
    settings = Settings(
        root=root,
        operator_root=tmp_path,
        provider_origin="http://127.0.0.1:8765/v1",
        provider_model="proposal-model",
        api_key="test-secret",
        worker_enabled=False,
    )
    return store, SnapshotRef(**registration.model_dump()), settings


def test_only_read_tools_and_saved_proposals_reachable(tmp_path: Path) -> None:
    store, ref, settings = workspace(tmp_path)
    service = AgentProposalService(store, settings)
    preview = service.preview(
        ref, question_id=None, query=LiteralQuery(text=QUOTE), key="preview-key-000001"
    )
    assert list(preview.request_bytes).count(0) == 0
    assert preview.request_bytes.find(b'"tools"') == -1
    body = preview.request_bytes.decode()
    assert "untrusted_evidence" in body
    assert service.context(preview.preview_id, offset=0, limit=10).slices[0].raw_text == QUOTE
    assert not hasattr(service, "execute")
    assert not hasattr(service, "shell")
    job = service.approve(preview.preview_id, preview.context_digest, key="approve-key-000001")
    assert job.kind == "agent_proposal"
    with store.store.connect() as connection:
        receipt = connection.execute("SELECT actor,step,state FROM receipts").fetchone()
    assert tuple(receipt) == ("local", "agent_preview_approved", "approved")


def test_preview_discloses_stored_question_and_exact_query(tmp_path: Path) -> None:
    store, ref, settings = workspace(tmp_path)
    service = AgentProposalService(store, settings)
    query = LiteralQuery(text=QUOTE, case_sensitive=False, source_ids=[1])
    preview = service.preview(ref, question_id="q1", query=query, key="preview-key-000001")
    context = service.context(preview.preview_id, offset=0, limit=10)
    assert context.question is not None
    assert context.question.id == "q1"
    assert context.question.text == "Did this execute?"
    assert context.query == query


def test_candidate_rejects_foreign_subject_or_object_scope(tmp_path: Path) -> None:
    store, ref, settings = workspace(tmp_path)
    service = AgentProposalService(store, settings)
    preview = service.preview(ref, query=LiteralQuery(text=QUOTE), key="preview-key-000001")
    for entity in ("subject", "object"):
        claim = {
            "finding_id": "f1",
            "text": "association",
            "subject": {"kind": "process", "id": "spinlock.exe", "host_scope": "host-1"},
            "predicate": "association",
            "object": {"kind": "host", "id": "host-1", "host_scope": "host-1"},
            "relationship_evidence": "quoted host association",
            "source": "model",
            "evidence_refs": [locator()],
        }
        claim[entity]["host_scope"] = "invented-host"
        draft = ProposalDraft.model_validate(
            {
                "kind": "hypothesis",
                "summary": "foreign",
                "citations": [locator()],
                "candidate_claim": claim,
            }
        )
        with pytest.raises(VeridirError, match="evidence validation"):
            service.save_validated(
                preview.preview_id,
                [draft],
                requested_model="proposal-model",
                returned_model="proposal-model",
            )
        with store.store.connect() as connection:  # Nothing persists for either invalid entity.
            assert connection.execute("SELECT count(*) FROM proposals").fetchone()[0] == 0


def test_unavailable_preview_never_sends_or_needs_a_key(tmp_path: Path) -> None:
    store, ref, _ = workspace(tmp_path)
    service = AgentProposalService(store, Settings(root=store.root, operator_root=tmp_path))
    with pytest.raises(VeridirError) as exc:
        service.preview(ref, query=LiteralQuery(text=QUOTE), key="preview-key-000001")
    assert exc.value.code == "AGENT_UNAVAILABLE"


def test_candidate_claim_matrix_preserves_model_distance() -> None:
    observed = ProposalDraft.model_validate(
        {
            "kind": "hypothesis",
            "summary": "literal process observation",
            "citations": [locator()],
            "candidate_claim": {
                "finding_id": "f1",
                "text": "literal",
                "subject": {"kind": "process", "id": "spinlock.exe", "host_scope": "host-1"},
                "predicate": "observed",
                "expected_observation": QUOTE,
                "evidence_refs": [locator()],
            },
        }
    )
    assert observed.candidate_claim is not None
    assert observed.candidate_claim.source == "manual"
    with pytest.raises(ValueError):
        ProposalDraft.model_validate(
            observed.model_dump()
            | {
                "candidate_claim": observed.candidate_claim.model_dump(exclude={"claim_id"})
                | {"predicate": "absence", "absence_query": {"value": "x"}}
            }
        )


def test_persisted_observed_and_association_are_separately_evaluated(tmp_path: Path) -> None:
    store, ref, settings = workspace(tmp_path)
    service = AgentProposalService(store, settings)
    # Durable provider persistence never edits source claims.
    original = store._row(ref).claims_sha256
    for predicate in ("observed", "association"):
        claim = {
            "finding_id": "f1",
            "text": predicate,
            "subject": {"kind": "process", "id": "spinlock.exe", "host_scope": "host-1"},
            "predicate": predicate,
            "evidence_refs": [locator()],
        }
        if predicate == "observed":
            claim["expected_observation"] = QUOTE
        else:
            claim.update(
                source="model",
                object={"kind": "host", "id": "host-1", "host_scope": "host-1"},
                relationship_evidence="quoted host association",
            )
        preview = service.preview(
            ref, query=LiteralQuery(text=QUOTE), key=f"preview-{predicate}-0001"
        )
        row_id = service.save_validated(
            preview.preview_id,
            [
                ProposalDraft.model_validate(
                    {
                        "kind": "hypothesis",
                        "summary": predicate,
                        "citations": [locator()],
                        "candidate_claim": claim,
                    }
                )
            ],
            requested_model="proposal-model",
            returned_model="proposal-model",
        )[0]
        service.decide(row_id, "approved", actor="local", key=f"decision-{predicate}-01")
        job = service.verify(row_id, key=f"verify-{predicate}-0001")
        queue = JobQueue(store)
        queue.agent_service = service
        completed = queue.execute(queue.claim_next())
        assert completed is not None and completed.id == job.id
        record = service.get(row_id)
        assert record.state == ("grounded" if predicate == "observed" else "inferred")
        assert record.fulfilled is True
        assert record.associated_run_id == job.resource_id
        assert record.evaluation_id is not None
    assert store._row(ref).claims_sha256 == original


def test_candidate_publisher_rejects_substitution_without_touching_manual_path(
    tmp_path: Path,
) -> None:
    store, ref, settings = workspace(tmp_path)
    service = AgentProposalService(store, settings)
    preview = service.preview(ref, query=LiteralQuery(text=QUOTE), key="preview-candidate-01")
    draft = ProposalDraft.model_validate(
        {
            "kind": "hypothesis",
            "summary": "literal",
            "citations": [locator()],
            "candidate_claim": {
                "finding_id": "f1",
                "text": "literal",
                "subject": {"kind": "process", "id": "spinlock.exe", "host_scope": "host-1"},
                "predicate": "observed",
                "expected_observation": QUOTE,
                "evidence_refs": [locator()],
            },
        }
    )
    proposal_id = service.save_validated(
        preview.preview_id,
        [draft],
        requested_model="proposal-model",
        returned_model="proposal-model",
    )[0]
    service.decide(proposal_id, "approved", actor="local", key="decision-candidate-1")
    job = service.verify(proposal_id, key="candidate-publish-01")
    queue = JobQueue(store)
    queue.agent_service = service
    substituted = job.input_json["candidate_claim"] | {"expected_observation": "different"}
    substituted["claim_id"] = "sha256:wrong"
    claim = queue.get(job.id).input_json["candidate_claim"] | {"expected_observation": "different"}
    from veridir.models import Claim

    report = {"claims": [{"claim_id": Claim.model_validate(claim).identified().claim_id}]}
    queued = queue.get(job.id)
    queued.input_json["core_request_id"] = "0" * 64
    with pytest.raises(VeridirError) as exc:
        queue.workspace._check_provenance(queued.input_json, report)
    assert exc.value.code == "REPORT_IDENTITY_CONFLICT"
    # Source claims and the queued persisted input remain exact until worker publication.
    assert queue.get(job.id).input_json["candidate_claim"] == job.input_json["candidate_claim"]
    completed = queue.execute(queue.claim_next())
    assert completed.state in {"complete", "degraded"}
    record = service.get(proposal_id)
    assert record.associated_run_id == job.resource_id
    assert record.evaluation_status == "complete"
    assert record.evaluation_id.startswith("sha256:")


def test_decision_write_rolls_back_if_idempotency_claim_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store, ref, settings = workspace(tmp_path)
    service = AgentProposalService(store, settings)
    preview = service.preview(ref, query=LiteralQuery(text=QUOTE), key="preview-rollback-1")
    draft = ProposalDraft.model_validate(
        {"kind": "next_query", "summary": "read only", "query": {"text": "x", "source_ids": []}}
    )
    proposal_id = service.save_validated(
        preview.preview_id,
        [draft],
        requested_model="proposal-model",
        returned_model="proposal-model",
    )[0]
    import veridir.agent_proposals

    def crash(*args, **kwargs):
        raise RuntimeError("injected idempotency failure")

    monkeypatch.setattr(veridir.agent_proposals, "claim_idempotency", crash)
    with pytest.raises(RuntimeError):
        service.decide(proposal_id, "approved", actor="local", key="decision-rollback1")
    assert service.get(proposal_id).state == "draft"
    with store.store.connect() as connection:
        assert (
            connection.execute(
                "SELECT count(*) FROM receipts WHERE step='proposal_decision'"
            ).fetchone()[0]
            == 0
        )
        assert (
            connection.execute(
                "SELECT count(*) FROM idempotency WHERE operation='agent.decision'"
            ).fetchone()[0]
            == 0
        )


def test_decision_and_idempotency_are_one_atomic_operation(tmp_path: Path) -> None:
    store, ref, settings = workspace(tmp_path)
    service = AgentProposalService(store, settings)
    preview = service.preview(ref, query=LiteralQuery(text=QUOTE), key="preview-decision-01")
    draft = ProposalDraft.model_validate(
        {
            "kind": "hypothesis",
            "summary": "literal",
            "citations": [locator()],
            "candidate_claim": {
                "finding_id": "f1",
                "text": "literal",
                "subject": {"kind": "process", "id": "spinlock.exe", "host_scope": "host-1"},
                "predicate": "observed",
                "expected_observation": QUOTE,
                "evidence_refs": [locator()],
            },
        }
    )
    proposal_id = service.save_validated(
        preview.preview_id,
        [draft],
        requested_model="proposal-model",
        returned_model="proposal-model",
    )[0]
    first = service.decide(proposal_id, "approved", actor="local", key="decision-key-0001")
    replay = service.decide(proposal_id, "approved", actor="local", key="decision-key-0001")
    assert first.state == first.decision == "approved"
    assert first.decision_actor == "local"
    assert replay == first
    with pytest.raises(VeridirError) as changed:
        service.decide(proposal_id, "rejected", actor="local", key="decision-key-0001")
    assert changed.value.code == "IDEMPOTENCY_KEY_REUSED"
    with store.store.connect() as connection:
        assert (
            connection.execute(
                "SELECT count(*) FROM receipts WHERE step='proposal_decision'"
            ).fetchone()[0]
            == 1
        )


def test_stale_snapshot_does_not_reopen_recovered_candidate_report(tmp_path: Path) -> None:
    store, ref, settings = workspace(tmp_path)
    service = AgentProposalService(store, settings)
    preview = service.preview(ref, query=LiteralQuery(text=QUOTE), key="preview-stale-01")
    draft = ProposalDraft.model_validate(
        {
            "kind": "hypothesis",
            "summary": "literal",
            "citations": [locator()],
            "candidate_claim": {
                "finding_id": "f1",
                "text": "literal",
                "subject": {"kind": "process", "id": "spinlock.exe", "host_scope": "host-1"},
                "predicate": "observed",
                "expected_observation": QUOTE,
                "evidence_refs": [locator()],
            },
        }
    )
    proposal_id = service.save_validated(
        preview.preview_id,
        [draft],
        requested_model="proposal-model",
        returned_model="proposal-model",
    )[0]
    service.decide(proposal_id, "approved", actor="local", key="decision-stale-01")
    queued = service.verify(proposal_id, key="verify-stale-0001")
    JobQueue(store).run_worker_once()
    with store.store.transaction() as connection:
        connection.execute(
            "UPDATE proposals SET state='approved',associated_run_id=NULL,evaluation_id=NULL "
            "WHERE id=?",
            (str(proposal_id),),
        )
    assert service.get(proposal_id).state == "approved"
    audit = store.root / "snapshots" / str(ref.case_id) / ref.snapshot_id[7:] / "audit.jsonl"
    audit.write_bytes(b"changed after recovered report adoption")
    with store.store.transaction() as connection:
        connection.execute(
            "UPDATE runs SET snapshot_current=0,stale_reason=? WHERE id=?",
            ("vault_changed_after_publication", str(queued.resource_id)),
        )
    queue = JobQueue(store)
    queue.agent_service = service
    recovered = queue.recover()
    assert [job.state for job in recovered] == ["degraded"]
    assert service.get(proposal_id).state == "grounded"


def test_candidate_commit_crash_is_settled_during_recovery(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store, ref, settings = workspace(tmp_path)
    service = AgentProposalService(store, settings)
    preview = service.preview(ref, query=LiteralQuery(text=QUOTE), key="preview-crash-0001")
    draft = ProposalDraft.model_validate(
        {
            "kind": "hypothesis",
            "summary": "literal",
            "citations": [locator()],
            "candidate_claim": {
                "finding_id": "f1",
                "text": "literal",
                "subject": {"kind": "process", "id": "spinlock.exe", "host_scope": "host-1"},
                "predicate": "observed",
                "expected_observation": QUOTE,
                "evidence_refs": [locator()],
            },
        }
    )
    proposal_id = service.save_validated(
        preview.preview_id,
        [draft],
        requested_model="proposal-model",
        returned_model="proposal-model",
    )[0]
    service.decide(proposal_id, "approved", actor="local", key="decision-crash-01")
    queued = service.verify(proposal_id, key="verify-crash-0001")
    queue = JobQueue(store)
    queue.agent_service = service

    class Crash(BaseException):
        pass

    real_commit = store.commit_job

    def crash_after_commit(*args, **kwargs):
        real_commit(*args, **kwargs)
        raise Crash()

    monkeypatch.setattr(store, "commit_job", crash_after_commit)
    with pytest.raises(Crash):
        queue.execute(queue.claim_next())
    assert queue.get(queued.id).state in {"complete", "degraded"}
    assert service.get(proposal_id).state == "grounded"
    assert len(list((store.root / "runs").glob("*/report.json"))) == 1
    assert service.get(proposal_id).associated_run_id == queued.resource_id
    with store.store.transaction() as connection:
        connection.execute(
            "UPDATE proposals SET state='approved',evaluation_id=NULL,"
            "evaluation_status=NULL,associated_run_id=NULL WHERE id=?",
            (str(proposal_id),),
        )
    recovered = JobQueue(store).recover()
    assert [job.id for job in recovered] == [queued.id]
    assert service.get(proposal_id).state == "grounded"
    assert len(list((store.root / "runs").glob("*/report.json"))) == 1


def test_application_wires_agent_service_executor_and_job_route(tmp_path: Path) -> None:
    from veridir.auth import AuthService
    from veridir.web.app import create_app

    _, _, base = workspace(tmp_path)
    settings = base.model_copy(update={"root": tmp_path / "app"})
    with AuthService.create_workspace(settings) as auth:
        assert auth.bootstrap() is not None
    app = create_app(settings)
    assert app.state.queue.agent_service is app.state.agent_service
    assert app.state.queue.agent_executor is not None
    assert any(
        mounted.path == "/ui/agent-jobs/{job_id}"
        for included in app.routes
        for mounted in getattr(getattr(included, "original_router", None), "routes", [])
    )


def test_approval_revocation_before_execution_publishes_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store, ref, settings = workspace(tmp_path)
    service = AgentProposalService(store, settings)
    preview = service.preview(ref, query=LiteralQuery(text=QUOTE), key="preview-revoked-01")
    draft = ProposalDraft.model_validate(
        {
            "kind": "hypothesis",
            "summary": "literal",
            "citations": [locator()],
            "candidate_claim": {
                "finding_id": "f1",
                "text": "literal",
                "subject": {"kind": "process", "id": "spinlock.exe", "host_scope": "host-1"},
                "predicate": "observed",
                "expected_observation": QUOTE,
                "evidence_refs": [locator()],
            },
        }
    )
    proposal_id = service.save_validated(
        preview.preview_id,
        [draft],
        requested_model="proposal-model",
        returned_model="proposal-model",
    )[0]
    service.decide(proposal_id, "approved", actor="local", key="decision-revoked-1")
    queued = service.verify(proposal_id, key="verify-revoked-01")
    service.decide(proposal_id, "rejected", actor="local", key="decision-reject-001")
    queue = JobQueue(store)
    import veridir.case_jobs

    def must_not_generate(*args, **kwargs):
        raise AssertionError("Revoked proposal reached report generation")

    monkeypatch.setattr(veridir.case_jobs, "build_workspace_report", must_not_generate)
    failed = queue.execute(queue.claim_next())
    assert failed.state == "failed"
    assert failed.error_code == "AGENT_VERIFICATION_INVALID"
    assert list((store.root / "runs").glob("*/report.json")) == []
    with store.store.connect() as connection:
        assert (
            connection.execute(
                "SELECT state FROM runs WHERE id=?", (str(queued.resource_id),)
            ).fetchone()[0]
            == "failed"
        )


def test_approval_revocation_before_commit_interrupted_without_reexecution(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store, ref, settings = workspace(tmp_path)
    service = AgentProposalService(store, settings)
    preview = service.preview(ref, query=LiteralQuery(text=QUOTE), key="preview-race-0001")
    draft = ProposalDraft.model_validate(
        {
            "kind": "hypothesis",
            "summary": "literal",
            "citations": [locator()],
            "candidate_claim": {
                "finding_id": "f1",
                "text": "literal",
                "subject": {"kind": "process", "id": "spinlock.exe", "host_scope": "host-1"},
                "predicate": "observed",
                "expected_observation": QUOTE,
                "evidence_refs": [locator()],
            },
        }
    )
    proposal_id = service.save_validated(
        preview.preview_id,
        [draft],
        requested_model="proposal-model",
        returned_model="proposal-model",
    )[0]
    service.decide(proposal_id, "approved", actor="local", key="decision-race-01")
    queued = service.verify(proposal_id, key="verify-race-0001")
    queue = JobQueue(store)
    import veridir.case_jobs

    real = veridir.case_jobs.build_workspace_report

    def revoke_after_generation(*args, **kwargs):
        report = real(*args, **kwargs)
        service.decide(proposal_id, "rejected", actor="local", key="decision-revoke-race")
        return report

    monkeypatch.setattr(veridir.case_jobs, "build_workspace_report", revoke_after_generation)
    pending = queue.execute(queue.claim_next())
    assert pending.state == "publishing"
    artifact = store.root / "runs" / str(queued.resource_id) / "report.json"
    original = artifact.read_bytes()
    recovery = JobQueue(store).recover(now=datetime.now(UTC) + timedelta(seconds=301))
    assert len(recovery) == 1
    assert recovery[0].state == "interrupted"
    assert recovery[0].error_code == "AGENT_VERIFICATION_INVALID"
    assert artifact.read_bytes() == original
    with store.store.connect() as connection:
        assert (
            connection.execute(
                "SELECT state FROM runs WHERE id=?", (str(queued.resource_id),)
            ).fetchone()[0]
            == "interrupted"
        )


def test_next_query_cannot_be_verified_or_executed(tmp_path: Path) -> None:
    store, ref, settings = workspace(tmp_path)
    service = AgentProposalService(store, settings)
    preview = service.preview(ref, query=LiteralQuery(text=QUOTE), key="preview-next-00001")
    row_id = service.save_validated(
        preview.preview_id,
        [
            ProposalDraft.model_validate(
                {
                    "kind": "next_query",
                    "summary": "read only",
                    "query": {"text": "other", "source_ids": []},
                }
            )
        ],
        requested_model="proposal-model",
        returned_model="proposal-model",
    )[0]
    service.decide(row_id, "approved", actor="local", key="decision-next-query-1")
    with pytest.raises(VeridirError) as exc:
        service.verify(row_id, key="verify-next-00001")
    assert exc.value.code == "AGENT_VERIFICATION_INVALID"
