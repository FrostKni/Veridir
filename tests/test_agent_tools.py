from __future__ import annotations

import json
import sqlite3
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
        service.decide(row_id, "approved", actor="local")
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
    service.decide(proposal_id, "approved", actor="local")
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
    service.decide(row_id, "approved", actor="local")
    with pytest.raises(VeridirError) as exc:
        service.verify(row_id, key="verify-next-00001")
    assert exc.value.code == "AGENT_VERIFICATION_INVALID"
