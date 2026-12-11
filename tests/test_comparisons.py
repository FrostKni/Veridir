from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

from tests.fixture_case import QUOTE, build_tiny_case
from tests.support import windows_hash
from veridir.auth import AuthService
from veridir.errors import VeridirError
from veridir.jobs import JobQueue
from veridir.workspace import SnapshotRef


def _prepare(tmp_path: Path, run_keys: tuple[str, ...] = ()):
    settings = __import__("veridir.settings", fromlist=["Settings"]).Settings(
        root=tmp_path / "control", operator_root=tmp_path, worker_enabled=False
    )
    with AuthService.create_workspace(settings) as auth:
        token = auth.bootstrap()
        paths = build_tiny_case(tmp_path / "source")
        manifest = json.loads(paths["manifest"].read_text())
        manifest["case_db_sha256"] = None
        manifest["audit_sha256"] = None
        paths["manifest"].write_text(json.dumps(manifest) + "\n")
        sqlite3.connect(paths["case"]).close()
        registration = auth.workspace.register_case(
            "tiny", paths["case"], paths["audit"], paths["claims"], paths["manifest"]
        )
        ref = SnapshotRef(**registration.model_dump())
        queue = JobQueue(auth.workspace)
        for key in run_keys:
            queue.enqueue_verify(ref, key=key)
            assert queue.run_worker_once() is not None
    assert token is not None
    return token, settings, registration, paths


def _run(settings: Any, ref: SnapshotRef, key: str, *, counterfactual: bool = False):
    from uuid import UUID

    with _workspace(settings) as workspace:
        with workspace.store.connect() as connection:
            row = connection.execute(
                "SELECT resource_id FROM jobs WHERE dedupe_key=?", (f"verify:{key}",)
            ).fetchone()
    if row is not None:
        return UUID(row["resource_id"])
    with _workspace(settings) as workspace:
        queue = JobQueue(workspace)
        job = queue.enqueue_verify(ref, counterfactual, key=key)
        assert queue.run_worker_once() is not None
        return job.resource_id


def _workspace(settings: Any):
    from veridir.workspace import Workspace

    return Workspace(settings.root, operator_root=settings.operator_root)


def _compare(settings: Any, left: Any, right: Any):
    from veridir.comparisons import ComparisonService

    with _workspace(settings) as workspace:
        service = ComparisonService(workspace)
        return service.get(service.create(left, right, key="comparison-key-0001").id)


def _change_quote(tmp_path: Path) -> tuple[SnapshotRef, Any]:
    token, settings, registration, paths = _prepare(tmp_path, ("comparison-before-",))
    ref = SnapshotRef(**registration.model_dump())
    before = _run(settings, ref, "comparison-before-")
    with sqlite3.connect(paths["case"]) as connection:
        connection.execute("UPDATE windows SET raw_text=? WHERE window_id=1", (QUOTE + " changed",))
        connection.execute(
            "UPDATE sources SET windows_hash=? WHERE source_id=1", (windows_hash(paths["case"], 1),)
        )
    claims = json.loads(paths["claims"].read_text())
    claims["claims"][0]["expected_observation"] += " changed"
    claims["claims"][0]["evidence_refs"][0]["quote"] += " changed"
    claims["claims"][0]["evidence_refs"][0]["end"] = len(
        claims["claims"][0]["evidence_refs"][0]["quote"]
    )
    paths["claims"].write_text(json.dumps(claims) + "\n")
    with _workspace(settings) as workspace:
        changed = workspace.register_case(
            "tiny", paths["case"], paths["audit"], paths["claims"], paths["manifest"]
        )
    after = _run(settings, SnapshotRef(**changed.model_dump()), "comparison-after")
    return before, after, settings, paths


def test_comparison_separates_evidence_change_unknown_and_nuisance(tmp_path: Path) -> None:
    from veridir.comparisons import ComparisonService

    left, right, settings, _ = _change_quote(tmp_path)
    workspace = _workspace(settings)
    service = ComparisonService(workspace)
    comparison = service.get(service.create(left, right, key="comparison-key-0001").id)
    observed = [item for item in comparison.evaluation_changes if item.status == "added"]
    assert len(observed) == 1
    assert all(item.left is None and item.right is not None for item in observed)
    assert comparison.summary.removed == 1
    assert comparison.summary.verdict_changed == 1
    assert observed[0].reasons_added == ["exact_match"]
    assert any(
        item.status == "unchanged" and item.right and item.right.verdict == "unknown"
        for item in comparison.evaluation_changes
    )
    assert comparison.unknown_exclusions.claims_before == 1
    assert comparison.unknown_exclusions.absences_before == 0
    assert comparison.left.input.case_db_sha256 != comparison.right.input.case_db_sha256
    assert comparison.left.snapshot_id != comparison.right.snapshot_id
    assert comparison.left.provider.kind == "manual"
    assert comparison.left.attempt == 1
    assert comparison.right.attempt == 1
    assert "improved" not in comparison.model_dump_json()
    created = service.create(left, right, key="comparison-key-0001")
    replay = service.create(left, right, key="comparison-key-0001")
    assert replay == created
    assert service.get(replay.id) == comparison
    workspace.close()


def test_cross_case_comparison_fails(tmp_path: Path) -> None:
    from veridir.comparisons import ComparisonService

    left, _, settings, paths = _change_quote(tmp_path)
    with sqlite3.connect(paths["case"]) as connection:
        connection.execute("UPDATE case_metadata SET case_id='other'")
        connection.execute("UPDATE sources SET case_id='other'")
        connection.execute("UPDATE findings SET case_id='other'")
    with _workspace(settings) as workspace:
        other = workspace.register_case(
            "other", paths["case"], paths["audit"], paths["claims"], None
        )
    right = _run(settings, SnapshotRef(**other.model_dump()), "other-case-key-16")
    with _workspace(settings) as workspace:
        with pytest.raises(VeridirError) as exc:
            ComparisonService(workspace).create(left, right, key="comparison-key-0002")
    assert exc.value.code == "COMPARISON_CASE_MISMATCH"


def test_incomplete_absence_remains_explicitly_unknown(tmp_path: Path) -> None:
    from veridir.comparisons import ComparisonService

    settings = __import__("veridir.settings", fromlist=["Settings"]).Settings(
        root=tmp_path / "control", operator_root=tmp_path, worker_enabled=False
    )
    with AuthService.create_workspace(settings) as auth:
        paths = build_tiny_case(tmp_path / "source")
        sqlite3.connect(paths["case"]).close()
        registration = auth.workspace.register_case(
            "no-manifest", paths["case"], paths["audit"], paths["claims"], None
        )
        ref = SnapshotRef(**registration.model_dump())
        queue = JobQueue(auth.workspace)
        ids = []
        for key in ("unknown-left--0001", "unknown-right-0001"):
            job = queue.enqueue_verify(ref, key=key)
            queue.run_worker_once()
            ids.append(job.resource_id)
        comparison = ComparisonService(auth.workspace).get(
            ComparisonService(auth.workspace).create(*ids, key="comparison-key-0001").id
        )
        absence = next(item for item in comparison.evaluation_changes if item.kind == "absence")
        assert absence.right and absence.right.verdict == "unknown"
        assert comparison.coverage_changes[0].right
        assert "manifest_unavailable" in comparison.coverage_changes[0].right.failure_reasons
    assert comparison.unknown_exclusions.absences_before == 1
    assert comparison.unknown_exclusions.absences_after == 1


def test_generated_at_only_reports_have_no_semantic_changes(tmp_path: Path) -> None:
    _, settings, registration, _ = _prepare(tmp_path, ("same-report-left-", "same-report-right-"))
    ref = SnapshotRef(**registration.model_dump())
    left = _run(settings, ref, "same-report-left-")
    right = _run(settings, ref, "same-report-right-")
    comparison = _compare(settings, left, right)
    assert all(item.status == "unchanged" for item in comparison.evaluation_changes)
    assert all(item.status == "unchanged" for item in comparison.coverage_changes)
    assert comparison.summary.added == 0
    assert comparison.summary.removed == 0
    assert comparison.summary.verdict_changed == 0
    assert comparison.summary.reason_changed == 0
    assert comparison.summary.references_changed == 0
    assert comparison.summary.coverage_changed == 0


def test_reference_deltas_do_not_become_new_evidence_or_claims() -> None:
    from tests.support import locator
    from veridir.canonical import digest
    from veridir.comparisons import _evaluation_change
    from veridir.models import ClaimEvaluation

    ref = locator()
    claim = ClaimEvaluation(
        claim_id="claim",
        finding_id="f1",
        predicate="observed",
        verifier="literal",
        verdict="grounded",
        reasons=["exact_match"],
        references=[ref],
        quotes=[ref["quote"]],
    )
    changed_ref = dict(ref) | {"tool_call_id": "internal_subcall"}
    changed = ClaimEvaluation.model_validate(claim.model_dump() | {"references": [changed_ref]})
    run_id = uuid4()

    def entry(evaluation):
        from veridir.analysis import EvaluationEntry

        return EvaluationEntry(
            kind="claim",
            finding_id=evaluation.finding_id,
            claim_id=evaluation.claim_id,
            evaluation=evaluation,
            evaluation_id="sha256:" + digest(str(run_id) + evaluation.model_dump_json()),
            evaluation_digest="sha256:" + digest(evaluation.model_dump(mode="json")),
        )

    same = _evaluation_change(("claim", "f1", "claim"), entry(claim), entry(changed))
    assert same.status == "references_changed"
    assert same.references_added
    assert same.references_removed
    assert same.verdict_changed is False
    assert same.status not in {"added", "removed"}


def test_dashboard_counts_typed_report_and_coverage_rows(tmp_path: Path) -> None:
    _, settings, registration, _ = _prepare(tmp_path, ("dashboard-run---",))
    ref = SnapshotRef(**registration.model_dump())
    run_id = _run(settings, ref, "dashboard-run---")
    from veridir.comparisons import dashboard

    with _workspace(settings) as workspace:
        result = dashboard(workspace, ref)
    assert result.case_id == ref.case_id
    assert result.latest_snapshot.snapshot_id == ref.snapshot_id
    assert result.latest_snapshot.created_at
    assert result.run_states.complete == 0
    assert result.run_states.degraded == 1
    assert result.failed_jobs == 0
    assert result.evaluations.claim["unknown"] == 1
    assert result.evaluations.absence["grounded"] == 1
    assert result.coverage.required == [1]
    assert result.coverage.missing == []
    assert result.coverage.failed == []
    assert result.provider.extracted == 0
    assert result.provider.empty == 0
    assert result.provider.extraction_failed == 0
    assert result.provider.candidate_total == 5
    assert run_id in result.run_ids


def test_snapshot_tamper_fails_comparison_instead_of_missing_coverage(tmp_path: Path) -> None:
    from veridir.comparisons import ComparisonService

    _, settings, registration, _ = _prepare(tmp_path, ("same-report-left-", "same-report-right-"))
    ref = SnapshotRef(**registration.model_dump())
    left = _run(settings, ref, "same-report-left-")
    right = _run(settings, ref, "same-report-right-")
    with _workspace(settings) as workspace:
        db = (
            workspace.root
            / "snapshots"
            / str(ref.case_id)
            / ref.snapshot_id.removeprefix("sha256:")
            / "case.db"
        )
        db.write_bytes(b"tampered immutable snapshot")
        with pytest.raises(VeridirError) as exc:
            ComparisonService(workspace).create(left, right, key="comparison-key-0001")
    assert exc.value.code in {"INPUT_CHANGED", "REPORT_INTEGRITY_ERROR"}


def test_semantic_comparison_tamper_is_rejected(tmp_path: Path) -> None:
    from veridir.comparisons import ComparisonService

    _, settings, registration, _ = _prepare(tmp_path, ("same-report-left-", "same-report-right-"))
    ref = SnapshotRef(**registration.model_dump())
    left = _run(settings, ref, "same-report-left-")
    right = _run(settings, ref, "same-report-right-")
    with _workspace(settings) as workspace:
        service = ComparisonService(workspace)
        created = service.create(left, right, key="comparison-key-0001")
        with workspace.store.transaction() as connection:
            value = json.loads(
                connection.execute(
                    "SELECT comparison_json FROM comparisons WHERE id=?", (str(created.id),)
                ).fetchone()[0]
            )
            value["summary"]["added"] = 20
            connection.execute(
                "UPDATE comparisons SET comparison_json=? WHERE id=?",
                (json.dumps(value), str(created.id)),
            )
        with pytest.raises(VeridirError) as exc:
            service.get(created.id)
    assert exc.value.code == "REPORT_IDENTITY_CONFLICT"


def test_stored_case_identity_must_match_both_registered_snapshots(tmp_path: Path) -> None:
    from veridir.comparisons import ComparisonService

    _, settings, registration, _ = _prepare(tmp_path, ("identity-left---1", "identity-right--1"))
    ref = SnapshotRef(**registration.model_dump())
    left = _run(settings, ref, "identity-left---1")
    right = _run(settings, ref, "identity-right--1")
    with _workspace(settings) as workspace:
        service = ComparisonService(workspace)
        created = service.create(left, right, key="comparison-key-0001")
        with workspace.store.transaction() as connection:
            value = json.loads(
                connection.execute(
                    "SELECT comparison_json FROM comparisons WHERE id=?", (str(created.id),)
                ).fetchone()[0]
            )
            value["mulder_case_id"] = "forged-other-case"
            connection.execute(
                "UPDATE comparisons SET comparison_json=? WHERE id=?",
                (json.dumps(value), str(created.id)),
            )
        with pytest.raises(VeridirError) as exc:
            service.get(created.id)
    assert exc.value.code == "REPORT_IDENTITY_CONFLICT"


def test_comparison_api_replays_atomically_and_rejects_tampering(tmp_path: Path) -> None:
    from concurrent.futures import ThreadPoolExecutor

    from veridir.settings import Settings
    from veridir.web.app import create_app
    from veridir.web.comparison_routes import router as comparison_router

    # The bootstrap token is never persisted; make a fresh control root and register again.
    auth_settings = Settings(
        root=tmp_path / "api-control", operator_root=tmp_path, worker_enabled=False
    )
    with AuthService.create_workspace(auth_settings) as auth:
        api_token = auth.bootstrap()
        paths = build_tiny_case(tmp_path / "api-source")
        manifest = json.loads(paths["manifest"].read_text())
        manifest["case_db_sha256"] = None
        manifest["audit_sha256"] = None
        paths["manifest"].write_text(json.dumps(manifest) + "\n")
        sqlite3.connect(paths["case"]).close()
        registration = auth.workspace.register_case(
            "tiny", paths["case"], paths["audit"], paths["claims"], paths["manifest"]
        )
        api_ref = SnapshotRef(**registration.model_dump())
        queue = JobQueue(auth.workspace)
        for key in ("api-left-key--00001", "api-right-key-00001"):
            queue.enqueue_verify(api_ref, key=key)
            assert queue.run_worker_once() is not None
    with _workspace(auth_settings) as workspace:
        with workspace.store.connect() as connection:
            rows = connection.execute("SELECT id FROM runs ORDER BY created_at,id").fetchall()
    left, right = (row["id"] for row in rows[:2])
    app = create_app(auth_settings)
    app.include_router(comparison_router)
    headers = {"Authorization": f"Bearer {api_token}", "Idempotency-Key": "api-comparison-key"}
    with TestClient(app) as client:
        assert (
            client.post(
                "/v1/comparisons", json={"left_run_id": str(left), "right_run_id": str(right)}
            ).status_code
            == 401
        )

        def post():
            return client.post(
                "/v1/comparisons",
                json={"left_run_id": str(left), "right_run_id": str(right)},
                headers=headers,
            )

        with ThreadPoolExecutor(max_workers=3) as executor:
            responses = list(executor.map(lambda _: post(), range(3)))
        assert [response.status_code for response in responses] == [201, 201, 201], [
            response.text for response in responses
        ]
        assert len({response.json()["id"] for response in responses}) == 1
        comparison_id = responses[0].json()["id"]
        assert set(responses[0].json()) == {"id", "summary"}
        assert (
            client.post(
                "/v1/comparisons",
                json={"left_run_id": str(left), "right_run_id": str(right), "extra": 1},
                headers=headers,
            ).status_code
            == 422
        )
        assert (
            client.post(
                "/v1/comparisons",
                json={"left_run_id": str(left), "right_run_id": str(uuid4())},
                headers=headers,
            ).status_code
            == 409
        )
        listing = client.get("/v1/comparisons", headers={"Authorization": f"Bearer {api_token}"})
        assert listing.status_code == 200
        assert [row["id"] for row in listing.json()["comparisons"]] == [comparison_id]
        assert (
            client.get(
                f"/v1/comparisons/{comparison_id}", headers={"Authorization": f"Bearer {api_token}"}
            ).status_code
            == 200
        )
        assert (
            client.get(
                f"/v1/comparisons/{uuid4()}", headers={"Authorization": f"Bearer {api_token}"}
            ).status_code
            == 404
        )
        assert (
            client.get(
                "/v1/comparisons/not-a-uuid", headers={"Authorization": f"Bearer {api_token}"}
            ).status_code
            == 422
        )
        assert (
            client.get(
                f"/v1/cases/{api_ref.case_id}/snapshots/{api_ref.snapshot_id}/dashboard",
                headers={"Authorization": f"Bearer {api_token}"},
            ).status_code
            == 200
        )
    with _workspace(auth_settings) as workspace:
        with workspace.store.transaction() as connection:
            connection.execute(
                "UPDATE comparisons SET comparison_json='{}' WHERE id=?", (comparison_id,)
            )
    with _workspace(auth_settings) as workspace, pytest.raises(VeridirError) as exc:
        from veridir.comparisons import ComparisonService

        ComparisonService(workspace).get(comparison_id)
    assert exc.value.code == "REPORT_IDENTITY_CONFLICT"
