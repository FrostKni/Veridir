import hashlib
import json
import sqlite3
from pathlib import Path
from uuid import uuid4

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from veridir.auth import AuthService
from veridir.canonical import canonical_bytes
from veridir.jobs import JobQueue
from veridir.settings import Settings
from veridir.web.app import create_app


def _application(tmp_path: Path) -> tuple[str, FastAPI, JobQueue, object]:
    from tests.fixture_case import build_tiny_case
    from veridir.workspace import SnapshotRef

    settings = Settings(root=tmp_path / "control", operator_root=tmp_path, worker_enabled=False)
    with AuthService.create_workspace(settings) as auth:
        token = auth.bootstrap()
        paths = build_tiny_case(tmp_path / "source")
        manifest = json.loads(paths["manifest"].read_text())
        manifest["case_db_sha256"] = None
        manifest["audit_sha256"] = None
        paths["manifest"].write_text(json.dumps(manifest) + "\n")
        sqlite3.connect(paths["case"]).close()
        registered = auth.workspace.register_case(
            "case", paths["case"], paths["audit"], paths["claims"], paths["manifest"]
        )
    assert token is not None
    app = create_app(settings)
    queue = JobQueue(app.state.workspace)
    job = queue.enqueue_verify(SnapshotRef(**registered.model_dump()), key="0123456789abcdef")
    assert queue.execute(queue.claim_next()).state == "degraded"
    return token, app, queue, job


def _headers(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def test_run_report_integrity_and_typed_evaluations(tmp_path: Path) -> None:
    from veridir.analysis import read_evaluation, read_evaluations, read_report, read_run

    token, app, queue, job = _application(tmp_path)
    run = read_run(queue.workspace, job.resource_id)
    assert run.state == "degraded" and run.status == 1
    stored = read_report(queue.workspace, job.resource_id)
    raw = (queue.workspace.root / "runs" / str(job.resource_id) / "report.json").read_bytes()
    assert hashlib.sha256(raw).hexdigest() == stored.report_sha256
    assert sum(item.verdict == "unknown" for item in stored.report.claims) == 1
    assert any(
        item.verdict in {"grounded", "inferred", "contradicted"} for item in stored.report.claims
    )
    assert stored.report.absence_findings[0].verdict == "grounded"
    evaluations = read_evaluations(queue.workspace, job.resource_id)
    assert [item.kind for item in evaluations] == ["claim", "claim", "claim", "claim", "absence"]
    for item in evaluations:
        digest = hashlib.sha256(
            f"{job.resource_id}\n{item.kind}\n".encode()
            + canonical_bytes(item.evaluation.model_dump(mode="json"))
        ).hexdigest()
        assert item.evaluation_id == "sha256:" + digest
        assert read_evaluation(queue.workspace, job.resource_id, item.evaluation_id) == item
    with TestClient(app) as client:
        response = client.get(f"/v1/runs/{job.resource_id}/report", headers=_headers(token))
        assert response.status_code == 200
        assert response.content == raw
        assert response.headers["content-type"].startswith("application/json")
        queued = queue.enqueue_verify(
            queue.workspace.workspace_snapshot_ref(job), key="fedcba9876543210"
        )
        assert (
            client.get(f"/v1/runs/{queued.resource_id}/report", headers=_headers(token)).status_code
            == 404
        )
        assert (
            client.get(f"/v1/runs/{job.resource_id}", headers=_headers(token)).json()["state"]
            == "degraded"
        )


def test_report_rejects_tampering_and_time_only_changes_are_semantically_stable(
    tmp_path: Path,
) -> None:
    from veridir.analysis import read_report
    from veridir.canonical import canonical_bytes
    from veridir.errors import VeridirError

    _token, _app, queue, job = _application(tmp_path)
    path = queue.workspace.root / "runs" / str(job.resource_id) / "report.json"
    original = path.read_bytes()
    report = json.loads(original)
    report["generated_at"] = "2027-02-03T00:00:00+00:00"
    modified = canonical_bytes(report) + b"\n"
    path.write_bytes(modified)
    with pytest.raises(VeridirError) as caught:
        read_report(queue.workspace, job.resource_id)
    assert caught.value.code == "REPORT_INTEGRITY_ERROR"
    with queue.workspace.store.transaction() as connection:
        connection.execute(
            "UPDATE runs SET report_sha256=? WHERE id=?",
            (hashlib.sha256(modified).hexdigest(), str(job.resource_id)),
        )
    checked = read_report(queue.workspace, job.resource_id)
    actual = queue.workspace.store.connect()
    try:
        expected = actual.execute(
            "SELECT report_semantic_digest FROM runs WHERE id=?", (str(job.resource_id),)
        ).fetchone()[0]
    finally:
        actual.close()
    assert checked.report_semantic_digest == expected
    with queue.workspace.store.transaction() as connection:
        connection.execute(
            "UPDATE runs SET report_sha256=? WHERE id=?",
            (hashlib.sha256(modified).hexdigest(), str(job.resource_id)),
        )
    assert read_report(queue.workspace, job.resource_id).raw == modified
    path.write_bytes(original)
    with pytest.raises(VeridirError) as caught:
        read_report(queue.workspace, job.resource_id)
    assert caught.value.code == "REPORT_INTEGRITY_ERROR"


def _cases_page(client: TestClient, token: str, **params: object):
    return client.get("/v1/cases", params=params, headers=_headers(token))


def test_cases_and_snapshots_cursor_pagination_is_sealed(tmp_path: Path) -> None:
    from tests.fixture_case import build_tiny_case
    from veridir.auth import AuthService
    from veridir.settings import Settings

    settings = Settings(root=tmp_path / "control", operator_root=tmp_path, worker_enabled=False)
    with AuthService.create_workspace(settings) as auth:
        token = auth.bootstrap()
        paths = build_tiny_case(tmp_path / "source")
        manifest = json.loads(paths["manifest"].read_text())
        manifest["case_db_sha256"] = None
        manifest["audit_sha256"] = None
        paths["manifest"].write_text(json.dumps(manifest) + "\n")
        sqlite3.connect(paths["case"]).close()
        registrations = [
            auth.workspace.register_case(
                f"case-{number:02}",
                paths["case"],
                paths["audit"],
                paths["claims"],
                paths["manifest"],
            )
            for number in range(53)
        ]
        with auth.workspace.store.transaction() as connection:
            for number in range(3, 53):
                connection.execute(
                    "INSERT INTO snapshots SELECT case_id,? ,database_sha256,"
                    "audit_sha256,claims_sha256,manifest_sha256,artifacts_sha256_json,created_at "
                    "FROM snapshots WHERE case_id=? AND id=?",
                    (
                        "sha256:" + f"{number:064}",
                        str(registrations[number].case_id),
                        registrations[number].snapshot_id,
                    ),
                )
        with sqlite3.connect(paths["case"]) as connection:
            connection.execute(
                "UPDATE windows SET raw_text='benign sibling change' WHERE window_id=2"
            )
        changed = auth.workspace.register_case(
            "changed", paths["case"], paths["audit"], paths["claims"], paths["manifest"]
        )
        assert changed.snapshot_id != registrations[0].snapshot_id
    app = create_app(settings)
    with TestClient(app) as client:
        assert client.get("/v1/openapi.json").status_code == 401
        schema = client.get("/v1/openapi.json", headers=_headers(token))
        assert schema.status_code == 200 and "/v1/cases" in schema.json()["paths"]
        first = _cases_page(client, token, limit=50)
        assert first.status_code == 200 and len(first.json()["cases"]) == 50
        after = first.json()["next_after"]
        assert after
        second = _cases_page(client, token, limit=50, after=after)
        assert len(second.json()["cases"]) == 4
        all_cases = first.json()["cases"] + second.json()["cases"]
        keys = [(item["mulder_case_id"], item["id"]) for item in all_cases]
        assert len(set(keys)) == 54 and keys == sorted(keys)
        tampered = after[:-2] + ("AA" if not after.endswith("AA") else "BB")
        assert (
            _cases_page(client, token, after=tampered).json()["error"]["code"]
            == "PAGINATION_CURSOR_INVALID"
        )
        assert _cases_page(client, token, after="x" * 2049).status_code == 422
        assert _cases_page(client, token, limit=51).status_code == 422
        filtered = _cases_page(client, token, mulder_case_id="tiny").json()
        assert len(filtered["cases"]) == 50 and filtered["next_after"] is not None
        list_path = f"/v1/cases/{registrations[0].case_id}/snapshots"
        response = client.get(list_path, params={"limit": 50}, headers=_headers(token))
        assert len(response.json()["snapshots"]) == 1
        path = f"/v1/cases/{registrations[3].case_id}/snapshots"
        one = client.get(path, params={"limit": 1}, headers=_headers(token)).json()
        assert len(one["snapshots"]) == 1 and one["next_after"] is not None, one
        response = client.get(
            path, params={"after": one["next_after"], "limit": 1}, headers=_headers(token)
        )
        two = response.json()
        assert response.status_code == 200, (one, two)
        rows = one["snapshots"] + two["snapshots"]
        assert len(rows) == 2 and len({row["snapshot_id"] for row in rows}) == 2
        assert [(row["created_at"], row["snapshot_id"]) for row in rows] == sorted(
            (row["created_at"], row["snapshot_id"]) for row in rows
        )
        snapshot = f"/v1/cases/{registrations[0].case_id}/snapshots/{registrations[0].snapshot_id}"
        assert (
            client.get(
                f"/v1/cases/{registrations[1].case_id}/snapshots/{changed.snapshot_id}/sources/1/windows/1",
                headers=_headers(token),
            ).status_code
            == 404
        )
        bad_coordinates = client.get(f"{snapshot}/sources/1/windows/-1", headers=_headers(token))
        assert bad_coordinates.json()["error"]["code"] == "INVALID_EVIDENCE_COORDINATES"
        assert (
            client.get(f"{snapshot}/sources/1/windows/999", headers=_headers(token)).json()[
                "error"
            ]["code"]
            == "EVIDENCE_NOT_FOUND"
        )
        detail = client.get(snapshot, headers=_headers(token))
        assert (
            detail.status_code == 200
            and detail.json()["snapshot_id"] == registrations[0].snapshot_id
        )
        coverage = client.get(f"{snapshot}/coverage", headers=_headers(token))
        assert (
            coverage.status_code == 200 and coverage.json()["sources"][0]["host_scope"] == "host-1"
        )
        findings = client.get(f"{snapshot}/findings", headers=_headers(token))
        assert len(findings.json()["findings"]) == 1
        lineage = client.get(f"{snapshot}/findings/f1/lineage", headers=_headers(token))
        assert [entry["tool_call_id"] for entry in lineage.json()["audits"]] == [
            "tc_positive",
            "tc_source",
        ]
        assert client.get(f"/v1/runs/{uuid4()}", headers=_headers(token)).status_code == 404


def test_evaluation_cursor_scope_and_duplicate_identity_conflict(tmp_path: Path) -> None:
    from veridir.analysis import read_evaluations
    from veridir.errors import VeridirError

    token, app, queue, job = _application(tmp_path)
    report_path = queue.workspace.root / "runs" / str(job.resource_id) / "report.json"
    report = json.loads(report_path.read_text())
    with TestClient(app) as client:
        headers = _headers(token)
        first = client.get(
            f"/v1/runs/{job.resource_id}/evaluations?limit=1", headers=headers
        ).json()
        assert len(first["evaluations"]) == 1 and first["next_after"]
        second = client.get(
            f"/v1/runs/{job.resource_id}/evaluations?limit=1&after={first['next_after']}",
            headers=headers,
        ).json()
        assert len(second["evaluations"]) == 1
        assert second["evaluations"][0]["evaluation_id"] != first["evaluations"][0]["evaluation_id"]
        invalid = client.get(
            f"/v1/runs/{uuid4()}/evaluations?after={first['next_after']}", headers=headers
        )
        assert invalid.status_code == 404
        other = queue.enqueue_verify(
            queue.workspace.workspace_snapshot_ref(job), key="fedcba9876543210"
        )
        invalid_cross_run = client.get(
            f"/v1/runs/{other.resource_id}/evaluations?after={first['next_after']}", headers=headers
        )
        assert invalid_cross_run.status_code == 404
        evaluation_id = first["evaluations"][0]["evaluation_id"]
        assert (
            client.get(
                f"/v1/runs/{job.resource_id}/evaluations/{evaluation_id}", headers=headers
            ).status_code
            == 200
        )
        assert (
            client.get(
                f"/v1/runs/{job.resource_id}/evaluations/sha256:{'0' * 64}", headers=headers
            ).status_code
            == 404
        )
    duplicate = next(item for item in report["claims"] if item["verdict"] == "grounded")
    report["claims"].append(duplicate)
    raw = canonical_bytes(report) + b"\n"
    report_path.write_bytes(raw)
    with queue.workspace.store.transaction() as connection:
        connection.execute(
            "UPDATE runs SET report_sha256=?,report_semantic_digest=? WHERE id=?",
            (
                hashlib.sha256(raw).hexdigest(),
                queue.workspace.semantic_digest(report),
                str(job.resource_id),
            ),
        )
    with pytest.raises(VeridirError) as caught:
        read_evaluations(queue.workspace, job.resource_id)
    assert caught.value.code == "REPORT_IDENTITY_CONFLICT"


def test_title_is_json_text_and_coverage_calls_integrity_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from tests.fixture_case import build_tiny_case
    from veridir.auth import AuthService
    from veridir.case_access import CaseReader
    from veridir.models import CaseBundle
    from veridir.settings import Settings
    from veridir.workspace import SnapshotRef

    paths = build_tiny_case(tmp_path / "source")
    with sqlite3.connect(paths["case"]) as connection:
        connection.execute("UPDATE sources SET windows_hash=NULL")
        connection.execute("UPDATE findings SET title='<script>alert(1)</script>'")
    settings = Settings(root=tmp_path / "control", operator_root=tmp_path, worker_enabled=False)
    with AuthService.create_workspace(settings) as auth:
        token = auth.bootstrap()
        registered = auth.workspace.register_case(
            "case", paths["case"], paths["audit"], paths["claims"], None
        )
        reader = CaseReader(auth.workspace, SnapshotRef(**registered.model_dump()))
    original = CaseBundle.windows_integrity
    calls: list[int] = []

    def integrity(bundle, source_id):
        calls.append(source_id)
        return original(bundle, source_id)

    monkeypatch.setattr(CaseBundle, "windows_integrity", integrity)
    coverage = reader.coverage()
    assert calls == [1]
    assert coverage.state == "unknown"
    assert coverage.missing_sources == [] and coverage.required_sources == []
    assert coverage.sources[0].integrity == "coverage_unknown"
    assert coverage.sources[0].failure_reasons == ["coverage_unknown", "manifest_unavailable"]
    app = create_app(settings)
    assert token is not None
    with TestClient(app) as client:
        response = client.get(
            f"/v1/cases/{registered.case_id}/snapshots/{registered.snapshot_id}/findings",
            headers=_headers(token),
        )
    assert response.headers["content-type"].startswith("application/json")
    assert response.json()["findings"][0]["title"] == "<script>alert(1)</script>"
    assert "<html" not in response.text


def _registered_window_failure(tmp_path: Path, oversized: bool, line_end: int):
    from tests.fixture_case import build_tiny_case
    from veridir.auth import AuthService
    from veridir.settings import Settings
    from veridir.workspace import SnapshotRef

    settings = Settings(root=tmp_path / "control", operator_root=tmp_path, worker_enabled=False)
    with AuthService.create_workspace(settings) as auth:
        token = auth.bootstrap()
        paths = build_tiny_case(tmp_path / "source")
        manifest = json.loads(paths["manifest"].read_text())
        manifest["case_db_sha256"] = None
        manifest["audit_sha256"] = None
        paths["manifest"].write_text(json.dumps(manifest) + "\n")
        registered = auth.workspace.register_case(
            "case", paths["case"], paths["audit"], paths["claims"], paths["manifest"]
        )
        ref = SnapshotRef(**registered.model_dump())
        archive = auth.workspace._row(ref).path / "case.db"
        with sqlite3.connect(archive) as connection:
            connection.execute("UPDATE sources SET line_count=501 WHERE source_id=1")
            connection.execute(
                "INSERT INTO windows VALUES (501,1,501,?,'2026-01-01T00:00:00Z',?)",
                (line_end, "é" * (2 * 1024 * 1024 + 1) if oversized else "uncited"),
            )
        changed = hashlib.sha256(archive.read_bytes()).hexdigest()
        with auth.workspace.store.transaction() as connection:
            artifacts = json.loads(
                connection.execute(
                    "SELECT artifacts_sha256_json FROM snapshots WHERE case_id=? AND id=?",
                    (str(ref.case_id), ref.snapshot_id),
                ).fetchone()[0]
            )
            artifacts["case.db"] = changed
            connection.execute(
                "UPDATE snapshots SET database_sha256=?,artifacts_sha256_json=? "
                "WHERE case_id=? AND id=?",
                (changed, json.dumps(artifacts), str(ref.case_id), ref.snapshot_id),
            )
    assert token is not None
    return token, create_app(settings), ref


@pytest.mark.parametrize(
    ("oversized", "line_end", "status", "public_code"),
    [
        (False, 502, 422, "EVIDENCE_UNREADABLE"),
        (True, 502, 422, "EVIDENCE_UNREADABLE"),
    ],
)
def test_stored_window_row_violations_are_not_returned_as_evidence(
    tmp_path: Path, oversized: bool, line_end: int, status: int, public_code: str
) -> None:
    token, app, ref = _registered_window_failure(tmp_path, oversized, line_end)
    with TestClient(app) as client:
        response = client.get(
            f"/v1/cases/{ref.case_id}/snapshots/{ref.snapshot_id}/sources/1/windows/501",
            headers=_headers(token),
        )
    assert response.status_code == status
    assert response.json()["error"]["code"] == public_code
    assert "raw" not in response.text and "<script>" not in response.text


def test_report_rejects_altered_logical_case_identity(tmp_path: Path) -> None:
    token, app, queue, job = _application(tmp_path)
    path = queue.workspace.root / "runs" / str(job.resource_id) / "report.json"
    data = json.loads(path.read_text())
    original = data["input"]["logical_case_digest"]
    with queue.workspace.open_snapshot(queue.workspace.workspace_snapshot_ref(job)) as context:
        for _ in context.bundle.windows([1]):
            pass
        context.bundle.update_case_digest()
        assert original == context.bundle.logical_case_digest
    data["input"]["logical_case_digest"] = "0" * 64
    raw = canonical_bytes(data) + b"\n"
    path.write_bytes(raw)
    with queue.workspace.store.transaction() as connection:
        connection.execute(
            "UPDATE runs SET report_sha256=?,report_semantic_digest=? WHERE id=?",
            (
                hashlib.sha256(raw).hexdigest(),
                queue.workspace.semantic_digest(data),
                str(job.resource_id),
            ),
        )
    with TestClient(app) as client:
        response = client.get(f"/v1/runs/{job.resource_id}/report", headers=_headers(token))
    assert response.status_code == 409
    assert response.json()["error"]["code"] == "REPORT_INTEGRITY_ERROR"


def test_large_source_report_identity_matches_core_consumption(tmp_path: Path) -> None:
    from tests.fixture_case import build_tiny_case
    from veridir.analysis import read_report
    from veridir.auth import AuthService
    from veridir.settings import Settings
    from veridir.workspace import SnapshotRef

    paths = build_tiny_case(tmp_path / "source")
    with sqlite3.connect(paths["case"]) as connection:
        connection.executemany(
            "INSERT INTO windows VALUES (?,?,?,?,?,?)",
            [
                (number, 1, number, number, "2026-01-01T00:00:00Z", f"line {number}")
                for number in range(4, 251)
            ],
        )
        connection.execute("UPDATE sources SET line_count=250")
    from tests.support import windows_hash

    with sqlite3.connect(paths["case"]) as connection:
        connection.execute("UPDATE sources SET windows_hash=?", (windows_hash(paths["case"], 1),))
    audits = [json.loads(line) for line in paths["audit"].read_text().splitlines()]
    root = next(item for item in audits if item["tool_call_id"] == "tc_source")
    root["params"]["after_id"] = 0
    root["params"]["limit"] = 250
    next_page = dict(root)
    next_page["tool_call_id"] = "tc_source_next"
    next_page["params"] = dict(root["params"], after_id=250, limit=1)
    next_page["sub_calls"] = []
    audits.append(next_page)
    paths["audit"].write_text("\n".join(json.dumps(item) for item in audits) + "\n")
    manifest = json.loads(paths["manifest"].read_text())
    manifest["case_db_sha256"] = None
    manifest["audit_sha256"] = None
    paths["manifest"].write_text(json.dumps(manifest) + "\n")
    settings = Settings(root=tmp_path / "control", operator_root=tmp_path, worker_enabled=False)
    with AuthService.create_workspace(settings) as auth:
        registration = auth.workspace.register_case(
            "large", paths["case"], paths["audit"], paths["claims"], paths["manifest"]
        )
    queue = JobQueue(auth.workspace)
    queued = queue.enqueue_verify(SnapshotRef(**registration.model_dump()), key="0123456789abcdef")
    assert queue.execute(queue.claim_next()).state == "degraded"
    stored = read_report(auth.workspace, queued.resource_id).report
    assert stored.run_status == "degraded"
    assert any(item.verdict == "grounded" for item in stored.claims)


def test_malformed_snapshot_paths_return_safe_not_found(tmp_path: Path) -> None:
    token, app, _queue, job = _application(tmp_path)
    with TestClient(app) as client:
        for suffix in ("coverage", "", "findings", "sources/1/windows/1"):
            response = client.get(
                f"/v1/cases/{job.case_id}/snapshots/not-a-digest/{suffix}".rstrip("/"),
                headers=_headers(token),
            )
            assert response.status_code == 404
            assert response.json()["error"]["code"] == "SNAPSHOT_NOT_FOUND"
            assert "Traceback" not in response.text


def test_stored_window_size_has_public_413(tmp_path: Path) -> None:
    token, app, ref = _registered_window_failure(tmp_path, True, 501)
    with TestClient(app) as client:
        response = client.get(
            f"/v1/cases/{ref.case_id}/snapshots/{ref.snapshot_id}/sources/1/windows/501",
            headers=_headers(token),
        )
    assert response.status_code == 413
    assert response.json()["error"]["code"] == "EVIDENCE_LIMIT_EXCEEDED"
