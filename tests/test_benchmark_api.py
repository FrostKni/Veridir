from pathlib import Path
from shutil import copytree

from fastapi.testclient import TestClient

from veridir.auth import AuthService
from veridir.settings import Settings
from veridir.web.app import create_app

FIXTURE = Path(__file__).parent / "fixtures" / "benchmarks" / "tiny-v1" / "spec.json"


def test_benchmark_post_is_authenticated_and_idempotent(tmp_path: Path) -> None:
    settings = Settings(root=tmp_path / "control", operator_root=tmp_path, worker_enabled=False)
    with AuthService.create_workspace(settings) as auth:
        token = auth.bootstrap()
    assert token is not None
    spec = tmp_path / "corpus" / "spec.json"
    copytree(FIXTURE.parent, spec.parent)
    app = create_app(settings)
    with TestClient(app) as client:
        denied = client.post("/v1/benchmarks", json={"spec_path": str(spec)})
        assert denied.status_code == 401
        headers = {"Authorization": f"Bearer {token}", "Idempotency-Key": "benchmark-key-01"}
        response = client.post("/v1/benchmarks", json={"spec_path": str(spec)}, headers=headers)
        assert response.status_code == 201, response.text
        assert response.json()["case_matches"] == 8
        replay = client.post("/v1/benchmarks", json={"spec_path": str(spec)}, headers=headers)
        assert replay.status_code == 201 and replay.json() == response.json()
        conflict = client.post(
            "/v1/benchmarks",
            json={"spec_path": str(spec), "case_filter": "grounded-literal"},
            headers=headers,
        )
        assert conflict.status_code == 409
        invalid = client.post(
            "/v1/benchmarks",
            json={"spec_path": str(spec), "case_filter": "not-a-case"},
            headers={"Authorization": f"Bearer {token}", "Idempotency-Key": "invalid-filter-key"},
        )
        assert invalid.status_code == 422, invalid.text
        assert invalid.json()["error"]["code"] == "BENCHMARK_SCHEMA_ERROR"
        assert len(list((app.state.workspace.root / "benchmarks").iterdir())) == 1
        with app.state.workspace.store.connect() as connection:
            assert connection.execute("SELECT count(*) FROM benchmarks").fetchone()[0] == 1
        rejected = client.post(
            "/v1/benchmarks",
            json={"spec_path": str(spec), "case_filter": "not-a-case"},
            headers={"Authorization": f"Bearer {token}", "Idempotency-Key": "invalid-filter-key"},
        )
        assert rejected.status_code == 422
        assert len(list((app.state.workspace.root / "benchmarks").iterdir())) == 1
