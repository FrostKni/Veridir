import json
from contextlib import contextmanager
from dataclasses import FrozenInstanceError, dataclass
from pathlib import Path
from uuid import UUID, uuid4

import pytest
from click.testing import CliRunner

from tests.fixture_case import build_tiny_case
from veridir.canonical import digest
from veridir.cli import cli
from veridir.errors import VeridirError
from veridir.manifest import CaseManifest, bind_manifest, load_manifest
from veridir.models import CaseBundle
from veridir.mulder import load_case
from veridir.providers.base import ClaimBatch
from veridir.providers.manual import ManualProvider
from veridir.report import (
    build_verification_report,
    build_workspace_report,
    evaluate_claim_set,
    verify_case,
)


@dataclass(frozen=True)
class FakeRef:
    case_id: UUID
    snapshot_id: str


@dataclass
class FakeContext:
    ref: FakeRef
    bundle: CaseBundle
    manifest: CaseManifest | None
    manifest_hash: str | None
    claims_bytes: bytes | None
    closed: bool = False


class FakeWorkspace:
    def __init__(self, paths: dict[str, Path], *, claims: bool = True) -> None:
        self.checks: list[UUID] = []
        self.ref = FakeRef(uuid4(), "sha256:" + "a" * 64)
        self.context: FakeContext | None = None
        archive = tmp_archive(paths)
        self.archive = archive
        self.paths = paths
        self.claims = archive["claims"].read_bytes() if claims else None

    def assert_snapshot_current(self, ref: FakeRef) -> None:
        assert ref.case_id == self.ref.case_id
        self.checks.append(ref.case_id)

    @contextmanager
    def open_snapshot(self, ref: FakeRef):
        bundle = load_case(self.archive["case"], self.archive["audit"])
        raw = json.loads(self.archive["manifest"].read_text())
        raw["evidence_roots"] = []
        manifest = CaseManifest.model_validate(raw)
        self.context = FakeContext(
            ref,
            bundle,
            manifest,
            "sha256:portable",
            self.claims,
        )
        try:
            yield self.context
        finally:
            self.context.closed = True
            bundle.close()


def tmp_archive(paths: dict[str, Path]) -> dict[str, Path]:
    archive = paths["case"].parent.parent / "snapshot"
    archive.mkdir(exist_ok=True)
    copied = {}
    for key, source in paths.items():
        path = archive / source.name
        path.write_bytes(source.read_bytes())
        copied[key] = path
    return copied


def test_no_write_builder_matches_manual_cli_result(tmp_path: Path) -> None:
    paths = build_tiny_case(tmp_path / "case")
    output = tmp_path / "report.json"
    arguments = {
        "case_db": paths["case"],
        "audit_jsonl": paths["audit"],
        "provider": "manual",
        "claims": paths["claims"],
        "manifest": paths["manifest"],
        "run_id": "explicit-run-id",
    }
    assert verify_case(out=output, **arguments) == 1
    expected = json.loads(output.read_text())
    actual = build_verification_report(out=tmp_path / "unwritten.json", **arguments)
    assert actual.status == 1
    assert actual.data["run_status"] == "degraded"
    assert not (tmp_path / "unwritten.json").exists()
    with pytest.raises(FrozenInstanceError):
        actual.status = 0
    del expected["generated_at"], actual.data["generated_at"]
    assert actual.data == expected


def test_cli_reuses_manifest_validated_before_verification(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import veridir.report as report_module

    paths = build_tiny_case(tmp_path / "case")
    original_builder = report_module.build_verification_report
    original_load = report_module.load_manifest

    def checked_builder(*args, **kwargs):
        submitted = original_builder(*args, **kwargs)

        def fail_reload(path: Path | None) -> CaseManifest | None:
            raise AssertionError("writer reparsed manifest after verification")

        monkeypatch.setattr(report_module, "load_manifest", fail_reload)
        return submitted

    monkeypatch.setattr(report_module, "build_verification_report", checked_builder)
    status = verify_case(
        case_db=paths["case"],
        audit_jsonl=paths["audit"],
        out=tmp_path / "report.json",
        claims=paths["claims"],
        manifest=paths["manifest"],
        run_id="validated-manifest",
    )
    monkeypatch.setattr(report_module, "load_manifest", original_load)
    assert status == 1


def test_cli_tiny_case_remains_degraded(tmp_path: Path) -> None:
    paths = build_tiny_case(tmp_path / "case")
    result = CliRunner().invoke(
        cli,
        [
            "verify",
            "--case",
            str(paths["case"]),
            "--audit",
            str(paths["audit"]),
            "--claims",
            str(paths["claims"]),
            "--manifest",
            str(paths["manifest"]),
            "--out",
            str(tmp_path / "report.json"),
        ],
    )
    assert result.exit_code == 1, result.output


def test_evaluate_claim_set_can_select_one_manual_claim(tmp_path: Path) -> None:
    paths = build_tiny_case(tmp_path / "case")
    bundle = load_case(paths["case"], paths["audit"])
    try:
        manifest = bind_manifest(load_manifest(paths["manifest"]), bundle)
        manual = ManualProvider.from_path(paths["claims"], bundle)
        result = manual.extract(bundle)
        candidate = next(claim for claim in manual.claims if claim.predicate == "observed")

        report = evaluate_claim_set(
            bundle,
            manifest=manifest,
            manifest_hash="portable-manifest-hash",
            result=result,
            manual=manual,
            counterfactual=False,
            run_id="candidate-run",
            schema_digest=digest(ClaimBatch.model_json_schema()),
            provider_origin=None,
            candidate_only=candidate,
        )
    finally:
        bundle.close()
    assert report.data["claims"] == [
        {
            "claim_id": candidate.claim_id,
            "finding_id": "f1",
            "predicate": "observed",
            "quotes": ["spinlock.exe spawned at 2026-01-10T09:01:02Z"],
            "reasons": ["exact_match"],
            "references": [candidate.evidence_refs[0].model_dump(mode="json")],
            "original_file": "not_attempted",
            "slice_to_origin_link": "unverified",
            "stored_slice_families": [1],
            "failure": False,
            "verdict": "grounded",
            "verifier": "literal",
        }
    ]
    assert report.data["absence_findings"] == []
    assert report.status == 1


def test_workspace_replay_uses_same_portable_context_and_closes(tmp_path: Path) -> None:
    paths = build_tiny_case(tmp_path / "case")
    workspace = FakeWorkspace(paths)
    report = build_workspace_report(
        workspace, workspace.ref, counterfactual=False, run_id="workspace-run"
    )
    assert report.data["case_id"] == "tiny"
    assert report.data["run_id"] == "workspace-run"
    assert report.data["input"]["manifest_sha256"] == "sha256:portable"
    assert report.data["coverage"]["required_sources"] == [1]
    assert [claim["verdict"] for claim in report.data["claims"]] == [
        "unknown",
        "contradicted",
        "grounded",
        "inferred",
    ]
    assert workspace.context is not None
    assert workspace.context.closed
    assert workspace.checks == [workspace.ref.case_id, workspace.ref.case_id]
    assert not (tmp_path / "report.json").exists()


def test_workspace_rejects_absence_candidate_and_closes(tmp_path: Path) -> None:
    paths = build_tiny_case(tmp_path / "case")
    workspace = FakeWorkspace(paths)
    claims = ClaimBatch.model_validate_json(paths["claims"].read_text()).claims
    absence = next(claim for claim in claims if claim.predicate == "absence")
    with pytest.raises(VeridirError) as exc:
        build_workspace_report(
            workspace,
            workspace.ref,
            counterfactual=False,
            run_id="invalid-candidate",
            candidate_claim=absence,
        )
    assert exc.value.code == "CLAIM_SCHEMA_ERROR"
    assert workspace.context is not None
    assert workspace.context.closed
    assert workspace.checks == [workspace.ref.case_id]


def test_workspace_independent_association_stays_inferred(tmp_path: Path) -> None:
    paths = build_tiny_case(tmp_path / "case")
    workspace = FakeWorkspace(paths)
    candidate = next(
        claim.model_copy(update={"text": "Independent association proposed after archival"})
        for claim in ClaimBatch.model_validate_json(paths["claims"].read_text()).claims
        if claim.predicate == "association"
    ).identified()
    report = build_workspace_report(
        workspace,
        workspace.ref,
        counterfactual=False,
        run_id="association-candidate",
        candidate_claim=candidate,
    )
    assert len(report.data["claims"]) == 1
    assert report.data["claims"][0]["verdict"] == "inferred"
    assert report.data["claims"][0]["verifier"] == "model_semantic"
    assert report.data["provider"]["kind"] == "manual"
    assert report.data["absence_findings"] == []
