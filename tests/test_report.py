import json
import os
from pathlib import Path

import pytest
from click.testing import CliRunner

from tests.fixture_case import build_tiny_case
from veridir.cli import cli
from veridir.errors import VeridirError
from veridir.output import atomic_report
from veridir.report import verify_case


def test_atomic_output_refuses_case_and_hardlinked_audit(tmp_path: Path) -> None:
    paths = build_tiny_case(tmp_path / "case")
    for target in [paths["case"], paths["audit"]]:
        with pytest.raises(VeridirError) as exc:
            atomic_report(target, b"{}", [paths["case"], paths["audit"]])
        assert exc.value.code == "OUTPUT_UNSAFE"
    hardlink = tmp_path / "hardlink.json"
    os.link(paths["audit"], hardlink)
    with pytest.raises(VeridirError, match="OUTPUT_UNSAFE"):
        atomic_report(hardlink, b"{}", [paths["case"], paths["audit"]])


def test_atomic_output_is_mode_0600_and_refuses_evidence_root(tmp_path: Path) -> None:
    paths = build_tiny_case(tmp_path / "case")
    output = tmp_path / "out" / "report.json"
    atomic_report(output, b'{"ok":true}\n', [paths["case"], paths["audit"]])
    assert output.stat().st_mode & 0o777 == 0o600
    with pytest.raises(VeridirError, match="OUTPUT_UNSAFE"):
        atomic_report(
            paths["case"].parent / "report.json",
            b"{}",
            [paths["case"]],
            [paths["case"].parent],
        )


def test_cli_emits_expected_verdicts_without_global_accuracy(tmp_path: Path) -> None:
    paths = build_tiny_case(tmp_path / "case")
    out = tmp_path / "report.json"
    status = verify_case(
        case_db=paths["case"],
        audit_jsonl=paths["audit"],
        out=out,
        provider="manual",
        claims=paths["claims"],
        manifest=paths["manifest"],
    )
    assert status == 1
    report = json.loads(out.read_text())
    assert report["schema_version"] == "veridir.report/1"
    assert report["provider"]["kind"] == "manual"
    assert report["summary"]["independent_corroboration_claimed"] is False
    assert report["summary"]["verdict_counts"]["grounded"] == 1
    assert report["summary"]["verdict_counts"]["inferred"] == 1
    assert report["summary"]["verdict_counts"]["contradicted"] == 1
    assert report["summary"]["verdict_counts"]["unknown"] == 1
    assert report["absence_findings"][0]["coverage_status"] == "complete"
    assert "accuracy" not in out.read_text()
    assert report["run_id"] == json.loads(out.read_text())["run_id"]


def test_semantic_ids_are_stable_and_material_inputs_change_result(tmp_path: Path) -> None:
    paths = build_tiny_case(tmp_path / "case")
    kwargs = dict(
        case_db=paths["case"],
        audit_jsonl=paths["audit"],
        provider="manual",
        claims=paths["claims"],
        manifest=paths["manifest"],
    )
    first = tmp_path / "first.json"
    second = tmp_path / "second.json"
    verify_case(out=first, **kwargs)
    verify_case(out=second, **kwargs)
    left, right = json.loads(first.read_text()), json.loads(second.read_text())
    assert left["run_id"] == right["run_id"]
    assert left["result_id"] == right["result_id"]
    assert left["input"]["logical_case_digest"] == right["input"]["logical_case_digest"]
    first_saved = json.loads(first.read_text())
    second_saved = json.loads(second.read_text())
    first_saved.pop("generated_at")
    second_saved.pop("generated_at")
    assert first_saved == second_saved
    manifest = json.loads(paths["manifest"].read_text())
    manifest["collection_scope"]["description"] = "Materially changed collection scope"
    paths["manifest"].write_text(json.dumps(manifest))
    third = tmp_path / "third.json"
    verify_case(out=third, **kwargs)
    changed = json.loads(third.read_text())
    assert left["run_id"] != changed["run_id"]
    assert left["result_id"] != changed["result_id"]


def test_cli_input_and_output_exit_codes(tmp_path: Path) -> None:
    runner = CliRunner()
    out = tmp_path / "report.json"
    missing = runner.invoke(
        cli,
        [
            "verify",
            "--case",
            str(tmp_path / "no.db"),
            "--audit",
            str(tmp_path / "no.jsonl"),
            "--out",
            str(out),
        ],
    )
    assert missing.exit_code == 3
    assert "CASE_NOT_FOUND" in missing.output
    malformed = runner.invoke(cli, ["verify", "--out", str(out)])
    assert malformed.exit_code == 2


def test_real_cli_contrafactual_report_and_compatible_degraded_exit(tmp_path: Path) -> None:
    output = tmp_path / "report.json"
    inputs = build_tiny_case(tmp_path / "fixtures")
    runner = CliRunner()
    before = paths_bytes(inputs)
    result = runner.invoke(
        cli,
        [
            "verify",
            "--case",
            str(inputs["case"]),
            "--audit",
            str(inputs["audit"]),
            "--claims",
            str(inputs["claims"]),
            "--manifest",
            str(inputs["manifest"]),
            "--out",
            str(output),
            "--counterfactual",
        ],
    )
    assert result.exit_code == 1, result.output
    report = json.loads(output.read_text())
    assert report["counterfactual"]["metrics"]["nuisance_invariance_rate"] == 1.0
    assert paths_bytes(inputs) == before


def paths_bytes(paths: dict[str, Path]) -> dict[str, bytes]:
    return {key: path.read_bytes() for key, path in paths.items()}


def test_missing_audit_and_provider_and_output_exit_statuses(tmp_path: Path) -> None:
    paths = build_tiny_case(tmp_path / "case")
    runner = CliRunner()
    missing_audit = runner.invoke(
        cli,
        [
            "verify",
            "--case",
            str(paths["case"]),
            "--audit",
            str(tmp_path / "missing.jsonl"),
            "--out",
            str(tmp_path / "out.json"),
        ],
    )
    assert missing_audit.exit_code == 3
    output_unsafe = runner.invoke(
        cli,
        [
            "verify",
            "--case",
            str(paths["case"]),
            "--audit",
            str(paths["audit"]),
            "--claims",
            str(paths["claims"]),
            "--out",
            str(paths["case"]),
        ],
    )
    assert output_unsafe.exit_code == 5
    provider = runner.invoke(
        cli,
        [
            "verify",
            "--case",
            str(paths["case"]),
            "--audit",
            str(paths["audit"]),
            "--claims",
            str(paths["claims"]),
            "--provider",
            "openai-compatible",
            "--base-url",
            "https://key@api.example.invalid",
            "--model-name",
            "x",
            "--out",
            str(tmp_path / "provider.json"),
        ],
    )
    assert provider.exit_code == 4


def test_claim_input_cannot_be_output_or_parent_symlinked(tmp_path: Path) -> None:
    paths = build_tiny_case(tmp_path / "case")
    original = paths["claims"].read_bytes()
    for target in [paths["claims"], tmp_path / "claims-hardlink.json"]:
        if target != paths["claims"]:
            target.hardlink_to(paths["claims"])
        with pytest.raises(VeridirError) as exc:
            atomic_report(target, b"replacement", [paths["claims"]])
        assert exc.value.code == "OUTPUT_UNSAFE"
    linked_parent = tmp_path / "linked-parent"
    linked_parent.symlink_to(paths["case"].parent, target_is_directory=True)
    with pytest.raises(VeridirError, match="OUTPUT_UNSAFE"):
        atomic_report(linked_parent / "report.json", b"no", [paths["case"]])
    assert paths["claims"].read_bytes() == original


def test_coverage_tracks_missing_and_failed_actual_sources(tmp_path: Path) -> None:
    paths = build_tiny_case(tmp_path / "case")
    manifest_data = json.loads(paths["manifest"].read_text())
    manifest_data["required_sources"].append({"source_id": 404, "host_scope": "missing-host"})
    manifest_data["hosts"].append("missing-host")
    paths["manifest"].write_text(json.dumps(manifest_data))
    status = verify_case(
        case_db=paths["case"],
        audit_jsonl=paths["audit"],
        out=tmp_path / "partial.json",
        provider="manual",
        claims=paths["claims"],
        manifest=paths["manifest"],
    )
    report = json.loads((tmp_path / "partial.json").read_text())
    assert status == 1
    assert report["run_status"] == "degraded"
    assert report["coverage"]["state"] == "unknown"
    assert report["coverage"]["missing_sources"] == [404]
    assert report["coverage"]["failed_sources"] == []


def test_disallowed_output_does_not_change_input(tmp_path: Path) -> None:
    paths = build_tiny_case(tmp_path / "case")
    before = paths["case"].read_bytes()
    with pytest.raises(VeridirError, match="OUTPUT_UNSAFE"):
        verify_case(
            case_db=paths["case"],
            audit_jsonl=paths["audit"],
            out=paths["case"],
            provider="manual",
            claims=paths["claims"],
        )
    assert paths["case"].read_bytes() == before
