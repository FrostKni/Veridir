from __future__ import annotations

import hashlib
import json
import shutil
import socket
from pathlib import Path

import pytest
from click.testing import CliRunner

from veridir.benchmark import run_benchmark
from veridir.cli import cli
from veridir.errors import VeridirError

FIXTURE = Path(__file__).parent / "fixtures" / "benchmarks" / "tiny-v1" / "spec.json"


def _spec(tmp_path: Path) -> tuple[Path, dict]:
    root = tmp_path / "corpus"
    shutil.copytree(FIXTURE.parent, root)
    path = root / "spec.json"
    return path, json.loads(path.read_text())


def _invoke(spec: Path, out: Path):
    return CliRunner().invoke(cli, ["benchmark", "--spec", str(spec), "--out", str(out)])


def _tree_hashes(root: Path) -> dict[str, str]:
    return {
        str(path.relative_to(root)): hashlib.sha256(path.read_bytes()).hexdigest()
        for path in root.rglob("*")
        if path.is_file()
    }


def _case(root: Path, entry_id: str = "grounded-literal") -> Path:
    return root / entry_id / "case.db"


def test_expected_unknown_and_degraded_match_exits_zero(tmp_path: Path) -> None:
    spec, data = _spec(tmp_path)
    assert any(
        expected["expected_verdict"] == "unknown"
        for case in data["cases"]
        for expected in case["expected"]["claim_evaluations"]
        + case["expected"]["absence_evaluations"]
    )
    result = _invoke(spec, tmp_path / "result.json")
    assert result.exit_code == 0, result.output
    report = json.loads((tmp_path / "result.json").read_text())
    assert report["expected_mismatches"] == 0
    assert report["unknown"] == 1
    assert report["expected_unknown"] == 1
    assert report["unexpected_unknown"] == 0
    assert report["case_mismatches"] == []
    assert report["ignored_benign_attributes"] == 2
    assert report["case_results"]["missing-original"]["input"]["manifest_sha256"]
    assert report["case_results"]["incomplete-absence"]["case_match"] is True
    assert "accuracy" not in (tmp_path / "result.json").read_text()


def test_shipped_cli_corpus_is_independently_pinned_and_unchanged(tmp_path: Path) -> None:
    before = _tree_hashes(FIXTURE.parent)
    result = _invoke(FIXTURE.resolve(), tmp_path / "result.json")
    assert result.exit_code == 0, result.output
    assert _tree_hashes(FIXTURE.parent) == before


def test_injected_bad_expectation_is_not_ground_truth(tmp_path: Path) -> None:
    spec, data = _spec(tmp_path)
    data["cases"][0]["expected"]["claim_evaluations"][0]["expected_verdict"] = "contradicted"
    spec.write_text(json.dumps(data))
    result = _invoke(spec, tmp_path / "result.json")
    assert result.exit_code == 1
    report = json.loads((tmp_path / "result.json").read_text())
    assert report["expected_mismatches"] == 1
    assert data["cases"][0]["id"] in report["case_mismatches"]


def test_unexpected_unknown_and_extra_verdict_are_mismatches(tmp_path: Path) -> None:
    spec, data = _spec(tmp_path)
    data["cases"][0]["expected"]["claim_evaluations"] = []
    spec.write_text(json.dumps(data))
    report = run_benchmark(spec)
    assert report["expected_mismatches"] == 0
    assert report["unexpected_unknown"] == 0
    assert report["case_results"]["grounded-literal"]["unexpected_verdicts"]
    assert "grounded-literal" in report["case_mismatches"]


def test_missing_audit_and_bad_expected_ids_error(tmp_path: Path) -> None:
    spec, data = _spec(tmp_path)
    Path(spec.parent / data["cases"][0]["audit_jsonl"]).unlink()
    with pytest.raises(VeridirError) as missing:
        run_benchmark(spec)
    assert missing.value.code == "AUDIT_NOT_FOUND"
    assert _invoke(spec, tmp_path / "report.json").exit_code == 3

    spec, data = _spec(tmp_path / "bad-verdict")
    data["cases"][0]["expected"]["claim_evaluations"][0]["expected_verdict"] = "banana"
    spec.write_text(json.dumps(data))
    assert _invoke(spec, tmp_path / "bad.json").exit_code == 3

    spec, data = _spec(tmp_path / "bad-case")
    data["cases"][0]["case_id"] = "not-the-case"
    spec.write_text(json.dumps(data))
    report = run_benchmark(spec)
    assert report["case_results"]["grounded-literal"]["case_error"] == "CASE_ID_MISMATCH"
    assert "grounded-literal" in report["case_mismatches"]

    spec, data = _spec(tmp_path / "duplicate")
    expected = data["cases"][0]["expected"]["claim_evaluations"]
    expected.insert(0, dict(expected[0]))
    spec.write_text(json.dumps(data))
    assert _invoke(spec, tmp_path / "duplicate.json").exit_code == 3


def test_repeated_mulder_case_id_keeps_path_specific_results(tmp_path: Path) -> None:
    report = run_benchmark(FIXTURE.resolve())
    grounded = report["case_results"]["grounded-literal"]
    contradiction = report["case_results"]["evidence-contradiction"]
    assert grounded["case_id"] == contradiction["case_id"] == "tiny"
    assert grounded["input"]["case_db_sha256"] != contradiction["input"]["case_db_sha256"]
    for entry_id in ("grounded-literal", "unsupported-observation", "evidence-contradiction"):
        result = report["case_results"][entry_id]
        assert len(result["expected_rows"]) == 1
        assert result["expected_rows"][0]["kind"] == "claim"
        assert result["expected_rows"][0]["claim_id"].startswith("sha256:")
        assert result["case_match"] is True


def test_zero_expected_rows_requires_explicit_degraded_reason(tmp_path: Path) -> None:
    spec, data = _spec(tmp_path)
    data["cases"][0]["claims"] = "no-claims/claims.json"
    data["cases"][0]["expected"] = {
        "claim_evaluations": [],
        "absence_evaluations": [],
        "min_missing_sources": [],
        "run_status": "complete",
    }
    spec.write_text(json.dumps(data))
    report = run_benchmark(spec)
    result = report["case_results"]["grounded-literal"]
    assert result["case_match"] is False

    data["cases"][0]["expected"]["run_status"] = "degraded"
    spec.write_text(json.dumps(data))
    report = run_benchmark(spec)
    assert "no_evaluable_claims" in report["case_results"]["grounded-literal"]["reasons"]
    assert report["case_results"]["grounded-literal"]["case_match"] is True


def test_coverage_must_contain_expected_missing_ids_and_allow_author_missing(
    tmp_path: Path,
) -> None:
    spec, data = _spec(tmp_path)
    data["cases"][0]["expected"]["min_missing_sources"] = [404]
    spec.write_text(json.dumps(data))
    report = run_benchmark(spec)
    assert report["coverage_mismatches"] == 1
    assert report["case_results"]["grounded-literal"]["case_match"] is False


def test_bad_shapes_and_input_escapes_are_schema_errors(tmp_path: Path) -> None:
    for mutation in (
        lambda data: data["cases"][0].pop("manifest"),
        lambda data: data["cases"][0].update(case_db="../escape.db"),
        lambda data: data.update(accuracy=1),
        lambda data: data["cases"].append(dict(data["cases"][0])),
    ):
        spec, data = _spec(tmp_path / str(len(list(tmp_path.iterdir()))))
        mutation(data)
        spec.write_text(json.dumps(data))
        assert _invoke(spec, tmp_path / "bad.json").exit_code == 3
    assert _invoke(Path("relative.json"), tmp_path / "bad.json").exit_code == 2


def test_output_collision_is_verify_compatible_exit_five(tmp_path: Path) -> None:
    spec, data = _spec(tmp_path)
    out = _case(spec.parent)
    assert _invoke(spec, out).exit_code == 5


def test_manual_benchmark_opens_no_network_socket(monkeypatch: pytest.MonkeyPatch) -> None:
    def refused(*args, **kwargs):
        raise AssertionError("benchmark must not open a provider socket")

    monkeypatch.setattr(socket, "create_connection", refused)
    assert run_benchmark(FIXTURE.resolve())["expected_mismatches"] == 0
