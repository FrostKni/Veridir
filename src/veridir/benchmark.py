from __future__ import annotations

import os
import stat
import tempfile
from pathlib import Path
from typing import Any, Literal

from pydantic import Field, ValidationError

from veridir.canonical import canonical_bytes
from veridir.errors import VeridirError
from veridir.models import StrictModel
from veridir.output import _open_chain, atomic_report
from veridir.report import verify_case
from veridir.strict_json import loads_value

_VERDICT = Literal["grounded", "inferred", "contradicted", "unsupported", "unknown"]
_LIMITS = {
    "case_db": 1024 * 1024 * 1024,
    "audit_jsonl": 256 * 1024 * 1024,
    "claims": 256 * 1024 * 1024,
    "manifest": 256 * 1024 * 1024,
}


class ExpectedEvaluation(StrictModel):
    claim_id: str = Field(min_length=1)
    expected_verdict: _VERDICT


class Expectation(StrictModel):
    claim_evaluations: list[ExpectedEvaluation] | None
    absence_evaluations: list[ExpectedEvaluation] | None
    min_missing_sources: list[int]
    run_status: Literal["complete", "degraded"]


class BenchmarkCase(StrictModel):
    id: str = Field(min_length=1, max_length=200)
    case_id: str = Field(min_length=1)
    case_db: str = Field(min_length=1, max_length=4096)
    audit_jsonl: str = Field(min_length=1, max_length=4096)
    claims: str | None = Field(min_length=1, max_length=4096)
    manifest: str | None = Field(min_length=1, max_length=4096)
    expected: Expectation


class BenchmarkSpec(StrictModel):
    schema_version: Literal[1]
    benchmark_id: str = Field(min_length=1)
    name: str = Field(min_length=1)
    cases: list[BenchmarkCase] = Field(min_length=1)
    ignored_benign_attributes: int = Field(default=0, ge=0)


def _read_spec(path: Path) -> BenchmarkSpec:
    if not path.is_absolute():
        raise VeridirError("BENCHMARK_SCHEMA_ERROR", "Benchmark spec must be absolute")
    parent, _ = _open_chain(path.parent)
    try:
        descriptor = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=parent)
    except OSError as exc:
        raise VeridirError("BENCHMARK_NOT_FOUND", "Benchmark spec is unavailable") from exc
    finally:
        os.close(parent)
    with os.fdopen(descriptor, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid():
            raise VeridirError("INPUT_UNSAFE", "Benchmark spec must be a regular local file")
        data = stream.read(1024 * 1024 + 1)
    if len(data) > 1024 * 1024:
        raise VeridirError("BENCHMARK_LIMIT_EXCEEDED", "Benchmark spec exceeds 1 MiB")
    try:
        return BenchmarkSpec.model_validate(loads_value(data.decode("utf-8")))
    except (UnicodeError, ValidationError, VeridirError) as exc:
        raise VeridirError(
            "BENCHMARK_SCHEMA_ERROR", "Benchmark spec does not match schema 1"
        ) from exc


def _input(root: Path, value: str | None, kind: str) -> Path | None:
    if value is None:
        return None
    path = Path(value)
    if path.is_absolute() or ".." in path.parts:
        raise VeridirError("BENCHMARK_SCHEMA_ERROR", "Input must be a relative path below the spec")
    path = root / path
    parent, _ = _open_chain(path.parent)
    try:
        try:
            descriptor = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=parent)
        except FileNotFoundError:
            raise VeridirError(
                "CASE_NOT_FOUND"
                if kind == "case_db"
                else "AUDIT_NOT_FOUND"
                if kind == "audit_jsonl"
                else "INPUT_NOT_FOUND",
                "Benchmark input is missing",
            ) from None
        except OSError as exc:
            raise VeridirError("INPUT_UNSAFE", "Benchmark input is not a regular file") from exc
    finally:
        os.close(parent)
    with os.fdopen(descriptor, "rb"):
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid():
            raise VeridirError("INPUT_UNSAFE", "Benchmark input must be a regular local file")
        if info.st_size > _LIMITS[kind]:
            raise VeridirError("BENCHMARK_LIMIT_EXCEEDED", "Benchmark input exceeds its size limit")
    return path


def _rows(report: dict[str, Any], kind: str) -> dict[tuple[str, str], str]:
    key = "claims" if kind == "claim" else "absence_findings"
    found: dict[tuple[str, str], str] = {}
    for row in report[key]:
        locator = (kind, row["claim_id"])
        if locator in found:
            raise VeridirError("REPORT_IDENTITY_CONFLICT", "Report contains a duplicate evaluation")
        found[locator] = row["verdict"]
    return found


def _evaluate(case: BenchmarkCase, report: dict[str, Any]) -> dict[str, Any]:
    claims, absences = _rows(report, "claim"), _rows(report, "absence")
    expected_claims = case.expected.claim_evaluations or []
    expected_absences = case.expected.absence_evaluations or []
    expected: dict[tuple[str, str], str] = {}
    for kind, rows in (("claim", expected_claims), ("absence", expected_absences)):
        for row in rows:
            locator = (kind, row.claim_id)
            if locator in expected:
                raise VeridirError(
                    "BENCHMARK_SCHEMA_ERROR", "Duplicate expected evaluation locator"
                )
            expected[locator] = row.expected_verdict
    expected_rows = [{"kind": kind, "claim_id": claim_id} for kind, claim_id in expected]
    actual = claims | absences
    matches = sorted(locator for locator in expected if actual.get(locator) == expected[locator])
    mismatches = sorted(locator for locator in expected if actual.get(locator) != expected[locator])
    extras = sorted(set(actual) - set(expected))
    unexpected_unknowns = [locator for locator in extras if actual[locator] == "unknown"]
    unexpected_verdicts = [locator for locator in extras if actual[locator] != "unknown"]
    actual_missing = set(report["coverage"]["missing_sources"])
    expected_missing = set(case.expected.min_missing_sources)
    coverage_match = expected_missing <= actual_missing
    no_rows = not expected
    no_row_reason = "no_evaluable_claims" in report["warnings"]
    status_match = report["run_status"] == case.expected.run_status
    zero_rows_match = not no_rows or (report["run_status"] == "degraded" and no_row_reason)
    reasons = report["warnings"] if no_rows else []
    case_match = not mismatches and not unexpected_verdicts and coverage_match and status_match
    case_match = case_match and zero_rows_match
    if report["case_id"] != case.case_id:
        return {
            "case_match": False,
            "case_error": "CASE_ID_MISMATCH",
            "expected_rows": expected_rows,
            "reasons": reasons,
        }
    return {
        "case_match": case_match,
        "case_error": None,
        "case_id": report["case_id"],
        "input": {
            "case_db_sha256": report["input"]["case_db_sha256"],
            "audit_sha256": report["input"]["audit_sha256"],
            "manifest_sha256": report["input"]["manifest_sha256"],
        },
        "run_status": report["run_status"],
        "expected_rows": expected_rows,
        "expected_match_rows": [{"kind": kind, "claim_id": claim_id} for kind, claim_id in matches],
        "expected_mismatch_rows": [
            {"kind": kind, "claim_id": claim_id} for kind, claim_id in mismatches
        ],
        "unexpected_unknowns": [
            {"kind": kind, "claim_id": claim_id} for kind, claim_id in unexpected_unknowns
        ],
        "unexpected_verdicts": [
            {"kind": kind, "claim_id": claim_id} for kind, claim_id in unexpected_verdicts
        ],
        "unknown": sum(row["verdict"] == "unknown" for row in report["claims"])
        + sum(row["verdict"] == "unknown" for row in report["absence_findings"]),
        "expected_unknown": sum(verdict == "unknown" for verdict in expected.values()),
        "unexpected_unknown": len(unexpected_unknowns),
        "coverage_match": coverage_match,
        "missing_sources": sorted(actual_missing),
        "reasons": reasons,
    }


def run_benchmark(spec_path: Path) -> dict[str, Any]:
    """Evaluate an independently authored corpus without producing scores or provider calls."""
    spec = _read_spec(spec_path)
    if len({case.id for case in spec.cases}) != len(spec.cases):
        raise VeridirError("BENCHMARK_SCHEMA_ERROR", "Benchmark case IDs must be unique")
    results: dict[str, dict[str, Any]] = {}
    for case in spec.cases:
        case_db = _input(spec_path.parent, case.case_db, "case_db")
        audit = _input(spec_path.parent, case.audit_jsonl, "audit_jsonl")
        claims = _input(spec_path.parent, case.claims, "claims")
        manifest = _input(spec_path.parent, case.manifest, "manifest")
        assert case_db is not None and audit is not None
        with tempfile.TemporaryDirectory(prefix="veridir-benchmark-") as temp:
            output = Path(temp) / "report.json"
            try:
                verify_case(case_db, audit, output, claims=claims, manifest=manifest)
            except VeridirError as exc:
                results[case.id] = {"case_match": False, "case_error": exc.code}
                continue
            report = loads_value(output.read_text(encoding="utf-8"))
        result = _evaluate(case, report)
        result["input"] = result.get("input", report["input"])
        result.setdefault("case_id", report["case_id"])
        results[case.id] = result
    matches = [case_id for case_id, result in results.items() if result["case_match"]]
    mismatches = [case_id for case_id, result in results.items() if not result["case_match"]]
    return {
        "schema_version": "veridir.benchmark/1",
        "benchmark_id": spec.benchmark_id,
        "name": spec.name,
        "case_matches": len(matches),
        "case_mismatches": mismatches,
        "expected_matches": sum(len(r.get("expected_match_rows", [])) for r in results.values()),
        "expected_mismatches": sum(
            len(r.get("expected_mismatch_rows", [])) for r in results.values()
        ),
        "unknown": sum(r.get("unknown", 0) for r in results.values()),
        "expected_unknown": sum(r.get("expected_unknown", 0) for r in results.values()),
        "unexpected_unknown": sum(r.get("unexpected_unknown", 0) for r in results.values()),
        "unexpected_verdict": sum(len(r.get("unexpected_verdicts", [])) for r in results.values()),
        "failed": sum(
            r.get("case_error") not in {None, "CASE_ID_MISMATCH"} for r in results.values()
        ),
        "coverage_mismatches": sum(r.get("coverage_match") is False for r in results.values()),
        "ignored_benign_attributes": spec.ignored_benign_attributes,
        "case_results": results,
    }


def write_benchmark(spec: Path, out: Path) -> int:
    parsed = _read_spec(spec)
    protected = [spec]
    for case in parsed.cases:
        for kind in ("case_db", "audit_jsonl", "claims", "manifest"):
            path = _input(spec.parent, getattr(case, kind), kind)
            if path is not None:
                protected.append(path)
    result = run_benchmark(spec)
    atomic_report(out, canonical_bytes(result) + b"\n", protected)
    return int(bool(result["case_mismatches"]))
