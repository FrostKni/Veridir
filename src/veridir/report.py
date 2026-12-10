import hashlib
import platform
import sqlite3
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from veridir import __version__
from veridir.absence import evaluate_absence
from veridir.canonical import canonical_bytes
from veridir.errors import VeridirError
from veridir.literal import verify_literal
from veridir.manifest import bind_manifest, load_manifest
from veridir.models import Claim, ClaimEvaluation
from veridir.mulder import load_case, stable_file_fingerprint
from veridir.output import atomic_report, safe_output_target
from veridir.providers.manual import ManualProvider
from veridir.providers.openai_compatible import OpenAICompatibleProvider

SCHEMA_VERSION = "veridir.report/1"


def exit_for_error(error: VeridirError) -> int:
    if error.code in {"OUTPUT_UNSAFE", "OUTPUT_UNWRITABLE"}:
        return 5
    if error.code.startswith("provider_") or error.code == "context_limit_exceeded":
        return 4
    return 3


def unknown_evaluation(claim: Claim, reason: str) -> ClaimEvaluation:
    predicate = claim.predicate if claim.predicate != "absence" else "absence"
    return ClaimEvaluation(
        claim_id=claim.identified().claim_id,
        finding_id=claim.finding_id,
        predicate=predicate,
        verifier="model_semantic" if claim.source == "model" else "literal",
        verdict="unknown",
        reasons=[reason],
        references=claim.evidence_refs,
    )


def verify_case(
    case_db: Path,
    audit_jsonl: Path,
    out: Path,
    provider: str = "manual",
    claims: Path | None = None,
    base_url: str | None = None,
    model_name: str | None = None,
    manifest: Path | None = None,
    run_id: str | None = None,
    counterfactual: bool = False,
) -> int:
    if provider == "openai-compatible" and (not base_url or not model_name):
        raise VeridirError("provider_incompatible", "Explicit base URL and model name required")
    if provider != "openai-compatible" and (base_url or model_name):
        raise VeridirError(
            "provider_incompatible", "Manual provider must not inherit remote configuration"
        )
    if not case_db.is_file():
        raise VeridirError("CASE_NOT_FOUND", "Case database not found")
    if not audit_jsonl.is_file():
        raise VeridirError("AUDIT_NOT_FOUND", "Audit log not found")
    bundle = load_case(case_db, audit_jsonl)
    try:
        protected = [case_db, audit_jsonl]
        case_manifest = bind_manifest(load_manifest(manifest), bundle)
        manifest_hash = stable_file_fingerprint(manifest)[0] if manifest is not None else None
        if manifest is not None:
            protected.append(manifest)
        evidence_roots = case_manifest.evidence_roots if case_manifest else []
        safe_output_target(out, protected, evidence_roots)
        manual = ManualProvider.from_path(claims, bundle)
        if provider == "manual":
            result = manual.extract(bundle)
        else:
            if base_url is None or model_name is None:
                raise AssertionError("provider configuration checked above")
            extractor = OpenAICompatibleProvider(base_url, model_name)
            result = extractor.extract_with_candidates(
                bundle, [claim for claim in manual.claims if claim.predicate == "association"]
            )
        evaluations: list[ClaimEvaluation] = []
        absence_results = []
        provided = {claim.claim_id for claim in result.claims}
        candidates = sorted(
            {claim.claim_id: claim for claim in [*manual.claims, *result.claims]}.values(),
            key=lambda item: item.claim_id,
        )
        for claim in candidates:
            if claim.source == "model" and claim.claim_id not in provided:
                continue
            if claim.predicate == "absence":
                absence_results.append(evaluate_absence(claim, bundle, case_manifest))
                continue
            try:
                evaluations.append(verify_literal(claim, bundle))
            except (ValueError, VeridirError) as exc:
                if isinstance(exc, VeridirError) and exc.code == "INPUT_CHANGED":
                    raise
                evaluations.append(unknown_evaluation(claim, "locator_validation_failed"))
        bundle.update_case_digest()
        claim_data = sorted(
            (item.model_dump(mode="json") for item in evaluations),
            key=lambda item: item["claim_id"],
        )
        absence_data = sorted(
            (item.model_dump(mode="json") for item in absence_results),
            key=lambda item: item["claim_id"],
        )
        all_unknown = sum(item["verdict"] == "unknown" for item in claim_data)
        all_unknown += sum(item["verdict"] == "unknown" for item in absence_data)
        all_failed = sum(item.get("failure", False) for item in claim_data)
        verdict_counts: dict[str, int] = {}
        for item in claim_data:
            verdict = item["verdict"]
            verdict_counts[verdict] = verdict_counts.get(verdict, 0) + 1
        prompt_bytes = result.request_digest.encode() if result.request_digest else b""
        provider_config = canonical_bytes(
            {"kind": result.kind, "requested_model": result.requested_model, "base_origin": None}
        )
        request_id = hashlib.sha256(
            bundle.logical_case_digest.encode()
            + SCHEMA_VERSION.encode()
            + prompt_bytes
            + provider_config
        ).hexdigest()
        result_id = hashlib.sha256(
            request_id.encode()
            + canonical_bytes([claim.model_dump(exclude_none=False) for claim in result.claims])
            + canonical_bytes(claim_data)
        ).hexdigest()
        report: dict[str, Any] = {
            "schema_version": SCHEMA_VERSION,
            "project": "VERIDIR",
            "project_version": __version__,
            "run_id": run_id or request_id,
            "request_id": request_id,
            "result_id": result_id,
            "run_status": "degraded"
            if all_unknown or all_failed or result.extraction_failed
            else "complete",
            "case_id": bundle.case_id,
            "generated_at": datetime.now(UTC).isoformat(),
            "input": {
                "case_db_sha256": bundle.case_db_sha256,
                "audit_sha256": bundle.audit_sha256,
                "manifest_sha256": manifest_hash,
                "logical_case_digest": bundle.logical_case_digest,
            },
            "provider": {
                "kind": provider,
                "request_digest": result.request_digest,
                "raw_response_digest": result.raw_response_digest,
                "requested_model": result.requested_model,
                "returned_model": result.returned_model,
                "extracted": result.extracted,
                "empty": result.empty,
                "extraction_failed": result.extraction_failed,
            },
            "coverage": {
                "state": "complete" if case_manifest else "unknown",
                "counts": {"sources": len(bundle.sources), "findings": len(bundle.findings)},
                "required_sources": [item.source_id for item in case_manifest.required_sources]
                if case_manifest
                else [],
                "missing_sources": sorted(
                    {sid for item in absence_data for sid in item["missing_sources"]}
                ),
                "failed_sources": sorted(
                    {sid for item in absence_data for sid in item["failed_sources"]}
                ),
                "slice_to_origin_link": "unverified",
            },
            "claims": claim_data,
            "absence_findings": absence_data,
            "warnings": bundle.load_warnings,
            "summary": {
                "verdict_counts": verdict_counts,
                "unknown_evaluation_count": all_unknown,
                "failed_evaluation_count": all_failed,
                "unsupported_negative_rate": "not_applicable",
                "independent_corroboration_claimed": False,
            },
            "counterfactual": {"evaluated": False},
            "runtime": {
                "python": platform.python_version(),
                "sqlite": sqlite3.sqlite_version,
                "package_version": __version__,
            },
        }
        if counterfactual:
            from veridir.baseline import run_counterfactuals

            report["counterfactual"] = run_counterfactuals(bundle, manual.claims, case_manifest)
        atomic_report(out, canonical_bytes(report) + b"\n", protected, evidence_roots)
        return int(report["run_status"] == "degraded")
    finally:
        bundle.close()
