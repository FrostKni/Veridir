from __future__ import annotations

import hashlib
import platform
import sqlite3
from contextlib import AbstractContextManager
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any, Protocol
from urllib.parse import urlsplit

from pydantic import ValidationError

from veridir import __version__
from veridir.absence import evaluate_absence
from veridir.canonical import canonical_bytes, digest
from veridir.errors import VeridirError
from veridir.literal import verify_literal
from veridir.manifest import CaseManifest, bind_manifest, load_manifest
from veridir.models import CaseBundle, Claim, ClaimEvaluation
from veridir.mulder import load_case, stable_file_fingerprint
from veridir.output import atomic_report, safe_output_target
from veridir.providers.base import ClaimBatch, ProviderResult, canonical_claims
from veridir.providers.manual import ManualProvider
from veridir.providers.openai_compatible import OpenAICompatibleProvider
from veridir.strict_json import loads_value

if TYPE_CHECKING:
    from uuid import UUID


class SnapshotRef(Protocol):
    case_id: UUID
    snapshot_id: str


class SnapshotContext(Protocol):
    ref: SnapshotRef
    bundle: CaseBundle
    manifest: CaseManifest | None
    manifest_hash: str | None
    claims_bytes: bytes | None


class Workspace(Protocol):
    def assert_snapshot_current(self, ref: SnapshotRef) -> None: ...

    def open_snapshot(self, ref: SnapshotRef) -> AbstractContextManager[SnapshotContext]: ...


SCHEMA_VERSION = "veridir.report/1"


@dataclass(frozen=True)
class SubmittedReport:
    data: dict[str, Any]
    status: int
    _manifest: CaseManifest | None = field(default=None, compare=False, repr=False)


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


def build_verification_report(
    case_db: Path,
    audit_jsonl: Path,
    provider: str = "manual",
    claims: Path | None = None,
    base_url: str | None = None,
    model_name: str | None = None,
    manifest: Path | None = None,
    run_id: str | None = None,
    counterfactual: bool = False,
    out: Path = Path("report.json"),
) -> SubmittedReport:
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
        protected = [case_db, audit_jsonl] + ([claims] if claims else [])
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
        return evaluate_claim_set(
            bundle,
            manifest=case_manifest,
            manifest_hash=manifest_hash,
            result=result,
            manual=manual,
            counterfactual=counterfactual,
            run_id=run_id,
            schema_digest=digest(ClaimBatch.model_json_schema()),
            provider_origin=f"{urlsplit(base_url).scheme}://{urlsplit(base_url).netloc}"
            if base_url
            else None,
        )
    finally:
        bundle.close()


def evaluate_claim_set(
    bundle: CaseBundle,
    *,
    manifest: CaseManifest | None,
    manifest_hash: str | None,
    result: ProviderResult,
    manual: ManualProvider,
    counterfactual: bool,
    run_id: str | None,
    schema_digest: str,
    provider_origin: str | None,
    candidate_only: Claim | None = None,
) -> SubmittedReport:
    evaluations: list[ClaimEvaluation] = []
    absence_results = []
    if candidate_only is not None:
        if candidate_only.predicate not in {"observed", "association"}:
            raise VeridirError("CLAIM_SCHEMA_ERROR", "Candidate must be observed or association")
        candidate = canonical_claims([candidate_only], bundle)[0]
        result = result.model_copy(update={"claims": [candidate]})
        candidates = [candidate]
    else:
        candidates = sorted(
            {claim.claim_id: claim for claim in [*manual.claims, *result.claims]}.values(),
            key=lambda item: item.claim_id,
        )
    provided = {claim.claim_id for claim in result.claims}
    for claim in candidates:
        if claim.source == "model" and claim.claim_id not in provided:
            continue
        if claim.predicate == "absence":
            absence_results.append(evaluate_absence(claim, bundle, manifest))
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
    prompt_bytes = result.prompt_bytes or b""
    provider_config = canonical_bytes(
        {
            "kind": result.kind,
            "requested_model": result.requested_model,
            "schema": SCHEMA_VERSION,
            "manifest": manifest.model_dump(mode="json") if manifest else None,
            "manual_candidates": sorted(
                (claim.model_dump(mode="json") for claim in manual.claims),
                key=lambda claim: claim["claim_id"],
            ),
            "origin": provider_origin,
        }
    )
    request_id = hashlib.sha256(
        bundle.logical_case_digest.encode()
        + SCHEMA_VERSION.encode()
        + prompt_bytes
        + provider_config
    ).hexdigest()
    coverage_unknown = not absence_data or any(
        item["coverage_status"] != "complete" for item in absence_data
    )
    missing_sources = sorted(
        ({item.source_id for item in manifest.required_sources} if manifest else set())
        - set(bundle.sources)
    )
    failed_sources = sorted({sid for item in absence_data for sid in item["failed_sources"]})
    result_id = hashlib.sha256(
        request_id.encode()
        + canonical_bytes([claim.model_dump(exclude_none=False) for claim in result.claims])
        + (result.response_bytes or b"")
        + canonical_bytes(claim_data)
        + canonical_bytes(absence_data)
    ).hexdigest()
    report: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "project": "VERIDIR",
        "project_version": __version__,
        "run_id": run_id or request_id,
        "request_id": request_id,
        "result_id": result_id,
        "run_status": "degraded"
        if all_unknown
        or all_failed
        or result.extraction_failed
        or result.kind == "openai-compatible"
        and result.empty > 0
        or not claim_data
        and not absence_data
        or coverage_unknown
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
            "kind": result.kind,
            "request_digest": result.request_digest,
            "raw_response_digest": result.raw_response_digest,
            "schema_digest": schema_digest,
            "origin": provider_origin,
            "requested_model": result.requested_model,
            "returned_model": result.returned_model,
            "extracted": result.extracted,
            "empty": result.empty,
            "extraction_failed": result.extraction_failed,
            "candidate_total": result.candidate_total,
            "missing_candidates": sorted(
                {
                    claim.finding_id
                    for claim in manual.claims
                    if claim.predicate == "association" and claim.finding_id
                }
                - {claim.finding_id for claim in result.claims if claim.finding_id}
            )
            if result.kind == "openai-compatible"
            else [],
        },
        "coverage": {
            "state": "unknown" if coverage_unknown else "complete",
            "counts": {"sources": len(bundle.sources), "findings": len(bundle.findings)},
            "required_sources": [item.source_id for item in manifest.required_sources]
            if manifest
            else [],
            "missing_sources": missing_sources,
            "failed_sources": failed_sources,
            "slice_to_origin_link": "unverified",
        },
        "claims": claim_data,
        "absence_findings": absence_data,
        "warnings": bundle.load_warnings
        + (["no_evaluable_claims"] if not claim_data and not absence_data else []),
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

        report["counterfactual"] = run_counterfactuals(bundle, manual.claims, manifest)
    from veridir.mulder import assert_input_unchanged

    assert_input_unchanged(bundle, verify_bytes=True)
    return SubmittedReport(
        data=report, status=int(report["run_status"] == "degraded"), _manifest=manifest
    )


def build_workspace_report(
    workspace: Workspace,
    ref: SnapshotRef,
    *,
    counterfactual: bool,
    run_id: str,
    candidate_claim: Claim | None = None,
) -> SubmittedReport:
    workspace.assert_snapshot_current(ref)
    with workspace.open_snapshot(ref) as context:
        bundle = context.bundle
        manifest = bind_manifest(context.manifest, bundle)
        if context.claims_bytes is None:
            manual = ManualProvider.from_path(None, bundle)
        else:
            try:
                claims = ClaimBatch.model_validate(loads_value(context.claims_bytes.decode()))
                manual = ManualProvider.from_claims(claims.claims, bundle)
            except (UnicodeError, ValidationError, VeridirError) as exc:
                raise VeridirError(
                    "CLAIM_SCHEMA_ERROR", "Claims JSON must exactly match ClaimBatch"
                ) from exc
        if candidate_claim is not None and (
            candidate_claim.predicate not in {"observed", "association"}
            or candidate_claim.absence_query is not None
        ):
            raise VeridirError("CLAIM_SCHEMA_ERROR", "Candidate must be observed or association")
        result = manual.extract(bundle)
        report = evaluate_claim_set(
            bundle,
            manifest=manifest,
            manifest_hash=context.manifest_hash,
            result=result,
            manual=manual,
            counterfactual=counterfactual,
            run_id=run_id,
            schema_digest=digest(ClaimBatch.model_json_schema()),
            provider_origin=None,
            candidate_only=candidate_claim,
        )
    workspace.assert_snapshot_current(ref)
    return report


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
    submitted = build_verification_report(
        case_db,
        audit_jsonl,
        provider,
        claims,
        base_url,
        model_name,
        manifest,
        run_id,
        counterfactual,
        out,
    )
    protected = [case_db, audit_jsonl] + ([claims] if claims else [])
    if manifest is not None:
        protected.append(manifest)
    atomic_report(
        out,
        canonical_bytes(submitted.data) + b"\n",
        protected,
        submitted._manifest.evidence_roots if submitted._manifest else [],
    )
    return submitted.status
