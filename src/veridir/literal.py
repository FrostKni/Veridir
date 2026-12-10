from typing import Literal

from veridir.models import CaseBundle, Claim, ClaimEvaluation
from veridir.references import validate_ref

VerifierName = Literal["literal", "model_semantic"]
VerdictName = Literal["grounded", "inferred", "contradicted", "unsupported", "unknown"]


def verify_literal(claim: Claim, bundle: CaseBundle) -> ClaimEvaluation:
    families = sorted({ref.source_id for ref in claim.evidence_refs})

    def result(
        verifier: VerifierName,
        verdict: VerdictName,
        reasons: list[str],
        *,
        quotes: list[str] | None = None,
        original_file: str = "not_attempted",
    ) -> ClaimEvaluation:
        predicate: Literal["observed", "association"]
        predicate = "association" if claim.predicate == "association" else "observed"
        return ClaimEvaluation(
            claim_id=claim.claim_id,
            finding_id=claim.finding_id,
            predicate=predicate,
            verifier=verifier,
            verdict=verdict,
            reasons=reasons,
            references=claim.evidence_refs,
            quotes=quotes or [],
            original_file=original_file,
            stored_slice_families=families,
        )

    if not claim.claim_id:
        raise ValueError("literal verifier requires a canonical claim")
    if claim.counterexample and any(
        claim.counterexample in window.raw_text for window in bundle.windows(families)
    ):
        return result(
            "literal", "contradicted", ["counterexample_found"], quotes=[claim.counterexample]
        )
    reasons: list[str] = []
    invalid = False
    mismatched = False
    for ref in claim.evidence_refs:
        reason, _ = validate_ref(bundle, ref)
        if reason:
            reasons.append(reason)
            invalid |= reason != "no_match"
            mismatched |= reason == "no_match"
    if invalid:
        return result("literal", "unknown", reasons)
    if mismatched:
        return result("literal", "unsupported", ["no_match"])
    if claim.predicate == "association":
        if (
            claim.source != "model"
            or not claim.evidence_refs
            or not claim.object
            or not claim.relationship_evidence
        ):
            return result("model_semantic", "unknown", ["missing_relationship"])
        return result(
            "model_semantic",
            "inferred",
            ["bounded_model_inference"],
            quotes=[ref.quote for ref in claim.evidence_refs],
        )
    if claim.predicate != "observed" or not claim.evidence_refs:
        return result("literal", "unknown", ["invalid_claim_shape"])
    if not claim.expected_observation:
        return result("literal", "unknown", ["missing_expected_observation"])
    if claim.expected_observation not in {ref.quote for ref in claim.evidence_refs}:
        return result("literal", "unsupported", ["no_match"])
    return result(
        "literal",
        "grounded",
        ["exact_match"],
        quotes=[ref.quote for ref in claim.evidence_refs],
        original_file=bundle.sources[claim.evidence_refs[0].source_id].original_file,
    )
