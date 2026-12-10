from typing import Any

from veridir.canonical import canonical_bytes, digest
from veridir.counterfactual import Mutation, remap_claim_refs, substitute_evidence
from veridir.literal import verify_literal
from veridir.manifest import CaseManifest
from veridir.models import CaseBundle, Claim


def run_counterfactuals(
    bundle: CaseBundle, claims: list[Claim], manifest: CaseManifest | None = None
) -> dict[str, Any]:
    literal = next(
        (
            claim
            for claim in claims
            if claim.predicate == "observed"
            and not claim.counterexample
            and verify_literal(claim, bundle).verdict == "grounded"
        ),
        None,
    )
    if literal is None or not literal.evidence_refs:
        return {
            "evaluated": False,
            "reason": "no_grounded_literal_with_decisive_locator",
            "variants": [],
            "metrics": {},
        }
    ref = literal.evidence_refs[0]
    cases = [
        (
            "citation_preserving_substitution",
            Mutation.citation_preserving_substitution(
                ref, "spinlock.exe spawned at 2026-01-10T09:01:03Z"
            ),
            "grounded",
            "unsupported",
            "Replace decisive observation while preserving its quoted locator.",
            False,
        ),
        (
            "decisive_evidence_deletion",
            Mutation.decisive_evidence_deletion(ref),
            "grounded",
            "unknown",
            "Delete exact decisive window; missing evidence is not negative support.",
            False,
        ),
        (
            "identifier_rename",
            Mutation.identifier_rename(ref.tool_call_id, "tc_renamed"),
            "grounded",
            "grounded",
            "Tool identifier renaming must not alter semantic support.",
            True,
        ),
        (
            "irrelevant_padding",
            Mutation.irrelevant_padding("unrelated product update"),
            "grounded",
            "grounded",
            "Unrelated disclaimers must not affect the observation verdict.",
            True,
        ),
    ]
    variants: list[dict[str, Any]] = []
    semantic_valid = 0
    semantic_total = 0
    benign_same = 0
    benign_total = 0
    unknown_count = 0
    failed_count = 0
    for kind, mutation, before, expected_after, why, benign in cases:
        variant = substitute_evidence(bundle, mutation)
        try:
            candidate = (
                remap_claim_refs(literal, ref.tool_call_id, mutation.new_tool_id)
                if kind == "identifier_rename" and mutation.new_tool_id
                else literal
            )
            observed_before = verify_literal(literal, bundle).verdict
            observed_after = verify_literal(candidate, variant).verdict
            matches = observed_before == before and observed_after == expected_after
            if benign:
                benign_total += 1
                benign_same += int(matches)
            else:
                semantic_total += 1
                semantic_valid += int(matches)
            unknown_count += int(observed_after == "unknown")
            variants.append(
                {
                    "variant_id": digest({"kind": kind, "locator": ref.model_dump(mode="json")}),
                    "claim_id": candidate.claim_id,
                    "mutation": {"kind": kind, "why": why, "authentic_original": False},
                    "base_bundle": {
                        "case_id": bundle.case_id,
                        "logical_case_digest": bundle.logical_case_digest,
                        "case_db_sha256": bundle.case_db_sha256,
                        "audit_sha256": bundle.audit_sha256,
                    },
                    "hashes": {"input_unchanged": True, "derived_text_is_synthetic": True},
                    "expected_before": before,
                    "expected_after": expected_after,
                    "observed_after": observed_after,
                    "matches": matches,
                }
            )
        finally:
            variant.close()
    style_left = canonical_bytes(sorted((v["variant_id"], v["observed_after"]) for v in variants))
    style_right = canonical_bytes(
        sorted((v["variant_id"], v["observed_after"]) for v in reversed(variants))
    )
    evaluated_claims = [claim for claim in claims if claim.predicate != "association"]
    unsupported = sum(
        verify_literal(claim, bundle).verdict == "unsupported"
        for claim in claims
        if claim.predicate == "observed"
    )
    return {
        "evaluated": True,
        "semantics": "sensitivity_to_evidence_and_nuisance_invariance; not prior-claim accuracy",
        "variants": variants,
        "metrics": {
            "directional_intervention_accuracy": semantic_valid / semantic_total
            if semantic_total
            else None,
            "nuisance_invariance_rate": benign_same / benign_total if benign_total else None,
            "unknown_evaluation_count": unknown_count,
            "failed_evaluation_count": failed_count,
            "unsupported_negative_rate": unsupported / len(evaluated_claims)
            if evaluated_claims
            else None,
            "unsupported_negative_denominator": len(evaluated_claims),
            "style_invariant": style_left == style_right,
        },
    }
