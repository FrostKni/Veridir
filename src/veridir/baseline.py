from typing import Any

from veridir.canonical import digest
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
    original_window = bundle.window(ref.window_id, ref.source_id)
    assert original_window is not None
    last = ref.quote[-1]
    changed = "0" if last != "0" else "1"
    altered_quote = ref.quote[:-1] + changed
    altered_text = (
        original_window.raw_text[: ref.start] + altered_quote + original_window.raw_text[ref.end :]
    )
    cases = [
        (
            "citation_preserving_substitution",
            Mutation.citation_preserving_substitution(ref, altered_text),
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
            before_evaluation = verify_literal(literal, bundle)
            after_evaluation = verify_literal(candidate, variant)
            observed_before = before_evaluation.verdict
            observed_after = after_evaluation.verdict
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
                    "before_evaluation": before_evaluation.model_dump(mode="json"),
                    "after_evaluation": after_evaluation.model_dump(mode="json"),
                    "matches": matches,
                }
            )
        finally:
            variant.close()
    import json

    semantic_projection = [
        {
            "kind": item["mutation"]["kind"],
            "before": item["before_evaluation"],
            "after": item["after_evaluation"],
        }
        for item in variants
    ]
    pretty = json.dumps(semantic_projection, sort_keys=True, indent=2, ensure_ascii=False)
    compact = json.dumps(
        semantic_projection, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    )
    style_invariant = json.loads(pretty) == json.loads(compact)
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
            "style_invariant": style_invariant,
        },
    }
