from pathlib import Path

from tests.fixture_case import tiny_bundle
from tests.support import locator
from veridir.baseline import run_counterfactuals
from veridir.counterfactual import Mutation, remap_claim_refs, substitute_evidence
from veridir.literal import verify_literal
from veridir.models import Claim, EvidenceRef
from veridir.providers.manual import ManualProvider


def test_citation_preserving_substitution_loses_grounding(tmp_path: Path) -> None:
    bundle, manifest, _ = tiny_bundle(tmp_path / "case")
    claims = ManualProvider.from_path(tmp_path / "case" / "tiny.claims.json", bundle).claims
    claim = next(c for c in claims if c.predicate == "observed" and not c.counterexample)
    assert verify_literal(claim, bundle).verdict == "grounded"
    variant = substitute_evidence(
        bundle,
        Mutation.citation_preserving_substitution(
            claim.evidence_refs[0], "spinlock.exe spawned at 2026-01-10T09:01:03Z"
        ),
    )
    after = verify_literal(claim, variant)
    assert after.verdict == "unsupported"
    assert variant.mutations[0]["authentic_original"] is False
    assert bundle.window(1, 1).raw_text.startswith("spinlock.exe spawned at 2026-01-10T09:01:02Z")
    bundle.close()
    variant.close()


def test_non_spinlock_quote_substitution_changes_semantics(tmp_path: Path) -> None:
    bundle, manifest, _ = tiny_bundle(tmp_path / "case")
    quote = "other-event.exe started"
    ref = EvidenceRef.model_validate(
        {
            **locator(),
            "start": 0,
            "end": len(quote),
            "quote": quote,
        }
    )
    bundle._frozen_windows = {1: {1: bundle.window(1, 1).model_copy(update={"raw_text": quote})}}
    claim = Claim.model_validate(
        {
            "finding_id": "f1",
            "text": "other observation",
            "subject": {"kind": "process", "id": "other-event.exe", "host_scope": "host-1"},
            "predicate": "observed",
            "expected_observation": quote,
            "evidence_refs": [ref],
        }
    ).identified()
    assert verify_literal(claim, bundle).verdict == "grounded"
    changed = substitute_evidence(
        bundle, Mutation.citation_preserving_substitution(ref, quote[:-1] + "X")
    )
    assert verify_literal(claim, changed).verdict == "unsupported"
    report = run_counterfactuals(bundle, [claim], manifest)
    substitution = next(
        item
        for item in report["variants"]
        if item["mutation"]["kind"] == "citation_preserving_substitution"
    )
    assert substitution["matches"] is True
    bundle.close()
    changed.close()


def test_rename_padding_and_deletion_transitions(tmp_path: Path) -> None:
    bundle, manifest, _ = tiny_bundle(tmp_path / "case")
    claims = ManualProvider.from_path(tmp_path / "case" / "tiny.claims.json", bundle).claims
    claim = next(c for c in claims if c.predicate == "observed" and not c.counterexample)
    renamed = substitute_evidence(bundle, Mutation.identifier_rename("tc_positive", "tc_renamed"))
    padded = substitute_evidence(bundle, Mutation.irrelevant_padding("unrelated product update"))
    assert (
        verify_literal(remap_claim_refs(claim, "tc_positive", "tc_renamed"), renamed).verdict
        == "grounded"
    )
    assert verify_literal(claim, padded).verdict == "grounded"
    deleted = substitute_evidence(
        bundle, Mutation.decisive_evidence_deletion(claim.evidence_refs[0])
    )
    assert verify_literal(claim, deleted).verdict == "unknown"
    assert verify_literal(claim, bundle).verdict == "grounded"
    report = run_counterfactuals(bundle, claims, manifest)
    assert report["evaluated"] is True
    assert report["metrics"]["directional_intervention_accuracy"] == 1.0
    assert report["metrics"]["nuisance_invariance_rate"] == 1.0
    entry = next(
        item
        for item in report["variants"]
        if item["mutation"]["kind"] == "decisive_evidence_deletion"
    )
    assert (entry["expected_before"], entry["expected_after"], entry["observed_after"]) == (
        "grounded",
        "unknown",
        "unknown",
    )
    for case in [renamed, padded, deleted]:
        case.close()
    bundle.close()


def test_sparse_overlay_preserves_unrelated_rows_and_singleton_deletion(
    tmp_path: Path,
) -> None:
    bundle, _, _ = tiny_bundle(tmp_path / "case")
    claims = ManualProvider.from_path(tmp_path / "case" / "tiny.claims.json", bundle).claims
    ref = claims[0].evidence_refs[0]
    variant = substitute_evidence(
        bundle,
        Mutation.citation_preserving_substitution(
            ref, "spinlock.exe spawned at 2026-01-10T09:01:03Z"
        ),
    )
    assert [item.window_id for item in variant.windows([1])] == [1, 2, 3]
    assert variant.window(3, 1) is not None
    removed = substitute_evidence(bundle, Mutation.decisive_evidence_deletion(ref))
    assert removed.window(ref.window_id, ref.source_id) is None
    assert [item.window_id for item in removed.windows([1])] == [2, 3]
    variant.close()
    removed.close()
    bundle.close()


def test_padding_preserves_exact_source_count_and_derived_hash(
    tmp_path: Path,
) -> None:
    bundle, _, _ = tiny_bundle(tmp_path / "case")
    variant = substitute_evidence(bundle, Mutation.irrelevant_padding("unrelated product update"))
    windows = list(variant.windows([1]))
    assert len(windows) == 4
    assert windows[-1].raw_text == "unrelated product update"
    import hashlib

    expected = hashlib.blake2b("".join(row.raw_text for row in windows).encode()).hexdigest()
    bundle.sources[1].windows_hash = expected
    variant.sources[1].windows_hash = expected
    assert variant.windows_integrity(1) == "complete"
    assert variant.sources[1].integrity == "unverified"
    original = bundle.window(1, 1)
    assert original and original.raw_text.startswith("spinlock.exe")
    variant.close()
    bundle.close()


def test_repeated_padding_gets_distinct_synthetic_ids(tmp_path: Path) -> None:
    bundle, _, _ = tiny_bundle(tmp_path / "case")
    first = substitute_evidence(bundle, Mutation.irrelevant_padding("unrelated product update"))
    second = substitute_evidence(first, Mutation.irrelevant_padding("later disclaimer"))
    assert [row.window_id for row in second.windows([1])] == [1, 2, 3, 4, 5]
    assert second.window(4, 1).raw_text == "unrelated product update"
    assert second.window(5, 1).raw_text == "later disclaimer"
    assert bundle.window(4, 1) is None
    second.close()
    first.close()
    bundle.close()


def test_padding_empty_source_does_not_imply_complete_coverage(tmp_path: Path) -> None:
    import pytest

    from veridir.errors import VeridirError

    bundle, _, _ = tiny_bundle(tmp_path / "case")
    bundle._frozen_windows = {1: {window_id: None for window_id in [1, 2, 3]}}
    with pytest.raises(VeridirError, match="PADDING_SOURCE_EMPTY"):
        substitute_evidence(bundle, Mutation.irrelevant_padding("disclaimer"))
    bundle.close()


def test_surrounding_text_mutation_does_not_change_decisive_quote_verdict(
    tmp_path: Path,
) -> None:
    bundle, _, _ = tiny_bundle(tmp_path / "case")
    claims = ManualProvider.from_path(tmp_path / "case" / "tiny.claims.json", bundle).claims
    claim = next(
        item for item in claims if item.predicate == "observed" and not item.counterexample
    )
    ref = claim.evidence_refs[0]
    raw = bundle.window(ref.window_id, ref.source_id).raw_text
    replacement = raw[: ref.end] + " updated surrounding text"
    variant = substitute_evidence(
        bundle, Mutation.citation_preserving_substitution(ref, replacement)
    )
    assert variant.window(3, 1) is not None
    assert verify_literal(claim, variant).verdict == "grounded"
    assert [item.window_id for item in variant.windows([1])] == [1, 2, 3]
    variant.close()
    bundle.close()


def test_style_excluded_from_semantic_comparison(tmp_path: Path) -> None:
    bundle, manifest, _ = tiny_bundle(tmp_path / "case")
    claims = ManualProvider.from_path(tmp_path / "case" / "tiny.claims.json", bundle).claims
    report = run_counterfactuals(bundle, claims, manifest)
    assert report["metrics"]["style_invariant"] is True
    bundle.close()


def test_two_counterfactual_runs_have_stable_semantics(tmp_path: Path) -> None:
    bundle, manifest, _ = tiny_bundle(tmp_path / "case")
    claims = ManualProvider.from_path(tmp_path / "case" / "tiny.claims.json", bundle).claims
    left = run_counterfactuals(bundle, claims, manifest)
    right = run_counterfactuals(bundle, claims, manifest)
    assert left == right
    bundle.close()
