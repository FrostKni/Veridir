from pathlib import Path

import pytest

from tests.support import audit, database, locator, set_finding
from veridir.literal import verify_literal
from veridir.models import Claim
from veridir.mulder import load_case


@pytest.fixture
def bundle(tmp_path: Path):
    db = database(tmp_path / "case.db", host_ids=1)
    set_finding(db)
    bundle = load_case(db, audit(tmp_path / "log.jsonl"))
    yield bundle
    bundle.close()


def make_claim(predicate: str = "observed", **changes: object) -> Claim:
    data: dict[str, object] = {
        "finding_id": "f1",
        "text": "literal occurrence",
        "subject": {"kind": "process", "id": "spinlock.exe", "host_scope": "host-1"},
        "predicate": predicate,
        "expected_observation": "spinlock.exe spawned at 2026-01-10T09:01:02Z",
        "evidence_refs": [locator(window_id=1)],
    }
    data.update(changes)
    return Claim.model_validate(data).identified()


def test_exact_locator_is_grounded_with_slice_not_origin_provenance(bundle) -> None:
    result = verify_literal(make_claim(), bundle)
    assert result.verdict == "grounded"
    assert result.reasons == ["exact_match"]
    assert result.quotes == ["spinlock.exe spawned at 2026-01-10T09:01:02Z"]
    assert result.original_file == "not_attempted"
    assert result.slice_to_origin_link == "unverified"


def test_empty_expected_observation_is_unknown(bundle) -> None:
    result = verify_literal(make_claim(expected_observation=None), bundle)
    assert result.verdict == "unknown"


def test_expected_only_outside_located_quote_is_unsupported(bundle) -> None:
    ref = locator()
    ref["start"] = ref["end"]
    ref["end"] = int(ref["start"]) + 10
    ref["quote"] = bundle.window(1, 1).raw_text[ref["start"] : ref["end"]]
    result = verify_literal(make_claim(evidence_refs=[ref]), bundle)
    assert result.verdict == "unsupported"


def test_changed_single_character_cannot_remain_grounded(bundle) -> None:
    changed = make_claim(expected_observation="spinlock.exe spawned at 2026-01-10T09:01:03Z")
    result = verify_literal(changed, bundle)
    assert result.verdict == "unsupported"
    assert result.reasons == ["no_match"]


def test_deleted_window_makes_evaluation_unknown(bundle) -> None:
    result = verify_literal(make_claim(evidence_refs=[locator(window_id=42)]), bundle)
    assert result.verdict == "unknown"
    assert "dangling_ref" in result.reasons


def test_bad_coordinates_are_unknown_instead_of_unsupported(bundle) -> None:
    ref = make_claim().evidence_refs[0]
    ref = ref.model_copy(update={"start": ref.start + 50, "end": ref.end + 50})
    result = verify_literal(make_claim(evidence_refs=[ref]), bundle)
    assert result.verdict == "unknown"
    assert "invalid_ref" in result.reasons


def test_association_from_adjacent_entities_cannot_be_grounded(bundle) -> None:
    result = verify_literal(
        make_claim(
            predicate="association",
            source="model",
            object={"kind": "host", "id": "host-1", "host_scope": "host-1"},
            relationship_evidence="23223",
        ),
        bundle,
    )
    assert result.verdict == "inferred"
    assert result.verifier == "model_semantic"


def test_positive_counterexample_produces_contradicted(bundle) -> None:
    result = verify_literal(
        make_claim(
            expected_observation="example.exe never ran",
            counterexample="spinlock.exe spawned",
        ),
        bundle,
    )
    assert result.verdict == "contradicted"
    assert "counterexample_found" in result.reasons


def test_text_outside_exact_locator_cannot_ground_observation(bundle) -> None:
    claim = make_claim(
        expected_observation="spinlock.exe spawned at 2026-01-10T09:01:02Z source 1 row 1"
    )
    quote = "spinlock.exe spawned at 2026-01-10T09:01:02Z sourc"
    ref = claim.evidence_refs[0].model_copy(update={"start": 0, "end": len(quote), "quote": quote})
    result = verify_literal(claim.model_copy(update={"evidence_refs": [ref]}).identified(), bundle)
    assert result.verdict == "unsupported"


def test_failed_child_cannot_establish_evidence_lineage(bundle) -> None:

    bundle.audits["tc_failed"] = bundle.audits["tc_positive"].model_copy(
        update={"tool_call_id": "tc_failed", "status": "failed"}
    )
    bundle.audits["tc_positive"].sub_calls = ["tc_failed"]
    ref = (
        bundle.findings["f1"].locators[0]
        if bundle.findings["f1"].locators
        else make_claim().evidence_refs[0]
    )
    assert (
        verify_literal(
            make_claim(evidence_refs=[ref.model_copy(update={"tool_call_id": "tc_failed"})]), bundle
        ).verdict
        == "unknown"
    )


def test_failed_root_cannot_borrow_successful_child_lineage(bundle) -> None:
    ref = make_claim().evidence_refs[0].model_copy(update={"tool_call_id": "tc_source"})
    bundle.audits["tc_positive"].sub_calls = ["tc_source"]
    bundle.audits["tc_positive"].status = "failed"
    bundle.audits["tc_source"] = bundle.audits["tc_positive"].model_copy(
        update={"tool_call_id": "tc_source", "status": "success", "sub_calls": []}
    )
    assert verify_literal(make_claim(evidence_refs=[ref]), bundle).verdict == "unknown"


def test_association_requires_cited_model_evidence_not_prose(bundle) -> None:
    assert verify_literal(make_claim(predicate="association"), bundle).verdict == "unknown"
    declared = make_claim(
        predicate="association",
        source="model",
        object={"kind": "host", "id": "host-1", "host_scope": "host-1"},
        relationship_evidence="model-checked candidate",
    )
    assert verify_literal(declared, bundle).verdict == "inferred"


def test_two_windows_in_one_source_are_one_family(bundle) -> None:
    result = verify_literal(make_claim(), bundle)
    assert result.stored_slice_families == [1]
