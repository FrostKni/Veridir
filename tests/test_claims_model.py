from pathlib import Path

import pytest

from tests.support import audit, database, locator
from veridir.entities import canonical_entity, same_entity
from veridir.models import Claim, Entity
from veridir.mulder import load_case


def claim(**changes: object) -> Claim:
    data: dict[str, object] = {
        "finding_id": "f1",
        "text": "spinlock.exe was observed",
        "subject": {"kind": "process", "id": "spinlock.exe", "host_scope": "host-1"},
        "predicate": "observed",
        "expected_observation": "spinlock.exe spawned at 2026-01-10T09:01:02Z",
    }
    data.update(changes)
    return Claim.model_validate(data)


def test_canonical_entities_preserve_unrelated_account_or_path_case() -> None:
    assert canonical_entity(Entity(kind="host", id="Server.Example.")).id == "server.example"
    assert canonical_entity(Entity(kind="account", id="Alice")).id == "Alice"
    assert canonical_entity(Entity(kind="path", id="/A")).id == "/A"
    assert canonical_entity(Entity(kind="ip", id="2001:0db8:0:0::1")).id == "2001:db8::1"
    unknown = Entity(kind="host", id="x", host_scope=None)
    assert not same_entity(unknown, Entity(kind="host", id="x", host_scope=None))


def test_model_claim_id_ignores_model_supplied_id_and_is_repeatable() -> None:
    first = claim(claim_id="ignored").identified()
    second = claim(claim_id="different-model-input").identified()
    assert first.claim_id == second.claim_id
    assert first.claim_id.startswith("sha256:")


def test_claim_refs_are_validated_against_snapshot_finding_closure(tmp_path: Path) -> None:
    db = database(tmp_path / "case.db", host_ids=1)
    bundle = load_case(db, audit(tmp_path / "log.jsonl"))
    bundle.close()
    from tests.support import set_finding

    set_finding(db)
    bundle.close()
    bundle = load_case(db, tmp_path / "log.jsonl")
    from veridir.errors import VeridirError
    from veridir.providers.manual import ManualProvider

    invalid = locator()
    invalid["start"] = 50
    invalid["end"] = int(invalid["end"]) + 50
    with pytest.raises(VeridirError, match="locator"):
        ManualProvider.from_claims([claim(evidence_refs=[invalid])], bundle)
    provider = ManualProvider.from_claims([claim(evidence_refs=[locator()])], bundle)
    assert provider.claims[0].claim_id
    resolved = claim().identified()
    assert resolved.claim_id


def test_unknown_kind_and_boolean_coordinates_are_rejected() -> None:
    with pytest.raises(ValueError):
        Entity.model_validate({"kind": "unknown", "id": "x"})
    with pytest.raises(ValueError):
        claim(evidence_refs=[{**locator(), "start": True}])
