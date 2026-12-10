from pathlib import Path

import pytest

from tests.fixture_case import tiny_bundle
from veridir.simulation import ProposedAction, simulate_action


def valid_action(**changes: object) -> dict[str, object]:
    result: dict[str, object] = {
        "action": "proposed_snapshot",
        "target": 1,
        "preconditions": ["resolved_snapshot"],
        "rollback": "restore_snapshot",
        "expires_at": "2999-01-01T00:00:00Z",
        "policy_version": "v1",
        "max_blast_radius": 1,
        "success_checks": ["logical_hash_unchanged", "resolved_references"],
        "citations": [],
    }
    result.update(changes)
    return result


def test_allowed_simulation_executes_nothing(tmp_path: Path) -> None:
    bundle, _, paths = tiny_bundle(tmp_path / "case")
    before = paths["case"].read_bytes()
    result = simulate_action(ProposedAction.model_validate(valid_action()), bundle)
    assert result.eligible is True
    assert result.execution_attempted is False
    assert result.original_hashes == {
        "case_db_sha256": bundle.case_db_sha256,
        "audit_sha256": bundle.audit_sha256,
    }
    assert paths["case"].read_bytes() == before
    bundle.close()


@pytest.mark.parametrize(
    "action", ["isolate_host", "disable_account", "delete_file", "recover_service"]
)
def test_destructive_actions_are_always_blocked(tmp_path: Path, action: str) -> None:
    bundle, _, paths = tiny_bundle(tmp_path / "case")
    result = simulate_action(ProposedAction.model_validate(valid_action(action=action)), bundle)
    assert result.eligible is False
    assert result.reason == "blocked_unsupported_action"
    assert result.execution_attempted is False
    assert result.hashes_unchanged is True
    bundle.close()


def test_wildcard_expiry_and_missing_target_are_rejected(tmp_path: Path) -> None:
    bundle, _, _ = tiny_bundle(tmp_path / "case")
    for invalid in [
        valid_action(target="*"),
        valid_action(target=404),
        valid_action(expires_at="2020-01-01T00:00:00Z"),
    ]:
        result = simulate_action(ProposedAction.model_validate(invalid), bundle)
        assert result.eligible is False
        assert result.execution_attempted is False
    bundle.close()


def test_unsupported_policy_fails_schema() -> None:
    from pydantic import ValidationError

    with pytest.raises(ValidationError):
        ProposedAction.model_validate(valid_action(policy_version="v2"))
