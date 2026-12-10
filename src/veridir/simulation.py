from datetime import UTC, datetime
from typing import Literal

from pydantic import Field

from veridir.clock import parse_rfc3339
from veridir.errors import VeridirError
from veridir.models import CaseBundle, StrictModel


class ProposedAction(StrictModel):
    action: Literal[
        "proposed_snapshot",
        "report_citations",
        "isolate_host",
        "disable_account",
        "delete_file",
        "recover_service",
    ]
    target: int | str
    preconditions: list[Literal["resolved_snapshot"]]
    rollback: Literal["restore_snapshot"]
    expires_at: str
    policy_version: Literal["v1"]
    max_blast_radius: Literal[1]
    success_checks: list[Literal["logical_hash_unchanged", "resolved_references"]]
    citations: list[dict[str, str]] = Field(default_factory=list)


class SimulationResult(StrictModel):
    action: str
    target: int | str
    eligible: bool
    reason: str
    execution_attempted: Literal[False] = False
    original_hashes: dict[str, str]
    hashes_unchanged: bool
    checks: list[str]


def simulate_action(action: ProposedAction, state: CaseBundle) -> SimulationResult:
    hashes = {"case_db_sha256": state.case_db_sha256, "audit_sha256": state.audit_sha256}
    reason = "eligible_dry_run_only"
    eligible = True
    checks = ["logical_hash_unchanged", "resolved_references"]
    if action.action not in {"proposed_snapshot", "report_citations"}:
        eligible, reason = False, "blocked_unsupported_action"
    elif (
        not isinstance(action.target, int)
        or isinstance(action.target, bool)
        or action.target not in state.sources
    ):
        eligible, reason = False, "unresolved_snapshot"
    elif action.preconditions != ["resolved_snapshot"] or set(action.success_checks) != set(checks):
        eligible, reason = False, "invalid_preconditions_or_success_checks"
    else:
        try:
            if parse_rfc3339(action.expires_at) <= datetime.now(UTC):
                eligible, reason = False, "expired_action"
        except VeridirError:
            eligible, reason = False, "invalid_expiry"
    return SimulationResult(
        action=action.action,
        target=action.target,
        eligible=eligible,
        reason=reason,
        original_hashes=hashes,
        hashes_unchanged=hashes
        == {
            "case_db_sha256": state.case_db_sha256,
            "audit_sha256": state.audit_sha256,
        },
        checks=checks,
    )
