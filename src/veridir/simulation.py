from datetime import UTC, datetime
from typing import Literal

from pydantic import Field

from veridir.clock import parse_rfc3339
from veridir.errors import VeridirError
from veridir.models import CaseBundle, EvidenceRef, StrictModel
from veridir.references import validate_ref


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
    citations: list[EvidenceRef] = Field(default_factory=list)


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
    expected_checks = ["logical_hash_unchanged", "resolved_references"]
    hashes_unchanged = False
    try:
        from veridir.mulder import assert_input_unchanged

        assert_input_unchanged(state, verify_bytes=True)
        hashes_unchanged = True
    except VeridirError:
        pass
    if action.action not in {"proposed_snapshot", "report_citations"}:
        eligible, reason = False, "blocked_unsupported_action"
    elif (
        not isinstance(action.target, int)
        or isinstance(action.target, bool)
        or action.target not in state.sources
    ):
        eligible, reason = False, "unresolved_snapshot"
    elif action.preconditions != ["resolved_snapshot"] or set(action.success_checks) != set(
        expected_checks
    ):
        eligible, reason = False, "invalid_preconditions_or_success_checks"
    elif action.action == "report_citations" and not action.citations:
        eligible, reason = False, "unresolved_citations"
    elif action.citations and any(
        citation.source_id != action.target
        or citation.finding_id not in state.findings
        or validate_ref(state, citation)[0]
        for citation in action.citations
    ):
        eligible, reason = False, "unresolved_citations"
    elif not hashes_unchanged:
        eligible, reason = False, "stale_snapshot"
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
        hashes_unchanged=hashes_unchanged,
        checks=(["logical_hash_unchanged"] if hashes_unchanged else [])
        + (
            ["resolved_references"]
            if eligible
            or action.action == "proposed_snapshot"
            and not action.citations
            and action.target in state.sources
            and action.preconditions == ["resolved_snapshot"]
            else []
        ),
    )
