from __future__ import annotations

import sqlite3
import threading
from collections import Counter
from datetime import UTC, datetime
from typing import Any, Literal
from uuid import UUID, uuid4

from pydantic import ValidationError

from veridir.absence import AbsenceResult
from veridir.analysis import EvaluationEntry, StoredRunReport, read_report
from veridir.canonical import canonical_bytes
from veridir.case_access import CaseReader, CoverageSource
from veridir.clock import format_timestamp
from veridir.errors import VeridirError
from veridir.models import ClaimEvaluation, EvidenceRef, StrictModel
from veridir.reviews import claim_idempotency, idempotent_response
from veridir.strict_json import loads_value
from veridir.workspace import SnapshotRef, Workspace

Verdict = Literal["grounded", "inferred", "contradicted", "unsupported", "unknown"]
ChangeStatus = Literal[
    "added", "removed", "verdict_changed", "references_changed", "reason_changed", "unchanged"
]
NotRecorded = Literal["not_recorded"]


class EvaluationAddress(StrictModel):
    evaluation_id: str
    evaluation_digest: str
    verdict: Verdict


class EvaluationChange(StrictModel):
    kind: Literal["claim", "absence"]
    finding_id: str | None
    claim_id: str
    status: ChangeStatus
    left: EvaluationAddress | None
    right: EvaluationAddress | None
    verdict_changed: bool = False
    references_added: list[EvidenceRef]
    references_removed: list[EvidenceRef]
    reasons_added: list[str]
    reasons_removed: list[str]


class ReportInput(StrictModel):
    case_db_sha256: str
    audit_sha256: str
    manifest_sha256: str | None
    logical_case_digest: str


class ProviderFacts(StrictModel):
    kind: str
    origin: str | None
    requested_model: str | None
    returned_model: str | None
    extracted: int | NotRecorded
    empty: int | NotRecorded
    extraction_failed: int | NotRecorded
    candidate_total: int | NotRecorded


class ComparisonRun(StrictModel):
    run_id: UUID
    case_id: UUID
    snapshot_id: str
    snapshot_current: bool
    stale_reason: str | None
    run_status: Literal["complete", "degraded"]
    input: ReportInput
    provider: ProviderFacts
    counterfactual: bool
    attempt: int
    job_count: int


class UnknownReasonCount(StrictModel):
    reason: str
    before: int
    after: int


class UnknownExclusions(StrictModel):
    claims_before: int
    claims_after: int
    absences_before: int
    absences_after: int
    reasons: list[UnknownReasonCount]


class CoverageChange(StrictModel):
    source_id: int
    source_name: str
    source_path: str | None
    host_scope: str | None
    status: Literal["added", "removed", "changed", "unchanged"]
    left: CoverageSource | None
    right: CoverageSource | None
    changes: list[str]


class ComparisonSummary(StrictModel):
    added: int
    removed: int
    verdict_changed: int
    references_changed: int
    reason_changed: int
    unchanged: int
    coverage_changed: int
    unknown_before: int
    unknown_after: int


class Comparison(StrictModel):
    schema_version: Literal["veridir.comparison/1"]
    id: UUID
    left_run_id: UUID
    right_run_id: UUID
    mulder_case_id: str
    left: ComparisonRun
    right: ComparisonRun
    evaluation_changes: list[EvaluationChange]
    coverage_changes: list[CoverageChange]
    unknown_exclusions: UnknownExclusions
    summary: ComparisonSummary
    created_at: str


class ComparisonCreated(StrictModel):
    id: UUID
    summary: ComparisonSummary


class ComparisonListItem(StrictModel):
    id: UUID
    left_run_id: UUID
    right_run_id: UUID
    case_id: UUID
    summary: ComparisonSummary
    created_at: str


class ComparisonPage(StrictModel):
    comparisons: list[ComparisonListItem]
    next_after: None = None


class RunStates(StrictModel):
    queued: int = 0
    running: int = 0
    publishing: int = 0
    complete: int = 0
    degraded: int = 0
    failed: int = 0
    interrupted: int = 0
    cancel_requested: int = 0
    cancelled: int = 0


class EvaluationCounts(StrictModel):
    claim: dict[Verdict, int]
    absence: dict[Literal["grounded", "contradicted", "unknown"], int]


class DashboardCoverage(StrictModel):
    state: Literal["complete", "unknown"]
    required: list[int]
    missing: list[int]
    failed: list[int]


class DashboardProvider(StrictModel):
    extracted: int | NotRecorded
    empty: int | NotRecorded
    extraction_failed: int | NotRecorded
    candidate_total: int | NotRecorded


class LatestSnapshot(StrictModel):
    snapshot_id: str
    created_at: str


class Dashboard(StrictModel):
    case_id: UUID
    snapshot_id: str
    latest_snapshot: LatestSnapshot
    run_states: RunStates
    run_ids: list[UUID]
    reports_truncated: bool
    failed_jobs: int
    evaluations: EvaluationCounts
    coverage: DashboardCoverage
    provider: DashboardProvider


def _not_recorded(value: Any, expected: type[int] | type[bool]) -> Any:
    if expected is int and isinstance(value, bool):
        return "not_recorded"
    return value if isinstance(value, expected) else "not_recorded"


def _provider(stored: StoredRunReport) -> ProviderFacts:
    data = loads_value(stored.raw.decode("utf-8"))
    assert isinstance(data, dict)
    value = data.get("provider")
    if not isinstance(value, dict) or not isinstance(value.get("kind"), str):
        return ProviderFacts(
            kind="not_recorded",
            origin=None,
            requested_model=None,
            returned_model=None,
            extracted="not_recorded",
            empty="not_recorded",
            extraction_failed="not_recorded",
            candidate_total="not_recorded",
        )
    return ProviderFacts.model_validate(
        {
            "kind": value["kind"],
            "origin": value.get("origin"),
            "requested_model": value.get("requested_model"),
            "returned_model": value.get("returned_model"),
            "extracted": _not_recorded(value.get("extracted"), int),
            "empty": _not_recorded(value.get("empty"), int),
            "extraction_failed": _not_recorded(value.get("extraction_failed"), int),
            "candidate_total": _not_recorded(value.get("candidate_total"), int),
        }
    )


def _address(entry: EvaluationEntry) -> EvaluationAddress:
    return EvaluationAddress(
        evaluation_id=entry.evaluation_id,
        evaluation_digest=entry.evaluation_digest,
        verdict=entry.evaluation.verdict,
    )


def _evaluation_change(
    key: tuple[Literal["claim", "absence"], str | None, str],
    left: EvaluationEntry | None,
    right: EvaluationEntry | None,
) -> EvaluationChange:
    kind, finding_id, claim_id = key
    if left is None or right is None:
        return EvaluationChange(
            kind=kind,
            finding_id=finding_id,
            claim_id=claim_id,
            status="added" if left is None else "removed",
            left=_address(left) if left else None,
            right=_address(right) if right else None,
            references_added=[],
            references_removed=[],
            reasons_added=right.evaluation.reasons if right else [],
            reasons_removed=left.evaluation.reasons if left else [],
        )
    old_refs = (
        {canonical_bytes(item.model_dump(mode="json")): item for item in left.evaluation.references}
        if isinstance(left.evaluation, ClaimEvaluation)
        else {}
    )
    new_refs = (
        {
            canonical_bytes(item.model_dump(mode="json")): item
            for item in right.evaluation.references
        }
        if isinstance(right.evaluation, ClaimEvaluation)
        else {}
    )
    verdict_changed = left.evaluation.verdict != right.evaluation.verdict
    reasons_added = sorted(set(right.evaluation.reasons) - set(left.evaluation.reasons))
    reasons_removed = sorted(set(left.evaluation.reasons) - set(right.evaluation.reasons))
    refs_added = sorted(
        (new_refs[key] for key in new_refs.keys() - old_refs.keys()),
        key=lambda item: (item.source_id, item.window_id, item.start, item.end, item.tool_call_id),
    )
    refs_removed = sorted(
        (old_refs[key] for key in old_refs.keys() - new_refs.keys()),
        key=lambda item: (item.source_id, item.window_id, item.start, item.end, item.tool_call_id),
    )
    status: ChangeStatus = "unchanged"
    if verdict_changed:
        status = "verdict_changed"
    elif refs_added or refs_removed:
        status = "references_changed"
    elif reasons_added or reasons_removed:
        status = "reason_changed"
    return EvaluationChange(
        kind=kind,
        finding_id=finding_id,
        claim_id=claim_id,
        status=status,
        left=_address(left),
        right=_address(right),
        verdict_changed=verdict_changed,
        references_added=refs_added,
        references_removed=refs_removed,
        reasons_added=reasons_added,
        reasons_removed=reasons_removed,
    )


def _unknown_exclusions(left: StoredRunReport, right: StoredRunReport) -> UnknownExclusions:
    def unknown(items: list[ClaimEvaluation] | list[AbsenceResult]) -> Counter[str]:
        return Counter(
            reason
            for item in items
            if item.verdict == "unknown"
            for reason in (item.reasons or ["unknown_unspecified"])
        )

    claims_left, claims_right = unknown(left.report.claims), unknown(right.report.claims)
    absence_left = unknown(left.report.absence_findings)
    absence_right = unknown(right.report.absence_findings)
    before, after = claims_left + absence_left, claims_right + absence_right
    return UnknownExclusions(
        claims_before=sum(item.verdict == "unknown" for item in left.report.claims),
        claims_after=sum(item.verdict == "unknown" for item in right.report.claims),
        absences_before=sum(item.verdict == "unknown" for item in left.report.absence_findings),
        absences_after=sum(item.verdict == "unknown" for item in right.report.absence_findings),
        reasons=[
            UnknownReasonCount(reason=reason, before=before[reason], after=after[reason])
            for reason in sorted(before.keys() | after.keys())
        ],
    )


def _coverage_change(
    key: tuple[int, str | None, str, str | None],
    left: CoverageSource | None,
    right: CoverageSource | None,
) -> CoverageChange:
    source_id, host_scope, name, path = key
    if left is None or right is None:
        return CoverageChange(
            source_id=source_id,
            source_name=name,
            source_path=path,
            host_scope=host_scope,
            status="added" if left is None else "removed",
            left=left,
            right=right,
            changes=["source_added" if left is None else "source_removed"],
        )
    fields = [
        field
        for field in CoverageSource.model_fields
        if left.model_dump(mode="json")[field] != right.model_dump(mode="json")[field]
    ]
    return CoverageChange(
        source_id=source_id,
        source_name=name,
        source_path=path,
        host_scope=host_scope,
        status="changed" if fields else "unchanged",
        left=left,
        right=right,
        changes=fields,
    )


def _compare_evaluations(left: StoredRunReport, right: StoredRunReport) -> list[EvaluationChange]:
    left_entries = {
        (entry.kind, entry.finding_id, entry.claim_id): entry
        for entry in read_evaluations_from(left)
    }
    right_entries = {
        (entry.kind, entry.finding_id, entry.claim_id): entry
        for entry in read_evaluations_from(right)
    }
    # Explicit stable identity is the only matching rule; text similarity never joins rows.
    keys = sorted(
        left_entries.keys() | right_entries.keys(), key=lambda key: (key[0], key[1] or "", key[2])
    )
    return [_evaluation_change(key, left_entries.get(key), right_entries.get(key)) for key in keys]


def read_evaluations_from(stored: StoredRunReport) -> list[EvaluationEntry]:
    # The stored-report reader already rejected duplicate claim IDs. This adds finding identity.
    from veridir.analysis import _evaluation_entries

    entries = _evaluation_entries(stored.report)
    keys = [(entry.kind, entry.finding_id, entry.claim_id) for entry in entries]
    if len(keys) != len(set(keys)):
        raise VeridirError("REPORT_IDENTITY_CONFLICT", "Duplicate comparison identity")
    return entries


def _summary(
    evaluation_changes: list[EvaluationChange],
    coverage_changes: list[CoverageChange],
    unknown: UnknownExclusions,
) -> ComparisonSummary:
    counts = Counter(item.status for item in evaluation_changes)
    return ComparisonSummary(
        added=counts["added"],
        removed=counts["removed"],
        verdict_changed=counts["verdict_changed"],
        references_changed=counts["references_changed"],
        reason_changed=counts["reason_changed"],
        unchanged=counts["unchanged"],
        coverage_changed=sum(item.status != "unchanged" for item in coverage_changes),
        unknown_before=unknown.claims_before + unknown.absences_before,
        unknown_after=unknown.claims_after + unknown.absences_after,
    )


def _coverage_matches(
    left: list[CoverageSource], right: list[CoverageSource]
) -> list[CoverageChange]:
    keyed_left = {
        (item.source_id, item.host_scope, item.source_name, item.source_path): item for item in left
    }
    keyed_right = {
        (item.source_id, item.host_scope, item.source_name, item.source_path): item
        for item in right
    }
    return [
        _coverage_change(key, keyed_left.get(key), keyed_right.get(key))
        for key in sorted(
            keyed_left.keys() | keyed_right.keys(),
            key=lambda value: (value[0], value[1] or "", value[2], value[3] or ""),
        )
    ]


class ComparisonService:
    _lock = threading.RLock()

    def __init__(self, workspace: Workspace) -> None:
        self.workspace = workspace

    def create(self, left_run_id: UUID, right_run_id: UUID, *, key: str) -> ComparisonCreated:
        request = {"left_run_id": str(left_run_id), "right_run_id": str(right_run_id)}
        with self._lock:
            replay = idempotent_response(self.workspace, "comparison.create", key, request)
            if replay is not None:
                return ComparisonCreated.model_validate(replay, strict=False)
            comparison = self._build(
                left_run_id,
                right_run_id,
                id=uuid4(),
                created_at=format_timestamp(datetime.now(UTC)),
            )
            response = ComparisonCreated(id=comparison.id, summary=comparison.summary)
            try:
                with self.workspace.store.transaction() as connection:
                    connection.execute(
                        "INSERT INTO comparisons(id,left_run_id,right_run_id,comparison_json,"
                        "created_at)"
                        " VALUES (?,?,?,?,?)",
                        (
                            str(comparison.id),
                            str(left_run_id),
                            str(right_run_id),
                            canonical_bytes(comparison.model_dump(mode="json")).decode(),
                            comparison.created_at,
                        ),
                    )
                    claim_idempotency(
                        connection,
                        "comparison.create",
                        key,
                        request,
                        str(comparison.id),
                        response.model_dump(mode="json"),
                    )
            except sqlite3.IntegrityError:
                replay = idempotent_response(self.workspace, "comparison.create", key, request)
                if replay is not None:
                    return ComparisonCreated.model_validate(replay, strict=False)
                raise VeridirError(
                    "REPORT_IDENTITY_CONFLICT", "Comparison could not be stored"
                ) from None
            return response

    def _side(self, stored: StoredRunReport) -> ComparisonRun:
        ref = SnapshotRef(case_id=stored.run.case_id, snapshot_id=stored.run.snapshot_id)
        input_data = stored.report.input
        with self.workspace.store.connect() as connection:
            rows = connection.execute(
                "SELECT attempt,input_json FROM jobs WHERE kind='verify' AND resource_id=? "
                "AND case_id=?",
                (str(stored.run.id), str(ref.case_id)),
            ).fetchall()
        if not rows:
            raise VeridirError("REPORT_IDENTITY_CONFLICT", "Verification job is missing")
        modes: set[bool] = set()
        for row in rows:
            value = loads_value(row["input_json"])
            if not isinstance(value, dict) or not isinstance(value.get("counterfactual"), bool):
                raise VeridirError("REPORT_IDENTITY_CONFLICT", "Verification job input is invalid")
            modes.add(value["counterfactual"])
        if len(modes) != 1:
            raise VeridirError("REPORT_IDENTITY_CONFLICT", "Verification modes are inconsistent")
        try:
            return ComparisonRun(
                run_id=stored.run.id,
                case_id=stored.run.case_id,
                snapshot_id=stored.run.snapshot_id,
                snapshot_current=stored.run.snapshot_current,
                stale_reason=stored.run.stale_reason,
                run_status=stored.report.run_status,
                input=ReportInput.model_validate(input_data),
                provider=_provider(stored),
                counterfactual=modes.pop(),
                attempt=max(row["attempt"] for row in rows),
                job_count=len(rows),
            )
        except (ValidationError, ValueError) as exc:
            raise VeridirError("REPORT_IDENTITY_CONFLICT", "Run metadata is invalid") from exc

    def _build(
        self, left_run_id: UUID, right_run_id: UUID, *, id: UUID, created_at: str
    ) -> Comparison:
        left = read_report(self.workspace, left_run_id)
        right = read_report(self.workspace, right_run_id)
        left_ref = SnapshotRef(case_id=left.run.case_id, snapshot_id=left.run.snapshot_id)
        right_ref = SnapshotRef(case_id=right.run.case_id, snapshot_id=right.run.snapshot_id)
        with self.workspace.open_snapshot(left_ref) as context:
            left_case_id = context.bundle.case_id
        with self.workspace.open_snapshot(right_ref) as context:
            right_case_id = context.bundle.case_id
        if left_case_id != right_case_id:
            raise VeridirError("COMPARISON_CASE_MISMATCH", "Runs belong to different Mulder cases")
        left_coverage = CaseReader(self.workspace, left_ref).coverage()
        right_coverage = CaseReader(self.workspace, right_ref).coverage()
        coverage_changes = _coverage_matches(left_coverage.sources, right_coverage.sources)
        evaluation_changes = _compare_evaluations(left, right)
        unknown = _unknown_exclusions(left, right)
        summary = _summary(evaluation_changes, coverage_changes, unknown)
        return Comparison(
            schema_version="veridir.comparison/1",
            id=id,
            left_run_id=left_run_id,
            right_run_id=right_run_id,
            mulder_case_id=left_case_id,
            left=self._side(left),
            right=self._side(right),
            evaluation_changes=evaluation_changes,
            coverage_changes=coverage_changes,
            unknown_exclusions=unknown,
            summary=summary,
            created_at=created_at,
        )

    def _validate(self, comparison: Comparison) -> Comparison:
        left = read_report(self.workspace, comparison.left_run_id)
        right = read_report(self.workspace, comparison.right_run_id)
        if comparison.left != self._side(left) or comparison.right != self._side(right):
            raise VeridirError("REPORT_IDENTITY_CONFLICT", "Comparison run addresses are invalid")
        if left.run.case_id != right.run.case_id:
            raise VeridirError("COMPARISON_CASE_MISMATCH", "Runs belong to different cases")
        left_ref = SnapshotRef(case_id=left.run.case_id, snapshot_id=left.run.snapshot_id)
        right_ref = SnapshotRef(case_id=right.run.case_id, snapshot_id=right.run.snapshot_id)
        with self.workspace.open_snapshot(left_ref) as context:
            left_case_id = context.bundle.case_id
        with self.workspace.open_snapshot(right_ref) as context:
            right_case_id = context.bundle.case_id
        if left_case_id != comparison.mulder_case_id or right_case_id != comparison.mulder_case_id:
            raise VeridirError("REPORT_IDENTITY_CONFLICT", "Comparison case identity is invalid")
        left_coverage = CaseReader(self.workspace, left_ref).coverage()
        right_coverage = CaseReader(self.workspace, right_ref).coverage()
        if (
            _coverage_matches(left_coverage.sources, right_coverage.sources)
            != comparison.coverage_changes
        ):
            raise VeridirError("REPORT_IDENTITY_CONFLICT", "Stored coverage comparison is invalid")
        if (
            _compare_evaluations(left, right) != comparison.evaluation_changes
            or comparison.summary
            != _summary(
                comparison.evaluation_changes,
                comparison.coverage_changes,
                comparison.unknown_exclusions,
            )
            or comparison.unknown_exclusions != _unknown_exclusions(left, right)
        ):
            raise VeridirError("REPORT_IDENTITY_CONFLICT", "Stored comparison is inconsistent")
        return comparison

    def get(self, comparison_id: UUID) -> Comparison:
        with self.workspace.store.connect() as connection:
            row = connection.execute(
                "SELECT * FROM comparisons WHERE id=?", (str(comparison_id),)
            ).fetchone()
        if row is None:
            raise VeridirError("COMPARISON_NOT_FOUND", "Comparison does not exist")
        try:
            comparison = Comparison.model_validate_json(row["comparison_json"])
        except (ValidationError, ValueError, TypeError) as exc:
            raise VeridirError("REPORT_IDENTITY_CONFLICT", "Stored comparison is invalid") from exc
        if (
            str(comparison.id) != row["id"]
            or str(comparison.left_run_id) != row["left_run_id"]
            or str(comparison.right_run_id) != row["right_run_id"]
            or comparison.created_at != row["created_at"]
        ):
            raise VeridirError("REPORT_IDENTITY_CONFLICT", "Comparison identity is invalid")
        return self._validate(comparison)

    def list(self, *, case_id: UUID | None = None, limit: int = 50) -> ComparisonPage:
        with self.workspace.store.connect() as connection:
            rows = connection.execute(
                "SELECT c.id FROM comparisons AS c JOIN runs AS r ON r.id=c.left_run_id "
                "WHERE (? IS NULL OR r.case_id=?) ORDER BY c.created_at DESC,c.id DESC LIMIT ?",
                (str(case_id) if case_id else None, str(case_id) if case_id else None, limit),
            ).fetchall()
        records = []
        for row in rows:
            value = self.get(UUID(row["id"]))
            if value.left.case_id != value.right.case_id or (
                case_id is not None and value.left.case_id != case_id
            ):
                raise VeridirError(
                    "REPORT_IDENTITY_CONFLICT", "Comparison case ownership is invalid"
                )
            records.append(
                ComparisonListItem(
                    id=value.id,
                    left_run_id=value.left_run_id,
                    right_run_id=value.right_run_id,
                    case_id=value.left.case_id,
                    summary=value.summary,
                    created_at=value.created_at,
                )
            )
        return ComparisonPage(comparisons=records)


def _sum_provider(values: list[int | NotRecorded]) -> int | NotRecorded:
    return (
        sum(value for value in values if isinstance(value, int))
        if values and all(isinstance(value, int) for value in values)
        else "not_recorded"
    )


def dashboard(workspace: Workspace, ref: SnapshotRef) -> Dashboard:
    workspace._row(ref)
    coverage = CaseReader(workspace, ref).coverage()
    with workspace.store.connect() as connection:
        latest = connection.execute(
            "SELECT id,created_at FROM snapshots WHERE case_id=? "
            "ORDER BY created_at DESC,id DESC LIMIT 1",
            (str(ref.case_id),),
        ).fetchone()
        state_rows = connection.execute(
            "SELECT state,count(*) AS amount FROM runs WHERE case_id=? AND snapshot_id=? "
            "GROUP BY state",
            (str(ref.case_id), ref.snapshot_id),
        ).fetchall()
        rows = connection.execute(
            "SELECT id FROM runs WHERE case_id=? AND snapshot_id=? "
            "AND state IN ('complete','degraded') ORDER BY created_at,id LIMIT 51",
            (str(ref.case_id), ref.snapshot_id),
        ).fetchall()
        failed_jobs = connection.execute(
            "SELECT count(*) FROM jobs WHERE case_id=? AND state='failed' "
            "AND json_extract(input_json,'$.ref.snapshot_id')=?",
            (str(ref.case_id), ref.snapshot_id),
        ).fetchone()[0]
    if latest is None:
        raise VeridirError("SNAPSHOT_NOT_FOUND", "Snapshot does not belong to this case")
    states = RunStates()
    for row in state_rows:
        if row["state"] not in RunStates.model_fields or not isinstance(row["amount"], int):
            raise VeridirError("REPORT_INTEGRITY_ERROR", "Stored run state is invalid")
        setattr(states, row["state"], row["amount"])
    reports = [read_report(workspace, UUID(row["id"])) for row in rows[:50]]
    claims: Counter[str] = Counter()
    absences: Counter[str] = Counter()
    providers: list[ProviderFacts] = []
    for stored in reports:
        claims.update(item.verdict for item in stored.report.claims)
        absences.update(item.verdict for item in stored.report.absence_findings)
        providers.append(_provider(stored))
    failures = _sum_provider([item.extraction_failed for item in providers]) if providers else 0
    return Dashboard(
        case_id=ref.case_id,
        snapshot_id=ref.snapshot_id,
        latest_snapshot=LatestSnapshot(snapshot_id=latest["id"], created_at=latest["created_at"]),
        run_states=states,
        run_ids=[stored.run.id for stored in reports],
        reports_truncated=len(rows) > 50,
        failed_jobs=failed_jobs,
        evaluations=EvaluationCounts(
            claim={
                value: claims[value]
                for value in ("grounded", "inferred", "contradicted", "unsupported", "unknown")
            },
            absence={value: absences[value] for value in ("grounded", "contradicted", "unknown")},
        ),
        coverage=DashboardCoverage(
            state=coverage.state,
            required=coverage.required_sources,
            missing=coverage.missing_sources,
            failed=coverage.failed_sources,
        ),
        provider=DashboardProvider(
            extracted=_sum_provider([item.extracted for item in providers]),
            empty=_sum_provider([item.empty for item in providers]),
            extraction_failed=failures,
            candidate_total=_sum_provider([item.candidate_total for item in providers]),
        ),
    )
