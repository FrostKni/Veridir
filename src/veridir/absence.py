from datetime import datetime
from typing import Literal

from pydantic import Field

from veridir.clock import format_timestamp, parse_interval, parse_rfc3339
from veridir.errors import VeridirError
from veridir.manifest import CaseManifest
from veridir.models import AbsenceQuery, AuditRecord, CaseBundle, Claim, StrictModel, WindowRecord
from veridir.mulder import assert_input_unchanged
from veridir.references import source_query

AbsenceVerdict = Literal["grounded", "contradicted", "unknown"]


class AbsenceResult(StrictModel):
    claim_id: str
    finding_id: str | None
    verdict: AbsenceVerdict
    reasons: list[str]
    coverage_status: Literal["complete", "unknown"]
    statement: str | None = None
    missing_sources: list[int] = Field(default_factory=list)
    failed_sources: list[int] = Field(default_factory=list)
    matched_windows: list[int] = Field(default_factory=list)
    scope: AbsenceQuery | None = None
    original_file: str = "not_attempted"
    slice_to_origin_link: str = "unverified"


def _covering_interval(
    calls: list[AuditRecord], start: datetime, end: datetime
) -> tuple[datetime, datetime] | None:
    for call in calls:
        if not isinstance(call.params.get("t_start"), str) or not isinstance(
            call.params.get("t_end"), str
        ):
            continue
        try:
            left, right = parse_interval(call.params["t_start"], call.params["t_end"])
        except VeridirError:
            continue
        if left <= start and right >= end:
            return left, right
    return None


def evaluate_absence(
    claim: Claim, bundle: CaseBundle, manifest: CaseManifest | None
) -> AbsenceResult:
    query = claim.absence_query
    if query is None:
        raise VeridirError("ABSENCE_SCHEMA_ERROR", "Absence claim needs an explicit snapshot query")
    try:
        start, end = parse_interval(query.start, query.end)
    except VeridirError as exc:
        raise VeridirError("INVALID_INTERVAL", str(exc)) from exc
    reasons: set[str] = set()
    missing: set[int] = set()
    failed: set[int] = set()
    matched: set[int] = set()
    if manifest is None or manifest.case_id != bundle.case_id:
        reasons.add("manifest_unavailable" if manifest is None else "manifest_case_mismatch")
    elif manifest.case_db_sha256 and manifest.case_db_sha256 != bundle.case_db_sha256:
        reasons.add("stale_case_snapshot")
    elif manifest.audit_sha256 and manifest.audit_sha256 != bundle.audit_sha256:
        reasons.add("stale_audit_snapshot")
    else:
        required = {item.source_id: item for item in manifest.required_sources}
        if set(query.source_ids) != set(required):
            reasons.add("scope_not_from_snapshot_manifest")
        for source_id in sorted(set(query.source_ids)):
            if source_id not in bundle.sources or source_id not in required:
                missing.add(source_id)
                reasons.add("required_source_missing")
                continue
            source = bundle.sources[source_id]
            if required[source_id].host_scope != source.host_scope:
                reasons.add("host_scope_mismatch")
            if source.stored_slice != "readable":
                failed.add(source_id)
                reasons.add("evidence_unavailable")
            if source.windows_hash is None or bundle.windows_integrity(source_id) != "complete":
                failed.add(source_id)
                reasons.add("coverage_unknown")
            window_count = sum(1 for _ in bundle.windows([source_id]))
            matched_ingestions = [
                item
                for item in bundle.ingestions
                if item.source_name == source.source_name
                and item.source_path == source.source_path
                and item.source_hash == source.source_hash
                and item.extractor == source.extractor
            ]
            if len(matched_ingestions) != 1 or matched_ingestions[0].window_count != window_count:
                failed.add(source_id)
                reasons.add("source_ingestion_incomplete")
            calls = [
                call
                for call in bundle.audits.values()
                if call.succeeded and call.tool_name == "search" and source_query(call, source)
            ]
            scoped_query = _covering_interval(calls, start, end)
            if any(
                call.params.get("query") != query.value
                and call.params.get("queries") != [query.value]
                for call in calls
            ):
                failed.add(source_id)
                reasons.add("literal_query_mismatch")
            if any(call.params.get("max_results", 50) < window_count for call in calls):
                failed.add(source_id)
                reasons.add("query_result_truncated")
            if not calls:
                failed.add(source_id)
                reasons.add("successful_source_query_missing")
            elif scoped_query is None:
                failed.add(source_id)
                reasons.add("query_interval_gap")
            if scoped_query is None:
                continue
            for window in bundle.windows([source_id]):
                if window.event_time is None:
                    failed.add(source_id)
                    reasons.add("missing_event_time")
                    continue
                try:
                    timestamp = parse_rfc3339(window.event_time, field="window.event_time")
                except VeridirError:
                    failed.add(source_id)
                    reasons.add("invalid_event_time")
                    continue
                if (
                    scoped_query[0] <= timestamp < scoped_query[1]
                    and start <= timestamp < end
                    and _matches(query, window)
                ):
                    matched.add(window.window_id)
    try:
        assert_input_unchanged(bundle)
    except VeridirError:
        reasons.add("stale_case_snapshot")
    verdict: AbsenceVerdict = "unknown" if reasons else "contradicted" if matched else "grounded"
    if matched:
        reasons.add("literal_match")
    statement = None
    if not reasons and not matched:
        ids = ", ".join(str(item) for item in sorted(query.source_ids))
        sensitivity = "case-sensitive" if query.case_sensitive else "case-insensitive"
        statement = (
            f"No {query.value} was found in source_ids [{ids}], interval "
            f"{format_timestamp(start)}/{format_timestamp(end)}, exact {sensitivity} "
            f"{query.operator}. This is not evidence of absence outside that stored-slice scope."
        )
    origin = bundle.sources.get(query.source_ids[0])
    return AbsenceResult(
        claim_id=claim.claim_id,
        finding_id=claim.finding_id,
        verdict=verdict,
        reasons=sorted(reasons),
        coverage_status="complete" if not reasons else "unknown",
        statement=statement,
        missing_sources=sorted(missing),
        failed_sources=sorted(failed),
        matched_windows=sorted(matched),
        scope=query,
        original_file=origin.original_file if origin else "not_attempted",
    )


def _matches(query: AbsenceQuery, window: WindowRecord) -> bool:
    text = window.raw_text if query.case_sensitive else window.raw_text.casefold()
    value = query.value if query.case_sensitive else query.value.casefold()
    return value in text
