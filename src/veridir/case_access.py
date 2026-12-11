from __future__ import annotations

from typing import TYPE_CHECKING, Any, Literal

from pydantic import Field

from veridir.errors import VeridirError
from veridir.models import (
    CaseBundle,
    FindingRecord,
    StrictModel,
    WindowRecord,
    validate_window_record,
)
from veridir.references import evidence_tool_ids, source_query
from veridir.workspace import SnapshotContext, SnapshotRef, Workspace

if TYPE_CHECKING:
    from veridir.investigation import InvestigationPreview, WindowPage


def _error(code: str, message: str) -> VeridirError:
    return VeridirError(code, message)


class EvidenceWindow(StrictModel):
    snapshot_id: str
    source_id: int = Field(gt=0)
    source_name: str
    host_scope: str | None
    extractor: str
    window: WindowRecord


class LiteralQuery(StrictModel):
    text: str = Field(min_length=1, max_length=1000)
    source_ids: list[int] | None = None
    case_sensitive: bool = True


class CoverageSource(StrictModel):
    source_id: int
    source_name: str
    source_path: str | None
    host_scope: str | None
    extractor: str
    required: bool
    stored_slice: Literal["readable", "malformed", "unavailable"]
    reference: Literal["resolved", "dangling", "invalid"]
    original_file: Literal["not_attempted", "verified", "mismatch", "not_found", "unreadable"]
    slice_to_origin_link: Literal["unverified"]
    integrity: Literal["complete", "coverage_unknown", "failed"]
    ingestion_state: Literal["complete", "unknown"]
    failure_reasons: list[str]


class Coverage(StrictModel):
    state: Literal["complete", "unknown"]
    required_sources: list[int]
    missing_sources: list[int]
    failed_sources: list[int]
    sources: list[CoverageSource]
    questions: list[dict[str, Any]]


class LineageAudit(StrictModel):
    type: Literal["tool_call"]
    tool_call_id: str
    tool_name: str
    params: dict[str, Any]
    output_hash: str
    timestamp: str
    duration_ms: int | float
    status: Literal["success", "error", "failed"] | None
    sub_calls: list[str]
    batch_id: str | None
    provenance: Literal["audit_metadata"] = "audit_metadata"


class FindingLineage(StrictModel):
    finding_id: str
    tool_ids: list[str]
    source_ids: list[int]
    audits: list[LineageAudit]


def _ordered_tool_ids(bundle: CaseBundle, finding: FindingRecord) -> list[str]:
    ordered: list[str] = []
    seen: set[str] = set()
    for root in finding.evidence_refs:
        for tool_id in sorted(evidence_tool_ids(bundle, root)):
            if tool_id not in seen:
                seen.add(tool_id)
                ordered.append(tool_id)
    return ordered


def _window_error(exc: VeridirError) -> VeridirError:
    if "4 MiB UTF-8 limit" in exc.message:
        return _error("EVIDENCE_LIMIT_EXCEEDED", "Stored evidence window exceeds size bound")
    return _error("EVIDENCE_UNREADABLE", "Stored evidence window is malformed")


def _required_sources(context: SnapshotContext) -> dict[int, Any]:
    return (
        {item.source_id: item for item in context.manifest.required_sources}
        if context.manifest
        else {}
    )


def _source_coverage(context: SnapshotContext, source_id: int, reasons: set[str]) -> None:
    source = context.bundle.sources[source_id]
    if source.stored_slice != "readable":
        reasons.add("evidence_unavailable")
    required = _required_sources(context)
    if source_id in required:
        if required[source_id].host_scope != source.host_scope:
            reasons.add("host_scope_mismatch")
    # This is deliberately the only integrity invocation for this source operation.
    if context.bundle.windows_integrity(source_id) != "complete":
        reasons.add("coverage_unknown")
    count = sum(1 for _ in context.bundle.windows([source_id]))
    matched = [
        ingestion
        for ingestion in context.bundle.ingestions
        if ingestion.source_name == source.source_name
        and ingestion.source_path == source.source_path
        and ingestion.source_hash == source.source_hash
        and ingestion.extractor == source.extractor
    ]
    if len(matched) != 1 or matched[0].window_count != count:
        reasons.add("source_ingestion_incomplete")


class CaseReader:
    def __init__(self, workspace: Workspace, ref: SnapshotRef) -> None:
        self.workspace = workspace
        self.ref = ref

    def coverage(self) -> Coverage:
        with self.workspace.open_snapshot(self.ref) as context:
            required = _required_sources(context)
            missing = sorted(set(required) - set(context.bundle.sources))
            sources: list[CoverageSource] = []
            failed: list[int] = []
            global_reasons: set[str] = set()
            if context.manifest is None:
                global_reasons.add("manifest_unavailable")
            elif context.manifest.case_id != context.bundle.case_id:
                global_reasons.add("manifest_case_mismatch")
            for source_id in sorted(context.bundle.sources):
                source = context.bundle.sources[source_id]
                reasons = set(global_reasons)
                _source_coverage(context, source_id, reasons)
                if reasons:
                    failed.append(source_id)
                sources.append(
                    CoverageSource(
                        source_id=source_id,
                        source_name=source.source_name,
                        source_path=source.source_path,
                        host_scope=source.host_scope,
                        extractor=source.extractor,
                        required=source_id in required,
                        stored_slice=source.stored_slice,
                        reference=source.reference,
                        original_file=source.original_file,
                        slice_to_origin_link=source.slice_to_origin_link,
                        integrity="failed"
                        if "evidence_unavailable" in reasons
                        else ("coverage_unknown" if "coverage_unknown" in reasons else "complete"),
                        ingestion_state=(
                            "unknown" if "source_ingestion_incomplete" in reasons else "complete"
                        ),
                        failure_reasons=sorted(reasons),
                    )
                )
            return Coverage(
                state="unknown" if global_reasons or missing or failed else "complete",
                required_sources=sorted(required),
                missing_sources=missing,
                failed_sources=failed,
                sources=sources,
                questions=list(context.bundle.questions),
            )

    def search_windows(
        self,
        query: LiteralQuery,
        *,
        after: tuple[int, int] | None = None,
        limit: int = 50,
    ) -> WindowPage:
        from veridir.investigation import search_windows

        return search_windows(self, query, after=after, limit=limit)

    def inspect_investigation(
        self,
        question_id: str | None = None,
        *,
        query: LiteralQuery | None = None,
        after: tuple[int, int] | None = None,
        limit: int = 50,
    ) -> InvestigationPreview:
        from veridir.investigation import inspect_investigation

        return inspect_investigation(
            self, question_id=question_id, query=query, after=after, limit=limit
        )

    def read_window(self, source_id: int, window_id: int) -> EvidenceWindow:
        if (
            isinstance(source_id, bool)
            or isinstance(window_id, bool)
            or not isinstance(source_id, int)
            or not isinstance(window_id, int)
            or source_id < 1
            or window_id < 1
        ):
            raise _error("INVALID_EVIDENCE_COORDINATES", "Evidence coordinates are invalid")
        try:
            with self.workspace.open_snapshot(self.ref) as context:
                source = context.bundle.sources.get(source_id)
                if source is None:
                    raise _error("EVIDENCE_NOT_FOUND", "Evidence window was not found")
                window = context.bundle.window(window_id, source_id)
                if window is None:
                    raise _error("EVIDENCE_NOT_FOUND", "Evidence window was not found")
                validate_window_record(window, source)
                return EvidenceWindow(
                    snapshot_id=self.ref.snapshot_id,
                    source_id=source.source_id,
                    source_name=source.source_name,
                    host_scope=source.host_scope,
                    extractor=source.extractor,
                    window=window,
                )
        except VeridirError as exc:
            if exc.code == "INPUT_SCHEMA_ERROR":
                raise _window_error(exc) from exc
            raise

    def findings(self) -> list[FindingRecord]:
        with self.workspace.open_snapshot(self.ref) as context:
            return [context.bundle.findings[key] for key in sorted(context.bundle.findings)]

    def finding_lineage(self, finding_id: str) -> FindingLineage:
        with self.workspace.open_snapshot(self.ref) as context:
            finding = context.bundle.findings.get(finding_id)
            if finding is None:
                raise _error("FINDING_NOT_FOUND", "Finding was not found")
            tool_ids = _ordered_tool_ids(context.bundle, finding)
            named = {source.source_name: source for source in context.bundle.sources.values()}
            selected_sources = [named[name] for name in finding.sources if name in named]
            audits: list[LineageAudit] = []
            source_ids: set[int] = set()
            for tool_id in tool_ids:
                audit = context.bundle.audits[tool_id]
                matching = [source for source in selected_sources if source_query(audit, source)]
                if not matching:
                    continue
                source_ids.update(source.source_id for source in matching)
                audits.append(LineageAudit(**audit.model_dump()))
            return FindingLineage(
                finding_id=finding_id,
                tool_ids=tool_ids,
                source_ids=sorted(source_ids),
                audits=audits,
            )
