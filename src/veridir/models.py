from __future__ import annotations

import sqlite3
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, StrictInt, StrictStr, model_validator


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, validate_default=True)


EntityKind = Literal["account", "host", "process", "path", "ip", "url", "artifact", "other"]


class Entity(StrictModel):
    kind: EntityKind
    id: StrictStr = Field(min_length=1)
    host_scope: StrictStr | None = None


class EvidenceRef(StrictModel):
    finding_id: StrictStr = Field(min_length=1)
    tool_call_id: StrictStr = Field(min_length=1)
    source_id: StrictInt
    window_id: StrictInt
    start: StrictInt
    end: StrictInt
    quote: StrictStr

    @model_validator(mode="after")
    def ordered_coordinates(self) -> EvidenceRef:
        if self.source_id < 1 or self.window_id < 1 or self.start < 0 or self.end <= self.start:
            raise ValueError("reference IDs and [start, end) must be positive and ordered")
        if len(self.quote) != self.end - self.start:
            raise ValueError("quote length differs from Unicode-code-point coordinates")
        return self


class SourceRecord(StrictModel):
    source_id: int
    source_name: str
    source_path: str | None
    source_hash: str
    extractor: str
    line_count: int
    host_scope: str | None = None
    original_host_id: str | None = None
    windows_hash: str | None = None
    stored_slice: Literal["readable", "malformed", "unavailable"] = "readable"
    reference: Literal["resolved", "dangling", "invalid"] = "resolved"
    original_file: Literal["not_attempted", "verified", "mismatch", "not_found", "unreadable"] = (
        "not_attempted"
    )
    slice_to_origin_link: Literal["unverified"] = "unverified"
    integrity: Literal["unverified", "verified", "integrity_failure"] = "unverified"


class WindowRecord(StrictModel):
    window_id: int
    source_id: int
    line_start: int
    line_end: int
    event_time: str | None
    raw_text: str


MAX_WINDOW_UTF8_BYTES = 4 * 1024 * 1024


def validate_window_record(window: WindowRecord, source: SourceRecord) -> None:
    from veridir.errors import VeridirError

    if not isinstance(window, WindowRecord) or not isinstance(source, SourceRecord):
        raise VeridirError("INPUT_SCHEMA_ERROR", "Invalid window row")
    if window.window_id < 1 or window.source_id != source.source_id:
        raise VeridirError("INPUT_SCHEMA_ERROR", "Invalid window identity")
    if not 1 <= window.line_start <= window.line_end <= source.line_count:
        raise VeridirError("INPUT_SCHEMA_ERROR", "Window exceeds source line range")
    if len(window.raw_text.encode("utf-8")) > MAX_WINDOW_UTF8_BYTES:
        raise VeridirError("INPUT_SCHEMA_ERROR", "Window exceeds 4 MiB UTF-8 limit")


class FindingRecord(StrictModel):
    finding_id: str
    title: str
    description: str
    confidence: Literal["confirmed", "inference"]
    evidence_refs: list[str]
    sources: list[str]
    severity: Literal["critical", "high", "medium", "low", "info"]
    event_time_start: str | None
    event_time_end: str | None
    submitted_at: str
    locators: list[EvidenceRef] = Field(default_factory=list)


class AuditRecord(StrictModel):
    type: Literal["tool_call"] = "tool_call"
    tool_call_id: str
    tool_name: str
    params: dict[str, Any]
    output_hash: str
    timestamp: str
    duration_ms: int | float
    # Mulder audit.py documents an omitted status as a successful completed call.
    status: Literal["success", "error", "failed"] | None = None

    @property
    def succeeded(self) -> bool:
        return self.status is None or self.status == "success"

    sub_calls: list[str] = Field(default_factory=list)
    batch_id: str | None = None


class IngestionRecord(StrictModel):
    type: Literal["ingestion"] = "ingestion"
    source_name: str
    source_path: str
    source_hash: str
    extractor: str
    window_count: int
    duration_ms: int | float
    timestamp: str


class Claim(StrictModel):
    claim_id: str = ""
    finding_id: str | None
    text: str
    subject: Entity
    predicate: Literal["observed", "association", "absence"]
    object: Entity | None = None
    expected_observation: str | None = None
    evidence_refs: list[EvidenceRef] = Field(default_factory=list)
    relationship_evidence: str | None = None
    no_evidence_text: str | None = None
    source: Literal["manual", "model"] = "manual"
    counterexample: str | None = None
    absence_query: AbsenceQuery | None = None

    def identified(self) -> Claim:
        from veridir.canonical import digest

        content = self.model_dump(exclude={"claim_id"})
        return self.model_copy(update={"claim_id": f"sha256:{digest(content)}"})


class AbsenceQuery(StrictModel):
    operator: Literal["literal_contains"] = "literal_contains"
    value: str = Field(min_length=1)
    case_sensitive: bool = True
    source_ids: list[int] = Field(min_length=1)
    start: str
    end: str


class ClaimEvaluation(StrictModel):
    claim_id: str
    finding_id: str | None
    predicate: Literal["observed", "association", "absence"]
    verifier: Literal["literal", "model_semantic", "deterministic_absence"]
    verdict: Literal["grounded", "inferred", "contradicted", "unsupported", "unknown"]
    reasons: list[str]
    references: list[EvidenceRef]
    quotes: list[str] = Field(default_factory=list)
    original_file: str = "not_attempted"
    slice_to_origin_link: Literal["unverified"] = "unverified"
    stored_slice_families: list[int] = Field(default_factory=list)
    failure: bool = False


@dataclass(frozen=True)
class IntegrityIssue:
    code: str
    detail: str


@dataclass
class CaseBundle:
    case_id: str
    sources: dict[int, SourceRecord]
    findings: dict[str, FindingRecord]
    audits: dict[str, AuditRecord]
    ingestions: list[IngestionRecord]
    metadata: dict[str, Any]
    registries: list[dict[str, Any]]
    submission_events: list[dict[str, Any]]
    questions: list[dict[str, Any]]
    case_db_sha256: str
    audit_sha256: str
    logical_case_digest: str
    connection: sqlite3.Connection = field(repr=False)
    owns_connection: bool = True
    window_page_sizes: list[int] = field(default_factory=list)
    scalar_page_sizes: dict[str, list[int]] = field(default_factory=dict)
    load_warnings: list[str] = field(default_factory=list)
    append_only_claimed: bool = True
    integrity_unauthenticated: bool = True
    mutations: list[dict[str, Any]] = field(default_factory=list)
    _snapshot: tuple[int, int, int, int, int] = (0, 0, 0, 0, 0)
    case_path: Path | None = None
    audit_path: Path | None = None
    audit_stamp: tuple[int, int, int, int, int] = (0, 0, 0, 0, 0)
    sidecar_stamps: dict[str, tuple[int, int, int, int, int] | None] = field(default_factory=dict)
    _frozen_windows: dict[int, dict[int, WindowRecord | None]] | None = field(
        default=None, repr=False
    )
    consumed_windows: dict[int, str] = field(default_factory=dict)

    def windows(self, source_ids: list[int]) -> Any:
        from veridir.mulder import iter_windows

        return iter_windows(self, source_ids)

    def windows_for(self, source_id: int) -> list[WindowRecord]:
        return list(self.windows([source_id]))

    def all_windows(self) -> Any:
        return self.windows(list(self.sources))

    def window(self, window_id: int, source_id: int) -> WindowRecord | None:
        if self._frozen_windows is not None and window_id in self._frozen_windows.get(
            source_id, {}
        ):
            row = self._frozen_windows[source_id][window_id]
        else:
            from veridir.mulder import _execute, assert_input_unchanged

            assert_input_unchanged(self)
            row = _execute(
                self.connection,
                "SELECT window_id, source_id, line_start, line_end, event_time, raw_text "
                "FROM windows WHERE window_id = ? AND source_id = ?",
                (window_id, source_id),
            ).fetchone()
        if row is None:
            return None
        from veridir.mulder import _window

        return _window(row, self.sources[source_id])

    def cited_tool_closure(self, finding: FindingRecord) -> set[str]:
        seen: set[str] = set()
        pending = list(finding.evidence_refs)
        while pending:
            tool_id = pending.pop()
            if tool_id in seen:
                continue
            seen.add(tool_id)
            audit = self.audits.get(tool_id)
            if audit:
                pending.extend(audit.sub_calls)
        return seen

    def windows_integrity(self, source_id: int) -> str:
        expected = self.sources[source_id].windows_hash
        if expected is None or expected == "pending":
            return "coverage_unknown"
        actual = __import__("hashlib").blake2b()
        for window in self.windows([source_id]):
            actual.update(window.raw_text.encode("utf-8"))
        if actual.hexdigest() != expected:
            self.sources[source_id].integrity = "integrity_failure"
            return "coverage_unknown"
        return "complete"

    def update_case_digest(self) -> None:
        from veridir.canonical import digest

        self.logical_case_digest = digest(
            {
                "consumed_base_digest": self.logical_case_digest,
                "consumed_windows": self.consumed_windows,
            }
        )

    def close(self) -> None:
        if not self.owns_connection:
            return
        from veridir.mulder import close_snapshot_connection

        close_snapshot_connection(self.connection)
