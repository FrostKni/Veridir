from __future__ import annotations

from collections.abc import Iterator
from typing import Any

from pydantic import Field, StrictInt

from veridir.case_access import CaseReader, Coverage, EvidenceWindow
from veridir.errors import VeridirError
from veridir.models import StrictModel


class LiteralQuery(StrictModel):
    text: str = Field(min_length=1, max_length=1000)
    source_ids: list[StrictInt] | None = None
    case_sensitive: bool = True


class LocatedWindow(StrictModel):
    window: EvidenceWindow
    start: int
    end: int
    match_count: int


class WindowPage(StrictModel):
    windows: list[LocatedWindow]
    next_after: tuple[int, int] | None
    truncated: bool
    reasons: list[str] = []


class InvestigationQuestion(StrictModel):
    question_id: str
    phase: str
    system: str
    question: str
    resolution: str
    finding_ids: Any
    reason: str
    recorded_at: str
    resolved: bool
    raw: dict[str, Any]


class InvestigationPreview(StrictModel):
    coverage: Coverage
    questions: list[InvestigationQuestion]
    search: WindowPage | None


def _scope_error() -> VeridirError:
    return VeridirError("EVIDENCE_SCOPE_ERROR", "Evidence search scope is invalid")


def _casefold_span(raw: str, text: str) -> tuple[int, int] | None:
    folded_raw = raw.casefold()
    folded_text = text.casefold()
    if folded_raw.count(folded_text) != 1 or len(folded_text) != len(text):
        return None
    matches: list[tuple[int, int]] = []
    for start in range(len(raw) - len(text) + 1):
        candidate = raw[start : start + len(text)]
        if candidate.casefold() == folded_text and len(candidate) == len(folded_text):
            matches.append((start, start + len(candidate)))
    return matches[0] if len(matches) == 1 else None


def _search_windows(
    reader: CaseReader, query: LiteralQuery
) -> Iterator[tuple[tuple[EvidenceWindow, int, int, int] | None, str | None]]:
    """Trace skipped rows to a caller-visible reason, not a global not-found claim."""
    with reader.workspace.open_snapshot(reader.ref) as context:
        source_ids = (
            sorted(context.bundle.sources)
            if query.source_ids is None
            else sorted(set(query.source_ids))
        )
        if (
            (query.source_ids is not None and not source_ids)
            or any(
                isinstance(source_id, bool) or not isinstance(source_id, int) or source_id < 1
                for source_id in source_ids
            )
            or set(source_ids) - set(context.bundle.sources)
        ):
            raise _scope_error()
        for window in context.bundle.windows(source_ids):
            raw = window.raw_text
            if query.case_sensitive:
                start = raw.find(query.text)
                if start < 0:
                    continue
                match = (start, start + len(query.text), raw.count(query.text))
            else:
                span = _casefold_span(raw, query.text)
                if span is None:
                    if query.text.casefold() in raw.casefold():
                        yield None, "casefold_coordinate_unavailable"
                    continue
                match = (*span, raw.casefold().count(query.text.casefold()))
            source = context.bundle.sources[window.source_id]
            evidence = EvidenceWindow(
                snapshot_id=reader.ref.snapshot_id,
                source_id=source.source_id,
                source_name=source.source_name,
                host_scope=source.host_scope,
                extractor=source.extractor,
                window=window,
            )
            yield ((evidence, *match), None)
        reader.workspace.assert_snapshot_current(reader.ref)


def search_windows(
    reader: CaseReader,
    query: LiteralQuery,
    *,
    after: tuple[int, int] | None = None,
    limit: int = 50,
) -> WindowPage:
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 50:
        raise _scope_error()
    if after is not None and (
        len(after) != 2
        or any(
            isinstance(value, bool) or not isinstance(value, int) or value < 1 for value in after
        )
    ):
        raise _scope_error()
    matches: list[LocatedWindow] = []
    reasons: set[str] = set()
    for located, reason in _search_windows(reader, query):
        if reason is not None:
            reasons.add(reason)
            continue
        assert located is not None
        evidence, start, end, count = located
        cursor = (evidence.source_id, evidence.window.window_id)
        if after is not None and cursor <= after:
            continue
        if len(matches) == limit:
            return WindowPage(
                windows=matches,
                next_after=(matches[-1].window.source_id, matches[-1].window.window.window_id),
                truncated=True,
                reasons=sorted(reasons),
            )
        matches.append(LocatedWindow(window=evidence, start=start, end=end, match_count=count))
    return WindowPage(windows=matches, next_after=None, truncated=False, reasons=sorted(reasons))


def inspect_investigation(
    reader: CaseReader,
    question_id: str | None = None,
    *,
    query: LiteralQuery | None = None,
    after: tuple[int, int] | None = None,
    limit: int = 50,
) -> InvestigationPreview:
    coverage = reader.coverage()
    selected = [
        row
        for row in coverage.questions
        if question_id is None or row.get("question_id") == question_id
    ]
    if question_id is not None and not selected:
        raise VeridirError("QUESTION_NOT_FOUND", "Investigation question was not found")
    questions = [
        InvestigationQuestion(
            question_id=row["question_id"],
            phase=row["phase"],
            system=row["system"],
            question=row["question"],
            resolution=row["resolution"],
            finding_ids=row["finding_ids"],
            reason=row["reason"],
            recorded_at=row["recorded_at"],
            resolved=row["resolution"] == "answered",
            raw=row,
        )
        for row in selected
    ]
    return InvestigationPreview(
        coverage=coverage,
        questions=questions,
        search=search_windows(reader, query, after=after, limit=limit)
        if query is not None
        else None,
    )
