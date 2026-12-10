from veridir.models import AuditRecord, CaseBundle, EvidenceRef, SourceRecord
from veridir.mulder import BOOKKEEPING_TOOLS

STORED_SLICE_TOOLS = {"get_raw_output", "search"}


def _source_parameters(call: AuditRecord, source: SourceRecord) -> bool:
    params = call.params
    if call.tool_name == "get_raw_output":
        return (
            params.get("source_name") == source.source_name
            and params.get("evidence_path") == source.source_path
            and isinstance(params.get("after_id"), int)
            and not isinstance(params.get("after_id"), bool)
            and isinstance(params.get("limit"), int)
            and not isinstance(params.get("limit"), bool)
            and params["limit"] > 0
        )
    if call.tool_name == "search":
        expressions = params.get("queries", [])
        return (
            params.get("source") == source.source_name
            and params.get("evidence_path") == source.source_path
            and (
                isinstance(params.get("query"), str)
                and bool(params.get("query"))
                or isinstance(expressions, list)
                and any(isinstance(item, str) and item for item in expressions)
            )
            and params.get("regex", False) is False
        )
    return False


def source_query(call: AuditRecord, source: SourceRecord) -> bool:
    """Bind a successful stored-slice read to this exact source, never tool names alone."""
    return call.succeeded and _source_parameters(call, source)


def evidence_tool_ids(bundle: CaseBundle, root_id: str) -> set[str]:
    result: set[str] = set()
    pending = [root_id]
    while pending:
        tool_id = pending.pop()
        audit = bundle.audits.get(tool_id)
        if audit is None or not audit.succeeded:
            continue
        if audit.tool_name in STORED_SLICE_TOOLS:
            result.add(tool_id)
        elif audit.tool_name not in BOOKKEEPING_TOOLS:
            # Extractor output cannot establish source/slice provenance by itself.
            continue
        pending.extend(audit.sub_calls)
    return result


def _audit_selects_source(bundle: CaseBundle, ref: EvidenceRef) -> bool:
    source = bundle.sources.get(ref.source_id)
    call = bundle.audits.get(ref.tool_call_id)
    if source is None or call is None or not source_query(call, source):
        return False
    params = call.params
    if call.tool_name == "get_raw_output":
        after_id, limit = params["after_id"], params["limit"]
        if isinstance(after_id, bool) or isinstance(limit, bool):
            return False
        return (
            isinstance(after_id, int)
            and isinstance(limit, int)
            and after_id < ref.window_id <= after_id + limit
        )
    # Search reads a limited result set; locators identify exact stored records.
    limit = params.get("max_results", 50)
    return isinstance(limit, int) and not isinstance(limit, bool) and limit > 0


def validate_ref(bundle: CaseBundle, ref: EvidenceRef) -> tuple[str, int | None]:
    finding = bundle.findings.get(ref.finding_id)
    if finding is None:
        return "dangling_ref", None
    closure = set().union(
        *(evidence_tool_ids(bundle, tool_id) for tool_id in finding.evidence_refs)
    )
    if ref.tool_call_id not in closure or not _audit_selects_source(bundle, ref):
        return "invalid_ref", None
    if (
        ref.source_id not in bundle.sources
        or bundle.sources[ref.source_id].source_name not in finding.sources
    ):
        return "invalid_ref", None
    window = bundle.window(ref.window_id, ref.source_id)
    if window is None:
        return "dangling_ref", None
    if bundle.sources[ref.source_id].stored_slice != "readable":
        return "evidence_unavailable", None
    if ref.end > len(window.raw_text):
        return "invalid_ref", None
    if window.raw_text[ref.start : ref.end] != ref.quote:
        return "no_match", None
    return "", ref.source_id
