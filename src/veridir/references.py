from veridir.models import CaseBundle, EvidenceRef
from veridir.mulder import BOOKKEEPING_TOOLS


def evidence_tool_ids(bundle: CaseBundle, root_id: str) -> set[str]:
    result: set[str] = set()
    pending = [root_id]
    while pending:
        tool_id = pending.pop()
        audit = bundle.audits.get(tool_id)
        if audit is None:
            continue
        if audit.tool_name not in BOOKKEEPING_TOOLS and audit.succeeded:
            result.add(tool_id)
        pending.extend(audit.sub_calls)
    return result


def validate_ref(bundle: CaseBundle, ref: EvidenceRef) -> tuple[str, int | None]:
    finding = bundle.findings.get(ref.finding_id)
    if finding is None:
        return "dangling_ref", None
    closure = set().union(
        *(evidence_tool_ids(bundle, tool_id) for tool_id in finding.evidence_refs)
    )
    if ref.tool_call_id not in closure:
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
