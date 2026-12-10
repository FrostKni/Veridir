from __future__ import annotations

from dataclasses import dataclass

from veridir.errors import VeridirError
from veridir.models import CaseBundle, Claim, EvidenceRef, WindowRecord


@dataclass(frozen=True)
class Mutation:
    kind: str
    source_id: int = 0
    window_id: int = 0
    replacement_text: str | None = None
    previous_tool_id: str | None = None
    new_tool_id: str | None = None

    @classmethod
    def citation_preserving_substitution(cls, ref: EvidenceRef, replacement_text: str) -> Mutation:
        return cls(
            "citation_preserving_substitution", ref.source_id, ref.window_id, replacement_text
        )

    @classmethod
    def identifier_rename(cls, previous_tool_id: str, new_tool_id: str) -> Mutation:
        return cls("identifier_rename", previous_tool_id=previous_tool_id, new_tool_id=new_tool_id)

    @classmethod
    def irrelevant_padding(cls, text: str) -> Mutation:
        return cls("irrelevant_padding", replacement_text=text)

    @classmethod
    def decisive_evidence_deletion(cls, ref: EvidenceRef) -> Mutation:
        return cls("decisive_evidence_deletion", ref.source_id, ref.window_id)


def substitute_evidence(bundle: CaseBundle, mutation: Mutation) -> CaseBundle:
    windows: dict[int, dict[int, WindowRecord | None]] = {}
    for window in bundle.all_windows():
        windows.setdefault(window.source_id, {})[window.window_id] = window
    original = None
    if mutation.window_id:
        original = windows[mutation.source_id].get(mutation.window_id)
    if mutation.kind == "citation_preserving_substitution":
        assert original is not None and mutation.replacement_text is not None
        windows[mutation.source_id][mutation.window_id] = original.model_copy(
            update={"raw_text": mutation.replacement_text}
        )
    elif mutation.kind == "decisive_evidence_deletion":
        assert original is not None
        windows[mutation.source_id][mutation.window_id] = None
    elif mutation.kind == "irrelevant_padding":
        overlay_ids = {item for rows in (bundle._frozen_windows or {}).values() for item in rows}
        current_ids = {item for rows in windows.values() for item in rows} | overlay_ids
        next_id = max(current_ids, default=0) + 1
        if next_id in overlay_ids:
            raise VeridirError(
                "PADDING_ID_CONFLICT", "Synthetic padding would reuse an original window ID"
            )
        source = max(bundle.sources)
        samples = [
            candidate for candidate in windows.get(source, {}).values() if candidate is not None
        ]
        if not samples:
            raise VeridirError(
                "PADDING_SOURCE_EMPTY", "Padding cannot imply coverage for an empty source"
            )
        windows[source][next_id] = samples[0].model_copy(
            update={"window_id": next_id, "raw_text": mutation.replacement_text}
        )
    elif mutation.kind != "identifier_rename":
        raise ValueError("unknown frozen mutation")
    previous_digest = bundle.logical_case_digest
    variant = CaseBundle(
        case_id=bundle.case_id,
        sources={key: item.model_copy(deep=True) for key, item in bundle.sources.items()},
        findings={key: item.model_copy(deep=True) for key, item in bundle.findings.items()},
        audits={key: item.model_copy(deep=True) for key, item in bundle.audits.items()},
        ingestions=list(bundle.ingestions),
        metadata=dict(bundle.metadata),
        registries=list(bundle.registries),
        submission_events=list(bundle.submission_events),
        questions=list(bundle.questions),
        case_db_sha256=bundle.case_db_sha256,
        audit_sha256=bundle.audit_sha256,
        logical_case_digest=previous_digest,
        connection=bundle.connection,
        owns_connection=False,
        _frozen_windows=windows,
        _snapshot=bundle._snapshot,
        case_path=bundle.case_path,
        consumed_windows=dict(bundle.consumed_windows),
        audit_path=bundle.audit_path,
        audit_stamp=bundle.audit_stamp,
        sidecar_stamps=dict(bundle.sidecar_stamps),
        mutations=[
            {
                "kind": mutation.kind,
                "base_digest": previous_digest,
                "original_hashes_untouched": True,
                "authentic_original": False,
                "tool_id_previous": mutation.previous_tool_id,
                "tool_id_new": mutation.new_tool_id,
                "raw_synthetic_text_used": mutation.replacement_text is not None,
            }
        ],
    )
    if mutation.kind == "identifier_rename":
        if not mutation.previous_tool_id or not mutation.new_tool_id:
            raise ValueError("identifier rename needs both audit identifiers")
        old_id = mutation.previous_tool_id
        new_id = mutation.new_tool_id
        for finding in variant.findings.values():
            finding.evidence_refs = [new_id if x == old_id else x for x in finding.evidence_refs]
        call = variant.audits.pop(old_id)
        call.tool_call_id = new_id
        variant.audits[new_id] = call
        for finding in variant.findings.values():
            for ref in finding.locators:
                if ref.tool_call_id == old_id:
                    ref.tool_call_id = new_id
    for source_id, source_record in variant.sources.items():
        source_record.host_scope = bundle.sources[source_id].host_scope
        source_record.original_host_id = bundle.sources[source_id].original_host_id
    return variant


def remap_claim_refs(claim: Claim, previous_tool_id: str, new_tool_id: str) -> Claim:
    refs = [
        ref.model_copy(
            update={
                "tool_call_id": new_tool_id
                if ref.tool_call_id == previous_tool_id
                else ref.tool_call_id
            }
        )
        for ref in claim.evidence_refs
    ]
    return claim.model_copy(update={"evidence_refs": refs}).identified()
