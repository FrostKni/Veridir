import json
from pathlib import Path

from tests.support import database, set_finding
from veridir.mulder import load_case


def test_real_audit_events_and_acyclic_subcalls_load(tmp_path: Path) -> None:
    db = database(tmp_path / "case.db", host_ids=1)
    set_finding(db)
    lines = [
        {
            "type": "ingestion",
            "source_name": "same-alias.log",
            "source_path": "/evidence/host-1/alias.log",
            "source_hash": "hash-1",
            "extractor": "test",
            "window_count": 2,
            "duration_ms": 1,
            "timestamp": "2026-01-01T00:00:00Z",
        },
        {
            "type": "finding",
            "finding_id": "f1",
            "evidence_refs": ["tc_positive"],
            "timestamp": "2026-01-01T00:00:00Z",
        },
        {
            "type": "tool_call",
            "tool_call_id": "tc_positive",
            "tool_name": "get_raw_output",
            "params": {
                "source_name": "same-alias.log",
                "evidence_path": "/evidence/host-1/alias.log",
                "after_id": 0,
                "limit": 500,
            },
            "output_hash": "h",
            "duration_ms": 1,
            "timestamp": "2026-01-01T00:00:00Z",
            "sub_calls": ["tc_source"],
        },
        {
            "type": "tool_call",
            "tool_call_id": "tc_source",
            "tool_name": "get_raw_output",
            "params": {
                "source_name": "same-alias.log",
                "evidence_path": "/evidence/host-1/alias.log",
                "after_id": 0,
                "limit": 500,
            },
            "output_hash": "h2",
            "duration_ms": 1,
            "timestamp": "2026-01-01T00:00:00Z",
        },
    ]
    path = tmp_path / "audit.jsonl"
    path.write_text("\n".join(json.dumps(item) for item in lines))
    bundle = load_case(db, path)
    assert bundle.audits["tc_positive"].succeeded
    assert bundle.audits["tc_positive"].sub_calls == ["tc_source"]
    assert bundle.ingestions[0].window_count == 2
    assert bundle.submission_events[0]["finding_id"] == "f1"
    bundle.close()
