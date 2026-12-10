import hashlib
import json
import sqlite3
from pathlib import Path
from typing import Any

from tests.support import database, locator, set_finding, windows_hash

QUOTE = "spinlock.exe spawned at 2026-01-10T09:01:02Z"
ALLOWED = {"claims.json", "manifest.json", "audit.jsonl", "case.db"}


def build_tiny_case(directory: Path) -> dict[str, Path]:
    directory.mkdir(parents=True, exist_ok=True)
    paths = {
        "case": directory / "tiny.db",
        "audit": directory / "tiny.audit.jsonl",
        "claims": directory / "tiny.claims.json",
        "manifest": directory / "tiny.manifest.json",
    }
    db = database(paths["case"], host_ids=1, window_count=3)
    with sqlite3.connect(db) as con:
        con.execute("UPDATE windows SET event_time='2026-01-10T09:01:02Z' WHERE window_id=2")
        con.execute("UPDATE windows SET raw_text=? WHERE window_id=1", (QUOTE,))
    call = {
        "type": "tool_call",
        "tool_call_id": "tc_positive",
        "tool_name": "search",
        "params": {
            "source": "same-alias.log",
            "evidence_path": "/evidence/host-1/alias.log",
            "query": "example.exe",
            "regex": False,
            "max_results": 500,
            "t_start": "2026-01-01T00:00:00Z",
            "t_end": "2026-01-02T00:00:00Z",
        },
        "output_hash": "untrusted-output-hash",
        "timestamp": "2026-01-01T00:00:00Z",
        "duration_ms": 1,
        "status": "success",
        "sub_calls": ["tc_source"],
    }
    source_call = dict(call) | {
        "tool_call_id": "tc_source",
        "tool_name": "get_raw_output",
        "params": {
            "source_name": "same-alias.log",
            "evidence_path": "/evidence/host-1/alias.log",
            "after_id": 0,
            "limit": 500,
        },
        "sub_calls": [],
    }
    ingestion = {
        "type": "ingestion",
        "source_name": "same-alias.log",
        "source_path": "/evidence/host-1/alias.log",
        "source_hash": "0" * 64,
        "extractor": "test",
        "window_count": 3,
        "duration_ms": 1,
        "timestamp": "2026-01-01T00:00:00Z",
    }
    audit_text = "\n".join(json.dumps(item) for item in [call, source_call, ingestion]) + "\n"
    paths["audit"].write_text(audit_text)
    set_finding(db)
    with sqlite3.connect(db) as con:
        con.execute(
            "UPDATE sources SET source_hash=?, windows_hash=?", ("0" * 64, windows_hash(db, 1))
        )
    claims = [
        {
            "finding_id": "f1",
            "text": "spinlock.exe observed at exact stored timestamp",
            "subject": {"kind": "process", "id": "spinlock.exe", "host_scope": "host-1"},
            "predicate": "observed",
            "expected_observation": QUOTE,
            "evidence_refs": [locator()],
        },
        {
            "finding_id": "f1",
            "text": "spinlock.exe associated with host-1",
            "subject": {"kind": "process", "id": "spinlock.exe", "host_scope": "host-1"},
            "predicate": "association",
            "object": {"kind": "host", "id": "host-1", "host_scope": "host-1"},
            "relationship_evidence": "manual candidate for bounded model association",
            "source": "model",
            "evidence_refs": [locator()],
        },
        {
            "finding_id": "f1",
            "text": "explicit contrary observation in this same stored record",
            "subject": {"kind": "process", "id": "example.exe", "host_scope": "host-1"},
            "predicate": "observed",
            "expected_observation": "example.exe never ran",
            "evidence_refs": [locator()],
            "counterexample": QUOTE,
        },
        {
            "finding_id": "f1",
            "text": "example.exe absent in bounded stored scope",
            "subject": {"kind": "process", "id": "example.exe", "host_scope": "host-1"},
            "predicate": "absence",
            "absence_query": {
                "operator": "literal_contains",
                "value": "example.exe",
                "case_sensitive": True,
                "source_ids": [1],
                "start": "2026-01-01T00:00:00Z",
                "end": "2026-01-02T00:00:00Z",
            },
        },
        {
            "finding_id": "f1",
            "text": "Observation with dangling evidence",
            "subject": {"kind": "process", "id": "missing.exe", "host_scope": "host-1"},
            "predicate": "observed",
            "expected_observation": "not stored",
            "evidence_refs": [locator(window_id=404)],
        },
    ]
    paths["claims"].write_text(json.dumps({"claims": claims}, indent=2) + "\n")
    manifest: dict[str, Any] = {
        "schema": "veridir.case/1",
        "case_id": "tiny",
        "version": 1,
        "required_sources": [{"source_id": 1, "host_scope": "host-1"}],
        "hosts": ["host-1"],
        "collection_scope": {"description": "Frozen synthetic case, not operational evidence"},
        "questions": ["q1"],
        "case_db_sha256": hashlib.sha256(paths["case"].read_bytes()).hexdigest(),
        "audit_sha256": hashlib.sha256(paths["audit"].read_bytes()).hexdigest(),
    }
    paths["manifest"].write_text(json.dumps(manifest, indent=2) + "\n")
    return {
        **paths,
        "claims": directory / "tiny.claims.json",
        "manifest": directory / "tiny.manifest.json",
    }


def tiny_bundle(directory: Path):
    from veridir.manifest import bind_manifest, load_manifest
    from veridir.mulder import load_case

    paths = build_tiny_case(directory)
    bundle = load_case(paths["case"], paths["audit"])
    manifest = bind_manifest(load_manifest(paths["manifest"]), bundle)
    assert manifest is not None
    return bundle, manifest, paths
