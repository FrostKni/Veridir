import json
import sqlite3
from pathlib import Path

import pytest

from tests.support import audit, database, set_finding, windows_hash
from veridir.absence import evaluate_absence
from veridir.errors import VeridirError
from veridir.manifest import load_manifest
from veridir.models import Claim
from veridir.mulder import load_case


def covered_case(tmp_path: Path):
    db = database(tmp_path / "case.db", host_ids=1)
    set_finding(db)
    record = json.loads(audit(tmp_path / "log.jsonl").read_text())
    record["type"] = "tool_call"
    record["params"] = {
        "source_id": 1,
        "start": "2026-01-01T00:00:00Z",
        "end": "2026-01-02T00:00:00Z",
    }
    ingestion = {
        "type": "ingestion",
        "source_name": "same-alias.log",
        "source_path": "/evidence/host-1/alias.log",
        "source_hash": "hash-1",
        "extractor": "test",
        "window_count": 2,
        "duration_ms": 1,
        "timestamp": "2026-01-01T00:00:00Z",
    }
    audit(tmp_path / "log.jsonl", "\n".join([json.dumps(record), json.dumps(ingestion)]))
    with sqlite3.connect(db) as con:
        con.execute("UPDATE sources SET windows_hash=?", (windows_hash(db, 1),))
    manifest_data = {
        "schema": "veridir.case/1",
        "case_id": "tiny",
        "required_sources": [{"source_id": 1, "host_scope": "host-1"}],
        "hosts": ["host-1"],
        "collection_scope": {"description": "synthetic complete source"},
        "questions": ["q1"],
        "version": 1,
        "case_db_sha256": __import__("hashlib").sha256(db.read_bytes()).hexdigest(),
        "audit_sha256": __import__("hashlib")
        .sha256((tmp_path / "log.jsonl").read_bytes())
        .hexdigest(),
    }
    path = tmp_path / "manifest.json"
    path.write_text(json.dumps(manifest_data))
    bundling = load_case(db, tmp_path / "log.jsonl")
    from veridir.manifest import bind_manifest

    manifest = bind_manifest(load_manifest(path), bundling)
    return bundling, manifest, path, db


def absence(**changes: object) -> Claim:
    query = {
        "operator": "literal_contains",
        "value": "example.exe",
        "case_sensitive": True,
        "source_ids": [1],
        "start": "2026-01-01T00:00:00Z",
        "end": "2026-01-02T00:00:00Z",
    }
    data: dict[str, object] = {
        "finding_id": "f1",
        "text": "No example.exe in this exact snapshot scope",
        "subject": {"kind": "process", "id": "example.exe", "host_scope": "host-1"},
        "predicate": "absence",
        "absence_query": query,
        "no_evidence_text": "No example.exe stored",
    }
    data.update(changes)
    return Claim.model_validate(data).identified()


def test_fully_covered_scoped_absence_is_bounded(tmp_path: Path) -> None:
    bundle, manifest, _, _ = covered_case(tmp_path)
    result = evaluate_absence(absence(), bundle, manifest)
    assert result.verdict == "grounded"
    assert result.statement == (
        "No example.exe was found in source_ids [1], interval "
        "2026-01-01T00:00:00Z/2026-01-02T00:00:00Z, exact case-sensitive literal_contains. "
        "This is not evidence of absence outside that stored-slice scope."
    )
    assert "real-world" not in result.statement


def test_missing_manifest_is_unknown(tmp_path: Path) -> None:
    bundle, _, _, _ = covered_case(tmp_path)
    assert evaluate_absence(absence(), bundle, None).verdict == "unknown"
    assert load_manifest(None) is None


def test_query_match_contradicts_absence(tmp_path: Path) -> None:
    bundle, manifest, _, _ = covered_case(tmp_path)
    result = evaluate_absence(
        absence(
            absence_query={
                "operator": "literal_contains",
                "value": "spinlock.exe",
                "case_sensitive": True,
                "source_ids": [1],
                "start": "2026-01-01T00:00:00Z",
                "end": "2026-01-02T00:00:00Z",
            }
        ),
        bundle,
        manifest,
    )
    assert result.verdict == "contradicted"


def test_incomplete_required_source_is_never_negative(tmp_path: Path) -> None:
    bundle, manifest, _, _ = covered_case(tmp_path)
    result = evaluate_absence(
        absence(
            absence_query={
                "value": "example.exe",
                "source_ids": [99],
                "start": "2026-01-01T00:00:00Z",
                "end": "2026-01-02T00:00:00Z",
            }
        ),
        bundle,
        manifest,
    )
    assert result.verdict == "unknown"
    assert result.missing_sources == [99]


def test_naive_time_and_interval_gap_prevent_complete_absence(tmp_path: Path) -> None:
    bundle, manifest, _, db = covered_case(tmp_path)
    bundle.close()
    with sqlite3.connect(db) as con:
        con.execute("UPDATE windows SET event_time='2026-01-01T00:00:00' WHERE window_id=2")
    stale_bundle = load_case(db, tmp_path / "log.jsonl")
    assert evaluate_absence(absence(), stale_bundle, manifest).verdict == "unknown"


def test_stale_snapshot_prevents_complete_absence(tmp_path: Path) -> None:
    bundle, manifest, _, db = covered_case(tmp_path)
    bundle.close()
    with sqlite3.connect(db) as con:
        con.execute("UPDATE windows SET raw_text='changed evidence' WHERE window_id=1")
    stale = load_case(db, tmp_path / "log.jsonl")
    assert evaluate_absence(absence(), stale, manifest).verdict == "unknown"


def test_partial_query_interval_prevents_absence(tmp_path: Path) -> None:
    bundle, manifest, _, _ = covered_case(tmp_path)
    for call in bundle.audits.values():
        call.params["end"] = "2026-01-01T12:00:00Z"
    result = evaluate_absence(absence(), bundle, manifest)
    assert result.verdict == "unknown"
    assert "query_interval_gap" in result.reasons


def test_failed_source_query_prevents_absence(tmp_path: Path) -> None:
    bundle, manifest, _, _ = covered_case(tmp_path)
    for call in bundle.audits.values():
        call.status = "failed"
    result = evaluate_absence(absence(), bundle, manifest)
    assert result.verdict == "unknown"
    assert result.failed_sources == [1]


def test_manifest_malformed_rejected(tmp_path: Path) -> None:
    path = tmp_path / "bad.json"
    path.write_text('{"schema":"veridir.case/1","schema":"veridir.case/1"}')
    with pytest.raises(VeridirError, match="MANIFEST"):
        load_manifest(path)
