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
    record["tool_name"] = "search"
    record["params"] = {
        "source": "same-alias.log",
        "evidence_path": "/evidence/host-1/alias.log",
        "query": "example.exe",
        "regex": False,
        "max_results": 50,
        "t_start": "2026-01-01T00:00:00Z",
        "t_end": "2026-01-02T00:00:00Z",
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
    call = next(iter(bundle.audits.values()))
    call.params["query"] = "spinlock.exe"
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
        call.params["t_end"] = "2026-01-01T12:00:00Z"
    result = evaluate_absence(absence(), bundle, manifest)
    assert result.verdict == "unknown"
    assert "query_interval_gap" in result.reasons


def test_mixed_query_intervals_prevent_absence(tmp_path: Path) -> None:
    bundle, manifest, _, _ = covered_case(tmp_path)
    first = next(iter(bundle.audits.values()))
    first.params["t_end"] = "2026-01-01T12:00:00Z"

    second = first.model_copy(
        update={
            "tool_call_id": "second-query",
            "params": {
                "source_id": 1,
                "t_start": "2026-01-01T12:00:00Z",
                "t_end": "2026-01-02T00:00:00Z",
            },
        }
    )
    bundle.audits[second.tool_call_id] = second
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


def test_unrelated_tools_and_unambiguous_ingestions_are_required(tmp_path: Path) -> None:
    bundles = []
    for variant in range(4):
        path = tmp_path / f"v{variant}"
        path.mkdir()
        bundle, manifest, _, _ = covered_case(path)
        call = next(iter(bundle.audits.values()))
        if variant == 0:
            call.tool_name = "query_registry_value"
        elif variant == 1:
            bundle.ingestions[0].window_count = 1
        elif variant == 2:
            bundle.ingestions.append(bundle.ingestions[0])
        else:
            call.params["max_results"] = 2
            bundle.ingestions[0].window_count = 501
        result = evaluate_absence(absence(), bundle, manifest)
        assert result.verdict == "unknown", variant
        bundles.append(bundle)
    for bundle in bundles:
        bundle.close()


def test_unrelated_search_does_not_prove_target_absence(tmp_path: Path) -> None:
    bundle, manifest, _, _ = covered_case(tmp_path)
    call = next(iter(bundle.audits.values()))
    call.params["query"] = "other-file.exe"
    result = evaluate_absence(absence(), bundle, manifest)
    assert result.verdict == "unknown"
    assert "literal_query_mismatch" in result.reasons


def test_window_outside_scoped_timestamp_needs_unknown(tmp_path: Path) -> None:
    bundle, manifest, _, db = covered_case(tmp_path)
    call = next(iter(bundle.audits.values()))
    call.params["t_start"] = "2026-01-01T00:00:01Z"
    result = evaluate_absence(absence(), bundle, manifest)
    assert result.verdict == "unknown"
    assert "query_interval_gap" in result.reasons


def test_missing_coverage_wins_over_matching_literal(tmp_path: Path) -> None:
    bundle, manifest, _, _ = covered_case(tmp_path)
    result = evaluate_absence(
        absence(
            absence_query={
                "value": "spinlock.exe",
                "source_ids": [1],
                "start": "2026-01-01T00:00:00Z",
                "end": "2026-01-02T00:00:00Z",
            }
        ),
        bundle,
        None,
    )
    assert result.verdict == "unknown"


def test_committed_fixture_byte_change_is_unknown(tmp_path: Path) -> None:
    import shutil
    from pathlib import Path as CasePath

    fixture_dir = CasePath("tests/fixtures/tiny-case")
    for artifact in ["tiny.db", "tiny.audit.jsonl", "tiny.manifest.json", "tiny.claims.json"]:
        shutil.copyfile(fixture_dir / artifact, tmp_path / artifact)
    db = tmp_path / "tiny.db"
    stored = bytearray(db.read_bytes())
    stored[1000] ^= 1
    db.write_bytes(stored)
    from veridir.manifest import bind_manifest, load_manifest
    from veridir.mulder import load_case

    manifest = load_manifest(tmp_path / "manifest".replace("manifest", "tiny.manifest.json"))
    bundle = load_case(db, tmp_path / "tiny.audit.jsonl")
    manifest = bind_manifest(manifest, bundle)
    result = evaluate_absence(absence(), bundle, manifest)
    assert result.verdict == "unknown"
    assert "stale_case_snapshot" in result.reasons
    bundle.close()


def test_manifest_malformed_rejected(tmp_path: Path) -> None:
    path = tmp_path / "bad.json"
    path.write_text('{"schema":"veridir.case/1","schema":"veridir.case/1"}')
    with pytest.raises(VeridirError, match="MANIFEST"):
        load_manifest(path)
