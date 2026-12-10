import json
import sqlite3
from pathlib import Path

import pytest

from tests.support import audit, database, set_finding, windows_hash
from veridir.errors import VeridirError
from veridir.mulder import load_case


@pytest.mark.parametrize("special", ["?", "#", "%"])
def test_special_paths_and_two_host_identities(tmp_path: Path, special: str) -> None:
    db = database(tmp_path / f"case-{special}.db")
    bundle = load_case(db, audit(tmp_path / "audit.jsonl"))
    assert bundle.sources[1].original_host_id is None
    assert bundle.sources[2].original_host_id is None
    assert bundle.sources[1].source_path != bundle.sources[2].source_path
    assert bundle.windows_for(1)[0].raw_text != bundle.windows_for(2)[0].raw_text
    assert len(bundle.case_db_sha256) == len(bundle.audit_sha256) == 64


def test_page_over_500_windows_without_materializing_bundle(tmp_path: Path) -> None:
    db = database(tmp_path / "large.db", window_count=501, host_ids=1)
    bundle = load_case(db, audit(tmp_path / "audit.jsonl"))
    page_sizes = iter(bundle.window_page_sizes)
    windows = list(bundle.windows([1]))
    assert len(windows) == 501
    assert list(page_sizes) == [500, 1]
    assert windows[-1].window_id == 501
    assert not hasattr(bundle, "_windows")


def test_audit_duplicate_keys_nan_and_duplicate_ids_have_line_numbers(tmp_path: Path) -> None:
    db = database(tmp_path / "case.db", host_ids=1)
    for line in ['{"a":1,"a":2}', '{"a":NaN}', "\n\n{bad"]:
        with pytest.raises(VeridirError) as exc:
            load_case(db, audit(tmp_path / "bad.jsonl", line))
        assert exc.value.code == "AUDIT_SCHEMA_ERROR"
        assert "line" in str(exc.value)
    record = json.loads(audit(tmp_path / "base.jsonl").read_text())
    repeated = json.dumps(record) + "\n" + json.dumps(record)
    with pytest.raises(VeridirError, match="line 2") as exc:
        load_case(db, audit(tmp_path / "repeat.jsonl", repeated))
    assert exc.value.code == "AUDIT_SCHEMA_ERROR"


@pytest.mark.parametrize(
    "mutation",
    [
        {"status": []},
        {"timestamp": "not-a-time"},
        {"duration_ms": "NaN"},
        {"duration_ms": True},
        {"duration_ms": -1},
    ],
)
def test_audit_scalar_validation_has_line_errors(
    tmp_path: Path, mutation: dict[str, object]
) -> None:
    db = database(tmp_path / "case.db", host_ids=1)
    record = json.loads(audit(tmp_path / "base.jsonl").read_text()) | mutation
    with pytest.raises(VeridirError, match="AUDIT_SCHEMA_ERROR.*line 1"):
        load_case(db, audit(tmp_path / "bad.jsonl", json.dumps(record)))


def test_missing_audit_status_is_valid_and_optional_sources_do_not_open(tmp_path: Path) -> None:
    db = database(tmp_path / "case.db", host_ids=1)
    record = json.loads(audit(tmp_path / "base.jsonl").read_text())
    del record["status"]
    bundle = load_case(db, audit(tmp_path / "valid.jsonl", json.dumps(record)))
    assert bundle.audits["tc_positive"].status is None
    assert bundle.sources[1].original_file == "not_attempted"
    assert bundle.sources[1].slice_to_origin_link == "unverified"


def test_windows_hash_mismatch_never_means_coverage(tmp_path: Path) -> None:
    db = database(tmp_path / "case.db", host_ids=1)
    set_finding(db)
    con = sqlite3.connect(db)
    con.execute("UPDATE sources SET windows_hash=? WHERE source_id=1", ("0" * 64,))
    con.commit()
    bundle = load_case(db, audit(tmp_path / "audit.jsonl"))
    assert bundle.windows_integrity(1) == "coverage_unknown"
    bundle.close()
    con = sqlite3.connect(db)
    con.execute("UPDATE sources SET windows_hash=? WHERE source_id=1", (windows_hash(db, 1),))
    con.commit()
    bundle = load_case(db, audit(tmp_path / "audit.jsonl"))
    assert bundle.windows_integrity(1) == "complete"
    bundle.close()


def test_boolean_id_and_bad_range_are_rejected(tmp_path: Path) -> None:
    db = database(tmp_path / "case.db", host_ids=1)
    sqlite3.connect(db).execute(
        "UPDATE sources SET line_count=0 WHERE source_id=1"
    ).connection.commit()
    with pytest.raises(VeridirError) as exc:
        load_case(db, audit(tmp_path / "audit.jsonl"))
    assert exc.value.code == "INPUT_SCHEMA_ERROR"
    with pytest.raises(VeridirError, match="CASE_NOT_FOUND"):
        load_case(tmp_path / "absent.db", tmp_path / "absent.jsonl")
    with pytest.raises(VeridirError, match="AUDIT_NOT_FOUND"):
        load_case(db, tmp_path / "absent.jsonl")
