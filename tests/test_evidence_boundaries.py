import hashlib
import sqlite3
from pathlib import Path

import pytest

from tests.support import audit, database, locator, set_finding
from veridir.errors import VeridirError
from veridir.models import EvidenceRef
from veridir.mulder import configure_connection, load_case
from veridir.references import validate_ref


def test_tool_call_and_locator_are_distinct_and_closely_linked(tmp_path: Path) -> None:
    db = database(tmp_path / "case.db", host_ids=1)
    audit(tmp_path / "audit.jsonl")
    set_finding(db)
    bundle = load_case(db, tmp_path / "audit.jsonl")
    assert bundle.findings["f1"].evidence_refs == ["tc_positive"]
    assert not isinstance(bundle.findings["f1"].evidence_refs[0], EvidenceRef)
    ref = EvidenceRef.model_validate(locator())
    assert validate_ref(bundle, ref) == ("", 1)
    assert (
        validate_ref(bundle, ref.model_copy(update={"tool_call_id": "tc_other"}))[0]
        == "invalid_ref"
    )
    assert validate_ref(bundle, ref.model_copy(update={"window_id": 3}))[0] == "dangling_ref"
    bundle.close()


def test_upstream_report_triggers_remain_read_only(tmp_path: Path) -> None:
    db = database(tmp_path / "case.db", host_ids=1)
    with sqlite3.connect(db) as con:
        con.executescript("""
            CREATE TABLE report_revisions (
                id INTEGER, snapshot INTEGER, findings INTEGER, narrative INTEGER
            );
            INSERT INTO report_revisions VALUES (1, 0, 0, NULL);
            CREATE TRIGGER report_windows_insert AFTER INSERT ON windows BEGIN
                    UPDATE report_revisions SET snapshot = snapshot + 1 WHERE id = 1;
                    END;
        """)
    bundle = load_case(db, audit(tmp_path / "audit.jsonl"))
    assert bundle.case_id == "tiny"
    bundle.close()
    with sqlite3.connect(db) as con:
        con.execute("DROP TRIGGER report_windows_insert")
        con.execute(
            "CREATE TRIGGER foreign_action AFTER INSERT ON windows BEGIN DELETE FROM sources; END"
        )
    with pytest.raises(VeridirError, match="unsupported_case_schema"):
        load_case(db, tmp_path / "audit.jsonl")


def test_original_verification_uses_explicit_root_without_writes(tmp_path: Path) -> None:
    db = database(tmp_path / "case.db", host_ids=1)
    root = tmp_path / "root"
    (root / "host-1").mkdir(parents=True)
    original = root / "host-1" / "alias.log"
    original.write_bytes(b"preserved evidence\n")
    with sqlite3.connect(db) as con:
        con.execute(
            "UPDATE sources SET source_hash=? WHERE source_id=1",
            (hashlib.sha256(original.read_bytes()).hexdigest(),),
        )
    bundle = load_case(
        db,
        audit(tmp_path / "audit.jsonl"),
        verify_originals=True,
        evidence_roots={1: (root, Path("host-1/alias.log"))},
    )
    assert bundle.sources[1].original_file == "verified"
    assert original.read_bytes() == b"preserved evidence\n"
    is_same_file = original.samefile(db)
    assert not is_same_file
    bundle.close()


def test_permission_bound_introspection_cannot_be_abused(tmp_path: Path) -> None:
    conn = sqlite3.connect(":memory:")
    conn.execute("CREATE TABLE findings (finding_id TEXT)")
    configure_connection(conn)
    conn.execute("PRAGMA busy_timeout=3000")
    with pytest.raises(sqlite3.DatabaseError, match="not authorized"):
        conn.execute("ATTACH ':memory:' AS extra")
    with pytest.raises(sqlite3.DatabaseError, match="not authorized"):
        conn.execute("SELECT load_extension('bad')")
