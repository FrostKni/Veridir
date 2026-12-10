import sqlite3
from pathlib import Path

import pytest

from tests.support import audit, database
from veridir.errors import VeridirError
from veridir.mulder import close_snapshot_connection, configure_connection, load_case


def test_main_db_change_between_pages_is_rejected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = database(tmp_path / "case.db", window_count=501, host_ids=1)
    bundle = load_case(db, audit(tmp_path / "audit.jsonl"))
    stream = bundle.windows([1])
    next(stream)
    stream.close()
    bundle.close()
    replacement = database(tmp_path / "replacement.db", window_count=501, host_ids=1)
    replacement.replace(db)
    with pytest.raises(VeridirError) as exc:
        list(bundle.windows([1]))
    assert exc.value.code == "INPUT_CHANGED"


def test_replacement_is_checked_after_last_window_page(tmp_path: Path) -> None:
    db = database(tmp_path / "case.db", host_ids=1, window_count=1)
    bundle = load_case(db, audit(tmp_path / "audit.jsonl"))
    stream = bundle.windows([1])
    assert next(stream).window_id == 1
    database(tmp_path / "replacement.db", host_ids=1).replace(db)
    with pytest.raises(VeridirError) as exc:
        next(stream)
    assert exc.value.code == "INPUT_CHANGED"


def test_sidecar_change_blocks_evaluation(tmp_path: Path) -> None:
    db = database(tmp_path / "case.db", host_ids=1)
    bundle = load_case(db, audit(tmp_path / "audit.jsonl"))
    db.with_name(db.name + "-wal").write_bytes(b"synthetic wal change")
    with pytest.raises(VeridirError) as exc:
        bundle.window(1, 1)
    assert exc.value.code == "INPUT_CHANGED"
    bundle.close()


def test_replacement_before_single_lookup_is_rejected(tmp_path: Path) -> None:
    db = database(tmp_path / "case.db", host_ids=1)
    bundle = load_case(db, audit(tmp_path / "audit.jsonl"))
    bundle.close()
    database(tmp_path / "replacement.db", host_ids=1).replace(db)
    with pytest.raises(VeridirError) as exc:
        bundle.window(1, 1)
    assert exc.value.code == "INPUT_CHANGED"


def test_scalar_rows_use_bounded_pages(tmp_path: Path) -> None:
    db = database(tmp_path / "case.db", host_ids=1)
    audit_path = audit(tmp_path / "audit.jsonl")
    with sqlite3.connect(db) as con:
        con.executemany(
            "INSERT INTO investigation_questions VALUES (?,?,?,?,?,?,?,?)",
            [
                (
                    f"q{i}",
                    "test",
                    "host-1",
                    "Question",
                    "answered",
                    "[]",
                    "",
                    "2026-01-01T00:00:00Z",
                )
                for i in range(2, 600)
            ],
        )
    bundle = load_case(db, audit_path)
    assert len(bundle.questions) == 599
    assert bundle.scalar_page_sizes["investigation_questions"] == [500, 99]
    bundle.close()


def test_close_rolls_back_read_transaction() -> None:
    import sqlite3

    conn = sqlite3.connect(":memory:")
    configure_connection(conn)
    conn.execute("BEGIN")
    close_snapshot_connection(conn)
    with pytest.raises(sqlite3.ProgrammingError):
        conn.execute("SELECT 1")


def test_legacy_status_null_is_not_silently_success(tmp_path: Path) -> None:
    # Bookkeeping-only roots never establish evidence lineage.
    db = database(tmp_path / "case.db", host_ids=1)
    bundle = load_case(db, audit(tmp_path / "audit.jsonl"))
    bundle.audits["tc_positive"] = bundle.audits["tc_positive"].model_copy(
        update={"tool_name": "scan_evidence"}
    )
    from veridir.references import evidence_tool_ids

    assert evidence_tool_ids(bundle, bundle.audits["tc_positive"].tool_call_id) == set()
