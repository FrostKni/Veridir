import sqlite3
from pathlib import Path
from typing import Any

import pytest

from tests.fixture_case import tiny_bundle
from veridir.errors import VeridirError
from veridir.literal import verify_literal
from veridir.mulder import MAX_STEPS, configure_connection, load_case
from veridir.references import validate_ref


def test_truncated_trigger_body_fails_closed(tmp_path: Path) -> None:
    bundle, _, paths = tiny_bundle(tmp_path / "case")
    bundle.close()
    with sqlite3.connect(paths["case"]) as con:
        con.execute(
            "CREATE TABLE report_revisions ("
            "id INTEGER, snapshot INTEGER, findings INTEGER, narrative INTEGER)"
        )
        con.execute("""CREATE TRIGGER report_windows_insert AFTER INSERT ON windows BEGIN
            UPDATE report_revisions SET snapshot = snapshot + 1 WHERE id = 1;
            DELETE FROM sources;
        END""")
    with pytest.raises(VeridirError, match="unsupported_case_schema"):
        load_case(paths["case"], paths["audit"])


def test_loaded_connection_blocks_safety_setting_changes(tmp_path: Path) -> None:
    bundle, _, _ = tiny_bundle(tmp_path / "case")
    settings = [
        "PRAGMA trusted_schema=ON",
        "PRAGMA query_only=OFF",
        "PRAGMA foreign_keys=OFF",
        "PRAGMA busy_timeout=0",
        "PRAGMA max_page_count=1",
        "PRAGMA cache_size=-1",
    ]
    for statement in settings:
        with pytest.raises(sqlite3.DatabaseError, match="not authorized"):
            bundle.connection.execute(statement)
    with pytest.raises(sqlite3.DatabaseError, match="not authorized"):
        bundle.connection.execute("SELECT abs(-1)")
    bundle.close()


def test_progress_budget_resets_per_statement() -> None:
    class TrackingConnection(sqlite3.Connection):
        handler: Any = None

        def set_progress_handler(self, callback: Any, interval: int) -> None:
            self.handler = callback
            super().set_progress_handler(callback, interval)

    conn = TrackingConnection(":memory:")
    configure_connection(conn)
    handler = conn.handler
    assert all(handler() == 0 for _ in range(MAX_STEPS // 100))
    assert handler() == 1
    conn.execute("SELECT changes()")
    assert handler() == 0


def test_sqlite_vm_limit_interrupts_then_resets() -> None:
    import veridir.mulder as module

    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(module, "MAX_STEPS", 100)
        conn = sqlite3.connect(":memory:")
        conn.execute("CREATE TABLE windows (window_id INTEGER PRIMARY KEY)")
        conn.executemany("INSERT INTO windows VALUES (?)", ((n,) for n in range(1, 501)))
        configure_connection(conn)
        with pytest.raises(sqlite3.OperationalError, match="interrupted"):
            conn.execute("SELECT * FROM windows ORDER BY window_id").fetchall()
        assert conn.execute("SELECT changes()").fetchone()[0] == 1


def test_scalar_rows_reports_vm_budget_exhaustion() -> None:
    import veridir.mulder as module

    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(module, "MAX_STEPS", 100)
        conn = sqlite3.connect(":memory:")
        conn.execute("CREATE TABLE investigation_questions (question_id TEXT, text TEXT)")
        conn.executemany(
            "INSERT INTO investigation_questions VALUES (?, ?)",
            [(f"q{n}", "Synthetic query") for n in range(500)],
        )
        module.configure_connection(conn)
        with pytest.raises(VeridirError) as exc:
            module.scalar_rows(conn, "investigation_questions", {})
        assert exc.value.code == "QUERY_LIMIT_EXCEEDED"
        assert "budget" in str(exc.value)


def test_pragma_arguments_stay_bounded() -> None:
    conn = sqlite3.connect(":memory:")
    configure_connection(conn)
    for statement in [
        "PRAGMA trusted_schema=ON",
        "PRAGMA foreign_keys=OFF",
        "PRAGMA cache_size=-1",
    ]:
        with pytest.raises(sqlite3.DatabaseError, match="not authorized"):
            conn.execute(statement)


def test_locator_must_match_actual_audit_source(tmp_path: Path) -> None:
    bundle, _, _ = tiny_bundle(tmp_path / "case")
    from veridir.providers.manual import ManualProvider

    claim = ManualProvider.from_path(tmp_path / "case" / "tiny.claims.json", bundle).claims[0]
    invalid = claim.evidence_refs[0].model_copy(update={"source_id": 2, "window_id": 3})
    assert validate_ref(bundle, invalid)[0] == "invalid_ref"
    assert (
        verify_literal(
            claim.model_copy(update={"evidence_refs": [invalid]}).identified(), bundle
        ).verdict
        == "unknown"
    )
    bundle.close()


def test_blake2_mismatch_is_integrity_failure_not_verified(tmp_path: Path) -> None:
    bundle, _, _ = tiny_bundle(tmp_path / "case")
    bundle.sources[1].windows_hash = "0" * 128
    assert bundle.windows_integrity(1) == "coverage_unknown"
    assert bundle.sources[1].integrity == "integrity_failure"
    assert bundle.sources[1].original_file != "verified"
    bundle.close()
