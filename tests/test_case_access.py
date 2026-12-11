import json
import sqlite3
from pathlib import Path

import pytest

from tests.support import database
from veridir.errors import VeridirError
from veridir.models import WindowRecord, validate_window_record
from veridir.mulder import load_case


def test_validate_frozen_window_and_utf8_byte_bound(tmp_path: Path) -> None:
    db = database(tmp_path / "case.db", host_ids=1)
    # Use a real bundle so source records and query safeguards are exercised.
    from tests.support import audit

    bundle = load_case(db, audit(tmp_path / "audit.jsonl"))
    try:
        source = bundle.sources[1]
        window = WindowRecord(
            window_id=501,
            source_id=1,
            line_start=501,
            line_end=501,
            event_time=None,
            raw_text="raw",
        )
        with pytest.raises(VeridirError, match="Window exceeds source line range"):
            validate_window_record(window, source)
        source = source.model_copy(update={"line_count": 501})
        validate_window_record(window, source)
        text = "é" * (2 * 1024 * 1024 + 1)
        assert len(text) < 4 * 1024 * 1024
        with pytest.raises(VeridirError) as caught:
            validate_window_record(window.model_copy(update={"raw_text": text}), source)
        assert caught.value.code == "INPUT_SCHEMA_ERROR"
    finally:
        bundle.close()


def _registration(tmp_path: Path, *, malformed: bool = False):
    from tests.fixture_case import build_tiny_case
    from veridir.workspace import Workspace

    paths = build_tiny_case(tmp_path / "source")
    manifest = json.loads(paths["manifest"].read_text())
    manifest["case_db_sha256"] = None
    manifest["audit_sha256"] = None
    paths["manifest"].write_text(json.dumps(manifest) + "\n")
    if malformed:
        with sqlite3.connect(paths["case"]) as connection:
            connection.execute(
                "INSERT INTO windows VALUES (501,1,501,502,'2026-01-01T00:00:00Z','uncited')"
            )
            connection.execute("UPDATE sources SET line_count=501 WHERE source_id=1")
    sqlite3.connect(paths["case"]).close()
    workspace = Workspace(tmp_path / "home", operator_root=tmp_path)
    registered = workspace.register_case(
        "case", paths["case"], paths["audit"], paths["claims"], paths["manifest"]
    )
    return workspace, registered


def test_uncited_window_over_500_lines_uses_same_validation_as_stream(
    tmp_path: Path,
) -> None:
    db = database(tmp_path / "case.db", window_count=501, host_ids=1)
    from tests.support import audit

    audit_path = audit(tmp_path / "audit.jsonl")
    with sqlite3.connect(db) as connection:
        connection.execute("UPDATE windows SET line_end=502 WHERE window_id=501")
    bundle = load_case(db, audit_path)
    with pytest.raises(VeridirError) as caught:
        bundle.window(501, 1)
    assert caught.value.code == "INPUT_SCHEMA_ERROR"
    from veridir.models import SourceRecord, WindowRecord

    frozen = WindowRecord(
        window_id=501,
        source_id=1,
        line_start=501,
        line_end=502,
        event_time="2026-01-01T00:00:00Z",
        raw_text="raw",
    )
    source = SourceRecord(
        source_id=1,
        source_name="case.db",
        source_path=None,
        source_hash="hash",
        extractor="test",
        line_count=501,
    )
    with pytest.raises(VeridirError):
        validate_window_record(frozen, source)
    valid = frozen.model_copy(update={"line_end": 501})
    bundle._frozen_windows = {1: {501: frozen}}
    with pytest.raises(VeridirError):
        list(bundle.windows([1]))
    with pytest.raises(VeridirError):
        bundle.window(501, 1)
    bundle._frozen_windows[1][501] = valid
    # A frozen delta does not waive validation of the unchanged original fallback.
    with pytest.raises(VeridirError):
        list(bundle.windows([1]))
    assert bundle.window(501, 1).raw_text == "raw"
    bundle.close()
    bundle = load_case(db, audit_path)
    try:
        with pytest.raises(VeridirError):
            list(bundle.windows([1]))
    finally:
        bundle.close()


def test_case_reader_window_coverage_and_lineage(tmp_path: Path) -> None:
    from veridir.case_access import CaseReader
    from veridir.workspace import SnapshotRef

    workspace, registration = _registration(tmp_path)
    reader = CaseReader(workspace, SnapshotRef(**registration.model_dump()))
    evidence = reader.read_window(1, 1)
    assert evidence.window.raw_text.startswith("spinlock.exe")
    assert evidence.snapshot_id == registration.snapshot_id
    assert evidence.host_scope == "host-1"
    coverage = reader.coverage()
    assert coverage.required_sources == [1]
    assert coverage.missing_sources == []
    assert coverage.sources[0].integrity == "complete"
    assert coverage.sources[0].ingestion_state == "complete"
    assert coverage.questions[0]["question_id"] == "q1"
    lineage = reader.finding_lineage("f1")
    assert [entry.tool_call_id for entry in lineage.audits] == ["tc_positive", "tc_source"]
    assert all(entry.provenance == "audit_metadata" for entry in lineage.audits)
    assert reader.findings()[0].title == "A literal observation"
    for ids in ((-1, 1), (1, -1), (0, 1)):
        with pytest.raises(VeridirError) as caught:
            reader.read_window(*ids)
        assert caught.value.code == "INVALID_EVIDENCE_COORDINATES"
    with pytest.raises(VeridirError) as caught:
        reader.read_window(1, 999)
    assert caught.value.code == "EVIDENCE_NOT_FOUND"


def test_window_utf8_byte_bound(tmp_path: Path) -> None:
    from tests.fixture_case import build_tiny_case

    paths = build_tiny_case(tmp_path / "source")
    text = "é" * (2 * 1024 * 1024 + 1)
    assert len(text) < 4 * 1024 * 1024 < len(text.encode())
    with sqlite3.connect(paths["case"]) as connection:
        connection.execute(
            "INSERT INTO windows VALUES (501,1,501,501,'2026-01-01T00:00:00Z',?)",
            (text,),
        )
        connection.execute("UPDATE sources SET line_count=501,windows_hash=NULL WHERE source_id=1")
    manifest = json.loads(paths["manifest"].read_text())
    manifest["case_db_sha256"] = None
    manifest["audit_sha256"] = None
    paths["manifest"].write_text(json.dumps(manifest) + "\n")
    from veridir.workspace import Workspace

    workspace = Workspace(tmp_path / "home", operator_root=tmp_path)
    with pytest.raises(VeridirError) as caught:
        workspace.register_case(
            "case", paths["case"], paths["audit"], paths["claims"], paths["manifest"]
        )
    assert caught.value.code == "INPUT_SCHEMA_ERROR"


def test_registration_rejects_uncited_malformed_row(tmp_path: Path) -> None:
    with pytest.raises(VeridirError) as caught:
        _registration(tmp_path, malformed=True)
    assert caught.value.code == "INPUT_SCHEMA_ERROR"
