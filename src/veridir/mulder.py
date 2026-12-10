import hashlib
import math
import os
import re
import sqlite3
import stat
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from veridir.canonical import digest
from veridir.clock import parse_rfc3339
from veridir.errors import VeridirError
from veridir.models import (
    AuditRecord,
    CaseBundle,
    FindingRecord,
    IngestionRecord,
    SourceRecord,
    WindowRecord,
)
from veridir.strict_json import loads_value

PAGE_SIZE = 500
MAX_STEPS = 1_000_000
MAX_WINDOWS_PER_SOURCE = 1_000_000
REQUIRED_TABLES = {
    "findings": {
        "finding_id",
        "title",
        "description",
        "confidence",
        "evidence_refs",
        "sources",
        "severity",
        "event_time_start",
        "event_time_end",
        "submitted_at",
        "case_id",
    },
    "sources": {
        "source_id",
        "source_name",
        "source_path",
        "source_hash",
        "extractor",
        "line_count",
    },
    "windows": {"window_id", "source_id", "line_start", "line_end", "event_time", "raw_text"},
    "case_metadata": {"case_id", "ingested_at", "evidence_root", "extractor_versions"},
    "investigation_questions": {"question_id", "phase", "system", "question"},
    "evidence_registry": {"id", "file_path", "sha256", "size_bytes", "registered_at"},
}
ALLOWED_PRAGMAS = {
    "trusted_schema",
    "query_only",
    "foreign_keys",
    "busy_timeout",
    "max_page_count",
    "cache_size",
    "database_list",
    "table_info",
    "data_version",
}
BOOKKEEPING_TOOLS = {
    "scan_evidence",
    "open_case",
    "list_cases",
    "list_sources",
    "audit_evidence_coverage",
    "audit_tool_coverage",
    "submit_finding",
    "finalize_report",
    "get_findings",
    "resolve_question",
    "track_progress",
}


def _int(value: Any, field: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise VeridirError("INPUT_SCHEMA_ERROR", f"{field} must be an integer")
    return value


def _text(value: Any, field: str, *, optional: bool = False) -> str | None:
    if optional and value is None:
        return None
    if not isinstance(value, str):
        raise VeridirError("INPUT_SCHEMA_ERROR", f"{field} must be a string")
    return value


def configure_connection(conn: sqlite3.Connection) -> None:
    configuring = True
    steps = 0

    def progress() -> int:
        nonlocal steps
        steps += 100
        return int(steps > MAX_STEPS)

    def authorizer(
        action: int, first: str | None, second: Any, db: str | None, trigger: str | None
    ) -> int:
        nonlocal steps
        if configuring:
            return sqlite3.SQLITE_OK
        if action == sqlite3.SQLITE_SELECT:
            steps = 0
            return sqlite3.SQLITE_OK
        if action == sqlite3.SQLITE_TRANSACTION and first == "BEGIN":
            return sqlite3.SQLITE_OK
        if action == sqlite3.SQLITE_READ:
            permitted = (
                first in REQUIRED_TABLES
                or first == "sqlite_master"
                or (
                    first is not None
                    and first.startswith("pragma_")
                    and first[7:] in {"table_info", "data_version"}
                )
            )
            return sqlite3.SQLITE_OK if permitted else sqlite3.SQLITE_DENY
        if action == sqlite3.SQLITE_PRAGMA:
            if first == "table_info":
                steps = 0
                return sqlite3.SQLITE_OK
            if second is None and first in ALLOWED_PRAGMAS:
                steps = 0
                return sqlite3.SQLITE_OK
            if (
                (first == "trusted_schema" and second == "OFF")
                or (first == "query_only" and second == "ON")
                or (first == "foreign_keys" and second == "ON")
                or (first == "busy_timeout" and second == "3000")
                or (first == "max_page_count" and second == "100000")
                or (first == "cache_size" and second == "-20000")
            ):
                steps = 0
                return sqlite3.SQLITE_OK
            return sqlite3.SQLITE_DENY
        if (
            action == sqlite3.SQLITE_FUNCTION
            and first is None
            and second in {"changes", "sqlite_version"}
        ):
            return sqlite3.SQLITE_OK
        return sqlite3.SQLITE_DENY

    conn.row_factory = sqlite3.Row
    conn.set_progress_handler(progress, 100)
    conn.set_authorizer(authorizer)
    try:
        conn.execute("PRAGMA trusted_schema=OFF")
        conn.execute("PRAGMA query_only=ON")
        conn.execute("PRAGMA foreign_keys=ON")
        conn.execute("PRAGMA busy_timeout=3000")
        conn.execute("PRAGMA max_page_count=100000")
        conn.execute("PRAGMA cache_size=-20000")
    finally:
        configuring = False


def _execute(
    conn: sqlite3.Connection, sql: str, parameters: tuple[Any, ...] = ()
) -> sqlite3.Cursor:
    try:
        return conn.execute(sql, parameters)
    except sqlite3.OperationalError as exc:
        if str(exc) == "interrupted":
            raise VeridirError(
                "QUERY_LIMIT_EXCEEDED", "SQLite statement VM budget exceeded"
            ) from exc
        raise


def _fingerprint(path: Path) -> tuple[str, tuple[int, int, int, int, int]]:
    try:
        with path.open("rb") as stream:
            before = os.fstat(stream.fileno())
            if not stat.S_ISREG(before.st_mode):
                raise VeridirError("INPUT_UNREADABLE", "Input must be a regular file")
            hasher = hashlib.sha256()
            while block := stream.read(1024 * 1024):
                hasher.update(block)
            after = os.fstat(stream.fileno())
    except FileNotFoundError as exc:
        raise VeridirError("INPUT_NOT_FOUND", "Input artifact not found") from exc
    except OSError as exc:
        raise VeridirError("INPUT_UNREADABLE", "Input artifact is unreadable") from exc
    stamp = (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns)
    original = (
        before.st_dev,
        before.st_ino,
        before.st_size,
        before.st_mtime_ns,
        before.st_ctime_ns,
    )
    if stamp != original:
        raise VeridirError("INPUT_CHANGED", "Input changed during hashing")
    return hasher.hexdigest(), stamp


def stable_file_fingerprint(path: Path) -> tuple[str, tuple[int, int, int, int, int]]:
    return _fingerprint(path)


def _sidecar_stamps(path: Path) -> dict[str, tuple[int, int, int, int, int] | None]:
    result: dict[str, tuple[int, int, int, int, int] | None] = {}
    for suffix in ("-wal", "-shm"):
        item = Path(str(path) + suffix)
        try:
            info = item.stat()
        except FileNotFoundError:
            result[item.name] = None
        except OSError as exc:
            raise VeridirError("INPUT_UNREADABLE", "Cannot inspect SQLite sidecar state") from exc
        else:
            if not stat.S_ISREG(info.st_mode):
                raise VeridirError("INPUT_UNREADABLE", "SQLite sidecars must be regular files")
            result[item.name] = (
                info.st_dev,
                info.st_ino,
                info.st_size,
                info.st_mtime_ns,
                info.st_ctime_ns,
            )
    return result


def _string_list(value: Any, label: str) -> list[str]:
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise VeridirError("AUDIT_SCHEMA_ERROR", f"{label} must be a string list")
    return value


def _load_audit(
    path: Path,
) -> tuple[dict[str, AuditRecord], list[IngestionRecord], list[dict[str, Any]], str]:
    if not path.is_file():
        raise VeridirError("AUDIT_NOT_FOUND", "Audit log not found")
    original, _ = _fingerprint(path)
    calls: dict[str, AuditRecord] = {}
    ingestions: list[IngestionRecord] = []
    submission_events: list[dict[str, Any]] = []
    try:
        with path.open("rb") as lines:
            for number, raw in enumerate(lines, 1):
                if len(raw) > 4 * 1024 * 1024:
                    raise VeridirError("AUDIT_SCHEMA_ERROR", f"Oversized audit line {number}")
                if not raw.strip():
                    continue
                try:
                    raw_object = loads_value(raw.decode("utf-8"))
                    if not isinstance(raw_object, dict):
                        raise ValueError("audit record must be an object")
                    if not isinstance(raw_object.get("timestamp"), str):
                        raise ValueError("missing audit timestamp")
                    parse_rfc3339(raw_object["timestamp"], field="audit.timestamp")
                    record_duration = raw_object.get("duration_ms")
                    if raw_object.get("type") in {"tool_call", "ingestion"} and (
                        isinstance(record_duration, bool)
                        or not isinstance(record_duration, (int, float))
                        or not math.isfinite(record_duration)
                        or record_duration < 0
                    ):
                        raise ValueError("invalid audit duration_ms")
                    status = raw_object.get("status")
                    if status is not None and (
                        not isinstance(status, str) or status not in {"success", "error", "failed"}
                    ):
                        raise ValueError("unknown status")
                    if raw_object.get("type") == "ingestion":
                        ingestions.append(IngestionRecord.model_validate(raw_object))
                        continue
                    if raw_object.get("type") == "finding":
                        _string_list(raw_object.get("evidence_refs"), "finding.evidence_refs")
                        if not isinstance(raw_object.get("finding_id"), str) or not isinstance(
                            raw_object.get("timestamp"), str
                        ):
                            raise ValueError("invalid finding event")
                        submission_events.append(raw_object)
                        continue
                    if raw_object.get("type") != "tool_call" or not all(
                        isinstance(raw_object.get(key), str)
                        for key in ("tool_call_id", "tool_name", "output_hash", "timestamp")
                    ):
                        raise ValueError("unsupported audit record or missing tool-call field")
                    if raw_object.get("status") not in {None, "success", "error", "failed"}:
                        raise ValueError("unknown status")
                    call = AuditRecord.model_validate(raw_object)
                except (ValidationError, VeridirError, UnicodeError, ValueError) as exc:
                    raise VeridirError(
                        "AUDIT_SCHEMA_ERROR", f"Invalid audit line {number}"
                    ) from exc
                if call.tool_call_id in calls:
                    raise VeridirError(
                        "AUDIT_SCHEMA_ERROR", f"Duplicate tool_call_id at line {number}"
                    )
                calls[call.tool_call_id] = call
    except OSError as exc:
        raise VeridirError("AUDIT_UNREADABLE", "Audit log is unreadable") from exc
    after, _ = _fingerprint(path)
    if after != original:
        raise VeridirError("INPUT_CHANGED", "Audit changed during ingestion")
    for call in calls.values():
        pending, seen = list(call.sub_calls), {call.tool_call_id}
        while pending:
            child_id = pending.pop()
            if child_id in seen or child_id not in calls:
                raise VeridirError(
                    "AUDIT_SCHEMA_ERROR",
                    "sub_calls must be acyclic and resolve inside this audit file",
                )
            seen.add(child_id)
            pending.extend(calls[child_id].sub_calls)
    return calls, ingestions, submission_events, original


def _rows(
    conn: sqlite3.Connection, sql: str, parameters: tuple[Any, ...] = ()
) -> list[dict[str, Any]]:
    try:
        return [dict(row) for row in _execute(conn, sql, parameters)]
    except sqlite3.DatabaseError as exc:
        raise VeridirError("unsupported_case_schema", "Cannot read supported case schema") from exc


def _check_schema(conn: sqlite3.Connection) -> None:

    raw = _rows(conn, "SELECT type, name, tbl_name, sql FROM sqlite_master")
    tables = {row["name"] for row in raw if row["type"] == "table"}
    for table, columns in REQUIRED_TABLES.items():
        if table not in tables:
            raise VeridirError("unsupported_case_schema", f"Missing table {table}")
        fields = {row["name"] for row in _rows(conn, f"PRAGMA table_info({table})")}
        if not columns <= fields:
            raise VeridirError("unsupported_case_schema", f"Missing {table} columns")
    for row in raw:
        if row["type"] == "view" and row["tbl_name"] in REQUIRED_TABLES:
            raise VeridirError(
                "unsupported_case_schema", "Views on required tables are not supported"
            )
        if row["type"] == "trigger" and row["tbl_name"] in REQUIRED_TABLES:
            table = str(row["tbl_name"])
            operation = str(row["name"]).removeprefix(f"report_{table}_")
            if operation not in {"insert", "update", "delete"}:
                raise VeridirError("unsupported_case_schema", "Unrecognized trigger operation")
            increment = ", findings = findings + 1" if table == "findings" else ""
            pattern = (
                r"CREATE TRIGGER(?: IF NOT EXISTS)? "
                + re.escape(f"report_{table}_{operation}")
                + rf" AFTER {operation.upper()} ON {re.escape(table)} BEGIN "
                + rf"UPDATE report_revisions SET snapshot = snapshot \+ 1{re.escape(increment)} "
                + r"WHERE id = 1; END;?"
            )
            normalized = " ".join(str(row["sql"]).split())
            if not re.fullmatch(pattern, normalized, re.IGNORECASE):
                raise VeridirError("unsupported_case_schema", "Unrecognized required-table trigger")
    if len(conn.execute("PRAGMA database_list").fetchall()) != 1:
        raise VeridirError("unsupported_case_schema", "Attached databases are not accepted")


def _source(row: dict[str, Any], host_scope: str | None = None) -> SourceRecord:
    for key in ("source_id", "line_count"):
        _int(row[key], f"sources.{key}")
    for key in ("source_name", "source_hash", "extractor"):
        _text(row[key], f"sources.{key}")
    _text(row.get("source_path"), "sources.source_path", optional=True)
    for key in ("host_scope", "windows_hash"):
        _text(row.get(key), f"sources.{key}", optional=True)
    data = {key: row.get(key) for key in SourceRecord.model_fields if key in row}
    data["host_scope"] = host_scope
    data["original_host_id"] = host_scope
    try:
        source = SourceRecord.model_validate(data)
    except ValidationError as exc:
        raise VeridirError("INPUT_SCHEMA_ERROR", "Invalid source row") from exc
    if not source.source_hash or source.line_count < 0 or source.source_id < 1:
        raise VeridirError("INPUT_SCHEMA_ERROR", "Invalid source identity or line count")
    return source


def _finding(row: dict[str, Any], locators: list[dict[str, Any]]) -> FindingRecord:
    tool_ids = loads_value(row["evidence_refs"])
    source_names = loads_value(row["sources"])
    if not isinstance(tool_ids, list) or not all(
        isinstance(item, str) and item for item in tool_ids
    ):
        raise VeridirError(
            "INPUT_SCHEMA_ERROR", "Finding evidence_refs must contain audit tool-call IDs"
        )
    if not isinstance(source_names, list) or not all(
        isinstance(item, str) and item for item in source_names
    ):
        raise VeridirError("INPUT_SCHEMA_ERROR", "Finding sources must contain source names")
    data = {key: row.get(key) for key in FindingRecord.model_fields if key in row}
    data.update(evidence_refs=tool_ids, sources=source_names, locators=locators)
    try:
        finding = FindingRecord.model_validate(data)
    except ValidationError as exc:
        raise VeridirError("INPUT_SCHEMA_ERROR", "Invalid finding row") from exc
    if (
        not finding.finding_id
        or not finding.evidence_refs
        or len(set(finding.sources)) != len(finding.sources)
    ):
        raise VeridirError("INPUT_SCHEMA_ERROR", "Invalid finding identity or repeated sources")
    return finding


def _window(row: sqlite3.Row | WindowRecord, source: SourceRecord) -> WindowRecord:
    if isinstance(row, WindowRecord):
        window = row
    else:
        for key in ("window_id", "source_id", "line_start", "line_end"):
            _int(row[key], f"windows.{key}")
        _text(row["raw_text"], "windows.raw_text")
        _text(row["event_time"], "windows.event_time", optional=True)
        try:
            window = WindowRecord.model_validate(dict(row))
        except ValidationError as exc:
            raise VeridirError("INPUT_SCHEMA_ERROR", "Invalid window row") from exc
    if window.window_id < 1 or window.source_id != source.source_id:
        raise VeridirError("INPUT_SCHEMA_ERROR", "Invalid window identity")
    if not 1 <= window.line_start <= window.line_end <= source.line_count:
        raise VeridirError("INPUT_SCHEMA_ERROR", "Window exceeds source line range")
    return window


def _validate_refs(bundle: CaseBundle) -> None:
    from veridir.references import evidence_tool_ids

    seen: set[tuple[str, int, int, int, int]] = set()
    for finding in bundle.findings.values():
        if any(tool_id not in bundle.audits for tool_id in finding.evidence_refs):
            raise VeridirError("INPUT_SCHEMA_ERROR", "Dangling finding tool lineage")
        closure = set().union(
            *(evidence_tool_ids(bundle, tool_id) for tool_id in finding.evidence_refs)
        )
        for ref in finding.locators:
            key = (ref.finding_id, ref.source_id, ref.window_id, ref.start, ref.end)
            if ref.finding_id != finding.finding_id or key in seen:
                raise VeridirError(
                    "INPUT_SCHEMA_ERROR", "Duplicate or wrongly-owned evidence reference"
                )
            if ref.tool_call_id not in closure:
                raise VeridirError(
                    "INPUT_SCHEMA_ERROR", "Locator is outside finding evidence-call closure"
                )
            if ref.source_id not in bundle.sources:
                raise VeridirError("INPUT_SCHEMA_ERROR", "Dangling evidence locator source")
            source = bundle.sources[ref.source_id]
            if source.source_name not in finding.sources:
                raise VeridirError("INPUT_SCHEMA_ERROR", "Locator is outside cited source identity")
            window = bundle.window(ref.window_id, ref.source_id)
            if window is None:
                raise VeridirError("INPUT_SCHEMA_ERROR", "Dangling evidence window")
            _window(window, source)
            if ref.end > len(window.raw_text) or not closure:
                raise VeridirError("INPUT_SCHEMA_ERROR", "Invalid evidence reference")
            seen.add(key)


def assert_input_unchanged(bundle: CaseBundle, *, verify_bytes: bool = False) -> None:
    if bundle._frozen_windows is not None:
        return
    assert bundle.case_path is not None
    case_path = bundle.case_path
    for path, expected in (
        (case_path, bundle._snapshot),
        (bundle.audit_path, bundle.audit_stamp),
    ):
        if path is not None:
            try:
                incoming_hash, stamp = _fingerprint(path)
            except (FileNotFoundError, OSError) as exc:
                raise VeridirError(
                    "INPUT_CHANGED", "Case input disappeared during verification"
                ) from exc
            if expected != stamp:
                raise VeridirError("INPUT_CHANGED", "Case input changed during verification")
            if verify_bytes:
                expected_hash = bundle.case_db_sha256 if path == case_path else bundle.audit_sha256
                if incoming_hash != expected_hash:
                    raise VeridirError(
                        "INPUT_CHANGED", "Case input bytes changed during verification"
                    )
    if _sidecar_stamps(case_path) != bundle.sidecar_stamps:
        raise VeridirError("INPUT_CHANGED", "SQLite sidecars changed during verification")


PAGE_KEYS = {
    "case_metadata": "case_id",
    "sources": "source_id",
    "findings": "finding_id",
    "investigation_questions": "question_id",
    "evidence_registry": "id",
}
MAX_SCALAR_ROWS = 100_000


def scalar_rows(
    conn: sqlite3.Connection, table: str, sizes: dict[str, list[int]]
) -> list[dict[str, Any]]:
    last: Any = "" if table not in {"sources", "evidence_registry"} else -1
    pages: list[int] = []
    result: list[dict[str, Any]] = []
    key = PAGE_KEYS[table]
    while True:
        try:
            rows = _execute(
                conn,
                f'SELECT * FROM "{table}" WHERE "{key}" > ? ORDER BY "{key}" LIMIT ?',
                (last, PAGE_SIZE),
            ).fetchmany(PAGE_SIZE)
        except sqlite3.DatabaseError as exc:
            raise VeridirError("unsupported_case_schema", f"Cannot page {table}") from exc
        if not rows:
            break
        pages.append(len(rows))
        result.extend(dict(row) for row in rows)
        if len(result) > MAX_SCALAR_ROWS:
            raise VeridirError("INPUT_LIMIT_EXCEEDED", f"{table} exceeds scalar-row bound")
        new_last = rows[-1][key]
        if new_last == last:
            raise VeridirError("INPUT_SCHEMA_ERROR", f"{table} cursor failed to advance")
        last = new_last
    sizes[table] = pages
    return result


def close_snapshot_connection(conn: sqlite3.Connection) -> None:
    try:
        conn.set_authorizer(None)
        conn.rollback()
    except sqlite3.ProgrammingError as exc:
        if str(exc) != "Cannot operate on a closed database.":
            raise
    finally:
        conn.close()


def load_case(
    case_db: Path,
    audit_jsonl: Path,
    *,
    verify_originals: bool = False,
    evidence_roots: dict[int, Path | tuple[Path, Path]] | None = None,
) -> CaseBundle:
    if not case_db.exists():
        raise VeridirError("CASE_NOT_FOUND", "Case database not found")
    audits, ingestions, submissions, audit_hash = _load_audit(audit_jsonl)
    try:
        path = case_db.resolve(strict=True)
    except FileNotFoundError as exc:
        raise VeridirError("CASE_NOT_FOUND", "Case database not found") from exc
    case_hash, stamp = _fingerprint(path)
    audit_stamp = _fingerprint(audit_jsonl)[1]
    try:
        conn = sqlite3.connect(
            path.as_uri().replace("?", "%3f").replace("#", "%23") + "?mode=ro",
            uri=True,
            isolation_level=None,
        )
    except sqlite3.Error as exc:
        raise VeridirError("CASE_UNREADABLE", "Cannot open case database read-only") from exc
    try:
        configure_connection(conn)
        conn.execute("BEGIN")
        _check_schema(conn)
        page_sizes: dict[str, list[int]] = {}
        metadata = scalar_rows(conn, "case_metadata", page_sizes)
        if len(metadata) != 1:
            raise VeridirError("INPUT_SCHEMA_ERROR", "Expected one case metadata record")
        case_id = metadata[0]["case_id"]
        if not isinstance(case_id, str) or not case_id:
            raise VeridirError("INPUT_SCHEMA_ERROR", "Missing case identity")
        host_data: dict[str, str] = {}
        sources: dict[int, SourceRecord] = {}
        for row in scalar_rows(conn, "sources", page_sizes):
            if row["case_id"] != case_id:
                raise VeridirError("INPUT_SCHEMA_ERROR", "Source belongs to another case")
            host_scope = host_data.get(str(row["source_id"]))
            _text(host_scope, "host_scope", optional=True)
            source = _source(row, host_scope)
            if source.source_id in sources:
                raise VeridirError("INPUT_SCHEMA_ERROR", "Duplicate source_id")
            sources[source.source_id] = source
        findings: dict[str, FindingRecord] = {}
        for row in scalar_rows(conn, "findings", page_sizes):
            if row["case_id"] != case_id:
                raise VeridirError("INPUT_SCHEMA_ERROR", "Finding belongs to another case")
            finding = _finding(row, [])
            if finding.finding_id in findings:
                raise VeridirError("INPUT_SCHEMA_ERROR", "Duplicate finding")
            if any(
                not any(source.source_name == name for source in sources.values())
                for name in finding.sources
            ):
                raise VeridirError("INPUT_SCHEMA_ERROR", "Unknown cited source name")
            findings[finding.finding_id] = finding
        questions = scalar_rows(conn, "investigation_questions", page_sizes)
        registries = scalar_rows(conn, "evidence_registry", page_sizes)
        for registry in registries:
            _int(registry["id"], "registry.id")
            _int(registry["size_bytes"], "registry.size_bytes")
            for field_name in ("file_path", "sha256", "registered_at"):
                _text(registry[field_name], f"registry.{field_name}")
        bundle = CaseBundle(
            case_id=case_id,
            sources=sources,
            findings=findings,
            audits=audits,
            ingestions=ingestions,
            metadata=metadata[0],
            registries=registries,
            submission_events=submissions,
            questions=questions,
            case_db_sha256=case_hash,
            audit_sha256=audit_hash,
            logical_case_digest="",
            connection=conn,
            scalar_page_sizes=page_sizes,
            _snapshot=stamp,
            case_path=path,
            audit_path=audit_jsonl.resolve(strict=True),
            audit_stamp=audit_stamp,
            sidecar_stamps=_sidecar_stamps(path),
        )
        bundle.logical_case_digest = digest(
            {
                "case_id": case_id,
                "sources": [item.model_dump() for item in sources.values()],
                "findings": [item.model_dump() for item in findings.values()],
                "questions": questions,
                "registries": registries,
                "audit_sha256": audit_hash,
                "ingestions": [item.model_dump() for item in ingestions],
                "submission_events": submissions,
            }
        )
        _validate_refs(bundle)
        for source in sources.values():
            if source.line_count <= PAGE_SIZE:
                for _unused in iter_windows(bundle, [source.source_id]):
                    pass
        if verify_originals:
            verify_source_files(bundle, evidence_roots or {})
        return bundle
    except (sqlite3.DatabaseError, OSError) as exc:
        close_snapshot_connection(conn)
        raise VeridirError("unsupported_case_schema", "Case ingestion failed") from exc
    except Exception:
        close_snapshot_connection(conn)
        raise


def iter_windows(bundle: CaseBundle, source_ids: list[int]) -> Iterator[WindowRecord]:
    if set(source_ids) - set(bundle.sources):
        raise VeridirError("INPUT_SCHEMA_ERROR", "Unknown source ID")
    for source_id in sorted(source_ids):
        source = bundle.sources[source_id]
        # Memory-only delta overlays must not become incomplete source-wide evidence.
        if bundle._frozen_windows is not None:
            changed = bundle._frozen_windows.get(source_id, {})
            seen_ids: set[int] = set()
            original_windows = bundle.__class__(**{**bundle.__dict__, "_frozen_windows": None})
            for original in iter_windows(original_windows, [source_id]):
                if original.window_id in seen_ids:
                    continue
                replacement = changed.get(original.window_id, original)
                if replacement is not None:
                    seen_ids.add(replacement.window_id)
                    yield replacement
            for window in sorted(changed.values(), key=lambda item: item.window_id if item else -1):
                if window is not None and window.window_id not in seen_ids:
                    seen_ids.add(window.window_id)
                    yield window
            continue
        assert_input_unchanged(bundle)
        last, count = 0, 0
        while True:
            assert_input_unchanged(bundle)
            try:
                rows = _execute(
                    bundle.connection,
                    "SELECT window_id, source_id, line_start, line_end, event_time, raw_text "
                    "FROM windows WHERE window_id > ? AND source_id = ? ORDER BY window_id LIMIT ?",
                    (last, source_id, PAGE_SIZE),
                ).fetchmany(PAGE_SIZE)
            except sqlite3.DatabaseError as exc:
                raise VeridirError("INPUT_SCHEMA_ERROR", "Cannot read stored slices") from exc
            if not rows:
                assert_input_unchanged(bundle)
                break
            bundle.window_page_sizes.append(len(rows))
            for row in rows:
                window = _window(row, source)
                if window.window_id <= last:
                    raise VeridirError(
                        "INPUT_SCHEMA_ERROR", "Window IDs are not strictly increasing"
                    )
                last = window.window_id
                bundle.consumed_windows[window.window_id] = digest(window.model_dump())
                count += 1
                if count > MAX_WINDOWS_PER_SOURCE:
                    raise VeridirError("INPUT_LIMIT_EXCEEDED", "Window count exceeds safety bound")
                yield window


def verify_source_files(bundle: CaseBundle, roots: dict[int, Path | tuple[Path, Path]]) -> None:
    for source in bundle.sources.values():
        root = roots.get(source.source_id)
        if root is None or source.source_path is None:
            source.original_file = "unreadable"
            continue
        try:
            if isinstance(root, tuple):
                directory = root[0].resolve(strict=True)
                relative = Path(root[1])
            else:
                directory = root.resolve(strict=True)
                relative = Path(source.source_path)
            if relative.is_absolute() or ".." in relative.parts:
                raise ValueError("original mapping must name a relative file")
            resolved = (directory / relative).resolve(strict=True)
            resolved.relative_to(directory)
            with resolved.open("rb") as stream:
                before = os.fstat(stream.fileno())
                if not stat.S_ISREG(before.st_mode):
                    raise OSError("not a regular evidence file")
                hasher = hashlib.sha256()
                while block := stream.read(1024 * 1024):
                    hasher.update(block)
                after = os.fstat(stream.fileno())
                path_stat = resolved.stat()
            if (
                before.st_dev,
                before.st_ino,
                before.st_size,
                before.st_mtime_ns,
                before.st_ctime_ns,
            ) != (
                after.st_dev,
                after.st_ino,
                after.st_size,
                after.st_mtime_ns,
                after.st_ctime_ns,
            ) or path_stat.st_ino != after.st_ino:
                source.original_file = "unreadable"
            else:
                source.original_file = (
                    "verified" if hasher.hexdigest() == source.source_hash else "mismatch"
                )
        except FileNotFoundError:
            source.original_file = "not_found"
        except (OSError, ValueError):
            source.original_file = "unreadable"
