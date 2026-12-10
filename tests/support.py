import hashlib
import json
import sqlite3
from pathlib import Path


def database(path: Path, *, window_count: int = 2, host_ids: int = 2) -> Path:
    path.unlink(missing_ok=True)
    con = sqlite3.connect(path)
    con.executescript(
        """
        CREATE TABLE findings (
            finding_id TEXT PRIMARY KEY, case_id TEXT, title TEXT, description TEXT,
            severity TEXT, confidence TEXT, evidence_refs TEXT, sources TEXT,
            mitre_attack_ids TEXT, event_time_start TEXT, event_time_end TEXT, submitted_at TEXT
        );
        CREATE TABLE sources (
            source_id INTEGER PRIMARY KEY, case_id TEXT, source_name TEXT, source_path TEXT,
            source_hash TEXT, extractor TEXT, line_count INTEGER,
            ingested_at TEXT, windows_hash TEXT
        );
        CREATE TABLE windows (
            window_id INTEGER PRIMARY KEY, source_id INTEGER, line_start INTEGER,
            line_end INTEGER, event_time TEXT, raw_text TEXT
        );
        CREATE TABLE case_metadata (
            case_id TEXT PRIMARY KEY, ingested_at TEXT, evidence_root TEXT, extractor_versions TEXT,
            narrative TEXT
        );
        CREATE TABLE investigation_questions (
            question_id TEXT PRIMARY KEY, phase TEXT, system TEXT, question TEXT,
            resolution TEXT, finding_ids TEXT, reason TEXT, recorded_at TEXT
        );
        CREATE TABLE evidence_registry (
            id INTEGER PRIMARY KEY, file_path TEXT, sha256 TEXT,
            size_bytes INTEGER, registered_at TEXT
        );
        """
    )
    for i in range(1, host_ids + 1):
        con.execute(
            "INSERT INTO sources VALUES (?,?,?,?,?,?,?,?,?)",
            (
                i,
                "tiny",
                "same-alias.log" if i == 1 else "host-2/same-alias.log",
                f"/evidence/host-{i}/alias.log",
                f"hash-{i}",
                "test",
                window_count,
                "2026-01-01T00:00:00Z",
                None,
            ),
        )
    for source_id in range(1, host_ids + 1):
        for n in range(1, window_count + 1):
            raw = f"spinlock.exe spawned at 2026-01-10T09:01:02Z source {source_id} row {n}"
            con.execute(
                "INSERT INTO windows VALUES (?,?,?,?,?,?)",
                ((source_id - 1) * window_count + n, source_id, n, n, "2026-01-01T00:00:00Z", raw),
            )
    con.execute(
        "INSERT INTO case_metadata VALUES (?,?,?,?,?)",
        ("tiny", "2026-01-01T00:00:00Z", "/evidence", "{}", None),
    )
    con.execute(
        "INSERT INTO investigation_questions VALUES (?,?,?,?,?,?,?,?)",
        ("q1", "test", "host-1", "Did this execute?", "answered", "[]", "", "2026-01-01T00:00:00Z"),
    )
    con.execute(
        "INSERT INTO evidence_registry VALUES (?,?,?,?,?)",
        (1, "/evidence/source.log", "hash-1", 10, "2026-01-01T00:00:00Z"),
    )
    con.commit()
    con.close()
    return path


def audit(path: Path, text: str | None = None) -> Path:
    record = {
        "type": "tool_call",
        "tool_call_id": "tc_positive",
        "tool_name": "get_raw_output",
        "params": {
            "source_name": "same-alias.log",
            "evidence_path": "/evidence/host-1/alias.log",
            "after_id": 0,
            "limit": 500,
        },
        "output_hash": "not-a-proof",
        "timestamp": "2026-01-01T00:00:00Z",
        "duration_ms": 1,
        "status": "success",
    }
    path.write_text(text if text is not None else json.dumps(record) + "\n", encoding="utf-8")
    return path


def set_finding(
    db_path: Path, *, finding_id: str = "f1", tool_call_id: str = "tc_positive"
) -> None:
    with sqlite3.connect(db_path) as con:
        con.execute(
            "INSERT INTO findings VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                finding_id,
                "tiny",
                "A literal observation",
                "Test fixture",
                "low",
                "inference",
                json.dumps([tool_call_id]),
                json.dumps(["same-alias.log"]),
                "[]",
                "2026-01-01T00:00:00Z",
                "2026-01-01T00:00:00Z",
                "2026-01-01T00:00:00Z",
            ),
        )


def locator(
    finding_id: str = "f1", *, window_id: int = 1, tool_call_id: str = "tc_positive"
) -> dict[str, object]:
    quote = "spinlock.exe spawned at 2026-01-10T09:01:02Z"
    return {
        "finding_id": finding_id,
        "tool_call_id": tool_call_id,
        "source_id": 1,
        "window_id": window_id,
        "start": 0,
        "end": len(quote),
        "quote": quote,
    }


def windows_hash(db_path: Path, source_id: int) -> str:
    with sqlite3.connect(db_path) as con:
        texts = [
            r[0]
            for r in con.execute(
                "SELECT raw_text FROM windows WHERE source_id=? ORDER BY window_id", (source_id,)
            )
        ]
    return hashlib.blake2b("".join(texts).encode()).hexdigest()
