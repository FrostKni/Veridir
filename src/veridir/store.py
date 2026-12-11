from __future__ import annotations

import os
import sqlite3
import stat
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path

from veridir.clock import format_timestamp
from veridir.errors import VeridirError
from veridir.output import _open_chain

SCHEMA_VERSION = 1


class Store:
    def __init__(self, root: Path) -> None:
        self.root = root
        self.path = root / "metadata.sqlite3"
        self._guard_files()
        self._migrate()
        os.chmod(self.path, 0o600)
        self._guard_files()

    def _guard_files(self) -> None:
        for path in (self.path, Path(str(self.path) + "-wal"), Path(str(self.path) + "-shm")):
            try:
                info = path.stat(follow_symlinks=False)
            except FileNotFoundError:
                continue
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_nlink != 1:
                raise VeridirError(
                    "WORKSPACE_UNSAFE", "Metadata store is not a private regular file"
                )
            os.chmod(path, 0o600)
        try:
            parent, _ = _open_chain(self.root)
        except OSError as exc:
            raise VeridirError("WORKSPACE_UNSAFE", "Metadata root is unsafe") from exc
        os.close(parent)

    def connect(self) -> sqlite3.Connection:
        self._guard_files()
        connection = sqlite3.connect(self.path, timeout=5, isolation_level=None)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys=ON")
        connection.execute("PRAGMA busy_timeout=5000")
        connection.execute("PRAGMA synchronous=FULL")
        connection.execute("PRAGMA wal_autocheckpoint=1000")
        try:
            self._guard_files()
        except BaseException:
            connection.close()
            raise
        return connection

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        connection = self.connect()
        try:
            connection.execute("BEGIN IMMEDIATE")
            yield connection
            connection.execute("COMMIT")
        except BaseException:
            connection.rollback()
            raise
        finally:
            connection.close()

    def _migrate(self) -> None:
        connection = self.connect()
        try:
            current = connection.execute("PRAGMA user_version").fetchone()[0]
            if current != 0:
                if current != SCHEMA_VERSION:
                    raise VeridirError(
                        "WORKSPACE_SCHEMA_UNSUPPORTED", "Unsupported workspace schema"
                    )
                return
            connection.execute("PRAGMA journal_mode=WAL")
            connection.execute("BEGIN IMMEDIATE")
            schema = """
                CREATE TABLE schema_migrations (
                    version INTEGER PRIMARY KEY,
                    applied_at TEXT NOT NULL
                );
                CREATE TABLE cases (
                    id TEXT PRIMARY KEY,
                    mulder_case_id TEXT NOT NULL,
                    label TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    UNIQUE (mulder_case_id, label)
                );
                CREATE TABLE snapshots (
                    case_id TEXT NOT NULL REFERENCES cases(id),
                    id TEXT NOT NULL,
                    database_sha256 TEXT NOT NULL,
                    audit_sha256 TEXT NOT NULL,
                    claims_sha256 TEXT NULL,
                    manifest_sha256 TEXT NULL,
                    artifacts_sha256_json TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    PRIMARY KEY (case_id, id)
                );
                CREATE TABLE runs (
                    id TEXT PRIMARY KEY,
                    case_id TEXT NOT NULL,
                    snapshot_id TEXT NOT NULL,
                    state TEXT NOT NULL,
                    request_id TEXT NOT NULL,
                    result_id TEXT NULL,
                    report_name TEXT NOT NULL,
                    report_sha256 TEXT NULL,
                    report_semantic_digest TEXT NULL,
                    snapshot_current INTEGER NOT NULL DEFAULT 1,
                    stale_reason TEXT NULL,
                    status INTEGER NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    FOREIGN KEY (case_id, snapshot_id) REFERENCES snapshots(case_id, id)
                );
                CREATE TABLE reviews (
                    id TEXT PRIMARY KEY,
                    run_id TEXT NOT NULL REFERENCES runs(id),
                    evaluation_id TEXT NOT NULL,
                    evaluation_revision TEXT NOT NULL,
                    decision TEXT NOT NULL,
                    comment TEXT NOT NULL,
                    author TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE jobs (
                    id TEXT PRIMARY KEY,
                    kind TEXT NOT NULL,
                    dedupe_key TEXT NOT NULL,
                    resource_id TEXT NOT NULL,
                    case_id TEXT NULL REFERENCES cases(id),
                    state TEXT NOT NULL,
                    input_json TEXT NOT NULL,
                    input_digest TEXT NOT NULL,
                    attempt INTEGER NOT NULL,
                    worker_id TEXT NULL,
                    lease_until INTEGER NULL,
                    result_json TEXT NULL,
                    error_code TEXT NULL,
                    version INTEGER DEFAULT 0,
                    cancel_requested INTEGER DEFAULT 0,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    UNIQUE (kind, dedupe_key)
                );
                CREATE TABLE schedules (
                    id TEXT PRIMARY KEY,
                    case_id TEXT NOT NULL,
                    snapshot_id TEXT NOT NULL,
                    interval_minutes INTEGER NOT NULL,
                    counterfactual INTEGER NOT NULL,
                    enabled INTEGER NOT NULL,
                    next_run_at TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    FOREIGN KEY (case_id, snapshot_id) REFERENCES snapshots(case_id, id)
                );
                CREATE TABLE agent_previews (
                    id TEXT PRIMARY KEY,
                    case_id TEXT NOT NULL,
                    snapshot_id TEXT NOT NULL,
                    input_json TEXT NOT NULL,
                    context_json TEXT NOT NULL,
                    context_digest TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    FOREIGN KEY (case_id, snapshot_id) REFERENCES snapshots(case_id, id)
                );
                CREATE TABLE proposals (
                    id TEXT PRIMARY KEY,
                    case_id TEXT NOT NULL,
                    snapshot_id TEXT NOT NULL,
                    proposal_json TEXT NOT NULL,
                    candidate_claim_json TEXT NULL,
                    query_json TEXT NULL,
                    candidate_digest TEXT NULL,
                    citations_json TEXT NOT NULL,
                    coverage_json TEXT NOT NULL,
                    config_json TEXT NOT NULL,
                    state TEXT NOT NULL,
                    evaluation_id TEXT NULL,
                    evaluation_status TEXT NULL,
                    associated_run_id TEXT NULL REFERENCES runs(id),
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    FOREIGN KEY (case_id, snapshot_id) REFERENCES snapshots(case_id, id)
                );
                CREATE TABLE comparisons (
                    id TEXT PRIMARY KEY,
                    left_run_id TEXT NOT NULL REFERENCES runs(id),
                    right_run_id TEXT NOT NULL REFERENCES runs(id),
                    comparison_json TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE benchmarks (
                    id TEXT PRIMARY KEY,
                    input_json TEXT NOT NULL,
                    benchmark_json TEXT NULL,
                    state TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE sessions (
                    id TEXT PRIMARY KEY,
                    token_sha256 TEXT NOT NULL,
                    csrf_sha256 TEXT NOT NULL,
                    last_seen_at TEXT NOT NULL,
                    expires_at TEXT NOT NULL,
                    revoked_at TEXT NULL
                );
                CREATE TABLE login_buckets (
                    address TEXT PRIMARY KEY,
                    failures INTEGER NOT NULL,
                    window_started_at TEXT NOT NULL,
                    locked_until TEXT NULL
                );
                CREATE TABLE idempotency (
                    operation TEXT NOT NULL,
                    key TEXT NOT NULL,
                    request_digest TEXT NOT NULL,
                    resource_id TEXT NULL,
                    response_json TEXT NULL,
                    created_at TEXT NOT NULL,
                    UNIQUE (operation, key)
                );
                CREATE TABLE receipts (
                    sequence INTEGER PRIMARY KEY AUTOINCREMENT,
                    job_id TEXT NULL REFERENCES jobs(id),
                    step TEXT NOT NULL,
                    state TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    input_digest TEXT NULL,
                    payload_digest TEXT NULL,
                    created_at TEXT NOT NULL
                );
                """
            for statement in schema.split(";"):
                if statement.strip():
                    connection.execute(statement)
            now = format_timestamp(datetime.now(UTC))
            connection.execute(
                "INSERT INTO schema_migrations(version, applied_at) VALUES (?, ?)",
                (SCHEMA_VERSION, now),
            )
            connection.execute(f"PRAGMA user_version={SCHEMA_VERSION}")
            connection.execute("COMMIT")
        except BaseException:
            connection.rollback()
            raise
        finally:
            connection.close()
