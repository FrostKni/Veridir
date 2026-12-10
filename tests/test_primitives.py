import math
import sqlite3

import pytest

from veridir.canonical import canonical_bytes
from veridir.clock import parse_interval, parse_rfc3339
from veridir.errors import VeridirError
from veridir.strict_json import loads


@pytest.mark.parametrize("text", ['{"a":1,"a":2}', '{"a":NaN}', '{"a":Infinity}', "[", "1"])
def test_json_rejects_nonfinite_duplicate_and_nonobject_input(text: str) -> None:
    with pytest.raises((VeridirError, ValueError)):
        loads(text)


@pytest.mark.parametrize("value", ["20260101T000000Z", "2026-01-01T00:00Z"])
def test_rejects_non_extended_rfc3339(value: str) -> None:
    with pytest.raises(VeridirError):
        parse_rfc3339(value)


def test_clock_requires_timezone_and_half_open_interval() -> None:
    assert parse_rfc3339("2026-01-01T01:00:00+01:00").isoformat() == "2026-01-01T00:00:00+00:00"
    with pytest.raises(VeridirError, match="timezone"):
        parse_rfc3339("2026-01-01T00:00:00")
    with pytest.raises(VeridirError, match="start"):
        parse_interval("2026-01-02T00:00:00Z", "2026-01-01T00:00:00Z")


def test_canonical_json_is_stable_and_excludes_nonfinite() -> None:
    assert canonical_bytes({"b": 1, "a": True}) == b'{"a":true,"b":1}'
    with pytest.raises(ValueError):
        canonical_bytes({"bad": math.nan})


def test_authorizer_blocks_writes_and_trusted_schema_reads() -> None:
    conn = sqlite3.connect(":memory:")
    conn.execute("CREATE TABLE findings (finding_id TEXT)")
    from veridir.mulder import configure_connection

    configure_connection(conn)
    with pytest.raises(sqlite3.DatabaseError, match="not authorized"):
        conn.execute("INSERT INTO findings VALUES ('f')")
    with pytest.raises(sqlite3.DatabaseError, match="not authorized"):
        conn.execute("CREATE TABLE another (id INTEGER)")
    conn.execute("SELECT * FROM findings").fetchall()
    assert conn.execute("PRAGMA trusted_schema").fetchone()[0] == 0
