from datetime import UTC, datetime

from veridir.errors import VeridirError


def parse_rfc3339(value: str, *, field: str = "timestamp") -> datetime:
    if not isinstance(value, str):
        raise VeridirError("INPUT_SCHEMA_ERROR", f"{field} must be an RFC 3339 string")
    try:
        result = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise VeridirError("INPUT_SCHEMA_ERROR", f"{field} is not RFC 3339") from exc
    if result.tzinfo is None or result.utcoffset() is None:
        raise VeridirError("INPUT_SCHEMA_ERROR", f"{field} needs an explicit timezone")
    return result.astimezone(UTC)


def format_timestamp(value: datetime) -> str:
    return value.astimezone(UTC).isoformat().replace("+00:00", "Z")


def parse_interval(start: str, end: str) -> tuple[datetime, datetime]:
    first, last = parse_rfc3339(start, field="start"), parse_rfc3339(end, field="end")
    if first >= last:
        raise VeridirError("INVALID_INTERVAL", "start must precede end")
    return first, last
