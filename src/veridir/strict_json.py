import json
import math
from typing import Any

from veridir.errors import VeridirError


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise VeridirError("JSON_SCHEMA_ERROR", f"Duplicate JSON key: {key}")
        obj[key] = value
    return obj


def _finite(value: str) -> None:
    raise VeridirError("JSON_SCHEMA_ERROR", f"Non-finite number: {value}")


def loads_value(text: str) -> Any:
    try:
        return json.loads(text, object_pairs_hook=_unique_object, parse_constant=_finite)
    except (json.JSONDecodeError, UnicodeError) as exc:
        raise VeridirError("JSON_SCHEMA_ERROR", "Invalid JSON") from exc


def loads(text: str) -> dict[str, Any]:
    """Parse one object; silently repaired JSON is never valid evidence."""
    value = loads_value(text)
    if not isinstance(value, dict):
        raise VeridirError("JSON_SCHEMA_ERROR", "Expected a JSON object")
    return value


def finite_number(value: Any, field: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
        raise VeridirError("INPUT_SCHEMA_ERROR", f"{field} must be a finite number")
    return float(value)
