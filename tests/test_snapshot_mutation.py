from pathlib import Path

import pytest

from tests.support import audit, database
from veridir.errors import VeridirError
from veridir.mulder import load_case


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


def test_legacy_status_null_is_not_silently_success(tmp_path: Path) -> None:
    # Bookkeeping-only roots never establish evidence lineage.
    db = database(tmp_path / "case.db", host_ids=1)
    bundle = load_case(db, audit(tmp_path / "audit.jsonl"))
    bundle.audits["tc_positive"] = bundle.audits["tc_positive"].model_copy(
        update={"tool_name": "scan_evidence"}
    )
    from veridir.references import evidence_tool_ids

    assert evidence_tool_ids(bundle, bundle.audits["tc_positive"].tool_call_id) == set()
