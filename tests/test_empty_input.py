import json
from pathlib import Path

from tests.support import audit, database
from veridir.report import verify_case


def test_empty_case_does_not_pass_as_complete_evaluation(tmp_path: Path) -> None:
    db = database(tmp_path / "case.db", host_ids=1, window_count=0)
    claims = tmp_path / "claims.json"
    claims.write_text(json.dumps({"claims": []}))
    out = tmp_path / "out.json"
    status = verify_case(
        case_db=db,
        audit_jsonl=audit(tmp_path / "log.jsonl"),
        out=out,
        provider="manual",
        claims=claims,
    )
    assert status == 1
    assert json.loads(out.read_text())["run_status"] == "degraded"
