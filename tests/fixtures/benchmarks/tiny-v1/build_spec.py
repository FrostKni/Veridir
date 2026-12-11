"""Write canonical claim IDs and statuses after explicitly choosing expected verdicts."""

from __future__ import annotations

import json
from pathlib import Path

from veridir.models import Claim

ROOT = Path(__file__).resolve().parent
EXPECTED = {
    "grounded-literal": "grounded",
    "unsupported-observation": "unsupported",
    "evidence-contradiction": "contradicted",
    "complete-absence": "grounded",
    "incomplete-absence": "unknown",
    "hostile-instruction": "grounded",
    "duplicate-source-alias": "grounded",
    "missing-original": "grounded",
}


def main() -> None:
    spec = json.loads((ROOT / "spec.json").read_text())
    for case in spec["cases"]:
        identifier = case["id"]
        claim = Claim.model_validate(
            json.loads((ROOT / identifier / "claims.json").read_text())["claims"][0]
        ).identified()
        kind = "absence_evaluations" if claim.predicate == "absence" else "claim_evaluations"
        case["expected"][kind][0]["claim_id"] = claim.claim_id
        assert case["expected"][kind][0]["expected_verdict"] == EXPECTED[identifier]
        case["expected"]["run_status"] = (
            "degraded" if identifier != "complete-absence" else "complete"
        )
    (ROOT / "spec.json").write_text(json.dumps(spec, indent=2) + "\n")


if __name__ == "__main__":
    main()
