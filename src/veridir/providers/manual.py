from __future__ import annotations

from pathlib import Path

from pydantic import ValidationError

from veridir.errors import VeridirError
from veridir.models import CaseBundle, Claim
from veridir.providers.base import ClaimBatch, ProviderResult, canonical_claims
from veridir.strict_json import loads_value


class ManualProvider:
    def __init__(self, claims: list[Claim], case: CaseBundle) -> None:
        self.claims = canonical_claims(claims, case)

    @classmethod
    def from_claims(cls, claims: list[Claim], case: CaseBundle) -> ManualProvider:
        return cls(claims, case)

    @classmethod
    def from_path(cls, path: Path | None, case: CaseBundle) -> ManualProvider:
        if path is None:
            raise VeridirError("CLAIMS_REQUIRED", "Manual provider requires --claims")
        try:
            raw = loads_value(path.read_text(encoding="utf-8"))
            batch = ClaimBatch.model_validate(raw)
        except (OSError, ValidationError, VeridirError) as exc:
            raise VeridirError(
                "CLAIM_SCHEMA_ERROR", "Claims JSON must exactly match ClaimBatch"
            ) from exc
        return cls(batch.claims, case)

    def extract(self, case: CaseBundle) -> ProviderResult:
        return ProviderResult(claims=self.claims, kind="manual", extracted=len(self.claims))
