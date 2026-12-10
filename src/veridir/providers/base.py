from typing import Protocol

from pydantic import Field

from veridir.models import CaseBundle, Claim, StrictModel


class ClaimBatch(StrictModel):
    claims: list[Claim] = Field(default_factory=list)


class ProviderResult(StrictModel):
    claims: list[Claim] = Field(default_factory=list)
    kind: str
    request_digest: str | None = None
    raw_response_digest: str | None = None
    extracted: int = 0
    empty: int = 0
    extraction_failed: int = 0
    candidate_total: int = 0
    returned_model: str | None = None
    requested_model: str | None = None
    prompt_bytes: bytes | None = Field(default=None, exclude=True)
    response_bytes: bytes | None = Field(default=None, exclude=True)


class ClaimProvider(Protocol):
    def extract(self, case: CaseBundle) -> ProviderResult: ...


def canonical_claims(
    claims: list[Claim], case: CaseBundle, *, require_resolved_refs: bool = False
) -> list[Claim]:
    from veridir.errors import VeridirError
    from veridir.references import validate_ref

    result: list[Claim] = []
    identities: set[str] = set()
    for claim in claims:
        locators = {ref.model_dump_json() for ref in claim.evidence_refs}
        if len(locators) != len(claim.evidence_refs):
            raise VeridirError("CLAIM_SCHEMA_ERROR", "Duplicate locators")
        if claim.finding_id is not None and claim.finding_id not in case.findings:
            raise VeridirError("CLAIM_SCHEMA_ERROR", "Dangling finding ID")
        for ref in claim.evidence_refs:
            reason, _ = validate_ref(case, ref)
            if reason and (
                require_resolved_refs or claim.source == "model" or reason == "invalid_ref"
            ):
                raise VeridirError("CLAIM_SCHEMA_ERROR", f"Invalid structured locator: {reason}")
        identified = claim.identified()
        if identified.claim_id in identities:
            raise VeridirError("CLAIM_SCHEMA_ERROR", "Duplicate canonical claim")
        identities.add(identified.claim_id)
        result.append(identified)
    return result
