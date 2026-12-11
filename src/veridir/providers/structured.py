import ipaddress
from typing import Literal
from urllib.parse import urlsplit

from pydantic import ValidationError

from veridir.errors import VeridirError
from veridir.models import Entity, EvidenceRef, StrictModel


class ExtractionClaim(StrictModel):
    claim_id: str
    finding_id: str
    text: str
    subject: Entity
    predicate: Literal["association"]
    object: Entity | None
    expected_observation: str | None
    evidence_refs: list[EvidenceRef]
    relationship_evidence: str | None
    no_evidence_text: str | None
    source: Literal["model"]
    counterexample: str | None
    absence_query: None


class ExtractionBatch(StrictModel):
    claims: list[ExtractionClaim]


class ChatMessage(StrictModel):
    role: Literal["assistant"]
    content: str | None
    refusal: str | None


class Choice(StrictModel):
    index: int
    message: ChatMessage
    finish_reason: Literal["stop", "length", "content_filter", "tool_calls"]


class Completion(StrictModel):
    id: str
    object: Literal["chat.completion"]
    created: int
    model: str
    choices: list[Choice]
    usage: dict[str, int]


def secure_url(base_url: str) -> str:
    try:
        url = urlsplit(base_url)
        port = url.port
    except ValueError as exc:
        raise VeridirError("provider_incompatible", "Invalid provider base URL") from exc
    if (
        url.scheme not in {"http", "https"}
        or url.username is not None
        or url.password is not None
        or not url.hostname
        or url.query
        or url.fragment
    ):
        raise VeridirError(
            "provider_incompatible", "Provider URL has credentials or unsupported components"
        )
    if url.scheme == "http":
        try:
            if not ipaddress.ip_address(url.hostname).is_loopback:
                raise ValueError
        except ValueError as exc:
            raise VeridirError(
                "provider_incompatible", "Plain HTTP is limited to numeric loopback test providers"
            ) from exc
    if port == 0:
        raise VeridirError("provider_incompatible", "Provider port is invalid")
    return base_url.rstrip("/") + "/chat/completions"


class ParsedCompletion[Output: StrictModel](StrictModel):
    completion: Completion
    output: Output | None
    requested_model: str
    returned_model: str
    raw_response_digest: str


def parse_typed_completion[Output: StrictModel](
    data: bytes, requested_model: str, output_model: type[Output]
) -> ParsedCompletion[Output]:
    import hashlib

    from veridir.strict_json import loads_value

    try:
        parsed = Completion.model_validate(loads_value(data.decode("utf-8")))
        if parsed.model != requested_model or len(parsed.choices) > 1:
            raise ValueError("unexpected model or choice count")
        output = None
        if parsed.choices and parsed.choices[0].finish_reason != "length":
            content = parsed.choices[0].message.content
            if not parsed.choices[0].message.refusal and content is not None:
                output = output_model.model_validate(loads_value(content))
        return ParsedCompletion[Output](
            completion=parsed,
            output=output,
            requested_model=requested_model,
            returned_model=parsed.model,
            raw_response_digest=hashlib.sha256(data).hexdigest(),
        )
    except (ValidationError, VeridirError, UnicodeError, ValueError) as exc:
        raise VeridirError(
            "provider_invalid", "Structured provider response violated its schema"
        ) from exc


def parse_completion(
    data: bytes, requested_model: str
) -> tuple[Completion, ExtractionBatch | None]:
    parsed = parse_typed_completion(data, requested_model, ExtractionBatch)
    return parsed.completion, parsed.output
