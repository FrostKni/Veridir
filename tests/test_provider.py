import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

from tests.support import audit, database, locator, set_finding
from veridir.errors import VeridirError
from veridir.literal import verify_literal
from veridir.models import Claim
from veridir.mulder import load_case
from veridir.providers.openai_compatible import OpenAICompatibleProvider
from veridir.providers.structured import secure_url


@pytest.fixture
def case(tmp_path: Path):
    db = database(tmp_path / "case.db", host_ids=1)
    set_finding(db)
    bundle = load_case(db, audit(tmp_path / "audit.jsonl"))
    yield bundle
    bundle.close()


def model_claim(**changes: object) -> dict[str, Any]:
    data: dict[str, Any] = {
        "claim_id": "untrusted",
        "finding_id": "f1",
        "text": "spinlock.exe was associated with host-1",
        "subject": {"kind": "process", "id": "spinlock.exe", "host_scope": "host-1"},
        "predicate": "association",
        "object": {"kind": "host", "id": "host-1", "host_scope": "host-1"},
        "expected_observation": None,
        "evidence_refs": [locator()],
        "relationship_evidence": "cited only; model cannot upgrade predicate truth",
        "no_evidence_text": None,
        "source": "model",
        "counterexample": None,
        "absence_query": None,
    }
    data.update(changes)
    return data


def response(claims: list[dict[str, Any]], *, model: str = "fixture-model") -> dict[str, Any]:
    return {
        "id": "response-1",
        "object": "chat.completion",
        "created": 1,
        "model": model,
        "choices": [
            {
                "index": 0,
                "message": {
                    "role": "assistant",
                    "content": json.dumps({"claims": claims}),
                    "refusal": None,
                },
                "finish_reason": "stop",
            }
        ],
        "usage": {},
    }


class ProviderServer:
    def __init__(
        self, payload: dict[str, Any] | str | None = None, status: int = 200, delay: float = 0
    ):
        self.payload = response([model_claim()]) if payload is None else payload
        self.status = status
        self.delay = delay
        self.hit: dict[str, Any] = {}
        self.response_bytes = b""
        parent = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                parent.hit = {
                    "path": self.path,
                    "body": self.rfile.read(length),
                    "auth": self.headers.get("Authorization"),
                }
                if parent.delay:
                    import time

                    time.sleep(parent.delay)
                body = (
                    parent.payload
                    if isinstance(parent.payload, str)
                    else json.dumps(parent.payload)
                )
                encoded = body.encode()
                parent.response_bytes = encoded
                self.send_response(parent.status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(encoded)))
                self.end_headers()
                self.wfile.write(encoded)

            def log_message(self, format: str, *args: object) -> None:
                return

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *args: object) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.server.server_port}/v1"


def test_strict_request_and_model_claim_is_at_most_inferred(case, loopback_only: None) -> None:
    with ProviderServer() as server:
        provider = OpenAICompatibleProvider(server.url, "fixture-model", api_key="dummy", timeout=2)
        result = provider.extract_with_candidates(case, [Claim.model_validate(model_claim())])
    body = json.loads(server.hit["body"])
    assert server.hit["path"] == "/v1/chat/completions"
    assert body["temperature"] == body.get("temperature") == 0
    assert body["store"] is False
    assert body["response_format"]["type"] == "json_schema"
    assert body["response_format"]["json_schema"]["strict"] is True
    from veridir.providers.structured import ExtractionBatch

    assert body["response_format"]["json_schema"]["schema"] == ExtractionBatch.model_json_schema()
    assert "dummy" not in server.hit["body"].decode()
    assert result.requested_model == result.returned_model == "fixture-model"
    assert result.extracted == 1
    verdict = verify_literal(result.claims[0], case)
    assert verdict.verdict == "inferred"
    assert len(result.request_digest) == 64
    assert len(result.raw_response_digest) == 64
    assert result.response_bytes == server.response_bytes
    import hashlib

    assert result.request_digest == hashlib.sha256(result.prompt_bytes).hexdigest()
    assert result.raw_response_digest == hashlib.sha256(result.response_bytes).hexdigest()


@pytest.mark.parametrize("predicate", ["observed", "absence"])
def test_direct_extract_rejects_non_association_and_new_host(
    case, loopback_only: None, predicate: str
) -> None:
    altered = model_claim(predicate=predicate)
    if predicate == "observed":
        altered["object"] = {"kind": "host", "id": "new-host", "host_scope": "new-host"}
    with ProviderServer(response([altered])) as server:
        with pytest.raises(VeridirError) as exc:
            OpenAICompatibleProvider(server.url, "fixture-model", api_key="dummy").extract(case)
    assert exc.value.code == "provider_invalid"


@pytest.mark.parametrize("content", ["", "null", "{}"])
def test_empty_or_wrong_stream_content_is_invalid(case, loopback_only: None, content: str) -> None:
    with ProviderServer(
        response([])
        | {
            "choices": [
                {
                    "index": 0,
                    "message": {"role": "assistant", "content": content, "refusal": None},
                    "finish_reason": "stop",
                }
            ]
        }
    ) as server:
        with pytest.raises(VeridirError) as exc:
            OpenAICompatibleProvider(server.url, "fixture-model", api_key="dummy").extract(case)
    assert exc.value.code == "provider_invalid"


def test_oversized_http_error_body_is_bounded(case, loopback_only: None) -> None:
    payload = json.dumps({"error": {"param": "store", "padding": "x" * 200_001}})
    with ProviderServer(payload, status=400) as server:
        with pytest.MonkeyPatch.context() as patch:
            patch.setattr(
                "httpx.Response.read",
                lambda self: (_ for _ in ()).throw(
                    AssertionError("HTTP error body must not use unbounded bulk read")
                ),
            )
            with pytest.raises(VeridirError) as exc:
                OpenAICompatibleProvider(server.url, "fixture-model", api_key="dummy").extract(case)
    assert exc.value.code == "provider_invalid"


def test_empty_choices_and_refusal_are_unavailable(case, loopback_only: None) -> None:
    choices = [
        response([]) | {"choices": []},
        response([])
        | {
            "choices": [
                {
                    "index": 0,
                    "message": {"role": "assistant", "content": None, "refusal": None},
                    "finish_reason": "stop",
                }
            ]
        },
        response([])
        | {
            "choices": [
                {
                    "index": 0,
                    "message": {"role": "assistant", "content": None, "refusal": "no"},
                    "finish_reason": "stop",
                }
            ]
        },
    ]
    for payload in choices:
        with ProviderServer(payload) as server:
            with pytest.raises(VeridirError) as exc:
                OpenAICompatibleProvider(server.url, "fixture-model", api_key="dummy").extract(case)
        assert exc.value.code == "provider_unavailable"


def test_explicit_unsupported_store_is_incompatible(case, loopback_only: None) -> None:
    with ProviderServer(
        {"error": {"param": "store", "message": "unsupported"}}, status=400
    ) as server:
        with pytest.raises(VeridirError) as exc:
            OpenAICompatibleProvider(server.url, "fixture-model", api_key="dummy").extract(case)
    assert exc.value.code == "provider_incompatible"


def test_candidate_total_and_nondelegated_denominator(case, loopback_only: None) -> None:
    case.findings["f2"] = case.findings["f1"].model_copy(update={"finding_id": "f2"})
    candidate = Claim.model_validate(model_claim())
    with ProviderServer(response([])) as server:
        result = OpenAICompatibleProvider(
            server.url, "fixture-model", api_key="dummy"
        ).extract_with_candidates(case, [candidate])
    assert (result.extracted, result.empty, result.extraction_failed, result.candidate_total) == (
        0,
        1,
        0,
        1,
    )
    assert result.candidate_total < len(case.findings)


def test_invented_host_and_duplicate_refs_rejected(case, loopback_only: None) -> None:
    for mutated in [
        model_claim(object={"kind": "host", "id": "new-host", "host_scope": "new-host"}),
        model_claim(evidence_refs=[locator(), locator()]),
        model_claim(predicate="absence"),
    ]:
        with ProviderServer(response([mutated])) as server:
            with pytest.raises(VeridirError) as exc:
                OpenAICompatibleProvider(
                    server.url, "fixture-model", api_key="dummy"
                ).extract_with_candidates(case, [Claim.model_validate(model_claim())])
        assert exc.value.code == "provider_invalid"


@pytest.mark.parametrize("status", [400, 429, 500])
def test_http_errors_are_unavailable(case, loopback_only: None, status: int) -> None:
    with ProviderServer("secret-key must not leak", status=status) as server:
        with pytest.MonkeyPatch.context() as patch:
            patch.setenv("VERIDIR_API_KEY", "secret-key")
            with pytest.raises(VeridirError) as exc:
                OpenAICompatibleProvider(server.url, "fixture-model").extract(case)
    assert exc.value.code == "provider_unavailable"
    assert "secret-key" not in str(exc.value)


def test_schema_mismatch_malformed_json_and_length_have_visible_codes(
    case, loopback_only: None
) -> None:
    mismatched = response([])
    with ProviderServer(mismatched, status=200) as server:
        # Empty batch is explicit empty, not failure; malformed separate case.
        provider = OpenAICompatibleProvider(server.url, "fixture-model", api_key="dummy")
        assert provider.extract(case).empty == 1
    with ProviderServer("not-json") as server:
        with pytest.raises(VeridirError) as exc:
            OpenAICompatibleProvider(server.url, "fixture-model", api_key="dummy").extract(case)
    assert exc.value.code == "provider_invalid"
    bad = response([model_claim()]) | {"model": "different-model"}
    with ProviderServer(bad) as server:
        with pytest.raises(VeridirError) as exc:
            OpenAICompatibleProvider(server.url, "fixture-model", api_key="dummy").extract(case)
    assert exc.value.code == "provider_invalid"


def test_absent_credentials_and_credentials_in_url_fail_before_network(case) -> None:
    with pytest.MonkeyPatch.context() as patch:
        patch.delenv("VERIDIR_API_KEY", raising=False)
        with pytest.raises(VeridirError, match="provider_unavailable"):
            OpenAICompatibleProvider("http://127.0.0.1:8/v1", "fixture-model").extract(case)
    with pytest.raises(VeridirError, match="provider_incompatible"):
        secure_url("https://key@api.example.invalid/v1")


def test_context_limit_is_explicit(case) -> None:
    candidate = Claim.model_validate(model_claim())
    with pytest.raises(VeridirError, match="context_limit_exceeded"):
        OpenAICompatibleProvider(
            "http://127.0.0.1:8/v1", "fixture-model", api_key="dummy"
        ).extract_with_candidates(case, [candidate.model_copy(update={"text": "x" * 200_000})])


def test_candidate_extraction_only_sends_bounded_cited_slices(case, loopback_only: None) -> None:
    case.findings["f1"].description = "unrelated narrative must not be sent"
    with ProviderServer(response([model_claim()])) as server:
        provider = OpenAICompatibleProvider(server.url, "fixture-model", api_key="dummy")
        result = provider.extract_with_candidates(case, [Claim.model_validate(model_claim())])
    content = server.hit["body"].decode()
    assert "unrelated narrative" not in content
    assert "spinlock.exe spawned" in content
    assert result.extracted == 1
    assert provider.last_attempts[-1]["status"] == "extracted"


def test_timeout_is_provider_unavailable(case, loopback_only: None) -> None:
    with ProviderServer(delay=0.1) as server:
        provider = OpenAICompatibleProvider(
            server.url, "fixture-model", api_key="dummy", timeout=0.01
        )
        with pytest.raises(VeridirError) as exc:
            provider.extract(case)
    assert exc.value.code == "provider_unavailable"


def test_empty_response_keeps_finding_failure_denominator(case, loopback_only: None) -> None:
    with ProviderServer(response([])) as server:
        result = OpenAICompatibleProvider(
            server.url, "fixture-model", api_key="dummy"
        ).extract_with_candidates(case, [Claim.model_validate(model_claim())])
    assert result.empty == 1
    assert result.extraction_failed == 0
