# Structured proposal adapter implementation

## Scope

Implemented the Task 11 adapter only, in `src/veridir/proposals.py`. No job, preview-persistence, approval-persistence, API, HTML, route or CLI changes were made. Existing `serve` provider flags were sufficient.

`ProposalClient.prepare` constructs and discloses canonical outbound bytes but never performs I/O. `complete` requires a keyword-only independently supplied SHA-256 disclosure digest and rechecks endpoint, origin, model and body hash. Only that explicit dispatch performs a provider request. The result retains proposal objects, actual model names and the response digest, not raw response bytes.

The request is limited to 200,000 bytes; responses use the existing bounded streaming reader. Maximum evidence input is 10 existing typed windows, each at most 2,000 characters. Request bodies have no tools, tool choice, file, shell, SQL or execution option. Structured requests use the strict `ProposalBatch` schema, temperature 0 and `store: false`. HTTP follows neither redirects nor proxy environment configuration. Only HTTPS, or numeric-loopback HTTP, is permitted. The provider path is restricted to the configured origin or `/v1` base before appending `/chat/completions`.

`ProposalDraft` requires `requires_review: true`. A hypothesis has a complete candidate claim, citations and a canonical claim identity derived with provider `claim_id` ignored. Observed candidates retain manual source and exact expected observation. Association candidates retain model source, object and relationship evidence. No absence construction is allowed. Next queries carry no candidate and may have empty citations only with an explicitly empty `source_ids: []` scope. Actual case/source/finding locator validation with `canonical_claims`/`validate_ref` remains for the owning Task 12 snapshot integration, because the adapter has no `CaseBundle`.

## Shared changes

- `providers/structured.py`: added `parse_typed_completion(data, requested_model, output_model)` returning a typed parsed completion with requested/returned model and raw SHA-256 digest. `parse_completion` delegates with default `ExtractionBatch`; the existing caller needed no change.
- `settings.py`: provider origin, model and credential must be supplied together. Any explicitly configured origin is validated before server startup. Missing LEADING/trailing values or invalid origins produce server configuration validation errors rather than accidental fallback.

Official HTTPX transport injection reference: <https://www.python-httpx.org/advanced/transports> (accessed 2026-12-11).

## Integration notes

`LiteralQuery` is temporarily defined in `proposals.py` because `case_access.py` is owned by a different task. There is currently also an uncommitted query definition in the offline-preview owner's `investigation.py`. Task 12/integration must select and reuse one canonical `LiteralQuery` import rather than letting those classes diverge. This was communicated to OfflinePreview.

`ProposalWindow` is the adapter's text-only snippet projection, not a competing `EvidenceWindow` or locator-validation interface. Task 12 should project snapshot-scoped windows through `CaseReader` and enforce quoted locator membership before retrieving snippets.

Task 12 must persist and approve the exact disclosed bytes and their context digest; pass durable approval to `complete`; independently validate all returned refs against that same snapshot; and run candidate-only core verification. This adapter does none of those later tasks.

The LSP invocation failed because no Python language server is installed on PATH. A source-wide search confirmed `openai_compatible.extract` was the sole `parse_completion` caller.

## Verification

- `uv run pytest tests/test_proposal_client.py tests/test_provider.py -q` — **59 passed**.
- `uv run ruff check src/veridir/proposals.py src/veridir/providers/structured.py src/veridir/settings.py tests/test_proposal_client.py` — **passed**.
- `uv run mypy src/veridir/proposals.py src/veridir/providers/structured.py src/veridir/settings.py` — **passed**.
- New proposal test initially failed at collection with `ModuleNotFoundError: No module named 'veridir.proposals'` before implementation.

A supplementary run of `tests/test_auth.py` exposed four failures in concurrent UI/auth routing changes (`test_login_cookie_csrf_logout_and_strict_ui_boundary`, `test_login_failures_have_safe_uniform_errors`, `test_malformed_credentials_never_escape_input_or_reach_internal_error`, `test_session_expires_after_twelve_idle_hours_and_tokens_are_hashed`). Login endpoints returned HTML or did not set a cookie. No auth/web/UI files were modified here. The 20 existing provider tests pass in the focused regression run.
