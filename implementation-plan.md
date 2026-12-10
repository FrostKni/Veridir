# VERIDIR Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use `superpowers:subagent-driven-development` (recommended) or `superpowers:executing-plans` to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

## Context

Build **VERIDIR — Verified Evidence Reasoning for Incident Response**, a standalone Python project under `veridir/`. It reads existing Mulder case SQLite databases and audit JSONL logs without modifying either, validates claim support using saved evidence slices, and emits a signed-input, machine-readable verification report.

Mulder retains acquisition, forensic parsing, and investigation orchestration. VERIDIR supplies the missing accuracy layer: strict evidence locators, bounded absence checks, optional model-labeled association inference, and counterfactual tests. Live containment, recovery, training, MCP, a UI, and production deployment are not part of this first project.

## Approach

Implement one vertical path with independently testable increments:

1. establish the offline Python package and CI checks;
2. ingest Mulder into a bounded, transactionally consistent, read-only snapshot;
3. verify exact stored-slice observations and bounded negative statements;
4. optionally extract model-labeled association inferences through a strict provider boundary;
5. write canonical, privacy-safe verification reports with explicit failure status;
6. prove counterfactual behavior on frozen evidence mutations through unit and end-to-end CLI tests.

Mulder citations are query metadata, not proof of semantic correctness. Stored text windows are **extracted slices**, not automatically original raw evidence. Model confidence is never verifier confidence. Negative queries describe only the tested snapshot, sources, and time range.

### Fixed design decisions

- Project directory: `/home/d3mon/Pictures/veridir` (create on execution; stop if it already exists and contains files).
- Python `>=3.12,<3.15`; `uv` environment manager; `hatchling` build backend.
- Runtime dependencies: `pydantic>=2.12,<3`, `httpx>=0.27,<1`, `click>=8.3,<9`. Use Pydantic for schemas instead of a separate `jsonschema` dependency. Use stdlib `sqlite3`; no Mulder runtime dependency and no OpenAI SDK.
- Development group: `pytest`, `pytest-cov`, `mypy`, `ruff`, `pre-commit`.
- No live endpoints, response actions, database migrations, new agent orchestration framework, model training, automatic retries, network by default, or credential persistence.
- Verification commands: `uv sync --group dev`, `uv run pytest tests/<file>::<test> -q`, `uv run pytest -q`, `uv run ruff check .`, `uv run mypy src`, `uv build`.
- Reports must not claim legal admissibility, calibrated trust, independent witness corroboration, whole-case accuracy, or historical real-world absence.

> **Status:** Proposed, not implemented. A second safety review was requested after consolidation; any unresolved finding below must be closed before implementation.

## 1. Package and offline policy initialization

Create:

- `pyproject.toml` with the dependencies above and `veridir = "veridir.cli:cli"` under `[project.scripts]`.
- `.gitignore` for `.venv`, `.pytest_cache`, `.mypy_cache`, `.ruff_cache`, `__pycache__`, `dist`, `.env`, and report outputs.
- `README.md` stating name, offline verification purpose, install command, and non-claim of full DFIR autonomy.
- `src/veridir/__init__.py` with `__version__ = "0.1.0"`.
- `src/veridir/errors.py` with `VeridirError(Exception)` and a machine-readable `code: str`.
- `src/veridir/cli.py` with `cli = click.group()` and a `verify` Click command whose options are defined below.
- `tests/conftest.py`, establishing non-network test policy: patch `socket.socket.connect` and `httpx.Client.send` to raise `AssertionError`. Only explicitly named loopback-provider tests replace this with a loopback-limited guard.

Expected behavior:

- `uv run veridir --help` exits `0` and prints `verify`.
- Tests run without external sockets, environment API credentials, or a real provider.

## 2. Deterministic Mulder snapshot adapter

### Files and interfaces

Create:

- `src/veridir/mulder.py`: `load_case(case_db: Path, audit_jsonl: Path) -> CaseBundle`.
- `src/veridir/models.py`: typed `Entity`, `EvidenceRef`, `SourceRecord`, `WindowRecord`, `FindingRecord`, `AuditRecord`, `CaseBundle`, and `IntegrityIssue`.
- `src/veridir/strict_json.py`: strict JSON loader rejecting duplicate object keys, NaN, and Infinity.
- `src/veridir/clock.py`: timezone-aware RFC 3339 parsing and `[start, end)` validation.
- `src/veridir/canonical.py`: canonical JSON and content-digest helpers.

### Snapshot requirements

Mulder fields verified from upstream are:

- findings: `finding_id`, `title`, `description`, `confidence`, `evidence_refs`, `sources`, `severity`, `event_time_start`, `event_time_end`, `submitted_at`.
- sources: `source_id`, `source_name`, `source_path`, `source_hash`, `extractor`, `line_count`.
- windows: `window_id`, `source_id`, `line_start`, `line_end`, `event_time`, `raw_text`.
- audit: `tool_call_id`, `tool_name`, `params`, `output_hash`, `timestamp`, `duration_ms`, optional `status`, `sub_calls`, `batch_id`.

Implement these rules:

- Resolve the case strictly and connect using `sqlite3.connect(case_path.resolve(strict=True).as_uri() + "?mode=ro", uri=True)`. This preserves special URL characters in paths.
- At connection setup:
  - `PRAGMA trusted_schema=OFF`;
  - `PRAGMA query_only=ON`;
  - `PRAGMA foreign_keys=ON`;
  - `PRAGMA busy_timeout=3000` (3 seconds wall clock per operation);
  - `PRAGMA max_page_count=100000`;
  - `PRAGMA cache_size=-20000` (approximately 20 MiB cache);
  - install a SQLite progress handler that aborts after 1,000,000 VM steps per statement. Use `conn.set_progress_handler(..., 100)`.
- Allow only the required `SQLITE_SELECT` and `SQLITE_READ` actions using `sqlite3.Connection.set_authorizer`. Use static `SELECT` statements and bind every value. `trusted_schema=OFF` and the authorizer must both be exercised in tests.
- Read `sqlite_master` for expected tables. Reject unexpected `view`, `trigger`, or attached database names used by the required tables. Required tables: `findings`, `sources`, `windows`, `case_metadata`, `investigation_questions`, `evidence_registry`.
- Open **one explicit `BEGIN` read transaction before the first read** and consume all case data in that transaction. Do not add `immutable=1` unless a separate operator contract proves input immutability; `mode=ro` alone is not proof of stable content and WAL content can matter.
- Read `windows` in keyset pages of 500: `WHERE window_id > ? ORDER BY window_id LIMIT ?`. `CaseBundle.windows(source_ids)` returns an iterator that reuses the same read-only connection/transaction. Never load the full windows table in memory. Preserve `window_id`, `source_id`, `line_start`, `line_end`, `event_time`, `raw_text`, and source identity.
- Scalar validators must reject booleans where integers are expected. Require unique `finding_id`, `source_id`, `window_id`; valid line ranges `1 <= line_start <= line_end <= source.line_count`; nonempty source hashes; and known source row references.
- Keep valid rows from malformed optional rows separate as `load_warnings`, not hidden omissions. Any malformed required record becomes `INPUT_SCHEMA_ERROR`. No `except Exception: continue` for malformed JSON or schema values.
- Audit `tool_call_id` values must be unique. Parse every nonempty audit line with line number tracking using `strict_json.loads`; duplicate keys, NaN, Infinity, too-long (`4 MiB` line), and unknown status are `AUDIT_SCHEMA_ERROR` with the line number in the error. Preserve `append_only_claimed=true`, `integrity_unauthenticated=true`.
- Treat `sub_calls` as an acyclic link list. Do not collapse one evidence call and its underlying source into two witnesses. Tools that only do bookkeeping (`scan_evidence`, `open_case`, `list_cases`, `list_sources`, `audit_evidence_coverage`, `audit_tool_coverage`, `submit_finding`, `finalize_report`, `get_findings`, `resolve_question`, `track_progress`) cannot serve as evidence itself.
- Do not open `SourceRecord.source_path` automatically. Original files may be unavailable. Report dimensions:
  - `stored_slice`: `readable` / `malformed` / `unavailable`;
  - `reference`: `resolved` / `dangling` / `invalid`;
  - `original_file`: `not_attempted` / `verified` / `mismatch` / `not_found` / `unreadable`;
  - `slice_to_origin_link`: `unverified`.
- Original-file hashing is **off by default**. There is no arbitrary `source_path` read. When explicitly enabled, require an operator-supplied evidence-root mapping and only regular files opened once and hashed by descriptor in 1 MiB chunks. Reject outside-root, special-file, replacement, or changed metadata cases. Never rewrite the recorded hash. This is optional verification, never absence proof.
- `SourceRow.windows_hash` is checked separately: BLAKE2b of concatenated UTF-8 `raw_text` in ascending `window_id`, matching Mulder's integrity semantics. Literal `pending` means incomplete. Missing hash or mismatch means `coverage_unknown`, not fully examined. This does not bind derived text cryptographically to the original file.
- `case_db_sha256`, `audit_sha256`, and `manifest_sha256` are byte fingerprints of those files at intake. The logical case digest is computed from canonical consumed rows and is not equated to the main-file fingerprint. Hash while reading the same file descriptor and compare metadata before and after to detect changes. `generated_at` is UTC metadata only.

Tests:

- Build a real temporary Mulder-shaped SQLite database with source aliases and two original-host identities. Verify adapters return correct rows and page through more than 500 windows.
- Assert writing operations and arbitrary `CREATE` fail through the authorizer.
- Assert `?`, `#`, `%` in case paths still open correctly.
- Assert changing the main database after starting snapshot ingestion causes `INPUT_CHANGED`, not a new silent acceptance.
- Test malformed audit line with duplicate tool ID, absent status, duplicate JSON key, and NaN separately. Expected: stable code plus line number, no claim from those lines.
- Test missing original is only `original_file:not_attempted`; stored slices remain distinguishable from raw originals.

## 3. Typed evidence and verdict model

Define in `src/veridir/models.py`, avoiding `__post_init__` silently coercing malformed evidence:

```text
Entity = {
  kind: "account" | "host" | "process" | "path" | "ip" | "url" | "artifact" | "other",
  id: str,
  host_scope: str | null
}

EntityScopeRule:
- Compare by kind + canonical kind-specific id + host_scope.
- Unknown host_scope is not a wildcard and never corroborates another unknown.
- Originating and target hosts remain independent entity fields.

EvidenceRef = {
  finding_id: str,
  source_id: int,
  window_id: int,
  start: int,
  end: int,
  quote: str
}

Ref rules:
- Exact `quote == raw_text[start:end]` by Unicode-code-point slice.
- Matching source_id/window_id/finding_id must exist in the same case.
- A reference must be linked to that finding's cited tool-call closure.
- Duplicate and dangling references are rejected, not ignored.

Claim = {
  claim_id: str,
  finding_id: str | null,
  text: str,
  subject: Entity,
  predicate: "observed" | "association" | "absence",
  object: Entity | null,
  expected_observation: str | null,
  evidence_refs: list[EvidenceRef],
  relationship_evidence: str | null,
  no_evidence_text: str | null,
  source: "manual" | "model"
}

Verdict = "grounded" | "inferred" | "contradicted" | "unsupported" | "unknown"
Verifier = "literal" | "model_semantic" | "deterministic_absence"
```

- `unsupported` means “these cited slices do not establish the claim,” not “this event never occurred.”
- `unknown` is not simply a lower score than `unsupported`; it records inability to evaluate.
- Only a documented positive counterexample can produce `contradicted`, not model refusal or model uncertainty.
- Do not implement `causes`, automatic attribution truth claims, fleet-wide entity resolution, independent-corroboration numeric scores, or majority-vote validation in v1.
- Provider/model identifiers are untrusted. `claim_id` derives from parent finding and canonical claim content, never directly from model input. Duplicates are rejected.

Normalization in `src/veridir/entities.py`:

- IP addresses: `ipaddress.ip_address` canonical string.
- Hostnames: trim one trailing dot and compare lowercase DNS names; not general `casefold` path/account canonicalization.
- Evidence quotes: exact string, no Unicode case fold, whitespace collapse, or normalization.
- Preserve original entity identifiers. Unknown kind is invalid input.

## 4. Literal claim verification

Create:

- `src/veridir/literal.py`: `verify_literal(claim: Claim, bundle: CaseBundle) -> ClaimEvaluation`.
- `src/veridir/references.py`: structured evidence closure and slicing checks.

Implement:

1. For each structured ref, validate source and finding ownership, window, coordinates, and source lineage. The `quote` must appear exactly at `[start:end)` in that stored slice.
2. Return `grounded` only when all required refs are resolved, window data is readable, and exact expected observation text is present in a permitted slice. A valid exact statement is not proof of execution, causation, success, or attribution by itself.
3. Readable slices without expected literal support produce `unsupported`. Missing schema, source, coordinates, lineage, or verification produces `unknown` with explicit reason codes, not “benign.”
4. A positive counterexample with the negated literal matching produces `contradicted`.
5. Restrict association claims to at most `inferred`, even with successful model structured extraction. `association` never becomes grounded solely from entity adjacency, timestamps, or an LLM saying `confirmed`.

Record per evaluation:

- `verifier`;
- verdict;
- reasons (`exact_match`, `no_match`, `missing_source_text`, `invalid_ref`, `dangling_ref`, `evidence_unavailable`, `counterexample_found`);
- references and exact quoted content;
- original-file `not_attempted` status and `slice_to_origin_link=unverified`.

Fixtures:

- A stored record containing `spinlock.exe spawned at 2026-01-10T09:01:02Z` yields `grounded` only to the literal observation claim given the exact matching locator.
- Entity+timestamp adjacency yields at most `inferred` for an association claim.
- An explicit positive contradictory occurrence is `contradicted`.
- Two windows from the same source count as one stored-slice family; the generated result reports no “independent proof.”
- Deleting or changing a single quoted character prevents `grounded`.

## 5. Scoped deterministic absence evaluation

Create:

- `src/veridir/absence.py`: `evaluate_absence(claim: Claim, bundle: CaseBundle) -> AbsenceResult`.
- `src/veridir/manifest.py`: `load_manifest(path: Path | None) -> CaseManifest`.

Required absence input:

```json
{
  "operator": "literal_contains",
  "value": "example.exe",
  "case_sensitive": true,
  "source_ids": [1],
  "start": "2026-01-01T00:00:00Z",
  "end": "2026-01-02T00:00:00Z"
}
```

Algorithm:

1. Required `source_ids` is nonempty; manifest is loaded successfully; evidence scope was computed from the snapshot rather than accepted from a model.
2. Every required source exists and is valid for evaluation. The query has all required source rows and calls run successfully. Source coverage cannot be inferred from `AuditRecord.output_hash` or `status=success`.
3. Re-run exact literal matching against the loaded snapshot, using source and interval filters. Query execution time and `submitted_at` are never event times.
4. Every required record has a valid RFC 3339 event time, normalized to UTC with `[start, end)` semantics; `start >= end` is invalid. Missing/naive times leave coverage unknown. Required query intervals must cover the entire absence interval without gaps.
5. `slice_to_origin_link=unverified` does not prohibit a scoped stored-slice test, but prevents claiming original historical absence.
6. Formula:
   - unresolved required coverage => `unknown`;
   - deterministic match against absence literal => `contradicted`;
   - otherwise complete scoped no match => `grounded` as a **stored-snapshot literal absence**.

Exact bounded output is:

`No example.exe was found in source_ids [1], interval 2026-01-01T00:00:00Z/2026-01-02T00:00:00Z, exact case-sensitive literal_contains. This is not evidence of absence outside that stored-slice scope.`

Manifest schema is `veridir.case/1`, with `case_id`, `required_sources`, `hosts`, `collection_scope`, `questions`, `version`. Source IDs and host scopes in manifest must resolve to stored records; manifest alone cannot establish coverage. A missing manifest produces `coverage_status="unknown"`, not a complete case. Use hashes and counts from actual loaded content.

Tests:

- fully-covered source/time query produces `grounded` scoped absence;
- empty query plus missing required source produces `unknown`;
- positive match produces `contradicted`;
- failed or incomplete source can never produce absence;
- one missing timestamp, partial interval, stale case snapshot, or malformed manifest prevents `grounded`.

## 6. Optional structured model boundary

Create:

- `src/veridir/providers/base.py`: `ClaimProvider.extract(case: CaseBundle) -> ProviderResult`.
- `src/veridir/providers/manual.py`: `ManualProvider` loads `--claims` JSON conforming to the schema and validates references against the snapshot.
- `src/veridir/providers/openai_compatible.py`: `OpenAICompatibleProvider(base_url, model_name, timeout=30)`.
- `src/veridir/providers/structured.py`: strict request/result parsing with no schema downgrades.

Policy:

- Default `manual`, fully offline. `openai-compatible` activates only via `--provider openai-compatible --base-url <explicit-url> --model-name <name>`.
- Only `association` inference is delegated. The model cannot select source integrity, required sources, host identity, literal/absence verdicts, missing/failed sets, report status, or numeric accuracy.
- Request only `POST {base_url.rstrip('/') + '/chat/completions'}`. Use:
  - `response_format={"type":"json_schema","json_schema":{"name":"veridir_claims","strict":true,"schema": ClaimBatch.model_json_schema()}}`;
  - `temperature: 0`;
  - `store: false` when supported; if rejected, return `provider_incompatible`;
  - 30-second connect/read timeout, no redirects/retries, max response 200,000 bytes;
  - exact `ClaimBatch` local parsing plus snapshot reference validation. No markdown repair or free-text fallback.
- Do not inherit remote base URL from environment. `VERIDIR_API_KEY` is consumed only as process credential and never logged, serialized, embedded in prompts, or included in report errors. Refuse URL credentials.
- Content includes only cited evidence slices necessary for the requested claims: max 2,000 characters per slice; max 200,000 characters request; excess marks `context_limit_exceeded`, not complete evaluation. Hash exact prompt representation and preserve it plus raw response content for fixture evaluation. Never sample for absence evaluation.
- Required errors:
  - absent key (except explicit loopback dummy key) => `provider_unavailable`;
  - HTTP/timeout/error/refusal/empty choice/`finish_reason=="length"` => `provider_unavailable`;
  - malformed or schema-invalid response => `provider_invalid`;
  - no downgraded JSON-object or free-text fallback.

Tests use a loopback-only fake HTTP server:

- exact schema request shape, no secrets in body, only authorized loopback traffic;
- valid association output is at most `inferred`;
- duplicate refs/model-invented host rejected;
- timeout/malformed JSON/schema mismatch fail with correct codes;
- no network outside loopback.
- `finding_id` remains mapped for all extracted claims. Track `extracted`, `empty`, `extraction_failed`; never remove failed findings from denominators.

## 7. Canonical reporting and safe CLI output

Implement `veridir verify` with:

```text
veridir verify \
  --case PATH/under-fixture.db \
  --audit PATH/under-fixture.audit.jsonl \
  --out PATH/report.json \
  [--provider manual|openai-compatible]
  [--claims PATH]
  [--base-url URL]
  [--model-name TEXT]
  [--manifest PATH]
  [--run-id TEXT]
```

Report base contract:

```json
{
  "schema_version": "veridir.report/1",
  "project": "VERIDIR",
  "project_version": "0.1.0",
  "run_id": "operator-or-content-derived-id",
  "run_status": "complete|degraded|failed",
  "case_id": "tiny",
  "input": {
    "case_db_sha256": "hex64",
    "audit_sha256": "hex64",
    "manifest_sha256": "hex64|null",
    "logical_case_digest": "hex64"
  },
  "provider": {"kind": "manual", "request_digest": null, "raw_response_digest": null},
  "coverage": {"state": "unknown", "counts": {}, "required_sources": [], "missing_sources": [], "failed_sources": []},
  "claims": [],
  "absence_findings": [],
  "warnings": [],
  "summary": {"verdict_counts": {}, "unknown_evaluation_count": 0, "failed_evaluation_count": 0, "independent_corroboration_claimed": false},
  "counterfactual": {"evaluated": false}
}
```

- Canonical JSON uses sorted keys, stable array ordering, UTF-8, `allow_nan=False`; no `repr` of sets or Python objects. `request_id = SHA256(logical_case_digest + schema_version + prompt_bytes + provider_request_configuration)`. `result_id = SHA256(request_id + typed candidates + raw responses + verdicts)`. Exclude `generated_at`, pathnames, and network timings.
- Digests use JSON with actual `source_id`/`window_id` rows, audit digest, and declared original verification result. `generated_at` is UTC only. Do not run `git rev-parse`; dirty-tree/code identity does not establish reproducibility.
- Record Python and SQLite versions, requested and returned model names, provider URL redacted to origin only, prompt/schema digests, and package version.
- Exit status:
  - `0`: evaluation completed, though claims may be unsupported;
  - `1`: report produced with unknown or failed claims due to incomplete evidence (`run_status=degraded`);
  - `2`: CLI argument or path error;
  - `3`: case/audit/schema/evidence integrity failure;
  - `4`: requested provider unavailable or invalid model response;
  - `5`: report output unsafe/unwritable.
- Before writing, reject output equal to input or `os.path.samefile` existing case/audit/source originals (including hard links). Refuse output inside real evidence root. Atomic write by temp file in destination directory, `0600`, `flush`, `fsync`, then `os.replace`. Never mutate original evidence.
- Redact credentials in exceptions and reports. Errors must not embed full authorization headers or sensitive content.
- A missing input artifact degrades or fails evaluation; never “passes” because rows are empty.

End-to-end CLI assertion uses real files:

```bash
uv run veridir verify \
  --case tests/fixtures/tiny-case/tiny.db \
  --audit tests/fixtures/tiny-case/tiny.audit.jsonl \
  --out /tmp/veridir-eval/report.json \
  --counterfactual

jq -e '
  .schema_version == "veridir.report/1" and
  .provider.kind == "manual" and
  .summary.independent_corroboration_claimed == false and
  (.claims | map(select(.verdict == "grounded")) | length == 1) and
  (.claims | map(select(.verdict == "inferred")) | length == 1)
' /tmp/veridir-eval/report.json
```

Expected frozen scenario includes exactly one `grounded` literal claim, one `inferred` association claim, one deterministic contradiction, one scoped absence statement, and at least one `unknown` due to incomplete evidence. Do not create a causality claim here.

## 8. Frozen counterfactual evaluation

Create:

- `src/veridir/counterfactual.py`: `substitute_evidence(bundle: CaseBundle, mutation: Mutation) -> CaseBundle`.
- `src/veridir/baseline.py`: `run_counterfactuals(case: CaseBundle) -> CounterfactualReport`.

Use only **memory-only, frozen synthetic variants**:

1. `citation_preserving_substitution`: replace decisive quoted slice while preserving references, with exact expected before/after verdict `grounded -> unsupported` (or specified branded transition).
2. `identifier_rename`: change one `tc_positive` to `tc_renamed` everywhere and require unchanged verdicts.
3. `irrelevant_padding`: add a disclaimer window `unrelated product update` and require unchanged verdicts.
4. `decisive_evidence_deletion`: remove the exact referenced window and require `grounded -> unknown`.
5. `report_style`: compare semantic result JSON excluding `generated_at` and report path; formatting and harmless identifier modifications must not change verdict.

Each fixture includes `base_bundle`, `mutation`, `expected_before`, `expected_after`, and why the intervention alters semantic support. Do not use score ordering where `unknown < unsupported`. A counterfactual score measures **sensitivity to evidence and nuisance invariance**, not correctness of prior claims. Preserve `hashes` in derived mutation metadata; never claim the altered text is authentic original evidence.

Implement only summary metrics:

- `directional_intervention_accuracy`: exact expected valid semantic transitions / all valid semantic substitutions;
- `nuisance_invariance_rate`: unchanged benign variants / all benign variants;
- `unknown_evaluation_count`;
- `failed_evaluation_count`;
- `unsupported_negative_rate`.

No global numeric “95% accuracy,” trust index, or ungrounded coverage measure.

Required proof: after substitution, a case that previously returned a grounded observation cannot retain it. Repeated identical input yields identical semantic verdicts and digest fields. Record exact expected mutation transitions in tests, not only “lower score.”

## 9. Optional dry-run action-eligibility demonstration

Add last and only **simulation**, to prepare for future bounded automation:

- `src/veridir/simulation.py`: `simulate_action(action: ProposedAction, state: CaseBundle) -> SimulationResult`.
- Accept only `proposed_snapshot` and `report_citations` in v1. Every other action (`isolate_host`, `disable_account`, `delete_file`, `recover_service`) returns `blocked_unsupported_action` with `execution_attempted=false` and unchanged original hashes.
- `ProposedAction` has target matching an existing source identity, required `preconditions=["resolved_snapshot"]`, `rollback="restore_snapshot"`, `expires_at` as RFC 3339, `policy_version="v1"`, `max_blast_radius=1`, `success_checks=["logical_hash_unchanged","resolved_references"]`.
- No `target="*"`, arbitrary network access, EDR credentials, process termination, credential resets, or tool execution. Even valid simulation reports `execution_attempted=false`.
- This does **not** represent incident response safety. It demonstrates that a subsequently constrained action cannot bypass deterministic eligibility.

Test that destructive actions are always blocked and no network or process action occurs. Valid proposed snapshot yields typed result with eligibility checks and unchanged evidence bytes.

## Critical files & anchors

1. `src/veridir/mulder.py` — transactionally bounded Mulder reader. Fail closed on schema and content changes.
2. `src/veridir/references.py` — exact evidence locators and cited lineage. Semantic substitutions cannot survive coordinate checks.
3. `src/veridir/literal.py` — conservative literal verdicts. Plain match does not become semantic certainty.
4. `src/veridir/absence.py` — scoped snapshot absence. Failed coverage => unknown, never proved absence.
5. `src/veridir/providers/openai_compatible.py` — untrusted optional model request with strict payload, response, timeout, and privacy limits.

## Verification

### End-to-end proof

From `/home/d3mon/Pictures/veridir`, after all slices:

```bash
uv sync --group dev
uv run pytest tests/test_counterfactual.py::test_citation_preserving_substitution_loses_grounding -q
uv run pytest -q
uv run ruff check .
uv run mypy src
uv run veridir verify \
  --case tests/fixtures/tiny-case/tiny.db \
  --audit tests/fixtures/tiny-case/tiny.audit.jsonl \
  --manifest tests/fixtures/tiny-case/tiny.manifest.json \
  --out /tmp/veridir-eval/report.json \
  --counterfactual
```

Expected fixture outcomes:

- exact observation with one matching slice: `grounded`;
- association based on adjacency: `inferred`;
- explicit positive counterexample: `contradicted`;
- scoped negative with complete coverage: `grounded` as snapshot-limited absence;
- incomplete required-source coverage: `unknown`;
- no claim of independent corroboration, full-case accuracy, or real-world absence.

After substitution, `grounded` observation becomes `unsupported` exactly; renamed IDs and unrelated disclaimer padding leave verdicts unchanged. The `--counterfactual` output file includes evidence substitutions with before/after expectations, and the report has deterministic `run_id` excluding `generated_at`.

### Boundary checks to execute

- Missing case => `CASE_NOT_FOUND`; missing audit => `AUDIT_NOT_FOUND`.
- Malformed audit line, duplicate JSON key, nonfinite number => `AUDIT_SCHEMA_ERROR` with line number.
- Source identity collides across hosts -> correct `source_id` selection, no cross-source “independent proof.”
- SHA-256 and BLAKE2b mismatches -> `integrity_failure`, not falsely verified evidence.
- Naive timestamp or incomplete interval -> absence result `unknown`.
- Failed source or missing source => not a negative finding.
- Provider timeout, bad schema, new host => provider fails visibly; no output fabricated from timeout.
- Output equal input/hardlinked input or under evidence root => unsafe, no mutation.
- `--counterfactual` must never alter real case bytes.

Review via fresh code-reviewer on the new project after the core workflow. Check privilege boundaries, source identity, output atomicity, and label correctness before further build-out.

## Assumptions & contingencies

- Chosen direction is the **verified investigator** first; closed-loop operator comes only after these evidence/safety tests pass. If another full-featured autonomous IR is desired later, implement that as a separate scoped project.
- If actual Mulder schema differs from current inspected fields, fail with `unsupported_case_schema`. Never silently infer columns from narrative or drop absent fields into an “empty evidence” category.
- If OpenAI-compatible endpoint lacks strict `json_schema`, return `provider_incompatible`. Never downgrade to JSON mode, Markdown cleanup, or an alternate endpoint. Offline manual provider remains available.
- Missing original files do not prevent exact stored-slice evaluation; they stop original hash verification and prohibit original historical-absence claims.
- `SourceRow.windows_hash` proves derived-window completeness, not acquisition authenticity or a cryptographic link to original bytes.
- Do not count two extractor outputs over one original file as independent evidence. Keep equivalence metrics descriptive rather than certifying witness independence.
- In a provider disagreement or ambiguity, semantic verdict is `unknown`; no majority-vote upgrading. If no structured-claim extraction is requested, default deterministic processing requires no model at all.
- If there is an unexpected existing file under `veridir/`, stop instead of replacing user work; do not overwrite any unrelated plan.
