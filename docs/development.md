# Development

_VERIDIR is source-first Python 3.12–3.14 code. The current Markdown pack
records existing behavior; it does not add a feature, production deployment
mode, public HTTP SDK, plugin system, or autonomous agent framework.

## 1. Setup and commands

Use a fresh cloned/exported source directory containing no operator state.
`$VERIDIR_HOME` is a separate absolute local path, never a project checkout.

```sh
uv sync --frozen --group dev
uv run veridir --help
uv run pytest -q
uv run ruff check .
uv run mypy src
uv build --offline
```

The project uses Hatchling, `src/veridir`, a `veridir = veridir.cli:cli`
entry point, Pydantic strict models, Python stdlib SQLite, FastAPI/Jinja,
pytest, Ruff, strict mypy and uv.lock. `requires-python` supports 3.12 through
3.14; workbench construction additionally requires SQLite 3.51.3+, local
Unix-like filesystem and lock/symlink protections. Check actual installed
versions instead of assuming declarations certify an OS/browser.

There is no `make check`, documentation-site generator, frontend bundler,
npm project, general HTTP OpenAPI exposure, or automatic production deployment.
Read the CLI help rather than creating an additional helper command.
[distribution-checklist.md](distribution-checklist.md) supplies the complete
current validation and package audit procedure.

Run existing focused behavior tests while changing code:

```sh
uv run pytest -q tests/test_primitives.py tests/test_literal.py tests/test_absence.py
uv run pytest -q tests/test_ui_routes.py tests/test_auth.py
uv run pytest -q tests/test_workspace.py tests/test_jobs.py
uv run pytest -q tests/test_agent_provider.py tests/test_agent_tools.py
uv run pytest -q tests/test_html_safety.py tests/test_browser_assets.py
uv run pytest -q tests/test_browser_regressions.py
```

Those are subsets for local iteration, not a substitute for the complete suite
on an integrated commit. Copyright/license checks are included in
`test_browser_assets.py`; preserve both runtime HTMX and test-only axe files
exactly, including their original license notices, matching `vendor/axe.js`,
`vendor/LICENSE-3RD-PARTY.txt` and hash provenance.

For real Chromium testing, install its browser runtime only when needed in an
approved environment:

```sh
uv run playwright install chromium
```

Use a clean isolated browser profile and synthetic fixture state only; don't
attach to an operator's browser. No network provider should be configured for
normal tests. Run a real loopback server against a temporary control root,
exercise the no-JS core flow and inspect console/network, then stop the server.
Do not add an npm or browser download step to application startup.

## 2. Test-first expectations

Write the smallest failing test before changing product behavior. A test
must demonstrate a consumer-visible boundary, not merely implementation
structure. If behavior must remain unchanged, existing tests and checks prove
that rather than introducing new semantics for documentation convenience.

Current fixtures:

- `tests/fixture_case.py` generates the tiny Mulder/audit/claims/manifest case.
- `tests/fixtures/tiny-case/` holds its synthetic inputs, including known
  unknown outcomes.
- `tests/fixtures/benchmarks/tiny-v1/build_corpus.py` constructs independently
  addressed synthetic cases; `build_spec.py` authors their expected outcomes.
- `tests/support.py` holds SQLite/audit helpers;
  `tests/conftest.py` blocks network by default. Only explicitly marked
  loopback-provider tests can use a numeric loopback server.

Never seed real evidence, credentials, actual control-root `config.json`,
`control-secret`, `metadata.sqlite3*` or private paths into tests. Use
`tmp_path` for workbench state, then bootstrap a synthetic token using
`AuthService.create_workspace` as existing tests do. For browser automation,
obtain it directly from that test's bootstrap path, avoiding argv and logs.
Tests own temporary roots; production data is never the test fixture.

When a source/test contract mismatch appears in documentation work, report it.
Do not update source code to agree with prose or weaken assertions to make a
readiness claim pass.

## 3. Evidence and verification invariants

Preserve these invariants in any proposed change:

1. Mulder artifacts, audit records and original evidence are input data, not
   commands. There is no arbitrary evaluate/shell/SQL/URL execution adapter.
2. A finding's `evidence_refs` are audit tool-call IDs. Citation locators have
   scoped IDs and half-open **Unicode-code-point** `start:end`; a UI highlight
   must use those validated coordinates, never a fuzzy or nearby replacement.
3. `Claim.source=model` alone does not mean model execution, and association is
   at most `inferred`. Manual association doesn't auto-infer. Deterministic
   verification never treats model confidence as correctness.
4. An observation requires exact `expected_observation` in a validated quote.
   Invalid locators produce unknown; quote mismatches produce unsupported;
   optional counterexample produces contradicted.
5. Required absence conditions are deliberately strict. A literal result is
   bounded to matched manifest sources, interval, ingestion/audit coverage
   and stored text; never replace these checks with a global “not found”.
6. Unknown, unsupported, degraded, missing, unreadable and unverified have
   different meanings. Do not synthesize a success, global confidence score,
   negative rate, accuracy, or corroboration label.
7. `original_file` hashes, source hashes, physical DB digests, logical case
   digests and stored-slice lineage are separate. `slice_to_origin_link`
   stays unverified by current implementation.
8. Raw evidence is rendered through Jinja escaping, with before/quote/after
   split as independent strings. Do not pass evidence/model content through a
   raw-HTML filter, dynamic template, HTML insertion or inline JS execution.

Read the matching source/tests and the
[verification semantics](verification-and-limitations.md) before modifying
claim or coverage code. A counterfactual fixture is only a constructed
invariance/sensitivity check; it does not validate an acquisition pipeline.

## 4. Canonical bytes and persisted formats

[`canonical.py`](../src/veridir/canonical.py) is the only canonical JSON helper
for application identities, compact persisted JSON and claim hashing:

```python
from veridir.canonical import canonical_bytes, digest

assert canonical_bytes({"b": 1, "a": True}) == b'{"a":true,"b":1}'
assert len(digest({"a": True})) == 64
```

It sorts keys recursively, preserves arrays, does not normalize Unicode,
rejects `NaN`/infinities, emits JSON booleans/null in lowercase, and encodes
UTF-8. File hashes use raw file bytes. Archived JSON reports append one
newline after `canonical_bytes`; semantic digest omits only top-level
`generated_at`. Request/result IDs are particular composite byte formulas in
`report.py`, not the same as report digests. Evaluation IDs prefix the SHA-256
hex with `"sha256:"`; reviews additionally have a separate `evaluation_digest`.

Strict JSON input rejects duplicate keys and non-finite constants. A new
writer/consumer must test numeric and Unicode behaviors across versions,
particularly float serialization, lone-surrogate failures, integer range,
negative zero and JSON-compatible input types. The existing helper describes
Python's JSON serializer at this revision, not a universal external encoding
standard. No arbitrary third-party canonicalization implementation may be
assumed byte-compatible.

Version new report/snapshot/claim/control contracts deliberately. Do not rename
or silently repurpose existing fields. Preserve unknown values and absent
optional artifacts. No unconditional pre-1.0 backward/wire compatibility
promise is documented; consumers pin an exact revision and test it. Detailed
byte and authority constraints are in [architecture.md](architecture.md).

## 5. FastAPI/UI organization

[`web/app.py`](../src/veridir/web/app.py) composes the application and worker
lifecycle. Route families:

| Files | Current purpose |
| --- | --- |
| `routes.py`, `web/auth.py`, `auth.py` | login/logout, cookie/session/CSRF, root-bearer token, bootstrap, idle expiry, source-address login throttle |
| `mutation_routes.py` | register case, enqueue run, jobs, reviews |
| `read_routes.py` | cases/snapshots/coverage/findings/windows/runs/evaluations, private OpenAPI |
| `feature_ui.py`, `ui.py` | no-JS case/run/evidence/review/comparison/investigation/schedule/benchmark/operator UI |
| `comparison_routes.py` | same-case comparison/dashboard API |
| `investigation_routes.py` | literal investigation preview API |
| `benchmark_routes.py` | independently expected corpus evaluation |
| `schedule_routes.py` | create/disable schedules |
| `agent_routes.py`, `agent_proposals.py` | exact preview, approvals, provider job/proposal decisions and candidate verification |

FastAPI disables public Swagger/ReDoc/OpenAPI URLs. `/v1` always invokes
`api_principal`, including unknown subpaths. `/ui` uses `ui_session`, including
unknown subpaths, and rejects any incoming `Authorization` header. Login has a
bounded URL-encoded body and origin check, including a narrow
`Origin: null` same-origin navigation case. Session cookie and bearer token
are distinct authentication mechanisms. Form mutation uses slot CSRF tokens;
UI uses distinct server-generated idempotency tokens.

For current resource style:

- FastAPI dependencies validate body/headers/query types. Strict models forbid
  extras and unwanted coercion. Use UUID IDs with snapshot IDs matching
  `^sha256:[0-9a-f]{64}$`.
- API mutation requests take printable-ASCII 16–128 `Idempotency-Key`. Bound
  file paths (max 4096 characters), form bodies and response lists before
  parsing/processing. Query `limit` is 1–50 where used.
- `reviews.claim_idempotency` checks operation/key/body while its owning
  transaction is open. Return stored responses for exact known replays and
  reject changed bodies. External effects not in the record stay unknown;
  don't replay them to manufacture certainty.
- Bound every list using its existing cursor tuple and expected scope, use
  parameterized SQL, use private root's `control-secret` HMAC for cursors.
  Respect max-20 UI case lists/max-50 other lists and report truncation
  explicitly. Don't sort an unbounded source into a newly loaded list.
- Jinja handles raw evidence as text. Use native links/forms/details/dialog,
  no CDN or inline script/style, and retain semantic labels alongside color.
  Preserve keyboard focus, local horizontal code/table scrolling instead of
  page overflow, active-job HTMX polling and HTTP 286 terminal behavior.
- HTTP error responses avoid stack traces/credentials/raw evidence. A random
  request ID appears in logs and error payloads; normal route/response/or
  fallback middleware applies security headers and no-store scopes.
- `Settings` validates numeric loopback before launching Uvicorn, single
  foreground process/workspace root lock, no proxy headers/reload.
  Loopback binding is not equivalent to request Host/CSP/auth sandboxing;
  document gaps instead of silently expanding claims.
- `secure=False` is an explicit HTTP-loopback cookie setting, not accidental
  public-TLS production compliance. Do not invent an HTTPS mode within a docs
  or tests-only task.

## 6. Workspace, jobs, schedules, and recovery

The workspace owns private 0700 directories and 0600 one-link owner files,
lineage/path descriptor checks, capture/registration, publication and the
single process lock. `metadata.sqlite3` schema v1 maintains cases, snapshots,
runs, reviews, jobs, schedules, agent previews/proposals, comparisons,
benchmarks, sessions, login buckets, idempotency and local receipts. Consult
[authoritative-versus-derived storage](architecture.md#5-snapshot-and-persisted-data-authority)
before adding a table.

- Register sources with `_source`, `_read`, `_copy` and `_capture_database`
  helpers; don't replace owner/descriptor checks with simple unresolved path
  operations.
- Capture a Mulder DB via SQLite online backup in read-only mode, not
  `immutable=1`. Original main-file identity/hash and WAL are checked;
  normalized snapshot byte hash may differ.
- Use `Store.transaction()` (`BEGIN IMMEDIATE`, `synchronous=FULL`,
  foreign keys, 5s timeout). Never concatenate untrusted inputs into SQL.
- Claim durable jobs only via state/version/lease CAS. Report bytes and
  semantic digest must be bound in the job before publication; recheck the
  worker, request, run, snapshot and proposal identity before commit.
- Manual missing reports can be queued for retry. Existing orphan reports can
  only be adopted if exact pre-bound bytes/semantic/provenance/approval
  checks pass. Corrupt/conflicting/unbound artifacts stay interrupted.
- Unknown external effects are never presumed successful. An inflight provider
  job becomes interrupted instead of being automatically called again.
- Schedules cover immutable snapshots only, reject counterfactuals, coalesce
  missed intervals, and cancel pending unattempted scheduled jobs when
  disabled. They are no replacement for acquisition scheduling.

Add or reproduce recovery with interruption points, version mismatches,
live leases, foreign paths, report absence/partial publication and proposal
approval transitions. Do not test merely that a retry eventually yields 200.
Never delete or mutate fixtures to simulate success.

## 7. Optional provider integration

The provider is opt-in by process startup only. `veridir.providers.structured`
uses strict completion/output models; `secure_url` requires HTTPS unless
numeric-loopback test HTTP, rejects embedded credentials/query/fragment and
port zero, and appends `/chat/completions`. `httpx` uses explicit timeout,
zero redirects, `trust_env=False`, and caps request/response bytes at 200000.
Configured request/provider model and parsed response model must match.

Workbench disclosure belongs to `AgentProposalService`: it creates/persists
exact request bytes and context digest before scheduling a network call,
permits a single exact approval, and rechecks config. Typed observed/association
candidates still need separate approval before deterministic verification.
Proposal settlements must match candidate digest and evaluation identity.

Keep at front of mind:

- each disclosed evidence substring is at most 2000 chars, but sensitive
  content can exist within any short slice;
- preview is not network execution, and browser/API cannot reconfigure the
  provider origin, model or key;
- `VERIDIR_API_KEY` must not enter Jinja/HTML/JSON/log output; local process
  memory/environment are not a hardened secret manager;
- parse failures, timeouts, invalid model/refusal/truncated output and empty
  candidate returns leave failure/unknown/partial statuses visible;
- context digest compares bytes, not safety of disclosure, and approval is
  not an outcome/verdict validation;
- the system prompt says evidence is untrusted data, but no prompt hardens a
  general agent runtime because none is supplied. Do not add arbitrary tools
  or execute provider-suggested paths/URLs/commands.

## 8. Review, history, and documentation hygiene

Keep [README.md](../README.md), [PRODUCT.md](../PRODUCT.md), and
[DESIGN.md](../DESIGN.md) concise product/design entry points. Put detail in
the specialized guides rather than duplicating whole internals. Relative
links must resolve within the intended public source tree; no local absolute
path, hostname, operator identity, private control root or actual credential
belongs in a tracked document.

Check Markdown links against files, headings and generated anchors. Exercise
real rendered documentation at wide and phone viewports and with keyboard
navigation. Include table/pre overflow and URL-anchor behavior; local
rendering is not proof that every hosting renderer behaves identically.
This Markdown-only task requires no new website or design system.

Before any publication, scan all reachable Git history rather than only the
working tree. Legacy tracked plans can contain historically fixed private
paths that this package leaves intact. Do not sanitize unrelated legacy plans
under a documentation change, and never rewrite/delete remote history without
explicit owner action. If a private path or other personal/sensitive data is
known in tracked history, publication approval remains blocked pending a
separate owner-authorized remediation. See
[distribution-checklist.md](distribution-checklist.md).

## 9. Source index

Start at [architecture.md](architecture.md) for modules/routes/storage and
[operations.md](operations.md) for concrete operations. Evidence input
semantics are in `mulder.py`, typed contracts in `models.py`, exact claims in
`literal.py`/`references.py`/`absence.py`, reports in `report.py`/`analysis.py`,
fixtures/tests in `tests/`. For threat boundaries, use
[security-review.md](security-review.md); for dependency licensing,
[license-inventory.md](license-inventory.md).
