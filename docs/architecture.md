# Architecture

This guide describes Veridir `0.1.0` as implemented. Paths and symbols link to
implementation evidence; current-version descriptions are not compatibility
promises. VERIDIR is a local single-operator workbench and Python package that
verifies claims against already-created Mulder artifacts. It neither collects a
case nor turns stored evidence into autonomous incident response.

Start with [PRODUCT.md](../PRODUCT.md) for purpose and [DESIGN.md](../DESIGN.md)
for the evidence-docket UI. Install per [installation.md](installation.md)
and navigate every document from [index.md](index.md). For operational
constraints, see [operations.md](operations.md); for threat analysis,
[security-review.md](security-review.md).

## 1. System boundary and flow

```
operator-created Mulder DB + audit (+ claims and manifest)
                         |
                         v
    Workspace.register_case() -- captured private normalized snapshot
                         |
              SnapshotRef(case_id, snapshot_id)
                         |
              JobQueue: queued -> running -> publishing
                         |
              build_workspace_report(): deterministic evaluation
                         |
            immutable report.json + SQLite run/job records
                         |
       CaseReader/read routes/UI: citations, coverage, audit lineage
                         |
     append-only reviews | same-case comparisons | manual schedules

Optional agent lane:
selected literal windows -> exact persisted disclosure -> explicit approval
  -> bounded OpenAI-compatible request -> strict proposals -> operator decision
  -> deterministic candidate verification; never a tool/shell executor
```

### 1.1 System context (as of 746a8cb)

```mermaid
flowchart LR
    operator([Operator])
    mulder[(Mulder DB + audit + claims + manifest)]
    subgraph veridir[VERIDIR process]
        cli[CLI verify / benchmark / serve]
        api[FastAPI app + worker]
        vault[(Control root: metadata.sqlite3 + snapshots + runs)]
    end
    provider[/Optional OpenAI-compatible provider\]
    operator -->|Acquires and quiesces evidence first| mulder
    operator -->|Registers snapshot| cli
    operator -->|Loopback HTTP / browser session or bearer| api
    cli -->|Reads read-only| mulder
    api -->|Workspace.register_case| mulder
    cli --> vault
    api --> vault
    api -.->|Opt-in bounded proposals only| provider
```

**Plain text alternative.** The operator acquires a Mulder case (DB, audit,
claims, manifest) outside VERIDIR and quiesces writes. The operator drives
VERIDIR either through the CLI (`verify`, `benchmark`, `serve`) or through a
single FastAPI process on a numeric loopback address. Both read the Mulder
input read-only and write into one private control root (metadata SQLite,
private snapshots, run reports). An optional OpenAI-compatible provider is
contacted only when the operator opts in by supplying origin, model and API
key at process start, and only for bounded proposal requests. The provider
never inherits evidence paths or exec authority.

### 1.2 Snapshot lifecycle (as of 746a8cb)

```mermaid
stateDiagram-v2
    [*] --> Register : Workspace.register_case
    Register --> Copy : validate paths
    Copy --> Verify : SQLite backup + hash capture
    Verify --> Read : SnapshotRef issued
    Read --> Review : operator appends review rows
    Read --> Compare : two runs same case
    Review --> [*]
    Compare --> [*]
```

**Plain text alternative.** `Workspace.register_case`
(src/veridir/workspace.py:665) validates operator-supplied paths, copies Mulder
artifacts into a private per-snapshot directory using the SQLite online
backup, hashes the captured bytes, and returns a `SnapshotRef`. Read routes
resolve that ref via `CaseReader` (src/veridir/case_access.py:136). Operators
append review rows against evaluations and create comparisons between two
runs of the same case; neither mutates the captured snapshot.

### 1.3 Request flow through FastAPI (as of 746a8cb)

```mermaid
sequenceDiagram
    participant op as Operator
    participant route as FastAPI route
    participant auth as api_principal dependency
    participant ref as SnapshotRef
    participant reader as CaseReader
    participant view as JSON / Jinja view

    op->>route: GET /v1/cases/{c}/snapshots/{s}/findings
    route->>auth: Bearer principal
    auth-->>route: "local"
    route->>ref: parse UUID + snapshot_id
    ref-->>route: validated SnapshotRef
    route->>reader: CaseReader(workspace, ref)
    reader-->>route: FindingPage
    route->>view: response model serialization
    view-->>op: 200 JSON (UI: rendered Jinja with escaped text)
```

**Plain text alternative.** A request arrives at a route in
src/veridir/web/read_routes.py (e.g. `get_findings` at line 303). The
`Principal = Annotated[Literal["local"], Depends(api_principal)]` annotation
forces bearer authentication. The route parses `{case_id, snapshot_id}` into
a `SnapshotRef` (line 257), constructs a `CaseReader` bound to the workspace
(line 265), and returns the typed response (UI paths render Jinja; `/v1`
returns JSON). Both paths go through the same reader and same snapshot
identity checks.

### 1.4 Job worker states (as of 746a8cb)

```mermaid
stateDiagram-v2
    [*] --> queued : enqueue_job
    queued --> running : worker CAS claim
    running --> publishing : report built + hashes bound
    publishing --> complete : commit_job success
    publishing --> degraded : commit_job with warnings
    running --> failed : build_claim_evaluation error
    publishing --> failed : report mismatch
    running --> cancel_requested : operator cancel
    publishing --> cancel_requested : operator cancel
    cancel_requested --> cancelled : worker honors
    running --> interrupted : crash / lease expiry
    publishing --> interrupted : crash during publish
    interrupted --> queued : owner reconciliation re-queues
```

**Plain text alternative.** `JobQueue` in src/veridir/jobs.py persists
`state` on the `jobs` row. The single worker claims `queued` rows with a
compare-and-swap (line 469), transitions through `running` → `publishing` →
terminal `complete` / `degraded` / `failed`. Crashes leave `running` or
`publishing` rows; on restart the reconciliation pass (lines 541+) marks them
`interrupted` and may re-queue eligible manual `verify` work. Schedules can
request `cancel_requested`, which the worker converts to `cancelled`.

### 1.5 Data ownership (as of 746a8cb)

```mermaid
flowchart TB
    subgraph operatorOwned[Operator-owned]
        srcDB[(Original Mulder DB + audit)]
    end
    subgraph veridirOwned[VERIDIR-owned, one root]
        ref[SnapshotRef paths: snapshots/&lt;case_id&gt;/&lt;snapshot_id without sha256:&gt;/]
        meta[(metadata.sqlite3: cases, snapshots, runs, jobs, reviews)]
        report[report.json: runs/&lt;run_id&gt;/report.json]
        log[Append-only reviews table]
    end
    srcDB -->|read-only capture| ref
    ref -->|indexed by| meta
    meta -->|has run row pointing to| report
    meta -->|reviews keyed by evaluation digest| log
```

**Plain text alternative.** The original Mulder artifacts remain
operator-owned and are never mutated. VERIDIR owns the configured control
root: per-snapshot directories under `snapshots/<case_id>/<snapshot_id-without-sha256-prefix>/`
(`workspace.py:396`, `:885`), the
`metadata.sqlite3` index of cases/snapshots/runs/jobs/reviews, the immutable
`runs/<run_id>/report.json` files (`workspace.py:1008`), and the append-only
`reviews` table keyed by evaluation digest. Workspace writes use owner-only perms; review history,
schedules and idempotency rows all live in the same SQLite store
(src/veridir/store.py).

- The **input boundary** is local, owner-readable evidence that is untrusted as
  content but trusted as an operator-selected source file. `Workspace._source`
  rejects relative paths, paths inside the control root, pseudo-filesystems,
  remote filesystems, symlinks/hardlinks, and non-owner files
  ([`workspace.py`](../src/veridir/workspace.py)).
- The **analysis boundary** is `load_case`: a read-only SQLite connection with
  `trusted_schema=OFF`, `query_only=ON`, a restricted authorizer, required
  tables, typed rows, paging, query budgets, and file-identity checks
  ([`mulder.py`](../src/veridir/mulder.py)). Missing values stay unknown;
  malformed schema or input bytes are errors.
- The **execution boundary** is one non-daemon worker thread under the same
  FastAPI application lifecycle. No pub/sub service, distributed queue,
  subprocess, plugin loader, or general command executor is registered
  ([`web/app.py`](../src/veridir/web/app.py),
  [`jobs.py`](../src/veridir/jobs.py), [`case_jobs.py`](../src/veridir/case_jobs.py)).
- The **browser boundary** is a session cookie and CSRF token; `/v1` uses the
  bootstrap token as a bearer credential instead. These are not interchangeable
  ([`web/auth.py`](../src/veridir/web/auth.py)).
- The **provider boundary** exists only if all three provider settings are
  configured at process startup. The model receives explicitly previewed,
  bounded text; it does not inherit evidence paths or capabilities
  ([`agent_proposals.py`](../src/veridir/agent_proposals.py)).

## 2. Module responsibilities

| Area | Authoritative modules | Responsibility |
| --- | --- | --- |
| CLI/configuration | [`cli.py`](../src/veridir/cli.py), [`settings.py`](../src/veridir/settings.py) | `verify`, `benchmark`, `serve`; absolute roots and numeric-loopback-only listening |
| Mulder input | [`mulder.py`](../src/veridir/mulder.py), [`models.py`](../src/veridir/models.py), [`strict_json.py`](../src/veridir/strict_json.py) | Required Mulder schema, read constraints, strict evidence types, duplicate/non-finite JSON rejection |
| Deterministic verification | [`literal.py`](../src/veridir/literal.py), [`references.py`](../src/veridir/references.py), [`absence.py`](../src/veridir/absence.py), [`manifest.py`](../src/veridir/manifest.py) | Exact citation matching, lineage closure, bounded absence and source coverage |
| Reports | [`report.py`](../src/veridir/report.py), [`analysis.py`](../src/veridir/analysis.py), [`canonical.py`](../src/veridir/canonical.py) | `veridir.report/1`, request/result identities, stored-report integrity and stable derived evaluation IDs |
| Control state | [`workspace.py`](../src/veridir/workspace.py), [`store.py`](../src/veridir/store.py), [`jobs.py`](../src/veridir/jobs.py), [`schedules.py`](../src/veridir/schedules.py) | Captured artifacts, metadata schema, durable jobs, schedules and bounded crash reconciliation |
| Operator features | [`case_access.py`](../src/veridir/case_access.py), [`reviews.py`](../src/veridir/reviews.py), [`comparisons.py`](../src/veridir/comparisons.py), [`investigation.py`](../src/veridir/investigation.py), [`benchmark.py`](../src/veridir/benchmark.py) | Evidence windows and lineage, annotations, same-case diffs, literal search, labeled expectations |
| Optional proposals | [`agent_proposals.py`](../src/veridir/agent_proposals.py), [`proposals.py`](../src/veridir/proposals.py), [`providers/`](../src/veridir/providers/) | Exact-context approval, bounded requests and strict model output; deterministic candidate evaluation |
| HTTP/UI | [`web/`](../src/veridir/web/) | FastAPI route composition, auth, bounded forms, Jinja templates, headers, cursor pagination |
| Counterfactual tests | [`baseline.py`](../src/veridir/baseline.py), [`counterfactual.py`](../src/veridir/counterfactual.py), [`simulation.py`](../src/veridir/simulation.py) | In-memory evidence mutation checks, not preservation-neutral real-world validity |

## 3. Contract matrix

| Surface | Consumer | Present mechanism | Stability posture |
| --- | --- | --- | --- |
| Python library | Calling code within this repository or a pinned local consumer | Typed `CaseBundle`, `Claim`, `EvidenceRef`, `ClaimEvaluation`, `AbsenceQuery`, `SnapshotRef`, `ManualProvider`, `ClaimProvider`; `build_verification_report`, `evaluate_claim_set`, `verify_case` | **Supported current library surface**, not a stable pre-1.0 SDK. Schema and module shapes can change. Pin an exact revision and run consumer tests. |
| Report/document formats | Offline tooling which knows the format version | `veridir.report/1`, `veridir.case/1`, `veridir.benchmark/1`, `veridir.comparison/1`, `veridir.snapshot/1`, `veridir.snapshot-input/1`, `veridir.job/1`; canonical byte rules below | **Current explicit format contract**. Do not rename fields or reinterpret unknowns silently; add a schema version plus consumer migration tests. No universal backwards compatibility or remote wire compatibility is promised. |
| `/v1` control API | Authorized local operator tooling | Bearer-authenticated FastAPI routes and Pydantic response models; `GET /v1/openapi.json` after auth | **Internal control-plane contract**. Route and body fields may change with the application. Do not couple unrelated clients to it as a public cloud API. |
| `/ui` HTML/forms | One browser using an operator session | Session cookie, CSRF, per-render idempotency token; no-JS routes | **Internal application interaction**, not a public HTML scraping or integration API. |
| Worker/database/control files | The owning foreground process | `control.lock`, SQLite metadata and sidecars, private snapshots and runs | **Internal durable implementation**. Do not edit concurrently or supply these paths as normal source documents to other tools. |
| Operator review/history | Local analyst reviewing one evaluation | Append-only `Review` rows keyed to evaluation digest | **Append-only operator workflow**. It is not tamperproof, multi-user attribution, a signed annotation, or a verdict override. |

All Pydantic `StrictModel` inputs forbid unknown fields and enable strict types
and default validation. That includes provider output, HTTP bodies, and typed
stored records. An absent field is never a synonym for unknown unless its
schema defines that default. Reports deliberately include `run_status`,
`warnings`, `coverage.state`, `coverage.missing_sources` and
`coverage.failed_sources`, plus evaluation-level `reasons`, `failure`,
`original_file`, and `slice_to_origin_link`. `slice_to_origin_link` remains
`"unverified"`; it does not become verified because a file was copied.

## 4. Canonical JSON and digest byte contract

[`canonical.canonical_bytes`](../src/veridir/canonical.py) currently implements
Python's `json.dumps(value, sort_keys=True, separators=(",", ":"),
ensure_ascii=False, allow_nan=False).encode("utf-8")`.

1. Object keys sort recursively by Python Unicode-string ordering. Array order
   is preserved. Compact JSON has no spaces around `,` or `:` and no trailing
   newline from this function alone.
2. Unicode is emitted as code points and then UTF-8 encoded; it is **not**
  normalised to NFC/NFD, escaped as ASCII, or decoded from arbitrary bytes.
   Python may serialize lone surrogates even though the result cannot be UTF-8
   encoded; such values fail at encoding rather than being repaired.
3. `true`, `false`, and `null` have lowercase JSON spellings. Integers are
   decimal; floating-point formatting follows the host Python JSON
   implementation (including its shortest round-trip behavior and exponent
   spelling). `NaN` and infinities raise `ValueError`. Bool/int distinction is
   retained by the supported model validation where required.
4. `digest(value)` is lowercase hexadecimal SHA-256 over exactly those bytes;
   `sha256_bytes` hashes already-existing bytes directly. File hashing uses raw
   bytes. Archived report files use `canonical_bytes(report.data) + b"\n"`.
   The trailing report newline is *not* supplied by `canonical_bytes` itself.
5. `Claim.identified()` hashes the Python `model_dump()` excluding `claim_id`.
   `request_id` and `result_id` are SHA-256 over selected concatenated byte
   inputs in [`report.evaluate_claim_set`](../src/veridir/report.py); they are
   not just `digest(report)`. `run_id` is an explicit UUID for workspace runs,
   or defaults to request ID in direct verification. Database/generated-at time
   and environment fields can make semantically similar reports byte-different.
6. `Workspace.semantic_digest(data)` removes only the top-level `generated_at`
   field before canonical hashing. It does not make an arbitrary JSON file
   semantically equivalent or establish runtime/tool-version equivalence.
7. Input JSON goes through [`strict_json.loads_value`](../src/veridir/strict_json.py),
   which rejects duplicate keys and `NaN`/`Infinity`; root-object readers also
   reject scalars/arrays. Parsing integers outside interoperable binary64
   ranges, negative zero, float cross-version changes, Unicode normalization,
   non-string map keys and object-vs-array assumptions are portability limits,
   not silently defined cross-language behavior.

The helper contract is descriptive and version-pinned. External rehashers must
use **the same JSON-compatible value domain**, Python-compatible number
formatting, the documented UTF-8 error behavior, and exact source tuples. They
must compare against checked-in tests such as `tests/test_primitives.py`, not
assume standard JSON or an arbitrary canonicalization draft gives equal bytes.

## 5. Snapshot and persisted-data authority

A snapshot ID is `sha256:` plus `digest({"schema": "veridir.snapshot/1",
"database_sha256", "audit_sha256", "claims_sha256", "manifest_sha256"})`.
The latter manifest digest refers to the **portable** manifest where one was
registered. `input.json` records the original manifest separately; see
[`Workspace.register_case`](../src/veridir/workspace.py).

| Stored item / table | Role | Recovery and integrity boundary |
| --- | --- | --- |
| `config.json`, `control-secret`, `control.lock` | Auth Argon2 hash, HMAC pagination key, exclusive process lock | Trusted local operator secrets/configuration. `control.lock` admits one root owner, not secure concurrent multi-user operation. Restore credentials only from an owner-approved backup. |
| `snapshots/<case>/<digest>/{case.db,audit.jsonl,...}` | Captured immutable evidence inputs | Database is obtained with SQLite online backup in read-only mode and normalized to DELETE journaling, so its digest can differ from the original physical file. Original DB/WAL identities are checked. Artifact digests and descriptor membership are checked on reads. |
| `cases`, `snapshots`, `snapshots.artifacts_sha256_json` | Authoritative index to captured inputs and registered hashes | Must be restored consistently with files. An orphan file tree alone lacks registration and metadata state. |
| `runs/<uuid>/report.json` | Authoritative immutable completed/orphan report bytes | Publication binds expected byte and semantic hashes into the job before writing. Read time checks file/report identity; existing identical semantics may be adopted only under ownership/provenance checks. |
| `runs` | Authoritative run status and report identity index | A report without its database record is not automatically re-registered except by the specific orphan reconciliation path. |
| `jobs` | Durable work state, input identity, leases, attempt/version | Authoritative for reconciliation. Unknown/agent external effects remain interrupted. `jobs.kind=verify` has bounded manual recovery, not arbitrary execution recovery. |
| `idempotency` | Operation+key, request digest, linked resource and response | Replay of the same operation/key/body returns the known result or job. A different digest fails. A missing committed response is not evidence of a safe unknown external outcome. |
| `schedules`, `reviews`, `sessions`, `login_buckets` | Durable schedule, reviews, browser sessions and login throttle | Application-owned work-state rows; their timestamps/author labels are operator/service records, not identity proof. |
| `agent_previews`, `proposals` | Persisted disclosure, typed proposals and decisions | Exact preview bytes are hashed. A different context/config fails rather than approving a changed disclosure. |
| `receipts` | Local dispatch/decision/approval audit records | Append-oriented local bookkeeping, not cryptographically chained/tamperproof audit evidence. |
| `schema_migrations`, `PRAGMA user_version` | Metadata schema version, currently `1` | Version `0` initializes all tables; other nonzero versions are rejected. No automatic downgrade/migration engine is implemented. |
| `comparisons` | Derived diff of two authoritative stored reports | Indexed in SQLite and rebuilt algorithmically from reports. Creation/checks require runs with the same Mulder case identity; same report bytes do not merge case ownership. |
| `benchmarks` | Derived evaluated outcomes versus independent expectations | Stores input and result JSON plus the artifact; not a calibration corpus or replacement evidence source. |

`metadata.sqlite3` uses WAL, `synchronous=FULL`, foreign keys, immediate write
transactions, and a five-second connection/busy timeout. Its `-wal` and `-shm`
sidecars are essential to consistent backups at arbitrary times. Do not treat
the main file alone as a complete current backup. Use a SQLite-aware backup
mechanism while quiescent, then validate in a separate restore directory.

### Capture versus verification identity

Registration uses `mode=ro` rather than `immutable=1` so SQLite can observe a
WAL. It snapshots into a private new DB, checkpoints the copy, removes copy
sidecars, then checks the original main file's identity, size/timestamps and
hash, and any original WAL bytes. A concurrent writer can cause a failure; this
is **not** a general safe live-evidence acquisition facility. Quiesce writes and
acquire evidence with Mulder first.

A direct CLI report can hash the original physical DB; a registered workbench
report hashes the normalized copy. The report's `input.case_db_sha256` names
the analyzed DB representation, while `source_hash` and `original_file` are
different provenance concepts. Original-file verification optionally compares
a selected root file to Mulder's `source_hash`, but `slice_to_origin_link`
still remains unverified because exact Mulder-extraction-to-source continuity
is not proven by file hashing alone.

## 6. HTTP composition and authentication

[`create_app`](../src/veridir/web/app.py) disables public `/docs`, `/redoc`,
and the automatic public OpenAPI URL; an authenticated `/v1/openapi.json`
exists for this version. `/health` reports package version;
`/ready` performs `SELECT 1` and reports metadata schema version. These are
liveness/basic-schema checks, not evidence, provider, capacity, or backup
health certification.

- UI lists and forms are bounded (`50` for many internal lists, `20` cases,
  `limit` max `50` in APIs). Cursors carry HMAC-SHA-256 plus expected
  resource/filter bindings. This is pagination integrity, not content signing.
- API `POST` mutations listed below require a 16–128 printable ASCII
  `Idempotency-Key`. UI supplies a different generated value in a hidden field.
- Login accepts `application/x-www-form-urlencoded`, limits the request to
  4096 bytes, and accepts only a numeric loopback origin (with a narrow
  `Origin: null` same-origin-navigation compatibility case). Session cookies
  are `HttpOnly`, `SameSite=Strict`, and `secure=False` because this is a
  loopback HTTP server without TLS. UI forms require CSRF; API bearer auth is
  not browser-session authentication.
- Other local forms are capped at 64 KiB, before parser allocation. Login has
  a persisted source-address bucket of five failures per 15-minute lock window.
  There is no general per-API request limiter.
- Current response headers include CSP, `X-Content-Type-Options`,
  `Referrer-Policy`, `X-Frame-Options`, and a restricted `Permissions-Policy`.
  Scripts/styles are self-hosted; no inline script is required for core flows.

### Route inventory

All `/v1` paths require bearer authentication. All `/ui` paths except login
require a browser session. `POST` below means an idempotency key unless noted;
`GET` does not require one. These routes are current application internals, not
promised public API endpoints.

| Method and route | Purpose |
| --- | --- |
| `POST /login`, `POST /logout` | Login/JSON CSRF issue and revoke session; login origin checks apply. Logout uses session CSRF. |
| `GET /health`, `GET /ready` | Unauthenticated version/readiness basics. |
| `POST /v1/cases`; `GET /v1/cases` | Register immutable snapshot; paginate cases. |
| `GET /v1/cases/{case}/snapshots[/{snapshot}]` | List/get snapshot metadata. |
| `POST /v1/cases/{case}/runs` | Enqueue snapshot verification. |
| `GET /v1/cases/{case}/snapshots/{snapshot}/coverage` | Stored coverage/integrity summary. |
| `GET /v1/cases/{case}/snapshots/{snapshot}/findings[/{finding}/lineage]` | Stored findings and audit lineage. |
| `GET /v1/cases/{case}/snapshots/{snapshot}/sources/{source}/windows/{window}` | Escaped evidence reader data. |
| `GET /v1/cases/{case}/snapshots/{snapshot}/dashboard` | Derived bounded dashboard. |
| `GET /v1/jobs/{job}` | Verification job state/error code. |
| `GET /v1/runs/{run}[/report]` | Run record or archived canonical report. |
| `GET /v1/runs/{run}/evaluations[/{evaluation}]` | Typed derived evaluations. |
| `POST,GET /v1/runs/{run}/evaluations/{evaluation}/reviews` | Append/list digest-bound operator reviews. |
| `POST,GET /v1/comparisons`; `GET /v1/comparisons/{id}` | Create/read same-case comparison. |
| `GET /v1/cases/{case}/snapshots/{snapshot}/questions/{question}` | Read investigation question. |
| `GET /v1/cases/{case}/snapshots/{snapshot}/investigation` | Literal non-persisting investigation preview. |
| `POST /v1/benchmarks` | Execute independent expected-outcome corpus. |
| `POST /v1/schedules`; `POST /v1/schedules/{id}/disable` | Create 5–10080-minute schedule or disable it/cancel pending scheduled jobs. |
| `POST /v1/cases/{case}/snapshots/{snapshot}/investigation-proposals/preview` | Persist exact bounded provider disclosure without calling provider. |
| `GET /v1/agent-previews/{id}/context` | Read disclosure slices. |
| `POST /v1/agent-previews/{id}/approvals` | Authorize exactly that disclosure once; enqueue provider call. |
| `GET /v1/agent-jobs/{id}`; `GET /v1/investigation-proposals/{id}` | Read provider job/proposal. |
| `POST /v1/investigation-proposals/{id}/decision` | Explicit accept/reject candidate. |
| `POST /v1/investigation-proposals/{id}/verify` | Enqueue approved typed candidate for deterministic verification. |
| `GET /v1/openapi.json` | Current generated schema, after authentication. |

The corresponding UI provides `/ui/cases`, snapshot and finding/evidence readers,
`/ui/jobs/{id}`, `/ui/runs/{id}`, evaluation review forms,
`/ui/comparisons`, `/ui/investigation`, `/ui/schedules`, `/ui/benchmarks`, and
optional preview/proposal/job routes. Active jobs poll a self-hosted HTMX
fragment every two seconds; terminal fragments return HTTP 286 to stop polling.
Without JavaScript, use the full GET page and Refresh status link. See the route
functions in [`web/`](../src/veridir/web/) and the no-JS test in
`tests/test_ui_routes.py`.

## 7. Jobs, idempotency, and interruption semantics

`JobQueue` persists unique `(kind,dedupe_key)`, the input JSON/digest, a
version, lease, attempt and result/error code. Verification gets a fresh UUID;
scheduled runs use a deterministic UUID and key per schedule/due timestamp.
Missing lease or live-lease behavior is explicit:

- queued work is claimed using compare-and-swap state/version updates;
- `running` binds request identity before `publishing`;
- report SHA-256 and semantic digest are bound before writing;
- publication and commit enforce worker/run/request/provenance ownership;
- an absent report for eligible manual work queues for re-execution;
- a written orphan report is adopted only if bytes, semantic content,
  provenance, approval and pre-bound hashes all match;
- otherwise reconciliation marks work interrupted instead of guessing.

Scheduler dispatch is durable, one due schedule at a time, coalescing missed
intervals to one next due timestamp. Disabling a schedule cancels matching
queued unattempted jobs. Schedules only cover immutable snapshots and manual
verification; `counterfactual=true` is rejected. They cannot mutate evidence or
fill missing coverage. A five-minute job lease is heartbeat-extended; expired
application jobs can be re-examined by the same single-owner worker. Unknown
state after a process or filesystem failure is not equivalent to success.

Idempotency applies to an operation/key pair, not globally. A duplicate known
case registration, schedule, comparison, benchmark, review, preview, decision
or verification can replay its same known result. It cannot infer the result of
an interrupted third-party provider request. Provider inflight failures become
`AGENT_PROVIDER_INTERRUPTED` and are not automatically retried. Inspect the
provider/console separately before deliberately requesting a new action.

## 8. What this architecture does not establish

- It does not acquire volatile evidence, build a Mulder case, or verify the
  truth of the tools that created evidence.
- A digest confirms selected bytes under an algorithm, not a trusted writer,
  an intact evidence chain-of-custody, or historical reality.
- A review author's text is operator-supplied; database write ability can alter
  metadata or review history. There are no signatures, hash chain, append-only
  OS enforcement, remote witness, or tamper-evident offsite log.
- The service is a loopback, one-process design without per-user roles or an
  internet-facing security posture. User interfaces do not create tenants.
- No arbitrary remote shell, local shell, filesystem tool, plugin,
  model-triggered side effect, or autonomous approval chain is provided.
  Policy text is not a sandbox around an untrusted application or OS account.
- Metrics, traces, SLOs, load testing, soak testing, HA, a production deploy
  recipe, and real-provider calibration are not present. See
  [verification-and-limitations.md](verification-and-limitations.md).
