# Security review

Scope: code-derived review of the current local single-operator workbench and
its Mulder verification path. This is not a penetration-test report, a
production security sign-off, a compliance determination, or proof of privacy
for an operator's own data. Threat evaluation and deployment remain necessary
for any real evidence.

Primary sources are [`settings.py`](../src/veridir/settings.py),
[`workspace.py`](../src/veridir/workspace.py), [`mulder.py`](../src/veridir/mulder.py),
[`auth.py`](../src/veridir/auth.py), [`web/`](../src/veridir/web/),
[`jobs.py`](../src/veridir/jobs.py), [`agent_proposals.py`](../src/veridir/agent_proposals.py),
and [`providers/`](../src/veridir/providers/). Architecture/data ownership:
[architecture.md](architecture.md). Runtime controls: [operations.md](operations.md).
Current verification scope: [verification-and-limitations.md](verification-and-limitations.md).

## 1. Assets and trust boundaries

**Assets:** private evidence; Mulder case/audit integrity; exact report bytes
and semantic identities; snapshots; operator decisions/reviews; bootstrap/API
bearer; browser sessions/CSRF; pagination HMAC secret; provider API key and
context; workspace availability and local recovery state.

| Boundary | Trusted components / data | Untrusted or independent input | Security requirement already in code |
| --- | --- | --- | --- |
| OS/control root | Local OS account, owner directories/files, SQLite and Python runtime | Local paths, permissions, links, mounts and same-account processes | Descriptor-safe path/owner/mode/link inspection, local filesystem checks, exclusive workspace lock |
| Mulder ingestion | Parser/schema, read-only SQLite driver, supplied file descriptors | Evidence text, tool metadata, claims, manifest, SQLite schema and audit JSONL | Read-only authorizer, required schema, strict models, limit/query budgets, duplicate/non-finite JSON rejection, file-identity/hash rechecks |
| Analysis/report | Deterministic evaluation and canonical JSON | Source-derived claims, refs and in-memory counterfactual inputs | Exact coordinates, no fuzzy replacement, reason/unknown states, canonical hash/provenance tuple, immutable application publication |
| Browser/UI | One local session + form CSRF, no bearer accepted on UI | Request header/body, cookie, origin, navigation, evidence text/labels | HttpOnly/SameSite cookie, login-origin checks, CSRF, idempotency, bounded forms, Jinja escaped fragments, CSP/no-store |
| Local API | Root bearer-authenticated operator tooling | Request routes/body/headers and idempotency | Bearer verification, Pydantic types, auth middleware also on unknown paths, key/body dedupe, bounded results/UUID/snapshot matches |
| Job/persistence | Single process worker and SQLite ownership/version | Crash timing, concurrent local writes, missing/conflicting artifacts | Exclusive root, CAS leases, pre-bound report identity, orphan reconciliation; unknown outside effects stay unknown |
| Optional model provider | Process-start settings and exact persisted preview | Stored evidence, model output, HTTP failures/third-party service | Opt-in all three settings, exact digest preview+approval, strict output, bounded time/response/no redirects, separate proposal decisions |

Evidence-generated text, provider responses and Mulder-supplied metadata never
receive execution authority just because they were locally loaded. A full
trusted OS account compromise is outside this application's containment
strength; there is no separate evidence or provider sandbox.

## 2. Controls present in implementation

### Listener, authentication, and sessions

- `Settings` accepts only numeric loopback host addresses and absolute root;
  Uvicorn uses one foreground worker, no reload or proxy headers.
  `--host 0.0.0.0`, a non-loopback address and hostname `localhost` fail
  startup before listening.
- First bootstrap creates a URL-safe random 32-byte token. Only an Argon2id
  `RFC_9106_LOW_MEMORY` hash of that token is persisted to mode-0600 config.
  On future startup it is not printed again. The same root token authenticates
  `/v1` as `Authorization: Bearer ...`; browser cookie is not accepted for it.
- UI `veridir_session` uses random bearer cookie, stored server-side only as
  SHA-256, expires after 12 idle hours and revocable on logout. It is
  `HttpOnly`, `SameSite=Strict`, `secure=False`; CSRF tokens are random and
  stored as SHA-256. Auth requests do not accept cookies as API identity.
- Per-address persistent login buckets lock after five failures for 15 minutes.
  Argon2 verification occurs before recording success/failure. Failed and
  malformed credentials receive safe non-echoing errors. This is **not** a
  general rate limit for the API, provider, benchmark or registration work.
- Login accepts a matching configured HTTP origin and narrowly supports opaque
  `Origin: null` only with `Sec-Fetch-Site: same-origin`,
  `Sec-Fetch-Mode: navigate`, exact configured numeric Host, and a loopback
  peer. Missing Origin is permitted in the current non-browser/compat flow.
  A post-login UI form requires session CSRF; missing/invalid token is 403.
- Header tests show a login with Origin configured numeric URL succeeds even
  with a foreign Host because this route checks origin rather than Host.
  There is no general Host allowlist middleware. **DNS rebinding is not
  fully solved by the listener's numeric bind or login-origin check**. Use a
  trusted browser URL, no tunnel/proxy, and consider the host-header/DNS
  boundary unresolved for hostile-browser-origin scenarios.

Current limitations include no TLS server, no multi-user roles, no issuer or
per-user provenance, no hardware-backed keys, no login lockout distributed
across hosts, no token rotation UI, no general request Host restriction and no
support for internet-facing use. These are not optional documentation caveats:
the operator must not turn the listener into a public endpoint.

### Response/rendering/injection boundaries

- Middleware applies CSP `default-src 'self'; script-src 'self';
  style-src 'self'; img-src 'self'; object-src 'none'; base-uri 'none';
  form-action 'self'; frame-ancestors 'none'`, `nosniff`, `DENY`, no-referrer,
  restricted camera/microphone/geolocation and random `X-Request-ID`.
  `/v1`, `/ui`, `/login`, `/logout` responses get `Cache-Control: no-store`.
- Scripts/styles are local; only active job pages require HTMX polling.
  No external CDN, inline scripts, mixed external markup or general model
  HTML is used in the application routes. Normal forms work without JavaScript.
- `EvidenceRef` code-point coordinates must match stored text. `case_parts`
  splits the stored text into before/quote/after strings, and Jinja escapes
  them. That avoids using evidence as HTML or JavaScript rather than
  attempting to sanitize arbitrary executable markup. Do not add a raw filter.
- JSON accepts only duplicate-free finite objects for root models; strict
  types reject extras/coercion outside explicit parse adapters. SQL queries
  use parameters or fixed enumerated source SQL. Mulder SQLite is opened with
  query_only/trusted_schema restrictions and authorizer and does not accept
  arbitrary attached databases. This reduces injection/data-shape risk; it
  does not validate all tool-produced audit semantics.
- HTTP errors map typed codes to generic messages. `X-Request-ID` helps tie an
  error to logs; stack trace and raw request body are not returned. Worker and
  HTTP logs include exception types, not traceback contents from the generic
  middleware. Local raw logs can still contain sensitive event context;
  access logs are off but standard error handling remains local and private.

### File/database integrity and confidentiality

- Only operator-owned local one-link regular source files outside the control
  root are accepted, with size and identity checks. Pseudo-filesystems,
  network filesystems, symlinks/hardlinks, and paths under the control root
  are rejected by registration. Control paths require owner-only modes and
  safe descriptor ancestry. The root holds sensitive data; never publish it.
- Registration uses SQLite backup via `mode=ro`, not `immutable=1`, so a real
  WAL can be included. The copy is normalized and verified against original
  source identity/hash and original WAL bytes. If inputs change while capture
  runs, registration fails. Quiescing writer remains required because these
  checks are not an evidence-acquisition guarantee.
- Snapshot reads verify membership, original captured digests, permissions,
  count and optional artifacts. Report reads verify exact byte digest,
  semantic digest, schema/run/request/result and typed evaluation identities.
  Snapshot/report IDs do not by themselves make a writer trustworthy.
- Metadata SQLite uses WAL, FULL sync, foreign keys, immediate transactional
  writes and busy timeout; root lock excludes another workbench worker.
  Hashing and validation are not encryption at rest. Anyone controlling the
  filesystem, DB and application can change all trusted lookup data.

### Async jobs and idempotency

Operation+key request digests are persisted. Known exact responses can replay,
different bodies produce `IDEMPOTENCY_KEY_REUSED`, and certain duplicate jobs
return the existing result. Duplicates repair known retries; they do not
retroactively prove unknown results. A pre-bound job's version/worker/run and
report identity allow recovery only in specific bounded conditions. Unknown
agent calls become interrupted and are never automatically retried.

### External model boundary

No outbound network is required for offline verification. Workbench providers
are disabled unless origin, model and credential are supplied at process
startup. The browser/API cannot change them. Origin is limited to HTTPS for
non-loopback; test HTTP is only numeric loopback. Userinfo credentials, query,
fragment and port zero are refused. Proposal origin additionally permits only
empty path or `/v1`.

Disclosure is built from at most ten search windows, each limited to 2000
characters. Its exact request JSON is persisted and hashed **before** an
external call, not just summarized. UI shows request/context and requires
explicit operator digest approval with CSRF or bearer+idempotency.
Provider configuration is rechecked; disclosure approval is single-use.
Only then can the worker issue a narrowly formed typed request.

`httpx` uses explicit timeouts (30-second default), `trust_env=False`, no
redirects/proxies and response caps of 200000 bytes. Strict Pydantic models
validate the response envelope/proposals and require parsed model matching
requested model. Choice count/finish reason/refusal/structured content and
invalid host scope/finding/citation are checked. The model cannot register
original paths, perform system tasks, submit reviews or approve its own
proposals. Candidate verification still needs operator approval and binds
candidate digest and settled evaluation.

A provider is a third-party disclosure destination. Even snippets can contain
PII, tokens, case indicators or prompt instructions written into source logs.
Code exactness cannot determine whether disclosure is appropriate. No
end-to-end confidentiality promise, zero-retention guarantee, credential
secrecy against a same-account reader, safe completion, evidence-based truth,
or model exemption from prompt injection is claimed. Provider failures and
partial responses remain visible rather than becoming successful inference.

## 3. Remaining gaps and required operator decisions

| Risk | Actual exposure/limit | Operator/reviewer treatment |
| --- | --- | --- |
| Host header / DNS rebinding | Numeric listener only constrains destination bind; no generic Host middleware. Login has origin checks, missing Origin compatibility and limited null support. | Keep browser/OS loopback trust; no public/proxy DNS alias. Independent review must not call this solved by CSP or cookies. |
| Local hostile input | Strict parser and limits handle malformed Mulder/SQLite/JSON but parser bugs, quadratic text behavior, resource exhaustion or incomplete upstream semantics can remain. | Use known Mulder/de-identified fixtures; OS sandbox outside app if hostile sources must be evaluated. No app-level execution sandbox claim. |
| Filesystem/permanent audit | App uses immutable/single-writer conventions, not OS append-only rights, signatures, a hash chain or remote witness. | Restrict root, keep separate backups, do not claim tamperproof evidence or review. Validate restores before retention decisions. |
| Sensitive artifacts/backups | WAL, reports, exact previews, proposals and config all live in root; no encryption, TTL/secure delete/backup rotation built in. | Use owner-managed encrypted backup/redaction and retention policy outside the app; never snapshot root into Git or public logs. |
| Secret scope | Root bearer grants broad local operations; API key stored in memory and env-accessible to same user; same-system local processes can attack tokens or root. | Dedicated OS account/credential storage; don't run untrusted code beside the workbench. No credentials in readmes/test reports. |
| Rate limiting/resource load | Login bucket only. Other forms bounded in size but benchmark and case DB/register work can consume resources. No global concurrency, disk quota or query SLA. | One operator, moderate synthetic inputs only until measured. Do not infer production capacity from unit-test wall times. |
| HTTP/browser | Cookie `Secure=False` appropriate only to loopback HTTP; no TLS, proxy header trust, CORS/Host production policy, arbitrary-browser certification or CSP nonce design. | No exposure outside exact loopback service. Browser checks test selected viewports, not all clients or universal accessibility. |
| Job/external effects | Local duplicates recover known results; provider outcome can be already seen externally after crash and not known in metadata. | Reconcile interrupted provider effects explicitly; don't reissue automatically based on retry logic alone. |
| Storage mismatch | Snapshot backup physical bytes may differ from original DB; metadata/filesystem restore mismatch can be unrecoverable from one side alone. | Use consistent root backup, restore-test new private root, never mix arbitrary files/metadata. Recompute cannot recreate acquisition proof. |
| Metrics/observability | Request/job IDs and bounded error fields only; no metrics/traces/alerts/soak evidence. | Keep local logs private, monitor process and artifacts externally if needed; no SLA/capacity claim. |
| Dependencies/supply chain | `uv.lock` hashes artifacts, vendor copies are redistributed; no artifact-signing/attestation proof from lock alone. Version-selector metadata can change when dependencies change. | Run real audit on both runtime and dev exports; verify vendor hashes and dependency licenses. A passing advisory lookup isn't universal safety. |
| Version migration | Only database schema 0->1 initialization/current 1 accepted; no migration/downgrade tooling. | Keep a fresh root for incompatible versions; separately specify/test migration, do not silently edit schema. |

## 4. Incident and vulnerability handling

If a token or provider key may be disclosed, stop using the affected root,
remove the untrusted access path and preserve private incident evidence. Do
not paste tokens into tickets/chats. Replacement/token rotation needs explicit
owner handling because there is no UI/API rotation feature. Deleting local
metadata does not revoke credentials at an external provider; use that
provider's own controls.

For inappropriate model disclosure, stop further provider jobs and review the
persisted exact preview/request under private handling. Record what was sent
and where, relying on provider evidence rather than guesses. Do not transmit
private evidence again to test reproduction.

For any suspected public source/release leak, halt publication immediately.
Public copies can persist even after deletion or a revert; no force-push,
history rewrite, repository deletion or secret removal is automatic in this
project. Owner and independent reviewers choose a new sanitized revision and
advisory process first.

Use [SECURITY.md](../SECURITY.md) for private vulnerability handling. No
security support SLA, bounty, legal chain-of-custody opinion, or production
readiness is offered. Each final revision needs independent security/license
and source-contract review and current validation.

## 5. Publication-specific finding: known tracked private paths

At least three already tracked **legacy planning files** contain a local
username/workspace path, and the same path is observable in reachable Git
history. The known current paths are `implementation-plan.md` and the two
legacy workbench planning files under `.superpowers/plans/`; old history also
includes an earlier task report with that path. The sensitive string is not
reproduced here.

This is a tracked-history/publication blocker independent of the new pack.
Existing files are intentionally left unchanged by this documentation slice;
do not quietly sanitize/delete them or rewrite history under that scope.
Any public repository requires owner-approved evaluation/remediation of
current legacy files and reachable history, followed by a new independent
full-history scan. Until then, no one should describe the repository/history as
publication-clean, and no remote/publication step is authorized. Local tests
and documentation commits do not resolve this issue.
