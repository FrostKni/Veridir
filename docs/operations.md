# Operations

VERIDIR operates on artifacts that a separate Mulder workflow already created.
Use it as one local process, bound to a numeric loopback address, under a
single trusted OS account. It is not a production/multi-user deployment recipe,
an evidence acquisition service, or a sandbox for hostile local programs.

Use only synthetic examples while learning. Never put private evidence,
configuration, credentials, generated state, or control-root contents into a
repository, issue wide logs, screenshots, or public documentation.

## 1. Prerequisites

- Python `>=3.12,<3.15`, resolved by the checked-in project metadata.
- [uv](https://docs.astral.sh/uv/) for locked environment/setup/build commands.
- SQLite **3.51.3 or newer** for workbench creation; `Workspace.__init__`
  rejects older versions. Direct SQLite CLI verification still has the Mulder
  reader's requirements; it does not create the workbench root.
- A POSIX-like environment supporting `O_NOFOLLOW`, owner/permission checks,
  `statvfs` locality detection, and `fcntl.flock`. Do not infer Windows, network
  filesystem, container, or production support from a Python-only version
  declaration.
- Optional browser verification uses Playwright Chromium plus the checked-in
  development-only axe-core runtime. Browser installation is a separate setup
  action, not required for core verification ([development.md](development.md)).

Install exactly from this checkout:

```sh
uv sync --frozen --group dev
uv run veridir --help
```

Runtime-only validation can use `uv sync --frozen --no-dev`. The lock pins all
resolved artifacts; `--frozen` does not update it. No application runtime
network is needed for Mulder/manual verification after dependencies and assets
are installed. Do not copy `VERIDIR_API_KEY` or other inherited provider values
into a normal operator environment.

## 2. Control root and first token

Set a fresh **absolute**, owner-controlled local control path before launching:

```sh
export VERIDIR_HOME="$PWD/.veridir-control"
uv run veridir serve --root "$VERIDIR_HOME" --host 127.0.0.1 --port 8000
```

When `--root` is omitted, `default_root()` uses the absolute `$VERIDIR_HOME`.
Without it, the fallback is `${XDG_STATE_HOME:-~/.local/state}/veridir`. The
explicit `--root` example is preferred for repeatable local evaluation. If it
is relative, settings reject it. With the explicit root, the operator-root
authorization parent is the root's parent; ensure that whole ancestry is owned
by the current OS user and no links or remote mounts break the intended trust.

Keep this terminal open. It runs one Uvicorn worker and one application
background worker; `reload`, forwarded proxy headers, and access logging are
disabled. Only numeric loopback addresses, such as `127.0.0.1` and `::1`, are accepted.
The browser URL is `http://127.0.0.1:8000/ui/cases`.
There is no TLS listener. Do not publish, reverse-proxy, tunnel, port-forward,
or bind this service to a non-loopback interface. The listener host constraint
is not itself a general request-Host allowlist. Use the exact numeric-printed
address, not a name that resolves to loopback.

On the first launch the terminal prints `Bootstrap token: ...`. Store it in a
local credential facility, not in shell history, a world-readable file, a Git
commit, a browser bookmark, logs, or an issue. Only an Argon2id hash is stored
in `$VERIDIR_HOME/config.json`; future launches do not print the token again.
The same bootstrap token is the local API bearer credential. It has one broad
local-operator scope, not per-user permissions.

Use the printed token at `/login` to create a browser session. Cookie/session
records expire after 12 idle hours; logout revokes the session. The cookie is
`HttpOnly` and `SameSite=Strict`. It deliberately lacks `Secure` on this
HTTP-only loopback listener. Do not treat session use as API bearer delegation;
UI requests reject an `Authorization` header, and `/v1` rejects cookie-only
authentication.

Commands should not disclose that token. For automation, read it from your
approved local secret mechanism via an environment/file reader, then supply it
in an `Authorization: Bearer` header. Avoid `curl -H 'Authorization: Bearer
<literal>'` in saved scripts or public terminal recordings.

## 3. Correct input preparation and snapshot registration

1. Quiesce writers, acquire volatile evidence, and let Mulder complete the
   case. VERIDIR does not write acquisition adapters or acquire evidence.
2. Ensure the case database, audit log, and optional claims/manifest are
   ordinary owner-owned local files with one link each. They cannot live under
   the control root. Neither original nor captured state belongs in Git.
3. Close unnecessary Mulder processes and stop writes. Registration permits
   original database WAL input, but uses SQLite's online backup in read-only
   mode. It does not use `immutable=1` to pretend the WAL is absent.
4. Registration hashes main inputs, captures a private normalized
   `case.db`, copies audit/claims/manifest, and writes `input.json`. If a
   manifest is present, a bound portable manifest is also created. The input
   DB can change while backup runs; identity/hash/WAL rechecks detect it and
   registration fails instead of silently certifying a mixed case.
5. Database input is limited to 1024 MiB; audit, claims, and manifest inputs
   are limited to 256 MiB each. Stored text windows are at most 4 MiB UTF-8;
   scalar rows/windows/audit records also have reader limits.
6. The normalized snapshot database may have a different physical hash than
   the original. This is expected and captures its logical SQLite content;
   audit and claim files are byte-copied. Source acquisition truth is not
   established by this conversion.

In the UI use **Cases → Register case**, a synthetic label such as
`Case-Tiny-Local`, and absolute paths for all files. Start with the committed
synthetic fixture paths under this checkout:

```text
case database: tests/fixtures/tiny-case/tiny.db
audit:         tests/fixtures/tiny-case/tiny.audit.jsonl
claims:        tests/fixtures/tiny-case/tiny.claims.json
manifest:      tests/fixtures/tiny-case/tiny.manifest.json
```

Convert each relative path to an absolute path in the form before submitting.
Do not paste those relative paths into registration: `CaseRequest` accepts
only absolute local paths. One physical case plus the same label resolves to
the same local case record; a new digest-addressed snapshot is independent of
similar label text.

The API equivalent is `POST /v1/cases` with JSON keys `label`, `case_db`,
`audit_jsonl`, optional `claims`, optional `manifest`, plus the bearer header
and `Idempotency-Key`. The key is 16–128 printable ASCII characters; reuse it
only with the same operation/body. Do not use timestamps alone to dedupe
unrelated actions. Reusing it for a changed body returns a conflict. Do not
set an idempotency header and then assume it makes external provider retries
safe; provider outcome reconciliation remains separately bounded.

The response contains `case_id` and a `snapshot_id` formatted as
`sha256:<64 lowercase hex>`. Use that exact snapshot ID for runs and schedules.
The case/snapshot pair must belong together; ambiguous same-hash case ownership
is rejected rather than guessed.

## 4. Direct CLI verification

Use the local frozen synthetic examples or your private prepared artifacts.
Output must be outside protected inputs/evidence roots, in a safe new writable
target. The CLI rejects output that overwrites an input or unsafe path.

```sh
uv run veridir verify \
  --case tests/fixtures/tiny-case/tiny.db \
  --audit tests/fixtures/tiny-case/tiny.audit.jsonl \
  --manifest tests/fixtures/tiny-case/tiny.manifest.json \
  --claims tests/fixtures/tiny-case/tiny.claims.json \
  --out /tmp/veridir-example/report.json \
  --counterfactual
```

This known synthetic case exits **1** because required unknown/degraded
outcomes are intentional. Do not suppress it or rename it to a passing case.

| Exit status | CLI verification result |
| --- | --- |
| `0` | `run_status=complete`; no degraded condition was produced. |
| `1` | Verification report generated with `run_status=degraded`; inspect it. |
| `2` | Click invocation errors (missing/invalid options, for example). |
| `3` | Case/audit/claims/manifest/integrity/input error, including unsupported schema. |
| `4` | Provider failure or necessary cited context exceeded request limit. |
| `5` | Unsafe or unwritable output path. |

`--provider manual` is the default. `--counterfactual` runs constructed
in-memory mutations and adds counterfactual facts; it never mutates the input.
Plain CLI verification does not perform original-file hashing merely because a
manifest provides roots. `veridir.mulder.load_case(..., verify_originals=True,
evidence_roots=...)` exposes the optional library mapping for that distinct
operation. Do not confuse a selected original-file hash with verification of
the Mulder stored-slice chain.

The direct CLI's `--provider openai-compatible --base-url ... --model-name ...`
requires explicit configuration and `VERIDIR_API_KEY`, and accepts only cited
association candidates. HTTPS is required for non-loopback providers; plain
HTTP permits only a numeric-loopback test provider. Redirects, environment
proxy settings and remote URL inheritance are disabled. Use only after
reviewing the provider's data handling and the disclosed content; for a fully
offline default, omit all provider options and the key.

## 5. Browser workflow

1. **Inspect the snapshot.** Open its case, sources, stored findings, coverage
   and audit lineage. A known source ID/window/text locator is distinct from
   an original file path.
2. **Start verification.** Submit the snapshot run form. A job is created;
   its state may be `queued`, `running`, `publishing`, `complete`, `degraded`,
   `failed`, `interrupted`, `cancel_requested`, or `cancelled`.
3. **Wait and inspect.** With JavaScript disabled, open the job periodically
   or use its Refresh status link. With JavaScript enabled, self-hosted HTMX
   polls every two seconds until terminal HTTP 286. There is no CDN or
   chatbot execution requirement.
4. **Read a report/evaluation.** Confirm exact citations, source identity,
   reasons, warnings, missing/failed coverage and model/manual provenance.
   An unknown evaluation is not an absence or a success. `degraded` may coexist
   with a grounded literal observation because report coverage is separate.
5. **Append a review.** Choose confirmed/needs-work/questioned, add a
   comment and explicit author label. The form binds the expected evaluation
   digest. A changed evaluation requires rereading; there is no retroactive
   edit or verdict override.
6. **Compare same-case reports.** Choose left/right runs of one underlying
   Mulder case. Diff identity includes kind/finding/claim, never text
   similarity. Inspect coverage and unknown reason changes too.
7. **Search/investigate offline.** Choose a snapshot, literal text, optional
   source IDs and case sensitivity. GET search is scoped and paginated, not a
   generated conclusion, persisted report, or provider call.
8. **Schedule or benchmark.** Set 5–10080 minutes on an immutable snapshot,
   manual-only. Independent benchmarks read an absolute specification path;
   their expected verdicts are authored separately, not fitted to output.
9. **Optional proposals.** Keep provider configuration off unless you have an
   explicitly reviewed need for it ([below](#6-provider-and-privacy-boundary)).
10. **Stop the process cleanly.** Stop the foreground server with its normal
   interrupt. Its application lifecycle signals and joins the worker before
    snapshot/database closure. Do not force-kill while jobs are publishing.

Detailed meanings are in
[verification-and-limitations.md](verification-and-limitations.md); exact
routes and persistence ownership are in [architecture.md](architecture.md).

## 6. Provider and privacy boundary

Forever-off is the safe default. The optional workbench proposals require all
three at process startup:

```sh
uv run veridir serve \
  --root "$VERIDIR_HOME" \
  --host 127.0.0.1 \
  --port 8000 \
  --provider-origin https://provider.example.invalid \
  --provider-model Example-Model-Name
```

Use an actual reviewed origin/model only when deliberately configuring a
provider. `VERIDIR_API_KEY` must come from a private local mechanism, not a
tracked environment file, committed test, public prompt, or copied browser
data. `Settings` rejects origin/model/key unless all are present. Browsers and
API clients cannot set the origin/model/key. The key is retained in the server
process settings and used in outbound Authorization headers; it is not printed
in preview records or stored in the workspace. A compromised same-account
process can still read process memory/environment; no daemon-secret service,
hardware isolation or OS-level memory protection is claimed.

The sequence is deliberate and stateful:

1. An authenticated operator selects question/literal query scope.
2. Veridir prepares bounded source windows (each at most 2000 characters),
   question/query and provider metadata. It **persists the exact disclosure
   bytes before any provider call** and calculates SHA-256.
3. The UI exposes the exact request body and context slices. Inspect the
   selected source windows, origin, model and context digest; an excerpt alone
   is not your disclosure authority.
4. Only explicit CSRF-authenticated UI or bearer+idempotency-key API approval
   for that exact digest schedules the provider request. Its configuration must
   still match. Each disclosure can be approved once, including across process
   restarts or new idempotency keys.
5. Typed proposals still need a separate operator accept/reject. Only an
   approved typed observed/association candidate can be passed to ordinary
   deterministic verification. Candidate report settlement checks its
   proposal/digest/run/evaluation identity.
6. Provider jobs that were interrupted cannot infer whether the provider saw
   or acted on a request. They stay interrupted and are not automatically
   retried. Reconcile externally before choosing a new action. Do not blindly
   replay a duplicate idempotency key to infer unknown external success.

No arbitrary command execution, shell call, general-purpose agent tool,
workflow loop, model-driven verdict promotion or autonomous system change is
implemented. Provider text, errors and responses are handled without echoing
credentials or raw response bodies into public errors. There is no remote
LLM trust guarantee and no general-purpose prompt sandbox.

## 7. Backups, restores, and shutdown

### Backup authority

The control root contains evidence snapshots, reports, drafts, audit
bookkeeping, auth session hashes, credentials/configuration, pagination HMAC
key and SQLite metadata. Treat the whole root as private sensitive case state,
not a log export or source tree. `metadata.sqlite3` is in WAL mode and has
`-wal`/`-shm` sidecars; copying the main file while active can lose recent
state or be inconsistent. Control-root snapshots themselves forbid live
remnant database sidecars when opened.

There is no built-in scheduled backup, encrypted archive, offsite witness,
recovery wizard, full-database reconstruction, or universal disaster recovery.

Before backup, stop the foreground server and confirm the worker has exited.
No new application writes are then expected. Keep owner-only access control
for the backup destination and record an immutable source revision. Copy the
whole control root under the same OS trust boundary using a backup facility
you have permission to use; `cp -a "$VERIDIR_HOME/." <private-backup>` is a
minimal offline example only, not an encrypted/portable production backup.
Back up `config.json` and `control-secret` too if preserving login/cursor
behavior. Never put generated SQLite/WAL/SHM or evidence files into Git.

### Restore verification

Restore only to a non-live, owner-controlled, mode-0700 new directory; preserve
mode-0600 regular files. Do not replace an active root or mix snapshots and
metadata from unrelated copies. Start against the restored root with no
provider options, then inspect:

- startup/schema acceptance (`PRAGMA user_version=1` only);
- case/snapshot metadata and archived report names;
- evidence, coverage, request/result identity and lineage reads;
- job/run state and any interrupted errors;
- manual verification of an identical immutable snapshot and compare reports.

Restoration checks detect recorded byte changes, but cannot tell whether the
backup itself was already manipulated by a filesystem-authorized attacker.
Missing metadata, missing WAL backup state, corrupted snapshots or modified
credentials are not things to repair by inventing JSON. Restore from another
known-good private backup or return to original Mulder source evidence and
register anew. Re-running deterministic evaluation recomputes a report; it
does not recreate acquisition or chain-of-custody proof.

If a manual job lacks a pre-bound report, recovery may queue it. If a report
was published before a crash, only pre-bound bytes/semantic/provenance hashes
allow adoption. Otherwise the job remains interrupted. This is deliberately
not a blanket retry mechanism for unknown filesystem effects.

## 8. Troubleshooting

| Symptom | Check first | Bounded next action |
| --- | --- | --- |
| `WORKSPACE_UNSAFE` | Absolute path, ownership, mode 0700/0600, hardlinks/symlinks, local filesystem and schema version. | Use a fresh owner-controlled directory; do not bypass with broader permissions. |
| `WORKSPACE_LOCKED` | Another live foreground application owns this root. | Use the existing process or stop it normally; never delete the lock to force concurrency. |
| `WORKSPACE_SCHEMA_UNSUPPORTED` | Existing metadata `user_version` is neither 0 nor 1. | Use a separate root for this version; migration/export tools are absent. Preserve existing data. |
| `SNAPSHOT_CAPTURE_UNAVAILABLE`, `INPUT_CHANGED` | Live writer/WAL, original mutation, unsafe DB, or copy failure. | Re-quiesce Mulder, verify original inputs and register a new snapshot. Do not delete a WAL to force capture. |
| `CASE_NOT_FOUND`, `AUDIT_NOT_FOUND` | Wrong path, missing file or relative source in UI. | Supply absolute existing paths. Do not point at copies inside the control root. |
| `CLAIM_SCHEMA_ERROR`, `AUDIT_SCHEMA_ERROR`, `unsupported_case_schema` | Strict Mulder/claims JSON/audit line/schema binding; log line or specific typed issue. | Correct/regenerate inputs using authoritative producer/fixtures, not hand-edited evidence windows. |
| Job `failed` or `interrupted` | Job state's error code and correlated server event; do not expose private text in logs. | Preserve root, examine source/problem category, retry only known bounded local operation. |
| Report `degraded` with grounded claims | Missing absence coverage/unknowns deliberately makes the whole run degraded. | Read each evaluation and `coverage`; do not discard successful literal matches or promote unknowns. |
| `REPORT_INTEGRITY_ERROR` | Stored bytes, parsed shape, request/result identity or semantic digest differs. | Quarantine and compare authoritative prior backups; do not alter JSON to match a digest. |
| `EVALUATION_CHANGED` | Evaluation body differs from the review form's bound digest. | Reread/report and decide again against the new evaluation. |
| `IDEMPOTENCY_KEY_REUSED` | Same operation/key has a different body. | Create a new key for intended new work; replay exact body only to recover known result. |
| `JOB_IN_PROGRESS` | Job/preview already has a live or approved action. | Open existing job/preview; do not add another consumer/worker. |
| `LOGIN_RATE_LIMITED` | Five failed attempts within a source-address 15-minute bucket. | Wait 15 minutes. Do not clear the persisted table as routine recovery. |
| Browser login/CSRF errors | Wrong/missing origin, wrong numeric host, stale form or expired session. | Navigate using printed numeric URL; reload form/login. No proxy support is claimed. |
| `AGENT_CONFIG_CHANGED`, `AGENT_APPROVAL_REQUIRED` | Provider setup or digest differs. | Rebuild exact preview and review again; don't reuse stale approval. |
| Provider `AGENT_PROVIDER_INTERRUPTED` | Process/network/request outcome uncertain. | Investigate externally before a new action; module never infers success or retries external call. |
| Poll never finishes | Active job lease/worker state or application closure. | Use full page GET and check logs/job state. Terminal HTMX 286 stops only polling, not recovery. |

If source behavior disagrees with an operational expectation or a test shows
a meaningful defect, report a finding rather than changing runtime code under
a documentation-only change. Existing test problems cannot be hidden by
editing expected labels or adding exclusions.

## 9. Security and support limits

API responses use `Cache-Control: no-store` for `/v1`; `/ui` and login/logout
also receive it. Responses get CSP and framing/referrer/permissions headers.
Self-hosted JS/CSS and normal HTML forms preserve no-CDN behavior. No CORS
allowance, generalized rate limit, request host allowlist, multi-user role
model, OS process sandbox, or internet-facing hardening is claimed.

For an unintended exposure, stop the server, keep private logs/local artifacts,
and report using [SECURITY.md](../SECURITY.md). Replace any disclosed bearer
through the owner-controlled recovery procedure; there is no token-rotation UI.
If numeric loopback was published via a tunnel or forwarded port, breach scope
may include all locally registered evidence and operations. Check the external
access mechanism and local system events rather than assuming an HTTP
authentication check proves who an operator is.
