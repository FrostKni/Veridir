# VERIDIR

**Verified Evidence Reasoning for Incident Response** verifies claims against saved Mulder evidence slices and audit metadata, offline by default. It does not modify case databases or audit logs.

## High-level flow (as of 746a8cb)

```mermaid
flowchart LR
    mulder[(Mulder DB + audit)]
    claims[(Claims JSON)]
    verify[VERIDIR verify / CaseReader]
    report[veridir.report/1 JSON]
    reviews[Append-only reviews]
    mulder -->|read-only| verify
    claims -->|typed strict input| verify
    verify -->|canonical bytes| report
    report --> reviews
```

Plain text alternative: a Mulder database, its audit JSONL and a typed claims
file feed the `verify` command (or `CaseReader` in the workbench). VERIDIR
reads inputs read-only and emits a canonical `veridir.report/1` JSON document
whose evaluations can later carry append-only operator review rows.

## Documentation hub

Full documentation index: [docs/index.md](docs/index.md). Detailed
installation instructions: [docs/installation.md](docs/installation.md).
Architecture deep-dive: [docs/architecture.md](docs/architecture.md).

## Install

Install with `uv sync --group dev`, then run `uv run veridir --help`.

VERIDIR is not autonomous DFIR. Its reports do not establish legal admissibility, calibrated trust, independent corroboration, whole-case accuracy, or historical real-world absence.

Mulder finding `evidence_refs` are tool-call IDs, not byte locators. `source=model` in a claims file is an operator-supplied prior model label, not live model execution; it can yield at most `inferred` with exact valid evidence references. `source=manual` never auto-infers an association.

The frozen example is synthetic:
```sh
uv run veridir verify \
  --case tests/fixtures/tiny-case/tiny.db \
  --audit tests/fixtures/tiny-case/tiny.audit.jsonl \
  --manifest tests/fixtures/tiny-case/tiny.manifest.json \
  --claims tests/fixtures/tiny-case/tiny.claims.json \
  --out /tmp/veridir-eval/report.json \
  --counterfactual
```

## Local evidence workbench

Acquire volatile evidence and create a Mulder database/audit **before** registration.
VERIDIR never executes acquisition adapters and never modifies original evidence files. It
rejects live writer/WAL sidecars it cannot safely capture; quiesce input writing first.

Serve only on a numeric loopback address in one foreground process:

```sh
uv run veridir serve --root /example/private/control --host 127.0.0.1 --port 8000
```

The first run prints a one-time bootstrap token. `/login` gives the local operator a
session. Open `http://127.0.0.1:8000/ui/cases` in a browser with JavaScript enabled or
disabled. Registration requires absolute paths to regular local Mulder artifacts; it copies
private immutable snapshots into the configured control root. Report and evidence APIs
require bearer authentication, separate from browser sessions. API mutations require an
`Idempotency-Key` of 16–128 printable ASCII characters; browser forms use CSRF and a distinct
server-generated idempotency token. Do not reverse-proxy the operator UI or API to an
untrusted network.

The workbench includes persisted verification runs, run-scoped evaluations and append-only
review annotations, same-case report comparisons, immutable scheduled re-verification,
literal investigation previews, and independently labeled benchmark execution. Optional
scheduled processing and recovery run in the single existing worker. Unknown evidence and
missing coverage remain explicit; no whole-case accuracy or calibrated score is synthesized.

## Labeled benchmark corpus

`tests/fixtures/benchmarks/tiny-v1/spec.json` contains independent expected verdict sets,
including intentionally degraded/unknown outcomes. Run it by absolute path into a separate
report path:

```sh
uv run veridir benchmark --spec /absolute/path/to/spec.json --out /tmp/veridir-bench/report.json
```

A matching spec exits `0`; a semantic mismatch exits `1`; invocation exits `2`; malformed
spec or inputs exit `3`; unsafe output exits `5`. Unknown expected outcomes count as
expectations, never as hidden failures or successes. Extra non-unknown verdicts fail a case.
Benchmark expectations are not accuracy, precision, recall, or calibration data.

## Optional disclosed agent proposals

Hypothesis/next-query previews are disabled unless the foreground server explicitly receives
`--provider-origin`, `--provider-model`, and `VERIDIR_API_KEY`. These values are never accepted
by the browser or API. Every outbound proposal request requires a visible exact-context
preview and separate CSRF/bearer approval. Keys stay in process memory; the UI discloses only
target origin, requested model, snippets and exact digest. Persistent drafts remain subject
to independent typed validation. Operator approval does not promote a verdict, infer a
manual association, prove global absence, or execute an evidence instruction. Provider
inflight failures are interrupted, not automatically retried.

`POST /v1/benchmarks` takes a validated absolute `spec_path`; `POST /v1/schedules` takes only
an existing snapshot and a 5–10080 minute interval; `POST /v1/comparisons` takes left/right
run UUIDs from the same Mulder case. Offline investigation previews use a scoped GET and do
not persist or call a provider. No general agent tool execution is exposed.

It exits `1` because one required claim is intentionally `unknown`. Other statuses: `0` complete with verdicts, `2` CLI arguments, `3` input/integrity, `4` provider, `5` unsafe/unwritable output. `http://` providers are restricted to numeric loopback test endpoints; plain HTTP is not allowed for external providers. The provider schema is strict and external calls never inherit a remote URL or proxy from the environment.
