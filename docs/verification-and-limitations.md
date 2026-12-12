# Verification semantics and limitations

Veridir answers narrow questions about **saved Mulder evidence**. It does not
answer whether an incident happened, whether a source is trustworthy, or
whether an entire case has been understood. No claim of legal admissibility,
calibrated identification, independent corroboration, whole-case accuracy,
chain-of-custody, or production readiness follows from a passing verification.

Implementation references below describe current `0.1.0` behavior. The
[architecture guide](architecture.md) defines storage, byte identity, contracts,
and worker boundaries; [operations.md](operations.md) explains execution and
recovery procedures.

## 1. Required input authority

`verify` accepts a Mulder SQLite case database and JSONL audit log. Claims JSON
and a `veridir.case/1` manifest are optional as input artifacts, but absence
claims require a correctly bound manifest and explicit query scope. The
read-only Mulder reader requires these tables and minimum columns:

| Table | Required purpose |
| --- | --- |
| `case_metadata` | One case with `case_id`, `ingested_at`, `evidence_root`, `extractor_versions` |
| `sources` | `source_id`, name/path/hash/extractor and line count; optional window provenance is used when present |
| `windows` | Stored text `window_id`, source, line range, event time and raw text |
| `findings` | Finding identity/title/description/confidence, audit `evidence_refs`, named `sources`, severity/times/submission identity |
| `investigation_questions` | Question identity, phase/system/question |
| `evidence_registry` | Original file registration metadata |

A finding's `evidence_refs` are **audit tool-call IDs**, not character offsets.
Typed `EvidenceRef` locators additionally carry `finding_id`, `tool_call_id`,
positive `source_id`/`window_id`, half-open Unicode-code-point `start:end`, and
`quote`. `len(quote)` must equal `end-start`; this is not a UTF-8 byte offset.
`validate_ref` checks finding ownership, tool-call closure, audit-to-source
binding, window presence, stored slice state and exact text at those coordinates
([`references.py`](../src/veridir/references.py)).

The SQLite connection prevents writes with `query_only=ON`, turns trusted schema
off, restricts accessible tables, allowed PRAGMAs/functions, attached databases,
views and unrecognized required-table triggers. It bounds query VM steps,
scalar rows, cached pages and per-source windows. JSON parsing rejects duplicate
keys, `NaN`, `Infinity`, invalid UTF-8 and wrong root shapes. Strict Pydantic
models reject unknown fields and coercion not allowed by their types. These
controls reject malformed/unexpected data; they do not make input true.

When a manifest is present, it must have `schema: "veridir.case/1"`, `case_id`,
one or more unique `required_sources` (`source_id`, optional `host_scope`),
unique `hosts`, `collection_scope`, `questions`, and integer `version >= 1`.
Optional `case_db_sha256`, `audit_sha256`, and `evidence_roots` are supported.
The registered workbench creates a portable copy bound to captured hashes, with
original evidence roots removed; the original manifest is retained separately
and its own digest is recorded in `input.json`.

## 2. Exact observation evaluation

For each canonical claim, `Claim.identified()` computes `sha256:` + digest of
its strict JSON-compatible content excluding `claim_id`. See the
[canonical byte contract](architecture.md#4-canonical-json-and-digest-byte-contract).
Direct CLI/manual claims and optional model candidates share this identity
mechanism; duplicate canonical claims are errors.

An `observed` claim needs at least one valid locator and a nonempty
`expected_observation`. The result is:

| Result | Requirement |
| --- | --- |
| `grounded` | Every supplied ref is valid; the expected observation exactly equals at least one cited `quote`; optional counterexample is absent. Reason: `exact_match`. |
| `contradicted` | Optional `counterexample` occurs anywhere in stored windows of the cited source families. Reason: `counterexample_found`. This check occurs before ref evaluation. |
| `unsupported` | Locators are valid but at least one quote differs at its coordinates (`no_match`), or expected observation is absent from the quote set. |
| `unknown` | Invalid/dangling/evidence-unavailable locators, missing required claim shape, or locator validation failure. Do not relabel as unsupported absence. |

This is literal data matching, not semantic observation truth. It does not
fuzzy-repair offsets or search for a nearby quote. A UI citation likewise
splits only at validated typed coordinates; `case_parts` refuses stale offsets.
The raw window and independent before/quote/after fragments are escaped for
HTML, not rendered as model/evidence-provided markup.

`original_file` defaults to `not_attempted`. With original-file verification,
it may be `verified`, `mismatch`, `not_found`, or `unreadable` for a mapped
source. The source slice remains a distinct representation: even a matching
original file hash does not prove the Mulder extraction-to-slice chain, so
`slice_to_origin_link` stays `unverified`.

## 3. Association is always bounded inference

An `association` claim becomes `inferred` only when:

- all supplied citations are valid and nonempty;
- `source` is `"model"`;
- `object` and `relationship_evidence` are present;
- no counterexample matches first.

It is labeled `model_semantic` and `bounded_model_inference`, not
independently corroborated. It can carry exact supporting quotes without
becoming a grounded observation. Missing model label, object, citations, or
relationship evidence yields `unknown`. A manual claim never auto-infers an
association. A `source=model` label in a file is an operator-supplied prior
label, not proof that live model execution occurred in that run.

The optional provider is a narrow OpenAI-compatible structured-output adapter.
It can only receive explicitly supplied cited association candidate contexts.
`temperature=0` is a request field, not deterministic model correctness; strict
schema output is syntactic validation, not evidence validity. The provider
may return fewer candidates (`empty`), fail structured parsing, time out, or
return an unexpected model/refusal/truncated output. Those conditions are
reported or fail, not silently transformed into grounded associations.

## 4. Absence is an explicit, literal, bounded query

`AbsenceQuery` has only one operator: `literal_contains`. It requires a
nonempty value, case-sensitivity choice, at least one source ID, and valid
RFC3339 `start`/`end` timestamps defining half-open `[start,end)` with
`start < end`. Time parsing requires an extended timestamp with timezone.

For an `absence` predicate, `evaluate_absence` examines the requested query,
manifest, every required source, source-window integrity, matching ingestion
records, successful `search` audit records, time interval and literal matches.
A result with no problems and a matching window is `contradicted` (the literal
string was found). A result with no match and no problems is `grounded` **only
for a generated statement of the form**:

> No [value] was found in source_ids [...], interval [start/end], exact
> [case-sensitive] literal_contains. This is not evidence of absence outside
> that stored-slice scope.

Any applicable issue yields `unknown`, with sorted reason codes and
`coverage_status="unknown"`. Current reasons include:

| Reason | What prevents a complete bounded absence result |
| --- | --- |
| `manifest_unavailable`, `manifest_case_mismatch`, `stale_case_snapshot`, `stale_audit_snapshot` | Missing, wrong-case or digest-stale authority |
| `scope_not_from_snapshot_manifest`, `host_scope_mismatch` | Query source set or host scope differs from manifest |
| `required_source_missing`, `evidence_unavailable`, `coverage_unknown` | Missing/unreadable source, absent or failed windows hash |
| `source_ingestion_incomplete` | No unique matching ingestion, or window count mismatch |
| `successful_source_query_missing`, `query_interval_gap` | Missing successful source-bound search or complete covering `t_start`/`t_end` |
| `literal_query_mismatch` | Any source-bound search queried a different literal |
| `query_result_truncated` | A search's `max_results` (default 50) is below total source window count |
| `missing_event_time`, `invalid_event_time` | Cannot bound the stored text in the query interval |
| `literal_match` | Recorded when a matched literal contradicts absence |

`coverage_status="complete"` means all specified conditions were checked for
that literal stored-slice query. It does not mean real-world completeness,
semantic absence, full original media collection, absence in deleted data,
or a claim worded with synonyms/normalized encodings/regular expressions.

This exactness matters: case-insensitive matching uses Python `casefold`, not
locale-aware collation; no tokenization or Unicode-normalization is promised.
Search returns exact stored windows; it does not scan arbitrary original binary
files at verification time.

## 5. Reports, coverage, and integrity

[`report.py`](../src/veridir/report.py) emits `schema_version:
"veridir.report/1"` with project/version, run/request/result identities, input
and logical-case digests, provider facts, coverage, evaluations, absence
findings, warnings, counters, counterfactual section, and runtime versions.

`run_status` is `degraded` if any of the following occurs:

- any unknown claim or absence result;
- a failed claim evaluation;
- provider extraction failed or a delegated candidate was omitted;
- no evaluable claims or absence findings;
- no absence data exists, or any absence coverage is not complete.

Consequently a manual report with only observation/association claims also has
`coverage.state="unknown"` and status `degraded`; this does **not** necessarily
mean its grounded observation is unusable. A report with an expected absence
and all coverage checks complete can be `complete`. `warnings` includes
`no_evaluable_claims` where appropriate. `summary` explicitly says
`independent_corroboration_claimed=false`, `unsupported_negative_rate=
"not_applicable"`; evaluation counts are not accuracy statistics.

`request_id` binds logical case state, schema, prompt and provider
configuration; `result_id` additionally binds claims, provider response bytes,
evaluations and absence results. `report_sha256` covers exact archived bytes,
including `generated_at`; `report_semantic_digest` omits only that timestamp.
Report publication validates expected schema/tool/SQLite/input/request
provenance before commit. Stored report reads validate byte digest,
semantic digest, strict report shape, duplicate claim identities and matching
evaluation digests.

Reports are local immutable work products under application conventions. A
writer with filesystem/DB access can replace them and their metadata. Their
hashes do not by themselves establish a tamper-evident chain or trusted
historical proof.

## 6. Audit lineage and operator reviews

The audit reader accepts successful tool calls with absent status (Mulder's
backward-compatible success convention) and explicit `success`; `error` and
`failed` are not successful evidence reads. It requires acyclic local
`sub_calls`, finite nonnegative durations, RFC3339 timestamps, bounded lines,
unique IDs, and valid tool claims/finding events. `CaseReader` constructs
finding lineage including nested evidence calls; it cannot turn unrelated tool
calls into source lineage.

Reviews are separate annotations for a run-scoped claim/absence evaluation.
Each evaluation has `evaluation_id="sha256:" + hex(SHA256(UTF8(run_id + "\n" +
kind + "\n") || canonical_evaluation_bytes))`, and `evaluation_digest =
digest({"kind": kind, "evaluation": evaluation_json})`. Each review requires
its expected evaluation digest and records `confirmed`, `needs_work`, or `questioned`, comment (up to
5000 characters), author label, timestamp and a new UUID. Idempotency rows
bind request/response in the same DB transaction.

A stale digest fails with `EVALUATION_CHANGED`. Reviews do not change claim
identity, stored evidence, verdict, coverage, or audit history. Their
append-only behavior is enforced by the application's insert-only service;
there is no edit/delete route. It is not tamperproof against someone changing
SQLite directly, and an author string is not multi-user identity proof.

## 7. Comparisons, schedules, and investigations

A comparison requires existing left/right run IDs with the same underlying
Mulder case identity. Matching uses explicit `(kind, finding_id, claim_id)`;
text similarity never joins claims. It reports added/removed, verdict,
reference, and reason changes, coverage differences, unknown reason counts,
and exclusions without converting unknowns to successes. Duplicate comparison
identities are rejected as report integrity errors.

Offline investigation is a scoped, literal GET preview. It reads actual
questions, no-results/explicit query options and bounded windows. Search uses
casefold for optional case-insensitive matching and an in-memory punctuation
window to give useful context; it does not create/persist an answer, evaluate a
claim, or call a provider. Invalid query cursor, source, question, or case
scope fails rather than jumping to another case.

Schedules repeat manual verification of an immutable registered snapshot at an
operator-selected 5–10080-minute interval. Counterfactual schedules are
rejected. Missed due intervals coalesce. Disabling cancels queued, unattempted
scheduled jobs; it does not retroactively undo an already external effect.

## 8. Counterfactual checks versus accuracy

Optional direct/workbench verification can run in-memory counterfactual
mutations: citation-preserving substitution, identifier rename,
citation-irrelevant padding, and decisive-evidence deletion. These test
expected invariance or sensitivity on a constructed case, not preservation,
vacuum/SQLite-copy validity, source reality, or general adversarial detection.
Direct verification returns a nonzero degraded status if the report status is
degraded; its other error codes distinguish arguments, input/integrity,
provider and unsafe/unwritable output.

The independent `tiny-v1` benchmark corpus uses authored expected verdicts,
run status, and minimum missing-source expectations. It deliberately includes
unknown/degraded/missing-original/hostile-instruction cases. Expected unknowns
remain expectations, not successes or hidden failures. Additional unexpected
non-unknown outcomes fail a case. Benchmark command statuses:

| Code | Meaning |
| --- | --- |
| `0` | All expected cases matched |
| `1` | One or more semantic mismatches |
| `2` | CLI invocation error; spec must be absolute |
| `3` | Malformed spec/input |
| `5` | Unsafe output path; `write_benchmark` converts other `VeridirError`s to 3 |

No accuracy, precision, recall, false-positive rate, calibrated confidence or
producer accuracy emerges from this corpus. See the committed spec in
[`tests/fixtures/benchmarks/tiny-v1/`](../tests/fixtures/benchmarks/tiny-v1/).

## 9. Failure and recovery interpretation

| Condition | Actual behavior/control | What it does not prove |
| --- | --- | --- |
| Database busy/locked | Five-second SQLite timeout; one control lock/worker. SQLite errors can surface as job failure/internal error. | No automatic cross-process queue or capacity guarantee. |
| Corrupt captured/mutable DB WAL | Capture fails or input identity/digest checks stop processing. Original writer must be quiesced before retrying. | No reconstruction of a complete original case from copies alone. |
| Source/audit changes while read | File identity/hash and sidecar checks stop or return stale/unknown. | No promise that an actively written source was safely acquired. |
| Stored report invalid/conflicting | `REPORT_INTEGRITY_ERROR` or `REPORT_IDENTITY_CONFLICT`; not served as valid. | No repair by guessing a nearby report. |
| Review write fails | Immediate transaction rolls back when the service exits exceptionally. Review is not confirmed. | No reliable remote audit confirmation. |
| Job interrupted before report exists | Eligible manual work can be re-queued after lease/recovery checks. | No assumption work completed. |
| Job interrupted after report written | Adopt only exact pre-bound bytes/semantic/report provenance; otherwise interrupted. | No regeneration/rewrite of history to force success. |
| Provider timeout/failure | Bounded timeout/size checks; error/interrupted state. | No safe automatic external replay; independently reconcile. |
| Duplicate idempotency key/body | Known stored result/job replays; different request digest rejects. | Durable side effects not returned in a response may remain unknown. |
| Schedule overdue | One due run with catch-up coalescing, or explicit snapshot failure. | No historical real-time acquisition or batch replay. |
| Root control root unsafe | Permissions, owner, links, local/remote filesystem and root lineage checks stop startup. | No security boundary for another host administrator or compromised OS account. |

Worker and HTTP logs include event names, IDs, entry points and exception types.
`X-Request-ID` correlates HTTP failures, exposed as `http_request_id` in error
bodies. There is no Prometheus metrics registry, structured distributed trace,
central audit sink, or general performance budget. Avoid logging raw tokens,
provider bodies or private evidence in external log systems.

## 10. Current validation and its limits

Current package validation is intentionally separated from historical baseline
reports. Run [the reproduction commands](distribution-checklist.md) on the
exact commit you plan to use. Source tests cover primitives, Mulder/audit
boundaries, literal/absence results, malformed inputs, HTTP auth/CSRF,
no-JavaScript workflows, snapshots, persistence, recovery, provider mocks and
license hashes. They do not prove future modifications, universal browser
support, universal accessibility, a multi-user network service, real-case
quality, or safe execution of untrusted evidence producers.

Independent reviewers must inspect current architecture, security, licensing
and integrated-diff claims and run the complete current checks. If any change
follows review, its results and exact-SHA acceptance are stale. Historical
reports for baseline `1fca2046e17186c73ef3f54e98c1ab75131aa8a3` cannot certify
a later documentation commit. The implementing author does not self-certify
production readiness, security compliance, universal accessibility, or
independent evidence provenance.

Explicitly untested or unestablished here: real provider availability and
semantics, real investigative evidence, arbitrary real filesystems, full
live-provider interruption/reconciliation, long recovery soak, very large case
performance, multi-operator conflict, hostile network access, forensic
original-acquisition correctness, backup restoration for every disaster type,
portability of numeric canonical bytes across arbitrary non-Python encoders,
and legal/security compliance. No future capability is promised merely because
it is described as a limitation.
