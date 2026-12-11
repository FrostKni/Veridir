# Task 5 verification report

All commands ran from `/home/d3mon/Pictures/veridir/.worktrees/veridir-workbench` using Python 3.12. An initial RED invocation from `/home/d3mon/Pictures` found no tests because the assigned worktree uses a different working directory; subsequent commands explicitly changed into the worktree.

## Shared window validation

RED: `uv run pytest tests/test_case_access.py -q`

- Initial collection failed: `ImportError: cannot import name 'validate_window_record'`.
- After the shared validator was added, the first 501-line test used a healthy row and correctly exposed that fixture error. The regression fixture was changed to a genuinely malformed uncited row, not by weakening the assertion.
- The existing `load_case` optimization intentionally leaves >500-line sources lazy for later full scans. RED for this behavior was `Failed: DID NOT RAISE VeridirError`; the test now separately proves direct-window validation, frozen-window validation, streaming validation, and full registration scanning.

GREEN: same focused command after direct, frozen, stream and workspace delegation: 5 passed, including `test_window_utf8_byte_bound`.

## CaseReader

RED: `uv run pytest tests/test_case_access.py -q` failed with `ModuleNotFoundError: No module named 'veridir.case_access'` before `case_access.py` existed. The first lineage result then exposed a strict-model error from omitting the actual audit `type`; the typed model now keeps it.

GREEN: `uv run pytest tests/test_case_access.py -q` reports 5 passed. Coverage returns required/missing/failed sources, actual ingestion and slice states, and raw questions. One `windows_integrity` invocation occurs per source. Cross-source coordinates and absent pairs have explicit domain errors.

## Persisted report reads

RED: `uv run pytest tests/test_read_api.py -q` failed with `ModuleNotFoundError: No module named 'veridir.analysis'` before the report service existed.

GREEN: true `JobQueue` execution produces a report, then service tests verify exact raw SHA-256, semantic digest excluding `generated_at`, run/request/result identity, snapshot membership, typed claims and absence results, and deterministic evaluation identities. Raw SHA is checked before semantic validation, including the time-only edit case. Evaluation pairs reject duplicate `(kind, claim_id)` rows with `REPORT_IDENTITY_CONFLICT`.

The actual core report does not carry `snapshot_id`; read validation therefore uses the same run database row's composite case/snapshot membership instead of changing core report bytes.

## Read routes and pagination

RED: the checklist tests initially returned 404 for private OpenAPI and failed the paginated `/v1/cases` contract. The empty cases placeholder was removed rather than aliased.

GREEN: cases use lexicographic `(mulder_case_id, case_id)` keysets; snapshots use `(created_at, snapshot_id)` keysets. Testing registered metadata includes 53 ordinary cases plus a genuinely distinct case with changed evidence, and 50 synthetic second metadata rows with sealed cursor tuples. Sibling access uses a real different content snapshot, not a repeated content digest.

HMAC-SHA256 cursors use a separate random 32-byte owner-only `control-secret`, canonical JSON payload plus signature and base64url encoding. Scope/filter, run ID, semantic report digest and evaluation ordering keys are bound. Malformed/tampered and oversized cursors are rejected before relevant queries.

Typed coverage, findings, lineage and scoped windows are exposed only behind bearer authentication. Queued reports return safe 404. Reports return original stored canonical bytes after validation. OpenAPI is available only with bearer authentication. Public stored-row errors distinguish malformed 422 and exact 4 MiB UTF-8 threshold 413.

Focused final: `uv run pytest tests/test_case_access.py tests/test_read_api.py -q` -> 13 passed.

The additive `/v1/cases` field `next_after` required updating the corresponding Task 4 auth assertion; no old response field or behavior was removed.

## Self review and final gates

Reviewed direct/frozen/stream paths, source scope, lineage filters, queue-created report identity, duplicate evaluation identity, cursor scope, and error mappings. Removed the empty cases alias/dead cursor passthrough, normalized only window-schema errors in `read_window`, fixed optional-source manifest lookup, and reused a verified report for evaluation pages.

Ruling: existing core `load_case` small-source eager scan remains unchanged. Registration already scans every source, now using the shared validator; this avoids broadly changing CLI loading semantics.

Final command:

```text
uv run ruff check . && uv run mypy src && uv run pytest -q
All checks passed!
Success: no issues found in 37 source files
248 passed in 28.58s
```

Task 10 search/offline previews and all mutating routes remain intentionally outside Task 5. No browser/UI tests were run because Task 5 adds no HTML interface. No runtime dependency was added.
