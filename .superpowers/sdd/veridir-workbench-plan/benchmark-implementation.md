# Benchmark implementation

## Scope

Added independent eight-case `tiny-v1` Mulder corpus, strict schema-1 parser, deterministic manual verification runner, and `veridir benchmark --spec <absolute-path> --out <path>`. Added `POST /v1/benchmarks` in its own router for mounting by application integration.

## Semantics

- Inputs stay below the spec parent. Spec/input parent symlinks, absolute entry paths, `..`, non-regular files, missing inputs, and oversize files are rejected.
- Every case result records canonical `(kind, claim_id)` expectations, report case identity, input digests, exact matches/mismatches, unknowns, extra non-unknown verdicts, missing-source coverage and reasons.
- Unknown expected rows are ordinary expectations. Extra unknowns are counted and visible; they do not become successes. Extra non-unknown verdicts fail the case.
- Empty expectation lists match only a degraded report carrying `no_evaluable_claims`.
- Result CLI status is `0` for authored matches including degraded/unknown, `1` for semantic mismatches, `2` for invocation errors, `3` for schema/input errors, and `5` for unsafe output, matching existing verification conventions.
- No accuracy, precision, recall, calibration, ratio or provider execution is introduced.

## Verification evidence

- RED: initial `uv run pytest tests/test_benchmark.py -q` failed collection with `ModuleNotFoundError: No module named 'veridir.benchmark'`.
- GREEN: `uv run pytest tests/test_benchmark.py tests/test_report.py tests/test_report_container.py tests/test_empty_input.py -q` → 29 passed.
- Static: `uv run ruff check` on owned Python files → all checks passed; `uv run mypy src/veridir/benchmark.py src/veridir/web/benchmark_routes.py` → success.
- Real CLI: absolute shipped `spec.json` → exit 0. Corpus SHA-256 manifest was identical before and after the focused test run.
- `tests/test_benchmark_api.py` is red until parent mounts the new router; requested Main mount rather than editing shared `web/app.py`.

## Files

- `src/veridir/benchmark.py`
- `src/veridir/web/benchmark_routes.py`
- `src/veridir/cli.py`
- `tests/test_benchmark.py`
- `tests/test_benchmark_api.py`
- `tests/fixtures/benchmarks/tiny-v1/**` including deterministic corpus/spec builders.
