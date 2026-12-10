# VERIDIR

**Verified Evidence Reasoning for Incident Response** verifies claims against saved Mulder evidence slices and audit metadata, offline by default. It does not modify case databases or audit logs.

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
It exits `1` because one required claim is intentionally `unknown`. Other statuses: `0` complete with verdicts, `2` CLI arguments, `3` input/integrity, `4` provider, `5` unsafe/unwritable output. `http://` providers are restricted to numeric loopback test endpoints; plain HTTP is not allowed for external providers. The provider schema is strict and external calls never inherit a remote URL or proxy from the environment.
