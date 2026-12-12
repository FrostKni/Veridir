# Contributing

Contributions are accepted under the [MIT License](LICENSE). Submit only work
that you are entitled to publish under those terms. Third-party code keeps
its original copyright, license, and notices; do not relabel it as project
content. There is no Developer Certificate of Origin sign-off requirement.

## Scope and evidence behavior

Read [PRODUCT.md](PRODUCT.md), [DESIGN.md](DESIGN.md), and the
[development guide](docs/development.md). Preserve explicit uncertainty,
exact evidence locators, append-only operator reviews, no-JavaScript forms,
the single-operator loopback boundary, and the prohibition on executing
instructions found in evidence. A documentation change must not silently
become a behavior change.

Do not submit real case evidence, credentials, control-root files, local SQLite
state, exports, or private operator paths. Use the existing synthetic fixtures
or minimal new synthetic data with an explained expectation. Tests, warnings,
and benchmark outcomes must not be collapsed into accuracy or absence claims.

## Checks

Use Python 3.12–3.14 and `uv`. The project also requires SQLite 3.51.3 or newer
for workbench creation. Install from the checked-in lock and run:

```sh
uv sync --frozen --group dev
uv run pytest -q
uv run ruff check .
uv run mypy src
uv build --offline
uv run veridir --help
```

For dependency changes, update the lock deliberately, review licensing and
provenance, run the dependency audit in
[license-inventory.md](docs/license-inventory.md), and report the actual
result. Do not add ignore rules for a known vulnerability to obtain a pass.
For a browser change, run existing focused browser tests and exercise the real
local application at desktop and phone widths; confirm no runtime regression.

## Review and support

Small, reviewable changes are preferred. Describe the observed problem,
relevant source contract, verification commands, actual results, and remaining
limits. A reviewer must recheck the exact final revision; subsequent changes
invalidate that review. Do not self-certify production readiness, universal
accessibility, forensic validity, or security compliance.

Use repository issues for reproducible, non-sensitive development questions.
There is no guaranteed response time or dedicated support service. Use the
private vulnerability-reporting route in [SECURITY.md](SECURITY.md) instead
of an issue when disclosure could expose an operator or a vulnerability.
Follow the [Code of Conduct](CODE_OF_CONDUCT.md).
