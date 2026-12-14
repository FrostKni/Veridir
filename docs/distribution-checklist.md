# Distribution checklist

Verified revision: `b77f9046eff2d84540d1b6feefb4948f8e0f948b`.

This checklist records only commands and results observed on that revision.
It is not approval for production use or public distribution.

## Verified commands

| Command | Observed result |
| --- | --- |
| `uv build --offline` | **PASS** |
| `uv run --no-sync ruff check .` | **PASS** — `All checks passed!` |
| `uv run --no-sync mypy src` | **PASS** — no issues found in 52 source files |
| `uv run --no-sync pytest --collect-only -q` | **PASS** — 385 tests collected |
| `uv run --no-sync pytest -q tests/test_browser_assets.py` | **PASS** — 1 passed |

The separate online `uv build` attempt **FAILED** because `uv` could not fetch
Hatchling from PyPI due to a TLS certificate error. This is an environment
issue observed before the build, not a failure of the distribution pack. The
successful offline build does not replace or erase that failed result.

The full 385-test suite was **NOT RUN** on the verified revision. Collection
and the single browser-assets test above do not establish a full-suite pass.

## License and notice placement

The offline-built artifacts place both files at these paths:

- Wheel: `veridir-0.1.0.dist-info/licenses/LICENSE` and
  `veridir-0.1.0.dist-info/licenses/NOTICE`.
- Source distribution: `veridir-0.1.0/LICENSE` and
  `veridir-0.1.0/NOTICE`.

## Publication blocker

Tracked planning files under `.superpowers/plans/` and the legacy
`implementation-plan.md` contain private absolute local paths. This is a
confirmed publication/privacy blocker. Their contents remain unchanged by
this checklist. Publication requires separately authorized remediation and
review of reachable history; staging exclusions or later file edits do not
remove disclosures from existing history.

Do not push, add a remote, or publish on the basis of these local checks
alone. See [verification and limitations](verification-and-limitations.md)
for the scope of the checks and their limits.
