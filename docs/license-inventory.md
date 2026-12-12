# License and dependency inventory

Inventory date: **2026-12-12** (UTC date supplied by task environment). This
is a source/package inventory, not legal advice or a blanket redistribution
approval. Check the final revision's license files and package artifacts again
when dependencies or vendors change.

## Grant allocation

| Component | License / scope | Notice and verification |
| --- | --- | --- |
| Original Veridir code, original tests/fixtures/docs | MIT, copyright **2026 FrostKni**, following owner selection on Atlas item 54 (event e378) | [`LICENSE`](../LICENSE), [`NOTICE`](../NOTICE), `project.license="MIT"` in [`pyproject.toml`](../pyproject.toml). Existing commit identities are generic development placeholders; they do not supply a different copyright owner. |
| Operator inputs/generated workspaces | No project license grant inferred | Evidence, real case data, reports, control database, root config, credentials and keys retain their owners' rights and confidentiality. Not MIT merely by being read/copied. |
| **HTMX 2.0.8** `src/veridir/web/static/vendor/htmx.min.js` | **0BSD** (Zero-Clause BSD); upstream author retains copyright. Runtime-served vendor asset, not MIT original content | Complete [`LICENSE-htmx`](../src/veridir/web/static/vendor/LICENSE-htmx). SHA-256 script **`22283ef68cb7545914f0a88a1bdedc7256a703d1d580c1d255217d0a50d31313`**; license **`d3d2456f76414f2456104660ebd65aff1c04cd7966b942bdabd63f3cdb316a38`**. Both match the upstream `bigskysoftware/htmx` `v2.0.8` assets, fetched 2026-12-12. Upstream source: `https://raw.githubusercontent.com/bigskysoftware/htmx/v2.0.8/dist/htmx.min.js`. |
| **axe-core 4.11.1** `tests/browser/vendor/axe.min.js` | **MPL-2.0**, copyright retained in original header. Test-only browser audit runtime, **not MIT** | Complete [`LICENSE-axe`](../tests/browser/vendor/LICENSE-axe), upstream [`LICENSE-3RD-PARTY.txt`](../tests/browser/vendor/LICENSE-3RD-PARTY.txt), matching [`axe.js`](../tests/browser/vendor/axe.js), registry provenance [`axe-provenance.json`](../tests/browser/axe-provenance.json). Runtime SHA-256 **`7dbfabdfc6062936d79c873ddbb5f811a1219fca3928bd8cc9dd81f1e65f4720`**; license **`af175b9d96ee93c21a036152e1b905b0b95304d4ae8c2c921c7609100ba8df7e`**. Source-form SHA-256 **`7c9cc97f5d0c1680368b1bf21e1f9f1af3ee56ae895e6f887613157da2809d86`** (1,259,647 bytes); third-party notice **`4f8563870d0fca38bbc3e00b6f670cb7fa9f380ba9f26a7f7d1184a6b18b1653`**. Registry tgz `https://registry.npmjs.org/axe-core/-/axe-core-4.11.1.tgz` SHA-256 **`5b86f813d96904f2d925fed5715877c75fc1cc140f89565fb42145e7801b2305`** (595,025 bytes) contained all four files with matching bytes. Upstream license fetched from `https://raw.githubusercontent.com/dequelabs/axe-core/v4.11.1/LICENSE` on 2026-12-12 had the same hash as recorded here. |
| Python runtime/dev transitive packages | Each retains its own licenses, copyright and notices | [`pyproject.toml`](../pyproject.toml) sets direct constraints; [`uv.lock`](../uv.lock) pins resolved artifacts/artifact hashes. `uv.lock` has no global package license field; installed-distribution metadata alone is not a complete compliance inventory. |

The MIT `project.license` applies to **Veridir**, not an aggregation claim
that all bundled/downloaded components are MIT. License obligations and notice
requirements can differ from vulnerability assessment and dependency function.

Independent sources consulted on 2026-12-12:

- MIT identity: https://spdx.org/licenses/MIT and https://opensource.org/license/mit
- PEP 639 SPDX/file metadata guidance and supported Hatchling version:
  https://packaging.python.org/en/latest/guides/writing-pyproject-toml/#license-and-license-files
- HTMX upstream license:
  https://raw.githubusercontent.com/bigskysoftware/htmx/v2.0.8/LICENSE
- axe upstream MPL text/copyright header:
  https://raw.githubusercontent.com/dequelabs/axe-core/v4.11.1/LICENSE
  and `tests/browser/vendor/axe.min.js` original header, © 2015–2026 Deque
  Systems, Inc. (retained verbatim in vendor file).

Earlier internal planning prose calling axe MIT was planning error; current
implementation, upstream source, local LICENSE and test explicitly identify
**MPL-2.0**. No older incorrect plan was rewritten as part of this scope.

## Declared dependency scopes

| Scope | Direct dependencies/constraints | Local lock-resolved versions on 2026-12-12 |
| --- | --- | --- |
| Runtime | `pydantic>=2.12,<3`; `httpx>=0.27,<1`; `click>=8.3,<9`; `fastapi[standard]>=0.128,<1`; `jinja2>=3.1,<4`; `python-multipart>=0.0.20,<1`; `argon2-cffi>=25.1,<26` | pydantic **2.14.4** (MIT); httpx **0.29.0** (BSD-3-Clause); click **8.5.1** (BSD-3-Clause); FastAPI **0.167.0** (MIT); Jinja2 **3.1.6** (BSD, via classifier); python-multipart **0.0.34** (Apache-2.0); argon2-cffi **25.1.0** (MIT). |
| Development group | `pytest`; `pytest-cov`; `mypy`; `ruff`; `pre-commit`; `playwright>=1.55,<2`; `pip-audit>=2.9,<3` | pytest **9.2.0** (MIT); pytest-cov **7.1.0** (MIT); mypy **2.4.1** (MIT); Ruff **0.17.6** (MIT); pre-commit **4.7.0** (MIT); Playwright **1.66.0** (Apache-2.0); pip-audit **2.10.1** (Apache, via classifier). |
| Vendored runtime asset | HTMX, no package-manager JS dependency declaration | v2.0.8, verified exact upstream bytes, 0BSD, included in wheel |
| Vendored test asset | axe-core via pinned vendored script, not a runtime package dependency | v4.11.1, verified recorded registry/license hashes, MPL-2.0, not included in wheel |
| Build tooling | `hatchling` unconstrained in `[build-system]` | Environment used offline cache of Hatchling **1.33.0** when inspected. Not pinned by uv.lock's package graph; the unconstrained build backend means the lock alone does not guarantee identical build tooling across hosts. Offline build requires dependencies already cached. |

Read versions with:

```sh
uv tree --locked --depth 1 --no-dev
uv tree --locked --depth 1 --only-dev
uv run python -c 'import importlib.metadata as m; print("\n".join(sorted(d.metadata["Name"]+"=="+d.version for d in m.distributions())))'
```

For **full transitive licensing**, inspect every final wheel/sdist under
`.venv` or a clean export, including `License-Expression`, `License`,
`Classifier`, `License-File`, license/copyright bodies, and platform-specific
extras. `uv.lock` constraints are environment-resolvers not arcade license
manifest. Verify any reused/hermetic build backend too. This checklist does not
assert that all transitive notices were already copied into NOTICE: packages
normally retain their notices in their own installed distributions. A separate
bundled/frozen redistributor must assemble all required notices.

## Artifact observations

The uncommitted initial offline build with current license metadata produced:

- wheel `dist/veridir-0.1.0-py3-none-any.whl` with `License-Expression: MIT`
  and `License-File` for `LICENSE`, `NOTICE`, and
  `src/veridir/web/static/vendor/LICENSE-htmx`;
- wheel included `veridir/web/static/vendor/htmx.min.js` and excluded
  `tests/browser/vendor/axe.min.js`;
- sdist included LICENSE, NOTICE, both vendored license files and the test-only
  axe runtime asset at that inspection. The correction retains its exact matching
  upstream `axe.js` and third-party notice as well; `tests/browser/vendor/`
  therefore also supplies direct source-form access and bundled-component
  notices with no intended grant of relicensing. No product code is changed.
  The current Hatchling sdist selection includes `src`, `tests`,
  README, pyproject and uv.lock; new `docs/` and root policy documents are not
  automatically included. GitHub/source-repository access is therefore the
  authoritative distribution path for this Markdown pack unless packaging is
  intentionally expanded in a later reviewed change.

These are observations of the uncommitted working tree's initial build, not
certification for the final immutable SHA. Rebuild and inspect on the final
commit using [distribution-checklist.md](distribution-checklist.md).

## Dependency and advisory audit (actual 2026-12-12 results)

Commands ran against `uv.lock` (**SHA-256**
`3be596201d63c4138df21a3eb199099b0cb955b30d66e9ce033a76358826c114`).
The lock covers the default development group by default. Export **excludes
only the local project editable** to avoid auditing local project content as
an upstream package; it includes transitive requirements. No dependency or
advisory was ignored/suppressed.

### Runtime only

```sh
uv export --locked --no-dev --no-emit-project --no-annotate --no-hashes --no-header \
  -o /tmp/veridir-runtime-requirements.txt
uv run pip-audit --strict --disable-pip --no-deps --progress-spinner off --desc off \
  -r /tmp/veridir-runtime-requirements.txt
```

Observed export `Resolved 105 packages`; audit printed pip-audit's recommend-
hashes warning and **“No known vulnerabilities found”**, exit **0**.
Python/platform markers remain in export; the PyPI advisory service matched
the named/versioned requirements supplied.

### Runtime plus development group

```sh
uv export --locked --no-emit-project --no-annotate --no-hashes --no-header \
  -o /tmp/veridir-dev-requirements.txt
uv run pip-audit --strict --disable-pip --no-deps --progress-spinner off --desc off \
  -r /tmp/veridir-dev-requirements.txt
```

Observed export `Resolved 105 packages`; audit printed the same hash reminder
and **“No known vulnerabilities found”**, exit **0**.

Initial invalid invocation `uv export --locked --frozen ...` produced
**`error: the argument '--locked' cannot be used with '--frozen'`**, exit **2**.
The corrected sequence above succeeded. No failed setup result was replaced
or presented as an audit success.

Tools/environment observations: uv **0.13.6**, pip-audit **2.10.1**, Python
**3.13.18**, Playwright **1.66.0**, Chromium binary available at system path.
`uv run pip-audit --locked .` was not used as substitute for the exported
pinned-requirements audit; the latter directly tests requirements sources
from this lock. No network/repository publication was performed.

An unrelated source-only `uv run python -c ...` environment rebuild attempted
to fetch Hatchling and failed with a TLS `UnknownIssuer` peer-certificate
error. The installed environment was used afterward. This is an environment
setup observation, **not** a failed vulnerability-service result and not
ignored as a success result.

**Bounds:** an advisory lookup returning no known vulnerabilities is not proof
of no vulnerabilities, no malicious packages, reproducible behavior across
all supported Python/OS versions, safe transitive build scripts, sufficient
license compliance, provider confidentiality, or production security. It
covers the queried advisory service and supplied resolved versions at this
time. It does not include arbitrary process/build tools, system SQLite,
browser binaries or operator-controlled software. Full hash/smart lock/install
verification and review are still needed.

`pip-audit --no-deps --disable-pip` is deliberate here: exact versions came
from the locked export; pip must not resolve/replace them. `--strict` fails
on dependency collection issues. For an additional integrity check, export
with hashes and use a frozen install in a clean environment. Only explicit
allowlisted fixture/script data leaves local tooling; an audit request
contains public package identifiers, not operator evidence/credentials.

## Vendored-hash regression checks

```sh
sha256sum src/veridir/web/static/vendor/htmx.min.js \
  src/veridir/web/static/vendor/LICENSE-htmx \
  tests/browser/vendor/axe.js tests/browser/vendor/axe.min.js \
  tests/browser/vendor/LICENSE-axe tests/browser/vendor/LICENSE-3RD-PARTY.txt \
  tests/browser/axe-provenance.json
uv run pytest -q tests/test_browser_assets.py
```

`test_browser_assets.py` parses provenance and validates axe version, runtime
hash, matching unminified source-form hash, license hash and the independent
bytes/hash of `LICENSE-3RD-PARTY.txt`; these are local/regression assertions.
HTMX upstream comparison used the explicit public upstream URL above. Do not refresh either
script to acquire a fix without an explicitly reviewed version and license
change; unknown external code never becomes original MIT project content.
