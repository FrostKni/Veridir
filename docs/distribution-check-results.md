# Distribution verification record: 2026-12-12

Cross-references: the documentation hub is [index.md](index.md); installation
instructions live in [installation.md](installation.md).

## Status and revision

Implementation-side checks for the follow-up to
`b77f9046eff2d84540d1b6feefb4948f8e0f948b`. The follow-up adds
`docs/distribution-checklist.md`; this separate results record prevents the
checklist's final SHA from being stale before it exists. **The exact new commit
SHA must be attached by coordinated review metadata.** Independent Proof must
retrieve and verify the committed revisions of both checklist documents; no
parent or previous integration review validates this follow-up.

Observed starting scope: no tracked changes; only untracked `docs/research/`.
No source/test edits, research, legacy private plan edits, remote, publication,
production deploy or proof dispatch is included. Existing environment `.venv`
is used with `--no-sync` because ordinary `uv run` attempted a project rebuild
and encountered the environment's certificate failure. This is not a clean
environment verification.

## Commands and observed outputs

All commands ran from the selected checkout. Successful commands below exited
**0** unless an expected failure is labeled explicitly.

| Command | Observed outcome |
| --- | --- |
| `timeout 300 uv run --no-sync pytest -q` | **385 passed in 68.67s (0:01:08)**; no failures printed. |
| `timeout 60 uv run --no-sync ruff check .` | `All checks passed!`. |
| `timeout 60 uv run --no-sync mypy src` | `Success: no issues found in 52 source files`. |
| `uv build --offline` | `Building source distribution...`; `Building wheel from source distribution...`; `Successfully built dist/veridir-0.1.0.tar.gz`; `Successfully built dist/veridir-0.1.0-py3-none-any.whl`. Completed in 1.68s. |
| `uv build` | **exit 2**, environment/build-requirement fetch failure, quoted fully below. |

`uv build` output, still reproduced in this environment. Its first error line
repeats the checkout's private absolute path; that one local path is redacted
here and preserved only privately in `/tmp/veridir-item54-online-build.log`.
The remainder is verbatim:

```text
Building source distribution...
error: Failed to build `<local-checkout-redacted>`
  cause: Failed to resolve requirements from `build-system.requires`
  cause: No solution found when resolving: `hatchling`
  cause: Failed to fetch: https://pypi.org/simple/hatchling/
  cause: error sending request for url (https://pypi.org/simple/hatchling/)
  cause: client error (Connect)
  cause: invalid peer certificate: UnknownIssuer
```

The online build is **not** a pass. The failure occurs while fetching the
backend, not in documented source/version/license metadata. The independently
successful cached offline build cannot resolve that environment/TLS problem.
No certificate bypass is attempted.

A bounded Python standard-library `zipfile`/`tarfile` inspection compared
archive bytes with `git show <selected-SHA>:LICENSE` and
`git show <selected-SHA>:NOTICE`. It verified:

- wheel `veridir-0.1.0.dist-info/licenses/LICENSE`, byte-identical;
- wheel `veridir-0.1.0.dist-info/licenses/NOTICE`, byte-identical;
- sdist `veridir-0.1.0/LICENSE`, byte-identical;
- sdist `veridir-0.1.0/NOTICE`, byte-identical;
- wheel metadata `License-Expression: MIT` and License-File entries for
  LICENSE, NOTICE and `src/veridir/web/static/vendor/LICENSE-htmx`;
- wheel includes HTMX and excludes axe;
- sdist contains both HTMX and test-only axe license texts and axe itself.

The comparison passed before commit creation in 0.043s and passed again after
commit `1dbabe7c7f2efde12a23435bb3a1614c8983c9dd` with selected-SHA bytes.
The command used portable Bash timing: `TIMEFORMAT='archive-validation
elapsed=%3R seconds'; time uv run --no-sync python /tmp/veridir-check-artifacts.py`
(Python timer 0.068s; uv-inclusive elapsed 0.210s). Proof must still repeat
it against the final correction SHA.

## Dependency-advisory attempts and actual findings

Installed versions are uv **0.13.6** and pip-audit **2.10.1**. The direct
attempt:

```sh
uv run --no-sync pip-audit --strict --locked --progress-spinner off --desc off .
```

failed, exit **1**, with:

```text
ERROR:pip_audit._cli:no lockfiles found in .
```

This option recognizes `pylock.toml`/`pylock.*.toml` in the installed tool,
not `uv.lock`. The repository was not converted to a different lock format to
hide that mismatch.

Both alternative **requirements-export** audits were actually run with the
installed tool. They use the same checked-in `uv.lock`, include transitive
requirements, and exclude only the local project via `--no-emit-project`.
The unfiltered successful `uv export` output is an unrelated package-list
side channel in this harness; see the result-reporting anomaly below.

### Default plus development dependencies

```sh
uv export --locked --no-emit-project --no-annotate --no-hashes --no-header \
  -o /tmp/veridir-followup-dev-requirements.txt
timeout 60 uv run --no-sync pip-audit --strict --disable-pip --no-deps \
  --progress-spinner off --desc off \
  -r /tmp/veridir-followup-dev-requirements.txt
```

The export produced **104 requirement lines**. The combined command elapsed
**13.75s**. Actual pip-audit stderr/stdout:

```text
WARNING:pip_audit._cli:--no-deps is supported, but users are encouraged to fully hash their pinned dependencies
WARNING:pip_audit._cli:Consider using a tool like `pip-compile`: https://pip-tools.readthedocs.io/en/latest/#using-hashes
No known vulnerabilities found
```

### Runtime only

```sh
uv export --locked --no-dev --no-emit-project --no-annotate --no-hashes \
  --no-header -o /tmp/veridir-followup-runtime-requirements.txt
timeout 60 uv run --no-sync pip-audit --strict --disable-pip --no-deps \
  --progress-spinner off --desc off \
  -r /tmp/veridir-followup-runtime-requirements.txt
```

The combined command completed in **13.68s**. Actual pip-audit stderr/stdout:

```text
WARNING:pip_audit._cli:--no-deps is supported, but users are encouraged to fully hash their pinned dependencies
WARNING:pip_audit._cli:Consider using a tool like `pip-compile`: https://pip-tools.readthedocs.io/en/latest/#using-hashes
No known vulnerabilities found
```

### Correct native-lock result at the exact SHA

Following the first attempts, separate directories isolated the default+dev
and runtime-only exports from unrelated files in shared temporary storage:

```sh
uv export --locked --format pylock.toml --no-emit-project \
  -o /tmp/veridir-audit-dev/pylock.toml
uv export --locked --format pylock.toml --no-emit-project --no-dev \
  -o /tmp/veridir-audit-runtime/pylock.toml
timeout 60 uv run --no-sync pip-audit --strict --locked --progress-spinner off \
  --desc off /tmp/veridir-audit-dev
timeout 60 uv run --no-sync pip-audit --strict --locked --progress-spinner off \
  --desc off /tmp/veridir-audit-runtime
```

Each native-lock audit returned exactly **`No known vulnerabilities found`**,
exit **0**; neither returned a CVE table. Passing the earlier `/tmp` directory
correctly positioned the tool to find the lock file, but included the local
editable project without a version and therefore failed. The correct proper
argument is a **dedicated project directory**, not a pylock filename. Omitting
only local Veridir while retaining third-party resolved packages avoids that
Collection error without suppressing upstream dependencies. These corrections
change only the two checklist/evidence documents, with no product behavior or
dependency change.

**No CVE table was returned.** These two successful requirements-form query
results are limited to returned advisories for the supplied pinned versions;
they do not establish absence of vulnerabilities or security approval. They
do not replace the failed direct `--locked .` attempt or prove direct
`uv.lock` support. They are not a clean install,
hash-verified installation, offline-database validation, license inventory or
malicious-package scan.

The harness's tool output for both commands did not print the export's usual
summary; it unexpectedly listed copied requirements blocks containing
packages named agent-detector, fastapi-cloud-cli, opentelemetry-*, rignore
and **sentry-sdk==3.1.0**. Those exact names/versions were verified to occur
in the selected `uv.lock`. This local **tool-output anomaly is unresolved**;
no claim is made about which component caused it. Any externally reproduced
audit report should cross-check requirement counts/dependencies and raw tool
output. No secrets or source/evidence contents were intentionally disclosed.

## Documentation, privacy and local safety

An ephemeral checker using installed `markdown-it-py` parses CommonMark links,
resolves local targets from each source document, normalizes percent-encoding,
and checks explicit heading fragments with duplicate-heading suffixes. It
covers tracked Markdown plus authorized new top-level documentation while
explicitly excluding `.venv`, ignored caches and untracked research. It found
and corrected the initial checker assumption that filesystem directories were
error targets; only directories represented by tracked file paths now pass.
Final exact-1dbabe7c result was:
`checked 20 Markdown files and 122 links`, exit **0**. After the later checklist
correction added its results-record link, the same rule checker reports 123
links. Historical counts distinguish these states rather than pretending the
committed record was written after its own commit. Original external URLs
are not contact-validated by this checker. Rendered hosting checks and
keyboard/wide/phone documentation inspection were **not run**; they remain
separate release-gate work, not an assumed pass.

A separate **bounded custom pattern scan**, not a comprehensive secret
scanner, examined **56 reachable commits** using `git rev-list --all`,
`git cat-file`, and `git ls-tree`. Private locations and matches were not
printed. Its nonempty committed canary lived only in a fresh temporary Git
repository outside Veridir, and the checker required it to be found before
scanning. This demonstrated a match and exit-1 path rather than a false pass
from an empty file. The canary digest was used only to ensure the
sanitized-output guard would not recognize that digest as real content.
Result:

```text
reachable commits examined: 56
rule matches (content and locations redacted): {'local-absolute-path': 114, 'aws-access-key': 0}
SCAN FAILED: known or matching sensitive content; no secret values emitted
```

The matches cover 114 blob-rule hits across history, not 114 distinct secrets
or 114 commits. The historical 56/114 counts above were a **pre-commit parent
scan**. They are retained to distinguish evidence from the exact-SHA run, not
as the current count. A final-parent scan detected 57 commits and 117
path-rule blob hits; the new matching paths are this record's quoted command
output/private log path and sanitized exact build-resolution command. Adding
this correction will itself increase reachability totals without claiming new
private data. Proof must rescan its exact revision and never reuse these
counts as a clearance. This scanner's two regexes do not establish full secret/PII
coverage; a dedicated approved redacted full-secret scanner remains part of
release review. The known legacy `implementation-plan.md`, two
`.superpowers/plans/` documents and prior tracked report contain private
paths. **Publication/privacy fails and remains blocking**, regardless of this
local documentation commit. Owner-directed separate remediation or continued
private storage is mandatory; no history edit is made.

## Accountable next action and assumptions

Once the implementation-side link/check result and commit are final, Proof
must independently inspect the exact new SHA, scope, links, actual package
bytes and security evidence. Atlas remains accountable for owner-approved
privacy remediation and any later remote/production decision. Local checks
support only the local documentation-and-packaging revision; they do not
establish secure production operation, legal admissibility, public-history
safety or universal dependency/license assurance.
