# Distribution and verification checklist

For installation and first-run commands, see
[installation.md](installation.md). The hub linking all documents under
`docs/` is [index.md](index.md).

This checklist records evidence for one exact local revision. It does not
approve production use, public hosting, security compliance, licensing of other
people's inputs, or any specific remote repository. Local readiness and
publication authority are separate decisions owned by Atlas.

## 1. Pin the revision and inspect its scope

Start in a clean owner-selected source checkout. Record `git rev-parse HEAD`,
`git status --short`, `git diff --no-ext-diff` and
`git diff --cached --no-ext-diff`. Resolve any unrelated modification with its
owner; never reset it to obtain a clean result. Review
`git show --format=fuller --stat <SHA>` and the complete revision diff.

Commit only the explicitly approved paths. Use the orchestrator's selective
`commit` draft, restrict it with `only(<approved paths>)`, and explicitly
`take` approved files inherited from a prior worker. Inspect the candidate
diff before committing. Never use `git add -A`, `-u`, `.`, or an equivalent
whole-tree selection. Untracked research, operator state, local plans and
unrelated edits must stay out of the revision. Existing tracked files are not
safe merely because staging excluded them: inspect the reachable tree too.

Evidence from another revision does not validate this one. In particular,
verification and aggregation for the earlier documentation integration
`b77f9046eff2d84540d1b6feefb4948f8e0f948b` does not certify its follow-up.
Independent Proof must review and validate the new exact SHA; any subsequent
change requires new evidence and review.

## 2. Validate the revision's behavior and packages

Use a fresh or deliberately locked dependency environment. Record actual
versions rather than assuming support from `pyproject.toml`. Run and preserve
unmodified command outcomes:

```sh
uv run pytest -q
uv run ruff check .
uv run mypy src
uv build --offline
```

If normal `uv run` tries to rebuild the project and fails while resolving build
requirements, an already-installed development environment may be exercised
with `uv run --no-sync ...`. Label that explicitly; it is not the same as a
clean-environment test. Do not hide a failed normal invocation.

The offline build requires the lock and build backend, currently unconstrained
Hatchling, to be available locally. It is not a reproducibility or clean-cache
proof. Inspect the newly generated wheel and sdist, not a stale `dist/`:

- both must contain byte-identical copies of LICENSE and NOTICE;
- wheel metadata must report `License-Expression: MIT` and expected
  `License-File` entries, including the runtime HTMX license;
- wheel must contain the runtime HTMX asset and must exclude test-only axe;
- sdist must contain both vendored license files and the checked-in test axe
  asset when it includes `tests`;
- compare archive members against the selected revision, not an unrelated
  working-tree copy.

For this initial pack, expected paths are
`veridir-0.1.0.dist-info/licenses/LICENSE` and
`veridir-0.1.0.dist-info/licenses/NOTICE` in the wheel, and
`veridir-0.1.0/LICENSE` and `veridir-0.1.0/NOTICE` in the sdist. Always list
the actual archive and use its real distribution name/version. The present
Hatchling selection does not ship `docs/` or the root policy Markdown files
in either artifact. Source access therefore distributes those documents;
LICENSE and NOTICE shipping does not imply that the whole Markdown pack ships.

If an online build is attempted, record it separately. An observed attempt
ended in `uv` failing to fetch Hatchling from PyPI with the chain
`client error (Connect)` and `invalid peer certificate: UnknownIssuer`.
This is an environment/TLS failure before the build, not a successful online
build and not proof of a packaging defect. It remains unresolved unless a new
result demonstrates otherwise; never bypass certificate verification to turn
it green. The separately observed cached `uv build --offline` success must
not be substituted for the failed online attempt.

## 3. Audit dependencies without inventing coverage

Use the checked-in lock and the installed **pip-audit 2.10.1**. In this
environment its project-path `--locked` option accepts only `pylock.toml` or
`pylock.*.toml`, not this repository's `uv.lock`. The attempted
`uv run --no-sync pip-audit --strict --locked --progress-spinner off --desc off .`
failed with `ERROR:pip_audit._cli:no lockfiles found in .`. For the same
`uv.lock`, `uv export --locked --format pylock.toml` can generate a supported
native-lock input. Point the tool at the directory containing the generated
`pylock.toml` after using `--no-emit-project` or separately excluding the local
project with a reviewable explicit mechanism. A directory containing local
editable `veridir` without a supplied version fails strict collection with
`veridir: no version specified`. Reserve a dedicated directory per audit scope.
One observed use is documented in
[distribution-check-results.md](distribution-check-results.md).

Preserve the exact export/audit forms so coverage is reviewable. One
explicitly attempted, supported requirements form is:

```sh
uv export --locked --no-emit-project --no-annotate --no-hashes --no-header \
  -o /tmp/veridir-dev-requirements.txt
uv run pip-audit --strict --disable-pip --no-deps --progress-spinner off \
  --desc off -r /tmp/veridir-dev-requirements.txt
```

Use the additional `--no-dev` export for the runtime-only result. Include
transitive requirements; do not use `--no-dev` as the combined result. The
export resolves both default and development dependency groups; it excludes
only the local project to avoid treating it as an upstream dependency. Audit
service success and dependency collection success are separate requirements.

The earlier pack's document says a prior worker ran the above runtime-only and
runtime-plus-development audits and each printed **No known vulnerabilities
found**, exit **0**. Those are historical prose claims, not a report carried
forward by this checklist. For the actual final-candidate audit output and
limitations, see [distribution-check-results.md](distribution-check-results.md).
Do not change that record into an approval claim.

An offline export, an installed package list, a dry run, an unavailable
vulnerability database, or a failed network request is not an audit pass.
Retry failures only through an owner-approved trustworthy network/advisory
route. Do not suppress IDs, drop strict collection checks, weaken the lock,
or add audit exemptions to obtain a green result. Advisory requests should
contain only resolved public package names/versions, never source files,
repository contents, evidence or operator credentials.

Even a real no-known-vulnerabilities result excludes only the advisories
returned for supplied versions at that time. It does not establish license
compliance, absence of all vulnerabilities, platform compatibility or build
backend trust. Full transitive installed-distribution metadata and notices
remain a separate licensing inspection; the lock alone is not an inventory.

## 4. Check repository content, secrets and history deliberately

Standard Python ignores exclude `dist/`, `.venv/`, caches and several local
outputs, but ignore rules do not sanitize an added file or existing history.
Check every staged and reachable path, including ignored-but-tracked entries.
For this pack, untracked `docs/research/` is not an approved source-document
input and must not be silently folded into a commit.

Keep local private paths and operator identifiers out of the new document.
Use placeholder/public fixture paths in commands and `$VERIDIR_HOME` only for
an operator-selected control root. Do not embed real bootstrap/bearer tokens,
provider keys, case evidence, control-root contents or real local pathnames.
Record sensitive strings only by non-revealing fingerprint in a separate
owner-controlled scan specification. Do not put secret values or canaries in
example Markdown, the Git index, an ignored file below the checkout, commit
messages, reports or scan output.

For secret scanning, use a scanner that can examine both a regular-tree
snapshot and **all revisions reachable from the candidate ref**, for example
an approved Gitleaks configuration with `gitleaks git <path> --log-opts <SHA>`
and explicit redaction. Configuration and scan reports belong outside the
source checkout. Review zero findings and nonzero scanner statuses manually;
a scanner crash, missing baseline or empty input is never a pass.

Check the scanner's failure behavior with a temporary non-secret canary in a
fresh temporary repository outside Veridir. Commit the canary there, assert a
**nonempty** canary artifact and assert that the scanner returns nonzero.
Only then scan Veridir using the real configuration. Afterward verify that
`git ls-tree -r --name-only <SHA>` contains no canary filename and that no
canary filename was staged anywhere in Veridir. Never create the canary in
Veridir, even ignored: an ignored file can still be added by a later broad
commit. Cleanup does not cure a committed disclosure.

Private-path and credential scans are complementary, not interchangeable.
Their negative results cannot remove a known positive. The current reachable
tree already includes `implementation-plan.md` and two legacy planning files
under `.superpowers/plans/` that contain a private absolute local path; an
older reachable task report also contains it. The literal value is withheld
here deliberately. **This is a confirmed publication/privacy blocker.**

Do not edit those legacy texts under this documentation-only work or call a
revert a historical cleanup. Atlas must obtain separate owner approval for
one of these explicit remediation paths: keep the repository private, or
authorize a rewritten/sanitized replacement repository and migrate only after
a full history/privacy/security review detects no remaining disclosure. Any
publication after remediation requires independent re-review of all reachable
refs and owner handling of existing clones and external copies. No local
commit, scanner pass or ignore-rule change can waive this gate.

## 5. Verify documentation links and rendered behavior

Resolve every local Markdown link from its source file to an existing tracked
target. Check explicit heading fragments against the target document's actual
heading anchors, including duplicate headings and percent decoding. Reject
path escapes outside the repository, and check links inside policy documents
as well as `docs/`. Use a Markdown parser plus an independent path/anchor
checker; a string search is not enough. External HTTP references need their
own bounded review and cannot be certified merely by link syntax.

Render the resulting documentation in the intended hosting/serving mechanism.
At wide and phone widths, inspect long code blocks, tables and anchor
navigation with keyboard controls. Local rendering proves only the renderer
and content actually checked; it does not prove behavior on every host or all
accessibility requirements. Fix incorrect targets and claims, not checker
results.

## 6. Separate local readiness from production and public release

Report a table with exact SHA, source tree, each command, exit code, duration
and unedited meaningful output. State actual test counts and explicitly name
all skipped checks, untracked/unrelated changes and assumptions. Archive
sensitive evidence privately, not as a public attachment. Do not use a prior
review's acceptance of a parent or earlier pack as evidence here.

The standard loopback tests and a successful package build support only local
development readiness for the inspected revision. They do not establish
production deployment, universal accessibility, forensic provenance,
security compliance, real-provider behavior, resource capacity or public
release safety. The application remains one local process for one trusted OS
operator with the risks in [security-review.md](security-review.md).

Atlas must not authorize publication or a remote until independent Proof
passes the exact new SHA, the dependency-advisory gate has a genuine current
result, and the known private-history disclosure receives owner remediation
and independent clearance. Production approval additionally requires a
separate owner-authorized threat/deployment decision. No documentation-only
change can grant either approval, and no Forge worker may push, add a remote,
publish or downgrade these blocking gates.
