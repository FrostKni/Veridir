# Installation

This guide covers operator installation of VERIDIR `0.1.0` as a local
single-operator workbench. It is offline-first and runs on one numeric
loopback address. No remote server, cloud account or root privilege is
required.

## Supported platforms

- **Python**: any interpreter inside the declared
  `requires-python = ">=3.12,<3.15"` range in `pyproject.toml`. The version
  uv installs here is the only one verified in this session (3.14.8 on the
  authoring host); 3.12 and 3.13 share the same declared range but were not
  separately exercised by this document's author.
- **uv**: recorded version **0.13.6** (output of `uv --version` on the
  authoring host). Older versions are unverified — use 0.13.6 or newer.
- **Operating systems**:
  - **Linux** — tested (development host, x86_64).
  - **macOS** — untested. The code uses POSIX paths and `os.stat`; no macOS
    specific verification has been run.
  - **Windows** — untested and likely non-functional: the code uses POSIX
    path semantics, `os.fstat`, owner-mode bits, and `/proc`/`sysfs` reject
    lists in `workspace._filesystem_is_network`. Treat Windows as not
    supported.

## Prerequisites

1. **Python 3.12, 3.13 or 3.14** inside the `>=3.12,<3.15` range. Check with
   `python3 --version`. uv will install a suitable interpreter on demand
   (`uv python install 3.12`).
2. **uv** (`https://docs.astral.sh/uv/`). Install with the upstream
   installer or `pipx install uv` on the operator account.
3. A source checkout of this repository on local disk (not a network mount
   or shared sync folder).
4. Optional: Chromium via `uv run playwright install chromium` to run the
   Playwright UI tests declared in the `dev` dependency group.

## Clone and install

The repository URL is owner-controlled. Replace `<REPO_URL>` with the actual
Git URL the owner provisions (for example
`https://github.com/FrostKni/Veridir.git`).

```sh
git clone <REPO_URL> veridir
cd veridir
git log -1 --format='%H'    # record the SHA you installed
uv sync --group dev
```

`uv sync --group dev` resolves the runtime dependencies plus the development
group declared in `pyproject.toml` (`pytest`, `pytest-cov`, `mypy`, `ruff`,
`pre-commit`, `playwright>=1.55,<2`, `pip-audit>=2.9,<3`). The default group
is always included, so the runtime package is installed editable into
`.venv` and the `veridir` script is on `.venv/bin/`.

Verify the CLI is reachable:

```sh
uv run veridir --help
```

You should see the top-level Click group with `verify`, `benchmark` and
`serve` subcommands.

### Optional: install Chromium for the UI tests

`playwright` is in the `dev` group, so it is already on `.venv/bin/`. Pull
the matching browser build:

```sh
uv run playwright install chromium
```

The tests that exercise the local UI will skip gracefully if no browser is
available, but a full local check requires Chromium.

## Offline default and the optional provider

VERIDIR never makes a network call unless you explicitly hand it an
OpenAI-compatible provider. Normal usage is fully offline: the CLI and the
server only touch files under the control root and the operator-supplied
Mulder paths.

To enable the bounded proposal lane, start the server with three values
together:

- `--provider-origin https://<your-provider-host>` (HTTPS required unless
  loopback for tests; see `src/veridir/settings.py` `secure_url` check),
- `--provider-model <model-name>`,
- `VERIDIR_API_KEY` environment variable holding the bearer token.

```sh
VERIDIR_API_KEY=sk-... uv run veridir serve \
  --root /example/private/control \
  --host 127.0.0.1 --port 8000 \
  --provider-origin https://api.example-openai.com/v1 \
  --provider-model gpt-x-small
```

If any of the three is missing, Settings validation (src/veridir/settings.py)
refuses to start, and the provider lane stays disabled.

**Security callout.** `VERIDIR_API_KEY` is read once into the process memory
and never persisted. The value is not accepted from the browser, the API or
the filesystem. The provider receives only the exact previewed bounded text
you approved through the disclosure UI; it does not receive evidence paths,
DB bytes or exec authority. Plain HTTP origins are restricted to numeric
loopback hosts for local testing only. Never point `--provider-origin` at an
untrusted third party: the request body is real case text.

## Smoke test (offline, exit 1 is intentional)

The repository ships a synthetic Mulder fixture at
`tests/fixtures/tiny-case/`. One of its claims is intentionally unknown, so
the verification exits with status 1 by design.

```sh
mkdir -p /tmp/veridir-smoke
uv run veridir verify \
  --case tests/fixtures/tiny-case/tiny.db \
  --audit tests/fixtures/tiny-case/tiny.audit.jsonl \
  --manifest tests/fixtures/tiny-case/tiny.manifest.json \
  --claims tests/fixtures/tiny-case/tiny.claims.json \
  --out /tmp/veridir-smoke/report.json
echo "exit=$?"
```

Expected:

```
exit=1
```

`/tmp/veridir-smoke/report.json` is a `veridir.report/1` document. Verdicts
are listed under `evaluations[]`; exactly one claim has `verdict: "unknown"`.

Other exit codes: `0` complete with verdicts, `2` CLI argument error, `3`
input/integrity error, `4` provider error, `5` unsafe/unwritable output.

## Run the benchmark corpus

The repository ships one independently labelled benchmark at
`tests/fixtures/benchmarks/tiny-v1/spec.json`. It includes a deliberately
degraded/unknown case, so the expected result is **exit 0** (all outcomes,
including unknown ones, match the labelled expectations).

```sh
uv run veridir benchmark \
  --spec "$(pwd)/tests/fixtures/benchmarks/tiny-v1/spec.json" \
  --out /tmp/veridir-bench/report.json
echo "exit=$?"   # expect 0
```

Exit `0` means every expectation (including unknowns) matched; `1` means at
least one verdict differed from the labelled expectation. Benchmark results
are not accuracy, precision, recall or calibration data.

## Run the local workbench

Acquire and quiesce a Mulder case first; VERIDIR does not run acquisition.
Then start the server on a numeric loopback:

```sh
uv run veridir serve --root /example/private/control --host 127.0.0.1 --port 8000
```

The first run prints a one-time bootstrap token of the form `Bootstrap
token: <opaque>`. Hold this token and use it on your first login at
`http://127.0.0.1:8000/login`. Login establishes a browser session cookie
(`HttpOnly`, `SameSite=Strict`, `secure=False` because this is plain HTTP on
loopback). Subsequent runs reuse the hashed credential stored in
`<root>/config.json` and do not print a new token.

The workbench is reachable at `http://127.0.0.1:8000/ui/cases`. Bearer-token
automation against the `/v1` API uses the same bootstrap token with header
`Authorization: Bearer <token>` (see `src/veridir/web/auth.py`). Browser
session auth and bearer auth are distinct and not interchangeable.

## Common errors

| Symptom | Likely cause | Fix |
| --- | --- | --- |
| `uv: command not found` | uv not installed or not on PATH | Install uv per <https://docs.astral.sh/uv/>; open a new shell so PATH includes `~/.local/bin`. |
| `python_requires` / `Requires-Python` errors during `uv sync` | Active interpreter is outside the declared `>=3.12,<3.15` range (for example Python 3.15+) | `uv python install 3.12` and re-run `uv sync --group dev`, or `uv sync --group dev --python 3.12` to pin. |
| `Address already in use` when starting `serve` | Port 8000 (or chosen port) is already bound | Pick a free port: `--port 8001`. Find the holder with `ss -ltnp` and stop it, or just choose a different port. |
| `veridir: command not found` after `uv sync` | You invoked `veridir` directly instead of `uv run veridir` | Use `uv run veridir ...`, or activate `.venv` with `source .venv/bin/activate`. |
| `uv sync` reports `Project is not PEP 621 compliant` or similar | Out-of-date uv | Upgrade uv with `uv self update`. |
| `Bootstrap token:` not shown on second start | Auth is already configured in `<root>/config.json`; `AuthService.bootstrap()` returns None once `root_token_argon2` is set | Use the token you already have. If it is lost, contact the operator who holds it; do not delete the control root. |
| `server configuration is invalid` | Host is non-loopback or provider trio is partial | Use `--host 127.0.0.1` (IPv4) or `--host ::1` (IPv6 bare, no brackets). Supply all three of `--provider-origin`, `--provider-model`, `VERIDIR_API_KEY` or none. |
| Playwright tests skip | Chromium not downloaded | `uv run playwright install chromium`. |

## Upgrades

Use git to advance to a chosen commit, then re-resolve:

```sh
git fetch origin
git checkout <new-sha>
uv sync --group dev
uv run pytest -q    # optional but recommended
```

`uv sync` keeps the editable install pointed at the new source tree. The
control-root SQLite schema is at `user_version = 1` in this version
(src/veridir/store.py); there is no automatic migration engine in `0.1.0`,
so only upgrade across commits that share schema version 1, or start a fresh
`--root` if moving across incompatible revisions.

## Uninstall

Delete the checkout and the uv-managed virtual environment:

```sh
deactivate 2>/dev/null || true
cd ..
rm -rf veridir
```

The control root you passed via `--root` (default: platform user-state
directory chosen by `veridir.settings.default_root`) is not tracked by uv.
It contains the credential hash, private snapshot copies, run reports,
reviews and job history. Removing it is irreversible and is **not** a routine
step. Only delete it after explicit operator review, when you are certain no
report, snapshot or review is needed and no credential material must be
preserved for audit.

uv caches (`uv cache clean`) are global to your account and can be cleared
independently; this does not affect other uv-managed projects.

## Further reading

- [architecture.md](architecture.md) — system boundary, request flow, jobs,
  data ownership.
- [operations.md](operations.md) — running the workbench day-to-day.
- [development.md](development.md) — contributor workflow.
- [security-review.md](security-review.md) — threat model and limits.
- [verification-and-limitations.md](verification-and-limitations.md) — what
  verification does not establish.
