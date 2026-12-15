# VERIDIR Documentation

VERIDIR — **Verified Evidence Reasoning for Incident Response** — verifies
claims against saved Mulder evidence slices, offline by default. It is a
local, single-operator workbench and Python library, not an autonomous DFIR
agent. See [../README.md](../README.md) for a quick overview and
[../PRODUCT.md](../PRODUCT.md) for product framing; visual language is in
[../DESIGN.md](../DESIGN.md).

## Operator-facing documents

- [installation.md](installation.md) — prereqs, clone, `uv sync --group dev`,
  smoke test, benchmark, server, common errors, upgrades, uninstall.
- [operations.md](operations.md) — day-to-day operation of the workbench.
- [architecture.md](architecture.md) — system boundary, module
  responsibilities, contract matrix, canonical-byte rules, snapshot and
  persisted-data authority, HTTP composition, jobs, Mermaid diagrams.
- [security-review.md](security-review.md) — threat model and what the
  architecture does not establish.
- [verification-and-limitations.md](verification-and-limitations.md) — what
  verification does and does not prove.
- [license-inventory.md](license-inventory.md) — first-party and vendored
  dependency license accounting.

## Distribution and release

- [distribution-checklist.md](distribution-checklist.md) — pre-publish gate
  with revision pinning, behavior/build evidence, dependency audit,
  repository/privacy review and rendered-link checks.
- [distribution-check-results.md](distribution-check-results.md) — captured
  command output and actual results for the pinned revision.
- [development.md](development.md) — contributor workflow.

## Research (working notes)

Research working notes (not in repo): ai-automation-safety, dfir-platforms,
product-architecture.

## How to read this set

Start at the [README](../README.md), install with
[installation.md](installation.md), and read
[architecture.md](architecture.md) once the workbench is running. The
distribution checklist is the authoritative pre-publication gate; the
research folder is background, not a substitute for code evidence.
