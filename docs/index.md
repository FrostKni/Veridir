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

The following are working research notes preserved for context. They are not
promises of behavior and they are not shipped in the wheel or sdist. Treat
as analyst background.

- [research/ai-automation-safety.md](research/ai-automation-safety.md) —
  first-party AI-risk, application-security and forensic-handling guidance
  mapped to VERIDIR's evidence-gated boundary (research date 2026-12-11).
- [research/dfir-platforms.md](research/dfir-platforms.md) — capability and
  license comparison across Velociraptor, GRR, TheHive/Cortex, OpenCTI,
  Wazuh, Mulder, n8n and OpenRelik; informs future integration decisions
  (research date 2026-12-11).
- [research/product-architecture.md](research/product-architecture.md) —
  working-note: long-range product-direction sketch kept on disk for future
  reference. Not user-facing, not a commitment, and not published in the
  distribution gate while `distribution-checklist.md` flags
  `docs/research/` as unapproved for source-document folding. Excluded from
  the docs hub above; retained here only as a linkable pointer.

## How to read this set

Start at the [README](../README.md), install with
[installation.md](installation.md), and read
[architecture.md](architecture.md) once the workbench is running. The
distribution checklist is the authoritative pre-publication gate; the
research folder is background, not a substitute for code evidence.
