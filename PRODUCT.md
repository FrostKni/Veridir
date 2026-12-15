# Product

<!-- impeccable:product-schema 1 -->

## Platform

web

## Users

DFIR analysts reviewing saved Mulder cases and evaluating whether claims are supported by exact stored evidence, and when uncertainty prevents a conclusion.

## Product Purpose

VERIDIR is an evidence-gated analyst workbench. It verifies literal observations, distinguishes bounded scoped absence from unbounded absence, and labels association inference separately. It shows exact citations and audit lineage instead of manufacturing autonomous incident-response claims.

Success means an analyst can navigate from a typed verdict to the exact stored source window and audit history, record reviews that cannot alter verdicts, compare immutable verification runs, and understand what coverage is missing.

## Positioning

Models may propose investigation candidates. Only deterministic verification may evaluate them. Separate local operator authorization controls application actions; no model approval becomes execution authority or independent corroboration.

## Operating Context

The application runs as one local, authenticated loopback service for a single operator. Volatile acquisition and Mulder case creation occur before VERIDIR registration. Analysts then register immutable snapshot copies in the workbench, inspect evidence, request verification runs, compare them, test independently authored fixtures, and optionally disclose bounded proposal context for external model generation.

### Analyst journey (as of 746a8cb)

```mermaid
flowchart LR
    acquire[Acquire volatile evidence<br/>outside VERIDIR]
    register[Register snapshot<br/>Workspace.register_case]
    verify[Request verification run]
    review[Append review rows<br/>against evaluations]
    compare[Compare two runs<br/>of the same case]

    acquire --> register
    register --> verify
    verify --> review
    verify --> compare
```

Plain text alternative: first acquisition happens outside VERIDIR (Mulder).
The operator registers an immutable snapshot copy, asks for a verification
run against that snapshot, reads the typed evaluation with exact citations,
appends operator review annotations, and may compare any two runs of the
same case. Reviews and comparisons never mutate the captured evidence or
the archived report bytes.

Inputs include synthetic fixtures at `tests/fixtures/tiny-case` and operator-provided real or de-identified Mulder artifacts. Existing evidence remains untrusted, and source text displays as escaped text. No execution adapter is provided.

## Capabilities and Constraints

- Read-only registered snapshots with freshness checks, scoped evidence windows, coverage and audit lineage.
- Durable run reports, immutable reviews, run comparisons, independently labeled benchmarks, literal search, gated model proposals and deterministic manual schedules.
- Every list is bounded, unknown/degraded/unavailable states stay visible in words, and no global accuracy score is claimed.
- API bearer authentication and browser session authentication are separate; browser mutations require CSRF protection and idempotency.
- Browser navigation and HTML are same-origin with no CDN, inline scripts or model-generated markup.

## Evidence on Hand

Synthetic Mulder fixtures: `tests/fixtures/tiny-case`, constructed from `tests/fixture_case.py`. Independently authored benchmark cases will live in `tests/fixtures/benchmarks/tiny-v1`. Real customer evidence is supplied by an operator after Mulder acquisition; no original acquisition claim is made by registration.

## Product Principles

1. Evidence is read as quoted data, never instructions.
2. Exact citation scope and provenance precede interpretation.
3. Unknown, unavailable and incomplete coverage remain explicit and are not relabeled as success.
4. Immutable input copies, reports and review history support reproducible replay and marking of later vault changes.
5. Model proposals remain reviewable candidates with independently evaluated evidence outcomes.

## Accessibility & Inclusion

The target is WCAG 2.2 AA. All states have text labels in addition to color. Navigation and forms work without JavaScript, evidence remains readable with keyboard navigation, and evidence-text overflow is contained at phone widths.
