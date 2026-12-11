---
version: 1
slug: "src-veridir-web-templates-base-html"
primary_target: "src/veridir/web/templates/base.html"
related_targets: ["src/veridir/web/templates/evidence.html"]
---

Scope: authenticated evidence workbench case/run/evidence views in Operate mode. Audience DFIR analyst. Job: navigate verdict to exact evidence and preserve uncertainty. Proof: exact locator quote and audit lineage at keyboard and phone widths. Constraints: all raw text escaped, no model evaluation in Jinja, full plain forms no JS dependency.

## Direction contract

- **THESIS:** An evidence docket puts the exact source slice beside the typed verdict, reviewer annotations and audit history. It refuses dashboard scoring, whole-case success badges and decorative report charts.
- **OWN-WORLD:** Neutral light-gray canvas, near-black ink, cool slate navigation, thin single borders, 4px radius. State labels: amber Unknown, red Contradicted/Failed, green Grounded/Complete, blue Inferred. Monospace appears only in evidence and identifiers. The world is restrained, literal and traceable; the exact `<mark>` anchors the quote.
- **STORY:** Analyst chooses a case and immutable snapshot, runs manual verification, sees coverage and typed verdicts, follows a citation to the exact evidence, reads audit lineage, and records append-only review annotations with snapshot-stale warnings.
- **FIRST VIEWPORT:** Left navigation and case/run navigator. Center case or run, findings and evaluations. Right source metadata, scope and audit lineage. Citation link URL has `/ui/runs/{run_id}/evaluations/{evaluation_id}?source_id=N&window_id=M`. Reader uses `<pre><code>` full context with one exact `<mark>` quote, line/time/source labels. Missing locator says Evidence unavailable.
- **FORM:** Pinned (no new selection round): approved implementation plan explicitly names "evidence docket" as code-first direction with layout, palette, spacing, type and interactions fixed. Operate receives standard HTML navigation, tables, details/summary, dialog only for review if focus restoration needs it. Vendored HTMX polls active job fragment every2s, terminal HTTP286; ordinary GET always actual text + manual refresh link.
- **FINISH:** unreviewed and undocumented is unfinished; this build ends with the finish review, the verdict, DESIGN.md, and every shipping raster carrying its provenance.

# Test direction

At 1440×900,768×1024 and390×844, left nav reflows while code regions alone scroll horizontally. No page-wide overflow. Text labels survive monochrome. Full workflow works with scripts off including register/run/evidence/review/logout. Async/terminal/pending/error Cancel provider declined model unavailable display separately. No other layouts/templates/endpoint/tool execution added.
