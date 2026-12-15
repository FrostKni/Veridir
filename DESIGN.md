---
name: VERIDIR Evidence Docket
description: Deterministic evidence verification with exact citations, explicit uncertainty and append-only analyst reviews.
colors:
  canvas: "#f4f6f8"
  ink: "#17212b"
  navigation: "#35465a"
  surface: "#ffffff"
  border: "#bcc5cf"
  muted: "#526171"
  unknown: "#795500"
  error: "#8a2024"
  supported: "#21633d"
  inferred: "#1d5273"
  focus: "#135da2"
typography:
  interface:
    fontFamily: "system-ui, -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif"
    fontSize: "14px"
    fontWeight: 400
    lineHeight: 1.45
  title:
    fontFamily: "system-ui, -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif"
    fontSize: "24px"
    fontWeight: 650
    lineHeight: 1.2
  evidence:
    fontFamily: "ui-monospace, SFMono-Regular, Consolas, 'Liberation Mono', monospace"
    fontSize: "13px"
    fontWeight: 400
    lineHeight: 1.6
rounded:
  base: "4px"
spacing:
  xs: "4px"
  sm: "8px"
  md: "12px"
  lg: "16px"
  xl: "24px"
  xxl: "32px"
components:
  badge:
    backgroundColor: "{colors.surface}"
    textColor: "{colors.ink}"
    rounded: "{rounded.base}"
    padding: "4px 8px"
  panel:
    backgroundColor: "{colors.surface}"
    borderColor: "{colors.border}"
    rounded: "{rounded.base}"
    padding: "16px"
---

# Design System: VERIDIR Evidence Docket

<!-- SEED: established from the approved evidence-docket direction before implementation; regenerate from shipped CSS. -->

## Overview

**Creative North Star: "The complete evidence docket."**
Every typed verdict points to an exact stored quote, source identity and audit context. Unknown, unavailable, degraded and model-inferred facts remain visibly different in text, not only color.

For runtime architecture (process, data ownership, job state machine and
request flow with Mermaid diagrams), see
[docs/architecture.md](docs/architecture.md). For installation, see
[docs/installation.md](docs/installation.md). This document owns visual
language only; it does not re-describe system components.

**Key Characteristics:**
- Three content-oriented columns: navigation, findings/evaluations, evidence/context.
- Thin separators, consistent compact spacing and direct technical headings.
- Ordinary forms, links, disclosure sections and native dialogs. No promotional page, animated demonstration or chatbot.
- Exact citation location expressed by `<mark>` plus a visible "Citation match" label, escaped before/after quote fragments and no reconstructed fuzzy slice.

## Colors

Muted neutral gray canvas and cool slate navigation keep the evidence central. Colors signal state only with accompanying words: amber Unknown, red Contradicted/Failed, green Grounded/Complete, blue Inferred. All text and controls must pass WCAG 2.2 AA contrast.

## Typography

Interface uses system sans 14px. Page titles 24px/650 weight. Evidence and stable identifiers use system monospace 13px preserving whitespace. Long strings wrap or overflow only inside their local reader area, never the document.

## Layout

Desktop uses left case navigation, center findings/evaluations, right source/evidence context. On tablet/phone navigation stacks in DOM order with no visual-only re-ordering. Gaps follow 4, 8, 12, 16, 24, 32px. list panels and forms remain bounded; evidence `<pre>` owns horizontal scrolling. No full-document sideways scrolling at 390px.

## Elevation & Depth

Flat surfaces with single-pixel borders and no decorative shadow, glow or gradient. Hierarchy derives from labels, headings and spacing.

## Shapes

Radius exactly 4px for panels, controls, badges and native dialog. Tables use real captions and headers with local overflow or stacked rows; disclosure metadata uses `<details>/<summary>`.

## Components

- **Verdict labels:** plain rounded badges including exact state text plus the same verbal category elsewhere in the row, never green "verified" substitution.
- **Evidence reader:** `<pre><code>` full raw window, exact `<mark>` quote, source/host/window/line/time labels. Missing evidence explains that it is unavailable and does not invent a position.
- **Job status:** only active cards poll every two seconds via vendored HTMX and stop on HTTP 286. Script-free GET returns actual state and a manual Refresh status link.
- **Review history:** separate append-only human annotations, explicit decision/comment/author/revision, with no alteration to verdict or evidence.
- **Source metadata:** host, source, line/time coordinates and audit lineage shown with semantic `<details>`.

## Do's and Don'ts

### Do:
- **Do** resolve citations with a real case+snapshot+source+window locator.
- **Do** present type, scope, integrity and review states in words.
- **Do** preserve full original evidence as text and escape it before display.
- **Do** keep the full non-JavaScript workflow operational.
- **Do** put focus on first invalid control or native dialog safe action with heading and Escape behavior.

### Don't:
- **Don't** summarize unknowns as success, absence globally, accuracy or precision.
- **Don't** add unsolicited color-coding without labels, gradients, hero sections, decorative icons, marketing statistics or animated background effects.
- **Don't** add inline scripts/styles, CDN links, raw HTML templating or generalized chats.
- **Don't** let status pills be the only difference between supported/inferred/unknown states.
