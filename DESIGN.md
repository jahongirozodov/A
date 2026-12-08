---
product: ARKON Desktop
version: "3.0"
authority: this document and src/styles.css tokens
reference_status: user-requested complete redesign (2026-12-08, second brief)
historical_reference: design/approved-reference.png (v1.3, fixed 1672 × 941 artboard)
viewport_behavior: css-grid-shell
themes: [dark (graphite, default), light]
layouts:
  wide: ">= 1200px — 232px sidebar, collapsible to a 56px rail"
  compact: "760–1199px — rail by default"
  narrow: "< 760px — off-canvas drawer (supported, not a product priority)"
font:
  ui: Inter 400/500/600/700 (family `Arkon`)
  mono: JetBrains Mono 400/500 (family `ArkonMono`) — IP, MAC, identifiers
  delivery: embedded woff2 from assets/fonts, OFL licences shipped alongside
  base_size: 14px
tokens:
  dark: {bg: "#0D0E10", rail: "#0A0B0C", surface: "#141618", surface_2: "#1A1D20", surface_3: "#23272B", border: "#23262A", text: "#ECEEF1", text_2: "#A3AAB4", text_3: "#7F8791", accent: "#2B6DE0", cyan: "#35BFD6"}
  light: {bg: "#F4F5F6", rail: "#ECEDEF", surface: "#FFFFFF", surface_2: "#F3F4F6", border: "#E1E4E8", text: "#14171A", text_2: "#4A525C", text_3: "#68707B", accent: "#2360D4"}
  severity: {critical: triangle, high: diamond, medium: circle, low: bar}
  radius: {small: 5px, default: 8px, large: 12px}
  motion: {fast: 140ms, normal: 220ms, slow: 300ms, easing: "cubic-bezier(.2,.7,.2,1)"}
---

# ARKON Desktop design system v3

## Source of truth

The user asked for a complete UI/UX transformation on 2026-12-08 ("not a UI polish task"). It replaces v2. Tokens live on `:root` and `:root[data-theme="light"]` in `src/styles.css`; components use tokens only. `html[data-theme]` and `html[data-nav]` are applied by an inline head script before first paint and stored in `localStorage` (`arkon-theme`, `arkon-nav`).

Unchanged: all runtime IDs, `data-real-*` hooks, permission checks, audit logic and the Uzbek Latin copy conventions. The backend still replaces the exact `<html lang="uz">` tag.

## Identity

Neutral graphite surfaces, one restrained blue accent, cyan only for search matches and network nodes. No gradients except the skeleton shimmer and the progress sheen; shadows only on overlays. The light theme has its own values rather than an inversion.

## Shell

- `#stage` grid: sidebar, 48px context bar, scrolling workspace, 26px status bar.
- Sidebar groups: Umumiy, Audit, Tarmoq, Natija; settings and licence at the bottom. Collapsing keeps accessible names and shows CSS tooltips from `data-tip`.
- Context bar: sidebar toggle, organisation, breadcrumb, service state, theme toggle, notifications, user menu (`details.menu`).

## Screens

- **Home:** a single KPI band (not four cards) with segmented bars built only from stored data; a 12-column grid with the risk donut, the latest audit or import, priority findings and a device-type bar list. Every element navigates to its filtered page. No trends are drawn because no history series exists.
- **Audit workspace:** one flow. A live line names the device being checked or the running stage; on completion it becomes a summary. Devices show why coverage is limited, modules show their reason, the journal is a timeline. Imports are titled "Import natijasi" and never count as checked.
- **Inventory:** dense single-line rows, type icons, monospace addresses, sortable headers (`th[aria-sort]`), a column chooser stored in `arkon-inventory-columns`, sticky header.
- **Device details:** a 760px right drawer with tabs — Umumiy, Port va xizmatlar, Tekshiruvlar, CVE nomzodlari, Topilmalar, Kuzatuv tarixi — and grouped key-value lists.
- **Topology:** a pan/zoom map. Devices sit in dashed logical groups (by type or by /24 address prefix). Links are dashed and mean "logical group"; the legend states that cables, switch ports and routes are not drawn because they are not verified. Search, type filters, zoom, fit, fullscreen, keyboard panning, selection card.
- **Findings:** severity is text plus shape plus colour; sortable table; detail drawer with evidence, recommendation, contextual risk and workflow.
- **Login:** full-window two-pane screen with factual local-service details and a password reveal button.

## Motion

Micro 140ms, component 220ms, layout 260–300ms: sidebar collapse, tab underline, menus, dialogs and drawers, count-up, donut and bars, topology zoom, timeline entries, skeleton on first load. `motion-off` and reduced-motion disable all of it.

## Fidelity checks

- `node scripts/build.mjs` embeds fonts and CSS and rejects external runtime resources.
- Visual checks in both themes at 1280 × 800, 1366 × 768 and 1920 × 1080: login, home, inventory, device drawer, findings, audit workspace, topology, settings.
- Chromium 83 receives `.runtime-gap-fallback` margins where flex `gap` is unavailable.
