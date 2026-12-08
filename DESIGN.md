---
product: ARKON Desktop
version: "3.2"
authority: this document and src/styles.css tokens
reference_status: user-requested complete redesign (2026-12-08, second brief)
historical_reference: design/approved-reference.png (v1.3, fixed 1672 × 941 artboard)
viewport_behavior: css-grid-shell
themes: [dark (radar, default), light (cold paper)]
layouts:
  wide: ">= 1200px — 232px sidebar, collapsible to a 56px rail"
  compact: "760–1199px — rail by default"
  narrow: "< 760px — off-canvas drawer (supported, not a product priority)"
font:
  ui: Inter 400/500/600/700 (family `Arkon`)
  display: Rajdhani 600/700 (family `ArkonDisplay`) — headings and large figures
  mono: JetBrains Mono 400/500 (family `ArkonMono`) — IP, MAC, identifiers
  delivery: embedded woff2 from assets/fonts, OFL licences shipped alongside
  base_size: 14px
tokens:
  dark: {bg: "#05080D", rail: "#04070B", surface: "#071018", surface_2: "#0B1822", surface_3: "#12242F", border: "#123040", text: "#D7F6FF", text_2: "#9FD3E0", text_3: "#6FA3B3", accent: "#12E6FF", critical: "#FF3D71", high: "#FF9F43", medium: "#4CC9FF", low: "#3DFFA8", warn: "#FFD166", radius: "2/3/4px"}
  light: {bg: "#F3F5F9", rail: "#E9EDF5", surface: "#FFFFFF", surface_2: "#F6F8FC", border: "#E0E6EF", text: "#1D2B44", text_2: "#4F5C73", text_3: "#65718A", accent: "#4161E4", critical: "#C2506A", high: "#C8693D", medium: "#5D76CF", low: "#3D9A7C", warn: "#B98A2B"}
  severity: {critical: triangle, high: diamond, medium: circle, low: bar}
  radius: {small: 5px, default: 8px, large: 12px}
  motion: {fast: 140ms, normal: 220ms, slow: 300ms, easing: "cubic-bezier(.2,.7,.2,1)"}
---

# ARKON Desktop design system v3

## Source of truth

The user asked for a complete UI/UX transformation on 2026-12-08 ("not a UI polish task"). It replaces v2. Tokens live on `:root` and `:root[data-theme="light"]` in `src/styles.css`; components use tokens only. `html[data-theme]` and `html[data-nav]` are applied by an inline head script before first paint and stored in `localStorage` (`arkon-theme`, `arkon-nav`).

Unchanged: all runtime IDs, `data-real-*` hooks, permission checks, audit logic and the Uzbek Latin copy conventions. The backend still replaces the exact `<html lang="uz">` tag.

## Identity

The dark theme is the "Radar" identity: a near-black field with a faint grid, one cyan signal colour, sharp corners, corner brackets on home panels, and glow reserved for live signals (critical and high dots, the main figure, the primary button). The light theme keeps the cold-paper palette with rounded corners and no glow. Severity hues (pink-red, orange, blue, green) are read-only signals; `--warn` amber is reserved for limited or paused states, never for a severity. One indigo-blue accent, cyan only for search matches and network nodes. No gradients except the skeleton shimmer and the progress sheen; shadows only on overlays. The light theme has its own values rather than an inversion.

## Shell

- `#stage` grid: sidebar, 48px context bar, scrolling workspace, 26px status bar.
- Sidebar groups: Umumiy, Audit, Tarmoq, Natija; settings and licence at the bottom. Collapsing keeps accessible names and shows CSS tooltips from `data-tip`.
- Context bar: sidebar toggle, organisation, breadcrumb, service state, theme toggle, notifications, user menu (`details.menu`).

## Screens

- **Home (Atlas):** rendered by `src/atlas.js` from a model, shared by demo and runtime. Row 1: the "Kuzatuv markazi" radar — each group (by type, /24 subnet or worst severity) owns a sector sized by the square root of its device count; every device is a dot coloured by its worst active finding and placed nearer the centre the worse it is, at a position derived from a hash of its name and address so it stays put between refreshes; up to six critical or high devices carry a name tag; above 320 devices the ones without findings are not drawn and the legend says so. The sweep is decorative, runs only in the dark theme and stops under reduced motion. The selected group, chips and coverage ring sit under the radar with the note that position never means distance or cabling. Beside it: actions, the active-findings figure with a severity bar and four stat buttons, and the "Birinchi navbatda" queue. Row 2: the device heat grid (one cell per device, capped at 280 with the worst first), the process rail built from stored audit state, and "Navbatdagi ishlar" items that appear only when their condition is true. Row 3: findings by type, riskiest devices, earlier audits. Everything navigates to its filtered page or opens the device or finding. No trends, no invented coverage: import-only evidence shows live coverage as "—".
- **Audit workspace:** one flow. A live line names the device being checked or the running stage; on completion it becomes a summary. Devices show why coverage is limited, modules show their reason, the journal is a timeline. Imports are titled "Import natijasi" and never count as checked.
- **Inventory:** dense single-line rows, type icons, monospace addresses, sortable headers (`th[aria-sort]`), a column chooser stored in `arkon-inventory-columns`, sticky header.
- **Device details:** a 760px right drawer with tabs — Umumiy, Port va xizmatlar, Tekshiruvlar, CVE nomzodlari, Topilmalar, Kuzatuv tarixi — and grouped key-value lists.
- **Topology:** a pan/zoom map. Devices sit in dashed logical groups (by type or by /24 address prefix). Links are dashed and mean "logical group"; the legend states that cables, switch ports and routes are not drawn because they are not verified. Search, type filters, zoom, fit, fullscreen, keyboard panning, selection card.
- **Findings:** severity is text plus shape plus colour; sortable table; detail drawer with evidence, recommendation, contextual risk and workflow.
- **Login:** full-window two-pane screen. Left: statement, factual local-service details and a decorative radar motif (rings and sweep only, `aria-hidden`, no data points). Right: bracketed form frame with password reveal, Caps Lock warning, inline error and a busy state on submit.
- **Working pages:** every page head carries a mono area eyebrow (`// AUDIT`, `// TARMOQ`, `// NATIJA`, `// TIZIM`); panels use the corner brackets in the dark theme; table headers are small uppercase labels; compliance totals use the display numerals. Structured check evidence opens from a "Dalilni ko‘rish" disclosure instead of filling the table; long audit scopes are shortened with the full value in the tooltip.
- **Detected network:** `.runtime-netsuggest` sits in the same grid cell as the field it fills (`.runtime-field-group` in Settings → Umumiy, directly under the right-hand default-scope input; in the audit dialog directly under the scope textarea), so Tab goes input then chip. Each chip (`.runtime-net-pick`) is a quiet mono-eyebrow button with an accent left border and a 44px target. The helper line names the field it fills. Virtual and too-large networks are tagged, warnings use `--warn-text`. It is a suggestion, never a result, and the text says so plainly.
- **Targets and keyboard:** checkboxes are at least 24 × 24 px; radar dots that carry findings are focusable buttons (Enter/Space opens the device).

## Motion

Micro 140ms, component 220ms, layout 260–300ms: sidebar collapse, tab underline, menus, dialogs and drawers, count-up, donut and bars, topology zoom, timeline entries, skeleton on first load. `motion-off` and reduced-motion disable all of it.

## Fidelity checks

- `node scripts/build.mjs` embeds fonts and CSS and rejects external runtime resources.
- Visual checks in both themes at 1280 × 800, 1366 × 768 and 1920 × 1080: login, home, inventory, device drawer, findings, audit workspace, topology, settings.
- Chromium 83 receives `.runtime-gap-fallback` margins where flex `gap` is unavailable.
