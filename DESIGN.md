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
- **Vulnerability confidence (VUL-11…20):** `.confidence-chip` is a second chip next to severity, never a replacement. Five levels, each text plus shape plus colour from existing tokens (`level-confirmed` circle on `--ok`, `level-likely` shield on `--medium`, `level-tentative` triangle on `--warn`, `level-unverifiable` bar on `--neutral`, `level-false_positive` dashed outline with a cross and struck-through text). The drawer shows the chip with its rule code and a plain reason, the evidence-source table, the vulnerability history timeline (`.runtime-timeline`) and the "Qayta tekshirish" action (dialog with its own authorisation and, for template findings, the V2 permission choice; result in `.runtime-retest-result`). The page-wide stale-base notice is a `.runtime-banner.warn` under every page header; Settings → Bilim has the stale threshold, the Nuclei path and hash fields, and the V2 written-permission list and form. The Findings page ends with the internal web service table and its "Qamrab olinmagan" list. No new colours, fonts or assets.
- **Login:** full-window two-pane screen. Left: statement, factual local-service details and a decorative radar motif (rings and sweep only, `aria-hidden`, no data points). Right: bracketed form frame with password reveal, Caps Lock warning, inline error and a busy state on submit.
- **Working pages:** every page head carries a mono area eyebrow (`// AUDIT`, `// TARMOQ`, `// NATIJA`, `// TIZIM`); panels use the corner brackets in the dark theme; table headers are small uppercase labels; compliance totals use the display numerals. Structured check evidence opens from a "Dalilni ko‘rish" disclosure instead of filling the table; long audit scopes are shortened with the full value in the tooltip.
- **Detected network:** `.runtime-netsuggest` sits in the same grid cell as the field it fills (`.runtime-field-group` in Settings → Umumiy, directly under the right-hand default-scope input; in the audit dialog directly under the scope textarea), so Tab goes input then chip. Each chip (`.runtime-net-pick`) is a quiet mono-eyebrow button with an accent left border and a 44px target. The helper line names the field it fills. Virtual and too-large networks are tagged, warnings use `--warn-text`. It is a suggestion, never a result, and the text says so plainly.
- **Other pages after the usability pass:** the radar centre reads "20 qurilma" (the count is devices, the source is in the eyebrow); the Auditlar table shows the device count instead of the internal id (the id stays in the tooltip); findings show the confidence in words and keep ids in the tooltip; compliance lists failures first, can be filtered by result and explains the four numbers; the finding panel explains each status, marks the evidence/note/expiry fields required for the statuses that need them and shows the device address once; the device drawer history is a table with the raw record under "Xom ma’lumot"; audit device reasons wrap to two lines instead of being cut.
- **Targets and keyboard:** checkboxes are at least 24 × 24 px; radar dots that carry findings are focusable buttons (Enter/Space opens the device).

## Forms and data entry

A usability pass over every page added one set of form patterns. They live in `src/desktop-runtime.js` (helpers `field`, `secretInput`, `filePicker`, `group`, `validationText`, `showFieldError`, `decorateForms`) and `src/desktop-runtime.css` (section "Forms").

- **Required marker and legend:** `field()` adds a red `*` to the label of a required control (read from the markup), and `decorateForms()` adds one line "* — to‘ldirish shart bo‘lgan maydon" above the buttons when a form has one. Optional fields say "· ixtiyoriy" in the label. Rules that depend on another choice (credential kind, finding status) toggle `required` and the marker with `markRequired()`, then call `dropStaleErrors()` so a message under a field that is no longer required disappears.
- **Validation in Uzbek, under the field:** the browser still decides what is valid (required, min/max, length), so no server rule changes. A capture-phase `invalid` listener cancels the English bubble, writes `small.field-error` (`role="alert"`, linked with `aria-describedby`, `aria-invalid="true"`, critical border) under the control and focuses the first invalid one (the focus is queued as a macrotask so the guard holds while the browser fires every `invalid` event; a collapsed `<details>` group around the control is opened first). Errors clear while typing; a non-empty invalid value is also reported on blur. Confirm-password fields carry `data-match` and use `setCustomValidity`, so "Parollar bir xil emas." appears next to the field. Server messages still go to `#runtimeFormError` at the bottom.
- **Grouped forms:** `fieldset.runtime-group` with a mono uppercase legend splits long forms (new audit, Settings → Umumiy, policy, credential). Groups are flat, not boxed: the legend is aligned with the labels below it, with 18px above the group and 10px between legend and first label (the selector is as specific as the `.real-runtime fieldset` reset, otherwise the margins would not apply). Advanced values stay in `.runtime-details`, closed by default, with a summary that says why they can stay untouched. Every field has a one-line hint with the allowed range or an example.
- **Pickers instead of free text:** `.pick-chip` toggle buttons (`aria-pressed`) fill the port list (`port-toggle`), the expiry (`expiry-preset`: 1 soat … 7 kun), the finding due date (`due-preset`, the first chip is the recommended days from the risk result) and requirement check codes (`token-toggle`). The text field stays the source of truth and is still editable; chips only reflect it. A sentence under the expiry states what happens when it passes. `.pick-chip` is separate from the topology filter `.chip` (which draws a line-through when off).
- **Password fields:** `secretInput()` = `.input-affix` with a reveal button (`toggle-password`), used wherever a password or key is typed.
- **File fields:** `filePicker()` shows a Uzbek "Fayl tanlash" button and the chosen name and size. The real `<input type="file">` is laid over it with `opacity:0`, so `required`, `accept`, keyboard and drag-and-drop keep working; the focus ring is drawn on `.file-pick:focus-within`.
- **Destructive actions:** the submit button of retention clean-up, restore, delete credential and delete requirement is `.primary.danger` (critical colour, own glow in dark, AA text in light). Wording says exactly what is lost or kept.
- **Date and time inputs:** `color-scheme` follows the theme, so the calendar icon is visible in the light theme. Times are shown in the browser's local time with a plain-language sentence beside them.

## Settings pages

- **Siyosat va mezonlar** keeps the JSON editors, now inside "Ilg‘or" `details`. Above them: a policy form (name, remediation days per severity, optional platform thresholds with their allowed ranges, the optional network and Windows groups, notes) that rebuilds the document with `buildPolicyDocument()` and keeps every field it does not show (asset criticality, allowed services, forbidden software, exclusions, unknown future fields). The service raises the policy version on every save and the page says so. A compliance list shows each organisation requirement with its linked check codes and opens an add/edit dialog; an unlinked requirement is labelled as staying "Tekshirilmagan". The optional «Windows xavfsizlik sozlamalari siyosati» group (WIN-19 … WIN-32) uses only existing patterns: one select (USB policy), six one-entry-per-line code textareas with their count and length limits, three number fields with the same ranges the service enforces, and two `runtime-check` toggles; every field has a one-line hint and an empty field means "not judged". The tables `windowsHardeningListFields`, `windowsHardeningNumberFields`, `windowsHardeningFlags` and `windowsUsbChoices` live inside the tested form-builder region of `src/desktop-runtime.js`. The 316-row technical-requirements catalogue is a filterable table (search and status); the status words are the real `implementation` values, the "Qabul sinovi" column shows "Tasdiqlanmagan" while `validated` is false, and filtering redraws only that table so unsaved form input is never lost.
- **Settings tabs and panels (SET-01 … SET-21):** the tab bar wraps (`.runtime-settings-tabs`, `flex-wrap`) instead of scrolling sideways, because nine tabs with these labels do not fit one row at 1366 px and a hidden scrollbar hides the last ones. Panel markup is built by `src/settings-panels.js` from existing patterns only: `fieldset.runtime-group`, `.runtime-field`, `.runtime-check` (grid `.runtime-check-grid`), `.runtime-banner`, `.runtime-kv`, data tables and buttons; no new colours or assets. Destructive or hard-to-undo steps (retention delete, legal-hold release, policy restore, exception revoke) go through the shared dialog with a reason field (min. 5 characters) or checkboxes and a live list of what still blocks the button (`.runtime-blockers`, `aria-live="polite"`). The retention dry-run states first that nothing was deleted; the log is shown as «o‘chirilmaydi». Licence states use `.runtime-banner` error, warn or ok and always show text next to colour. The report logo preview sits on a white tile (`.runtime-logo-preview`) in both themes because reports are printed on white. Personal theme choice (browser) beats the organisation default and a "reset" button says so.
- **Zaxira va jurnal:** log actions are translated with the raw code kept as small mono text, empty details show "—", key/value details are shortened with the full text in `title`, and the list shows the latest 50 with a "Yana 50 ta" button.
- **Muvofiqlik filter:** `checkGroup()` sorts a check into `failed`, `pass`, `na` (Qo‘llanilmaydi) or `other` (everything else: unknown, observed, not checked, permission denied, truncated, duplicate, invalid, error). Only the exact outcomes `pass`, `passed` and `compliant` count as pass. The option counts equal the stat cards above the table; the `na` option appears only when such rows exist.
- **Plain-language mapper:** `plain()` replaces a few English terms that the service puts into check titles, events, module names and errors ("Scope" → "Doira", "read-only" → "faqat o‘qish uchun", "Offline advisory mosligi", "public key"). It is applied to check titles, names and reasons, device coverage reasons, module labels and reasons, events and errors. It changes display text only, never evidence or status.

## Motion

Micro 140ms, component 220ms, layout 260–300ms: sidebar collapse, tab underline, menus, dialogs and drawers, count-up, donut and bars, topology zoom, timeline entries, skeleton on first load. `motion-off` and reduced-motion disable all of it.

## Fidelity checks

- `node scripts/build.mjs` embeds fonts and CSS and rejects external runtime resources.
- Visual checks in both themes at 1280 × 800, 1366 × 768 and 1920 × 1080: login, home, inventory, device drawer, findings, audit workspace, topology, settings.
- Chromium 83 receives `.runtime-gap-fallback` margins where flex `gap` is unavailable.
