---
product: ARKON Desktop
version: "2.0"
authority: this document and src/styles.css tokens
reference_status: user-requested redesign (2026-12-08)
historical_reference: design/approved-reference.png (v1.3, fixed 1672 × 941 artboard)
viewport_behavior: css-grid-shell
layouts:
  wide: ">= 1200px — 248px sidebar with labels"
  compact: "760–1199px — 72px icon rail"
  narrow: "< 760px — off-canvas drawer (supported, not a product priority)"
font:
  family: Open Sans
  weights: [400, 600, 700]
  delivery: embedded-local-assets
  base_size: 14px
tokens:
  color:
    bg: "#070E1C"
    rail: "#091224"
    surface: "#0D1930"
    surface_2: "#12213D"
    surface_3: "#182A4A"
    field: "#0A1528"
    border: "#1C2E50"
    border_strong: "#2A4069"
    text: "#EAF0FA"
    text_2: "#A8B8D3"
    text_3: "#8394B3"
    accent: "#3D6BF5"
    accent_hover: "#5580FF"
    accent_text: "#8FB0FF"
    critical: "#F2667E"
    high: "#F59E4C"
    medium: "#E3BF48"
    low: "#4C9BFF"
    ok: "#34C77B"
    neutral: "#7186AA"
  radius: {small: 6px, default: 10px, large: 14px}
  motion: {fast: 140ms, normal: 220ms, easing: "cubic-bezier(.2,.7,.2,1)"}
---

# ARKON Desktop design system v2

## Source of truth

The user asked for a full enterprise redesign of every page on 2026-12-08. That request replaces the v1.3 fixed artboard (`design/approved-reference.png`), which is kept only as history. Tokens live on `:root` in `src/styles.css`. Every component uses them; new hex values are not introduced in components.

Unchanged from v1.3: the dark navy identity, embedded Open Sans, the left navigation order, the Uzbek Latin copy and the home section order (header, 4 metrics, device groups + risk, priority findings). All runtime IDs, `data-real-*` hooks and business logic are unchanged.

## Shell

- `#stage` is a CSS grid: sidebar, top context bar (56px), scrolling workspace and a 30px status bar. `#stageScroll` and `#viewport` remain as plain wrappers. `scaleStage()` sets `html[data-layout]` and fits the device chart; it never transforms the stage.
- The fake window title bar was removed. The native frame provides window controls.
- Navigation: 40px rows. The active item uses `accent_soft` with a 3px accent bar. In the compact rail, labels are clipped visually but remain accessible names, and `title` provides the tooltip.
- `#home` and `#detail` each scroll on their own. Content width is capped at 1640px.

## Components

- **Buttons:** 36px default and 40px for primary page actions. Variants are `primary`, neutral, `text-button` and `icon-button`. Every button has hover, active (1px press) and `:focus-visible` ring states.
- **Inputs:** 40px fields on `field`, an accent border plus a 3px ring on focus, a custom chevron on `select`, and a search icon in the first toolbar field.
- **Metric cards:** order is label, value, detail. Each card has a tinted icon tile. Numeric values count up from the previous value in 650ms.
- **Device groups:** a 700 × 270 coordinate drawing fitted to the panel width (scale 0.6–1.2). Below 600px panel width it switches to a two-column list. Links show a slow dashed flow. Hovering a node highlights its link (`:has`, progressive).
- **Risk panel:** an SVG donut (r 47, 2px gaps) linked to the severity rows. Hovering or focusing a row or segment highlights both and updates the centre value. Clicking a segment triggers the row's existing filter action.
- **Tables:** 12px muted headers, sticky inside scroll areas, 12–14px cell padding and a row hover tint. The empty state has an icon. On narrow screens, runtime tables become labelled cards (`td[data-label]`).
- **Badges:** pill shapes. Severity uses tinted backgrounds with high-contrast text. Status badges have a leading dot, and `running` pulses.
- **Dialogs:** a 600–640px surface with a sticky header and a sticky footer for form actions. The device dialog is a right-side drawer (880px). The locked login dialog shows as a centred card on an opaque background.
- **Toast:** above the status bar, with an accent dot and a slide-in.
- **Settings and audit tabs:** an underline style with a 2px accent.

## Motion

Motion covers page enter (260ms fade/rise), dialog and drawer open/close, the toast slide-in, count-up metrics, donut and bar growth, the audit progress sheen, pulsing running indicators and skeleton shimmer while the first overview loads (`#home.is-loading`). Turning off the "Interfeys animatsiyalari" setting (`motion-off`) or the system reduced-motion preference disables all of it. Shadows appear only on overlays. Gradients are limited to the skeleton shimmer and the progress sheen.

## Fidelity checks

- Contrast: body text and secondary text meet WCAG AA on `surface`. White text on `accent` buttons is about 4.6:1.
- Build: `node scripts/build.mjs` embeds fonts and CSS and rejects external runtime resources.
- Visual checks: 1600 × 900 and 1280 × 800 for the desktop pages, the login, the device drawer and the audit workspace. Chromium 83 receives `.runtime-gap-fallback` margins where flex `gap` is unavailable.
