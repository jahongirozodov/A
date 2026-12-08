---
product: ARKON Desktop
version: "1.3"
authority: design/approved-reference.png
reference_status: user-approved
reference_size:
  width: 1672
  height: 941
viewport_behavior: uniform-scale-entire-desktop
font:
  family: Open Sans
  weights: [400, 600, 700]
  delivery: embedded-local-assets
tokens:
  color:
    page: "#051126"
    sidebar: "#02051E"
    titlebar: "#112144"
    toolbar: "#081530"
    panel_top: "#0F1F3C"
    panel_body: "#0C1D3D"
    panel_deep: "#09152D"
    table: "#09172F"
    footer: "#0D1A31"
    text: "#FFFFFF"
    text_secondary: "#B8C9EC"
    text_accent: "#8BC3FF"
    border: "#2D466D"
    border_bright: "#3D537B"
    primary_blue: "#467AFA"
    primary_violet: "#4631D0"
    navigation_blue: "#5752D6"
    navigation_violet: "#2E29B0"
    risk_track: "#263454"
    critical: "#F87F94"
    high: "#F6A75E"
    medium: "#F8D672"
    low: "#479EFD"
    online: "#41C566"
  radius:
    panel: 15
    navigation: 11
    node: 14
    selected_row: 8
  spacing:
    sidebar_width: 263
    titlebar_height: 36
    toolbar_height: 44
    footer_height: 44
    content_left: 26
    content_right: 16
    card_gap: 13
    panel_gap: 14
    lower_panel_gap: 15
  typography:
    page_heading: 38
    panel_heading: 28
    metric_value: 38
    primary_action: 22
    page_subtitle: 21
    navigation: 20
    body: 18
    supporting: 17
    footer: 16
---

# Approved design specification

## Source of truth

`design/approved-reference.png` is the user-approved visual authority. The design is a dark navy desktop application with restrained blue/violet gradients, four metric cards, a flat network canvas, a risk panel, and a compact findings table. Earlier neon globe/server concepts and earlier table-dominated layouts were discarded.

This specification records manual measurements from the approved raster. Boundaries may vary by approximately 2 px because of antialiasing and generated-image irregularities. Color samples describe the reference; subtle gradients should interpolate between the listed tokens rather than turn every surface into a flat fill.

## Desktop geometry

The coordinate origin is the upper-left corner of the **1672 × 941 px** desktop.

| Element | X | Y | Width | Height |
|---|---:|---:|---:|---:|
| Title bar | 0 | 0 | 1672 | 36 |
| Sidebar | 0 | 36 | 263 | 861 |
| Organization/status toolbar | 263 | 36 | 1409 | 44 |
| Main content | 263 | 80 | 1409 | 817 |
| Footer | 0 | 897 | 1672 | 44 |
| Heading block | 297 | 94 | about 600 | 57 |
| Yangi audit | 1275 | 100 | 202 | 50 |
| Hisobot | 1492 | 101 | 158 | 47 |
| Four-card metric region | 289 | 171 | 1365 | 107 |
| Network panel | 289 | 290 | 883 | 350 |
| Risk and audit panel | 1186 | 290 | 470 | 350 |
| Findings panel | 289 | 655 | 1367 | 226 |

The topology/risk width ratio is approximately 65:35. Preserve this emphasis. The reference metric cards have minor width variation; the important constraints are their shared 107 px height, small 12–13 px gutters, and common overall row width.

The active sidebar item is approximately **x11, y144, 240 × 50 px**. Other items follow a roughly 50 px cadence. Navigation text starts at x88, with line icons around x39–62. Branding begins at x29, y65. The settings divider is around y722, settings around y758, and the license block around y829–854.

## Scaling

Keep a single 1672 × 941 design coordinate system. On narrow viewports, scale that entire desktop uniformly. Preserve aspect ratio, section order, sidebar presence, network-node positions, and the table. Do not introduce a separate responsive composition or independently shrink fonts. Ensure scaled controls remain actionable and dialog content remains reachable.

The Windows host supplies the title bar. The embedded artboard starts at the organization toolbar and fits its 1672 × 905 content area to the available width and height. When the window is taller, the sidebar and workspace extend down to meet the footer at the bottom.

## Typography

Use project-local **Open Sans 400, 600, and 700**, embedded into the built HTML. Keep the bundled font license with the source assets. Open Sans at the 38 px heading size gives an approximately **340.4 px** measured heading width for “Tarmoq xavfsizligi”, matching the approved composition closely. Do not switch back to the older PT Sans treatment.

Use 38 px/700 for the main heading and metric values; 27–28 px/700 for panel headings; 22 px/600–700 for the primary action; 21 px for the page subtitle; 20 px for navigation and metric labels; 18 px for table rows, node labels, and most body text; and 16–17 px for supporting text. The sidebar wordmark uses approximately 26 px, with ARKON bold and Desktop regular. Node counts use approximately 26 px/600.

Avoid reducing the interface to tiny dashboard text. The reference intentionally gives ordinary labels enough visual size to read at its desktop dimensions.

## Network canvas

Use semantic data to render five flat endpoint cards and one central hub. Icons and links may be inline SVG. The approved raster is a reference asset; it must not serve as the rendered interface or as an external decorative paint layer.

| Node | X | Y | Width | Height | Count |
|---|---:|---:|---:|---:|---:|
| Serverlar | 359 | 382 | 236 | 68 | 18 |
| Tarmoq qurilmalari | 359 | 485 | 236 | 69 | 27 |
| Asosiy tarmoq | 677 | 417 | 128 | 113 | — |
| Ishchi stansiyalar | 879 | 343 | 252 | 67 | 147 |
| Kamera / NVR | 883 | 429 | 250 | 67 | 14 |
| Printer / IoT | 881 | 517 | 251 | 66 | 48 |

Endpoint cards have thin blue borders, dark navy gradients, pale-blue outline icons, white text, lower-right counts, and small upper-right status dots. Thin curved violet links meet small illuminated connector points. The center hub carries the strongest blue/violet glow in this panel.

A faint dotted blue wave may decorate the lower canvas. Keep it behind the nodes and legend. The lower sidebar also carries a subdued sweeping blue/violet ribbon around y540–675. Neither decoration should become a globe, a server photograph, or an oversized neon object.

## Risk panel and findings

The risk panel shows four rows with approximately 272 × 13 px tracks. Approximate fill widths are 44, 109, 188, and 216 px for critical, high, medium, and low. Counts are right-aligned. A divider around y517 separates the risk summary from the completed-audit block; the completion bar uses the blue/violet primary gradient.

The findings panel shows three rows, with header and row content aligned to consistent columns. The first row has a translucent indigo selection fill, a blue border, and an 8 px radius. Severity badges use muted colored fills; status icons use simple colored outlines. The row contents are:

| Daraja | Topilma | Qurilma | Holat |
|---|---|---|---|
| Kritik | Ortiqcha administrator huquqi | DC-01 | Ochiq |
| Yuqori | Antivirus faol emas | WS-118 | Ochiq |
| O‘rta | Xavfsizlik yangilanishlari eskirgan | FILE-SRV | Jarayonda |

## Fidelity checks

Review at 1672 × 941 first, then confirm uniform scaling on a phone viewport. Check shell dimensions, panel proportions, four-card alignment, flat topology placement, readable Open Sans text, restrained gradients, selected finding treatment, and absence of clipping. Optional DomainAdmin belongs within the audit workflow or finding details without adding a competing dashboard section. SCADA/ASUTP content is out of scope.

Visual assessment for this handoff used the approved reference manually. A CLI context lookup was blocked by automatic approval review because it required network access; do not describe that lookup as completed or infer unavailable external design guidance.

## v1.4 audit workspace

Mode: Operate. This surface extends the approved navy shell, Open Sans and existing control vocabulary. It does not replace the approved dashboard. `src/audit-view.js` presents a selected snapshot; `src/audit-workspace.css` defines the layout.

The audit surface has a 205 px overview with phase, scope, active duration, progress, four sequential steps, coverage totals and controls. A 418 px results area below contains a searchable device/finding table and a 324 px right panel for module statuses and the event journal. Both long result lists and the journal scroll internally. The entire desktop retains uniform phone scaling; dialogs use the actual viewport.

Use one automatic audit flow. During pause, in-progress rows say “Pauzada”; after early stop they say “Tekshirilmagan”. The underlying snapshot remains frozen for resume/history. Limited and unreachable outcomes remain distinct from checked devices. Keyboard arrows and Home/End switch result tabs, and row repaint preserves focus. A state announcement changes with meaningful phases/counts rather than every timer tick.
