"""REP-09: the observation map of an audit as SVG and PNG, drawn locally (no external renderer, no network, no web font).

The map shows what the audit observed and nothing else: one card per observed device, grouped by category, with the audit's observation point on top. A line
joins the observation point to a group; it means "observed by the auditor", never a physical link: no link between two devices is invented. A legend, the
audit's scope, source and date, the confidentiality marking and the snapshot hash are part of every map. Both formats are drawn from the same scene, so
they cannot differ.
"""
from __future__ import annotations

import base64
import io
import ipaddress
from html import escape

from .topology import BASIS_TEXT, KIND_LABELS, endpoint_label

CATEGORY_ORDER = ("server", "network", "workstation", "camera", "printer", "other")
CATEGORY_LABELS = {"server": "Serverlar", "network": "Tarmoq qurilmalari", "workstation": "Ishchi stansiyalar", "camera": "Kameralar", "printer": "Printerlar", "other": "Boshqa / noma’lum"}
STATUS = {"checked": ("To‘liq tekshirilgan", "#2fbf9b"), "limited": ("Cheklangan", "#e0b04a"), "unreachable": ("Javobsiz", "#e0735f")}
UNKNOWN_STATUS = "#8fa3b3"
MAX_PNG_SIDE = 20000
STYLES = {"title": (24, True, "#dfedf0"), "meta": (12, False, "#9fb4c3"), "ip": (16, True, "#d6f4ea"), "name": (13, False, "#c3d4de"), "group": (14, True, "#dfedf0"),
          "mark": (14, True, "#f1d48a"), "note": (12, False, "#b4c6d2")}
# The drawn link kinds: «unknown» has no second end on the map, so it is only listed. Colour and dash tell the kinds apart; the list below the map names them too.
LINK_STYLE = {"physical": ("#44b99c", False), "logical": ("#7aa7d6", True), "estimated": ("#e0b04a", True)}
MAX_LISTED_LINKS = 40
BACKGROUND, CARD, CARD_LINE, LINE = "#111e2b", "#1a2c3b", "#35505d", "#4d6b78"
CARD_W, CARD_H, GAP, MARGIN = 258, 112, 24, 42


def _ip_key(device):
    try:
        return (0, int(ipaddress.ip_address(str(device.get("ip")))), "")
    except ValueError:
        return (1, 0, str(device.get("ip") or ""))


ip_key = _ip_key  # the same order the map uses, for the technical report's topology table


def _group_of(device):
    value = str(device.get("category") or "")
    return value if value in CATEGORY_LABELS else "other"


def _columns(count):
    return 4 if count <= 80 else 6 if count <= 300 else 8


def _services(device):
    ports = [str(item.get("port")) for item in device.get("services", []) if isinstance(item, dict) and item.get("port") is not None]
    return ", ".join(ports) or "Servis dalili yo‘q"


def _text(value):
    return " ".join(str(value if value is not None else "—").split())


def build_scene(ctx) -> dict:
    """The drawing as a list of primitives (``rect``, ``text``, ``line``, ``image``) plus its size.

    ``ctx["tr"]`` (REP-10) translates the drawing's own texts before they are measured, so a longer translation moves the legend instead of overflowing it;
    without it the Uzbek drawing keeps its historical geometry."""
    tr = ctx.get("tr")
    translate = tr or (lambda value: value)
    devices = [item for item in ctx["devices"] if isinstance(item, dict)]
    run = ctx["snapshot"]
    view = ctx.get("topology") if isinstance(ctx.get("topology"), dict) else None
    links = [link for link in (view or {}).get("links", []) if isinstance(link, dict)]
    columns = _columns(len(devices))
    width = max(1200, 2 * MARGIN + columns * CARD_W + (columns - 1) * GAP)
    items = []

    def rect(x, y, w, h, fill, stroke=None, radius=8, dash=False):
        items.append(("rect", x, y, w, h, fill, stroke, radius, dash))

    def text(x, y, value, style, anchor="start", data=False):
        value = _text(value)
        if tr and not data:  # an address or a device name (``data``) belongs to the audit, it is not drawing text
            value = translate(value)
        items.append(("text", x, y, value, style, anchor))

    def line(points, color=LINE, dash=True):
        items.append(("line", points, color, dash))

    y = 30
    if ctx.get("logo"):
        from PIL import Image
        with Image.open(io.BytesIO(ctx["logo"])) as image:
            scale = min(150 / image.width, 44 / image.height)
            logo_w, logo_h = max(1, round(image.width * scale)), max(1, round(image.height * scale))
        items.append(("image", MARGIN, y - 4, logo_w, logo_h, ctx["logo"]))
        text(MARGIN + logo_w + 16, y + 20, ctx["organization"], "group")
        y += logo_h + 8
    else:
        text(MARGIN, y + 10, ctx["organization"], "group")
        y += 26
    marking = ctx.get("marking")
    if marking:
        text(width - MARGIN, 36, marking, "mark", "end")
    text(MARGIN, y + 24, "ARKON · Audit kuzatuv xaritasi", "title")
    meta = [f"Audit: {run.get('auditId') or '—'} · manba: {run.get('source') or '—'} · {len(devices)} ta kuzatilgan aktiv",
            f"Doira (scope): {_text(run.get('scope'))[:160] or '—'}",
            f"Audit sanasi: {str(run.get('finishedAt') or run.get('startedAt') or '—')[:19]} · xarita yaratilgan: {ctx['generatedAt'][:19]}"]
    if ctx.get("masking"):
        meta.append(ctx["masking"])
    for index, row in enumerate(meta):
        text(MARGIN, y + 52 + index * 20, row, "meta")
    y += 52 + len(meta) * 20 + 12
    # Legend: what the colours, the card and the line mean. A translated legend may need more than one row (the Uzbek one keeps a single row).
    legend_title, observer = translate("Shartli belgilar"), translate("Auditor kuzatuvi (fizik ulanish emas)")
    start = MARGIN + (max(170, round(38 + 9 * len(legend_title))) if tr else 170)
    limit = width - MARGIN
    entries = [(translate(label), color) for label, color in [*STATUS.values(), ("Holat noma’lum", UNKNOWN_STATUS)]]
    row, x = 0, start
    placed = []
    for label, color in entries:
        need = 24 + (7.4 if tr else 9) * len(label)
        if tr and x > start and x + need > limit:
            row, x = row + 1, start
        placed.append((x, row, label, color))
        x += 24 + 9 * len(label) + 28 if not tr else need + 28
    if tr and x + 50 + 7.4 * len(observer) > limit:
        row, x = row + 1, start
    link_kinds = [kind for kind in LINK_STYLE if any(link.get("kind") == kind for link in links)]
    extra = 26 if link_kinds else 0  # a second legend row only when the map draws evidenced links; without links the drawing keeps its historical geometry
    rect(MARGIN, y, width - 2 * MARGIN, 64 + row * 26 + extra, "#162636", CARD_LINE, 8)
    text(MARGIN + 14, y + 22, "Shartli belgilar", "group")
    for px, prow, label, color in placed:
        rect(px, y + 10 + prow * 26, 16, 16, color, None, 3)
        text(px + 24, y + 23 + prow * 26, label, "meta")
    line([(x, y + 18 + row * 26), (x + 40, y + 18 + row * 26)])
    text(x + 50, y + 23 + row * 26, "Auditor kuzatuvi (fizik ulanish emas)", "meta")
    if link_kinds:
        lx = start
        for kind in link_kinds:
            color, dashed = LINK_STYLE[kind]
            label = translate(KIND_LABELS[kind])
            line([(lx, y + 18 + (row + 1) * 26), (lx + 40, y + 18 + (row + 1) * 26)], color, dashed)
            text(lx + 50, y + 23 + (row + 1) * 26, KIND_LABELS[kind], "meta")
            lx += 50 + (7.4 if tr else 9) * len(label) + 28
        text(MARGIN + 14, y + 23 + (row + 1) * 26, "Bog‘lanishlar:", "group")
        text(MARGIN + 14, y + 50 + row * 26 + extra, "Karta: IP, nomi, kuzatilgan portlar, tekshiruv holati. Qurilmalar orasida faqat dalili bor bog‘lanishlar chiziladi; ularning ro‘yxati pastda.", "note")
    else:
        text(MARGIN + 14, y + 50 + row * 26, "Karta: IP, nomi, kuzatilgan portlar, tekshiruv holati. Qurilmalar orasidagi ulanishlar topilmagan va chizilmagan.", "note")
    y += 84 + row * 26 + extra
    observation = translate("Audit kuzatuv nuqtasi")
    box = max(220, round(36 + 10.5 * len(observation))) if tr else 220  # a longer translation widens its box; the Uzbek drawing keeps 220
    rect(width / 2 - box / 2, y, box, 44, "#205c57", "#44b99c", 8)
    text(width / 2, y + 28, "Audit kuzatuv nuqtasi", "ip", "middle")
    anchor_y = y + 44
    observer_point = (width / 2, y + 22)
    positions = {}
    cards_at = len(items)
    y += 44 + 34
    groups = {key: sorted([item for item in devices if _group_of(item) == key], key=_ip_key) for key in CATEGORY_ORDER}
    for key in CATEGORY_ORDER:
        members = groups[key]
        if not members:
            continue
        line([(width / 2, anchor_y), (width / 2, y - 14), (MARGIN + 6, y - 14), (MARGIN + 6, y + 4)])
        text(MARGIN + 18, y + 16, f"{CATEGORY_LABELS[key]} ({len(members)})", "group")
        y += 34
        for index, device in enumerate(members):
            cx = MARGIN + (index % columns) * (CARD_W + GAP)
            cy = y + (index // columns) * (CARD_H + 18)
            label, color = STATUS.get(str(device.get("status")), (_text(device.get("status")) if device.get("status") else "Holat noma’lum", UNKNOWN_STATUS))
            positions[str(device.get("id"))] = (cx + CARD_W / 2, cy + CARD_H / 2)
            rect(cx, cy, CARD_W, CARD_H, CARD, CARD_LINE, 8)
            rect(cx, cy + 8, 5, CARD_H - 16, color, None, 2)
            text(cx + 18, cy + 28, device.get("ip"), "ip", data=True)
            text(cx + 18, cy + 52, _text(device.get("name"))[:31], "name", data=True)
            text(cx + 18, cy + 77, "Portlar: " + _services(device)[:30], "meta")
            text(cx + 18, cy + 98, label[:35], "meta")
        y += ((len(members) - 1) // columns + 1) * (CARD_H + 18) + 18
    if not devices:
        text(MARGIN, y + 10, "Bu auditda kuzatilgan aktiv yo‘q.", "name")
        y += 40
    if links:
        # Lines are put under the cards (earlier in the item list): where one crosses a card the card hides it, so the list below is what states every link.
        drawn = []
        for link in links:
            if link.get("kind") not in LINK_STYLE:
                continue
            ends = [observer_point if link.get("a") == "observer" else positions.get(str(link.get("a"))), observer_point if link.get("b") == "observer" else positions.get(str(link.get("b")))]
            if all(ends):
                color, dashed = LINK_STYLE[link["kind"]]
                drawn.append(("line", ends, color, dashed))
        items[cards_at:cards_at] = drawn
        y += 8
        text(MARGIN, y + 16, "Dalili bor bog‘lanishlar", "group")
        y += 32
        order = {kind: index for index, kind in enumerate(("physical", "logical", "estimated", "unknown"))}
        for link in sorted(links, key=lambda item: (order.get(item.get("kind"), 9), str(item.get("a")), str(item.get("b"))))[:MAX_LISTED_LINKS]:
            color = LINK_STYLE.get(link.get("kind"), (UNKNOWN_STATUS, True))[0]
            rect(MARGIN, y + 3, 14, 14, color, None, 3)
            ports = " · ".join(part for part in (link.get("portA"), link.get("portB")) if part)
            text(MARGIN + 24, y + 16, f"{endpoint_label(view, link.get('a'), translate)} ↔ {endpoint_label(view, link.get('b'), translate)}" + (f" ({ports})" if ports else ""), "name", data=True)
            text(MARGIN + 24, y + 34, f"{KIND_LABELS.get(link.get('kind'), '—')} · {link.get('basisText') or BASIS_TEXT.get(link.get('basis'), '—')}", "meta")
            y += 44
        if len(links) > MAX_LISTED_LINKS:
            text(MARGIN, y + 16, f"… va yana {len(links) - MAX_LISTED_LINKS} ta bog‘lanish (audit JSON eksportida).", "note")
            y += 28
        y += 8
    text(MARGIN, y + 16, "Snapshot SHA-256: " + ctx["sha256"], "meta")
    if marking:
        text(MARGIN, y + 38, marking, "mark")
        y += 22
    return {"width": width, "height": y + 40, "items": items}


def render_svg(scene) -> bytes:
    parts = [f"<svg xmlns='http://www.w3.org/2000/svg' width='{scene['width']}' height='{scene['height']}' viewBox='0 0 {scene['width']} {scene['height']}' role='img' aria-label='{escape(str(scene.get('label') or 'Audit kuzatuv xaritasi'))}'>",
             "<style>text{font-family:'Segoe UI',Arial,sans-serif}" + "".join(f".{name}{{font-size:{size}px;{'font-weight:700;' if bold else ''}fill:{fill}}}" for name, (size, bold, fill) in STYLES.items()) + "</style>",
             f"<rect width='{scene['width']}' height='{scene['height']}' fill='{BACKGROUND}'/>"]
    for item in scene["items"]:
        kind = item[0]
        if kind == "rect":
            _, x, y, w, h, fill, stroke, radius, dash = item
            parts.append(f"<rect x='{x:g}' y='{y:g}' width='{w:g}' height='{h:g}' rx='{radius}' fill='{fill}'" + (f" stroke='{stroke}'" if stroke else "") + "/>")
        elif kind == "text":
            _, x, y, value, style, anchor = item
            parts.append(f"<text x='{x:g}' y='{y:g}' class='{style}' text-anchor='{anchor}'>{escape(value)}</text>")
        elif kind == "line":
            _, points, color, dash = item
            path = "M" + " L".join(f"{px:g} {py:g}" for px, py in points)
            parts.append(f"<path d='{path}' stroke='{color}' stroke-width='1.5' fill='none'" + (" stroke-dasharray='5 4'" if dash else "") + "/>")
        elif kind == "image":
            _, x, y, w, h, png = item
            parts.append(f"<image x='{x:g}' y='{y:g}' width='{w:g}' height='{h:g}' href='data:image/png;base64,{base64.b64encode(png).decode('ascii')}'/>")
    parts.append("</svg>")
    return "".join(parts).encode("utf-8")


def render_png(scene, fonts) -> bytes:
    from PIL import Image, ImageDraw, ImageFont
    if scene["height"] > MAX_PNG_SIDE or scene["width"] > MAX_PNG_SIDE:
        raise ValueError("PNG xarita juda katta: barcha aktivlar uchun SVG eksportdan foydalaning.")
    regular, bold = fonts
    cache = {}

    def font(style):
        if style not in cache:
            size, strong, _ = STYLES[style]
            cache[style] = ImageFont.truetype(str(bold if strong else regular), size)
        return cache[style]
    canvas = Image.new("RGB", (int(scene["width"]), int(scene["height"])), BACKGROUND)
    draw = ImageDraw.Draw(canvas)
    for item in scene["items"]:
        kind = item[0]
        if kind == "rect":
            _, x, y, w, h, fill, stroke, radius, dash = item
            draw.rounded_rectangle((x, y, x + w, y + h), radius=radius, fill=fill, outline=stroke)
        elif kind == "text":
            _, x, y, value, style, anchor = item
            drawn = font(style)
            left = x
            if anchor != "start":
                span = draw.textlength(value, font=drawn)
                left = x - span if anchor == "end" else x - span / 2
            draw.text((left, y), value, font=drawn, fill=STYLES[style][2], anchor="ls")
        elif kind == "line":
            _, points, color, dash = item
            for start, end in zip(points, points[1:]):
                if not dash:
                    draw.line([start, end], fill=color, width=2)
                    continue
                length = max(abs(end[0] - start[0]), abs(end[1] - start[1]))
                steps = int(length // 9) + 1
                for step in range(steps):
                    a, b = step * 9 / max(length, 1), min(step * 9 + 5, length) / max(length, 1)
                    draw.line([(start[0] + (end[0] - start[0]) * a, start[1] + (end[1] - start[1]) * a), (start[0] + (end[0] - start[0]) * b, start[1] + (end[1] - start[1]) * b)], fill=color, width=2)
        elif kind == "image":
            _, x, y, w, h, png = item
            with Image.open(io.BytesIO(png)) as picture:
                picture = picture.convert("RGBA").resize((max(1, int(w)), max(1, int(h))), Image.Resampling.LANCZOS)
            canvas.paste(picture, (int(x), int(y)), picture)
    output = io.BytesIO()
    canvas.save(output, format="PNG")
    return output.getvalue()
