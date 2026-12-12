"""LAN-07: what changed in the inventory between live audits, built only from stored evidence.

A change is a *view* of stored audits (like the topology and the audit comparison): nothing is stored, nothing is merged, and an old audit simply gives fewer
rows. Only live network audits are compared; an import, an offline configuration, a neighbour-table capture and a sample audit are never mixed in (a file can
say a host exists, but it cannot prove that a port closed). Six kinds of row, each with the evidence it comes from:

* ``new_asset`` / ``reappeared`` / ``not_observed`` — the lifecycle the inventory already tracks (``Store.get_inventory`` history). The first live audit is the baseline, not a change. ``not_observed`` means no
  answer in the last audit that covered the address; it never says the device was switched off or removed;
* ``ip_changed`` — a *candidate*: the same MAC at another address in a later audit. A MAC can be reused, spoofed or moved with a card, so the two inventory
  records are never merged and the row says so;
* ``mac_on_several_addresses`` — the same MAC answered at two addresses in overlapping periods (several interfaces, or a repeated MAC); nothing is concluded;
* ``service_opened`` — a TCP port the earlier audit explicitly saw *refused* and the later audit saw open. A port the earlier audit did not probe is not a
  change, and a timeout (a filtered port) proves nothing, so it is not reported either;
* ``service_closed`` — a TCP port the earlier audit saw open and the later audit saw *refused*. A timeout, an error or a port that was not probed is not
  "closed";
* ``version_changed`` — the operating system text or a service's product and version differ and both sides were read. If either side is empty the change is
  unknown and not reported.

The comparison runs only between two live audits that both observed the device. The result never says why something changed.
"""
from __future__ import annotations

from .inventory_identity import inventory_id, normalize_mac
from .vuln_history import _origin as origin_of, _usable

SCHEMA = "arkon-inventory-changes-1"
KINDS = ("new_asset", "reappeared", "not_observed", "ip_changed", "mac_on_several_addresses", "service_opened", "service_closed", "version_changed")
LABELS = {
    "new_asset": "Yangi aktiv",
    "reappeared": "Qayta paydo bo‘ldi",
    "not_observed": "Kuzatilmadi",
    "ip_changed": "IP o‘zgargan bo‘lishi mumkin",
    "mac_on_several_addresses": "Bir MAC bir nechta manzilda",
    "service_opened": "Xizmat ochildi",
    "service_closed": "Xizmat yopildi",
    "version_changed": "Versiya o‘zgardi",
}
REASONS = {
    "new_asset": "Bu manzil/MAC juftligi oldingi jonli auditlarda kuzatilmagan.",
    "reappeared": "Aktiv avval kuzatilgan, keyin «kuzatilmadi» holatida edi, endi yana javob berdi.",
    "not_observed": "Shu manzilni qamrab olgan oxirgi auditda javob kuzatilmadi; qurilma o‘chirilgani yoki olib tashlangani isbotlanmagan.",
    "ip_changed": "Xuddi shu MAC keyingi auditda boshqa manzilda kuzatildi. MAC qayta ishlatilishi yoki soxtalashtirilishi mumkin, shuning uchun ikki yozuv birlashtirilmadi.",
    "mac_on_several_addresses": "Xuddi shu MAC ikki manzilda bir vaqtning o‘zida kuzatildi (bir nechta interfeys yoki takrorlangan MAC bo‘lishi mumkin); xulosa qilinmadi.",
    "service_opened": "Oldingi auditda bu TCP port aniq «rad etildi» deb kuzatilgan, keyingisida ochiq.",
    "service_closed": "Oldingi auditda bu TCP port ochiq edi, keyingisida aniq «rad etildi» deb kuzatildi (kutish muddati yoki xato yopiq degani emas).",
    "version_changed": "Ikkala auditda ham o‘qilgan qiymat farq qiladi; o‘zgarish sababi (yangilash, almashtirish, boshqa qurilma) noma’lum.",
}
LIMITS = [
    "Birinchi jonli audit boshlang‘ich holat hisoblanadi: undan oldin taqqoslash uchun audit yo‘q, shuning uchun u ko‘rgan qurilmalar «yangi aktiv» deb sanalmaydi.",
    "Faqat jonli tarmoq auditlari taqqoslanadi; import, oflayn konfiguratsiya, qo‘shnilar jadvali va namuna natijalari aralashtirilmaydi.",
    "O‘zgarish sababi aytilmaydi: ko‘rsatilgan narsa faqat ikki auditda kuzatilgan farq.",
    "Oldingi auditda tekshirilmagan port yoki o‘qilmagan versiya «o‘zgarish» deb hisoblanmaydi.",
]
MAX_ROWS = 500
_TEXT = 128


def _text(value, limit=_TEXT):
    if not isinstance(value, str):
        return None
    cleaned = "".join(char for char in value if char.isprintable()).strip()
    return cleaned[:limit] or None


def _port_list(value):
    return {item for item in value if isinstance(item, int) and not isinstance(item, bool)} if isinstance(value, list) else set()


def _probe(device):
    """What the audit saw per TCP port of one device: ``open`` / ``refused`` sets, or None when the port summary is missing, duplicated or not clean."""
    checks = device.get("checks")
    found = [item for item in checks if isinstance(item, dict) and item.get("id") == "NET-REACHABILITY"] if isinstance(checks, list) else []
    if len(found) != 1:  # two summaries cannot be told apart: neither is used (the same rule as the topology)
        return None
    item = found[0]
    proof = item.get("evidence") if isinstance(item.get("evidence"), dict) else None
    details = proof.get("details") if proof and isinstance(proof.get("details"), dict) else None
    if (details is None or proof.get("source") != "network" or proof.get("method") != "tcp_connect_summary"
            or item.get("outcome") != "observed"):
        return None
    opened, refused = _port_list(details.get("openPorts")), _port_list(details.get("refusedPorts"))
    contradictory = opened & refused  # a port that is both open and refused in one summary is unknown (the same rule as device_controls.tcp_state)
    return {"open": opened - contradictory, "refused": refused - contradictory,
            "ref": {"checkId": "NET-REACHABILITY", "sha256": proof.get("sha256"), "observedAt": proof.get("observedAt")}}


def _services(device):
    result = {}
    for service in device.get("services") or []:
        if not isinstance(service, dict) or isinstance(service.get("port"), bool) or not isinstance(service.get("port"), int):
            continue
        protocol = str(service.get("protocol") or service.get("transport") or "tcp").lower()
        result[(protocol, service["port"])] = service
    return result


def _identity(device):
    address = device.get("ip")
    return inventory_id(address, device.get("mac")) if isinstance(address, str) else None


def _live_devices(run):
    """The devices a live audit actually observed (answered), by inventory id."""
    devices = {}
    for device in run.get("devices") or []:
        if not isinstance(device, dict) or not isinstance(device.get("ip"), str):
            continue
        if device.get("responsive") is False or str(device.get("status", "")).lower() in {"unreachable", "no_response", "not_responding", "waiting", "pending", "checking", "error", "failed"}:
            continue
        ident = _identity(device)
        if ident:
            devices[ident] = device
    return devices


def _row(kind, run, device, details=None, *, from_audit=None, evidence=None):
    return {"kind": kind, "label": LABELS[kind], "reason": REASONS[kind], "assetId": _identity(device) if isinstance(device, dict) and device.get("ip") else None,
            "ip": device.get("ip") if isinstance(device, dict) else None, "mac": normalize_mac(device.get("mac")) if isinstance(device, dict) else None,
            "name": _text(device.get("name")) if isinstance(device, dict) else None, "auditId": run.get("auditId"), "fromAuditId": from_audit,
            "at": run.get("finishedAt") or run.get("startedAt"), "details": details or {}, "evidence": evidence or []}


def _pair_rows(older, newer):
    rows = []
    before, after = _live_devices(older), _live_devices(newer)
    for ident, device in after.items():
        old = before.get(ident)
        if old is None:
            continue
        probe_old, probe_new = _probe(old), _probe(device)
        if probe_old and probe_new:
            for port in sorted(probe_old["refused"] & probe_new["open"]):
                rows.append(_row("service_opened", newer, device, {"service": f"tcp/{port}", "port": port}, from_audit=older.get("auditId"), evidence=[probe_old["ref"], probe_new["ref"]]))
            for port in sorted(probe_old["open"] & probe_new["refused"]):
                rows.append(_row("service_closed", newer, device, {"service": f"tcp/{port}", "port": port}, from_audit=older.get("auditId"), evidence=[probe_old["ref"], probe_new["ref"]]))
        old_services, new_services = _services(old), _services(device)
        for key in sorted(set(old_services) & set(new_services)):
            was_version, now_version = _text(old_services[key].get("version")), _text(new_services[key].get("version"))
            if was_version and now_version and was_version != now_version:  # a product name alone, or a missing version, is not a version reading
                was = " ".join(part for part in (_text(old_services[key].get("product")), was_version) if part)
                now = " ".join(part for part in (_text(new_services[key].get("product")), now_version) if part)
                rows.append(_row("version_changed", newer, device, {"subject": f"{key[0]}/{key[1]}", "before": was, "after": now}, from_audit=older.get("auditId")))
        was_os, now_os = _text(old.get("os")), _text(device.get("os"))
        if was_os and now_os and was_os != now_os:
            rows.append(_row("version_changed", newer, device, {"subject": "os", "before": was_os, "after": now_os}, from_audit=older.get("auditId")))
    return rows


def _lifecycle_rows(runs, assets):
    by_audit = {run.get("auditId"): run for run in runs}
    baseline = runs[0].get("auditId") if runs else None  # the first live audit has nothing before it: what it saw is the starting point, not a change
    rows = []
    for asset in assets or []:
        if not isinstance(asset, dict):
            continue
        history = asset.get("history")
        for entry in history if isinstance(history, list) else []:
            if (not isinstance(entry, dict) or entry.get("source") != "network" or not isinstance(entry.get("state"), str)
                    or entry["state"] not in {"new", "reappeared", "missing"} or not isinstance(entry.get("auditId"), str)):
                continue
            run = by_audit.get(entry["auditId"])
            if run is None or (entry["state"] == "new" and entry.get("auditId") == baseline):
                continue
            kind = {"new": "new_asset", "reappeared": "reappeared", "missing": "not_observed"}[entry["state"]]
            rows.append(_row(kind, {**run, "finishedAt": entry.get("at") or run.get("finishedAt")}, asset))
    return rows


def _mac_rows(assets):
    """The same MAC under several inventory records: a sequential move is an IP-change *candidate*, an overlap is only reported."""
    groups = {}
    for asset in assets or []:
        mac = normalize_mac(asset.get("mac")) if isinstance(asset, dict) else None
        if mac and isinstance(asset.get("ip"), str):
            groups.setdefault(mac, []).append(asset)
    rows = []
    for mac, items in groups.items():
        if len(items) < 2:
            continue
        ordered = sorted(items, key=lambda item: (str(item.get("firstSeen") or ""), str(item.get("ip"))))
        for earlier, later in zip(ordered, ordered[1:]):
            if earlier["ip"] == later["ip"]:
                continue
            sequential = str(earlier.get("lastSeen") or "") <= str(later.get("firstSeen") or "")
            kind = "ip_changed" if sequential else "mac_on_several_addresses"
            run = {"auditId": later.get("lastAuditId"), "finishedAt": later.get("firstSeen"), "startedAt": later.get("firstSeen")}
            rows.append(_row(kind, run, later, {"mac": mac, "fromIp": earlier["ip"], "toIp": later["ip"], "fromLastSeen": earlier.get("lastSeen"), "toFirstSeen": later.get("firstSeen")},
                             from_audit=earlier.get("lastAuditId")))
    return rows


def build_changes(runs, assets) -> dict:
    """The change view over stored runs and the derived inventory. Pure: it reads, it never writes."""
    live = sorted((run for run in (runs or []) if _usable(run) and origin_of(run) == "live" and run.get("source") == "network"),
                  key=lambda run: (str(run.get("startedAt") or ""), str(run.get("auditId"))))
    rows = _lifecycle_rows(live, assets) + _mac_rows(assets)
    for older, newer in zip(live, live[1:]):
        rows.extend(_pair_rows(older, newer))
    rows.sort(key=lambda row: (str(row.get("at") or ""), row["kind"], str(row.get("ip"))), reverse=True)
    counts = {kind: sum(1 for row in rows if row["kind"] == kind) for kind in KINDS}
    return {"schema": SCHEMA, "origin": "live", "audits": [run.get("auditId") for run in live], "kinds": [{"kind": kind, "label": LABELS[kind]} for kind in KINDS],
            "counts": counts, "total": len(rows), "truncated": len(rows) > MAX_ROWS, "rows": rows[:MAX_ROWS], "limits": list(LIMITS)}
