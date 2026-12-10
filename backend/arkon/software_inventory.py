"""TZ 20 ``software_inventory`` and TZ 21.1 «dasturlar»: the programs and packages one audited device reported, from the evidence already stored.

A *view* of one device of a stored snapshot: nothing is stored, nothing is connected to. The list comes from the two read-only sources the audit already has:

* Windows: the ``WIN-SOFTWARE`` registry read (the ``Uninstall`` keys; name, version, publisher, 32/64-bit hive);
* Linux: the ``LIN-PACKAGES`` SSH read (``dpkg-query`` or ``rpm -qa``).

What the list is and is not:

* a list read completely is shown as read; a cut, partial or invalid one is shown with the rows that were read and says it is *not complete*: it never
  turns into a verdict and nothing is said about what is missing;
* an empty answer is not an empty machine: a source that returned no usable row is "not read", never "no programs";
* a device with no read of either kind (no account, access denied, not a Windows or Linux host) gets no list and the reason the audit recorded;
* programs that are not in the registry (portable ones) and packages outside the package manager are not in the list; the view says so;
* identical rows are shown once and the number of repeats is reported, so a repeated row is visible, not silently merged;
* nothing here compares the list with the organisation's allow or deny list (that is control WIN-04) and nothing here says a program is vulnerable.
"""
from __future__ import annotations

from .linux_read import read_raw, unusable_text
from .linux_system import parse_packages
from .windows_controls import read as read_windows

SCHEMA = "arkon-software-1"
MAX_ITEMS = 5000
_NAME_LIMIT, _VERSION_LIMIT, _PUBLISHER_LIMIT = 200, 128, 128
_REASON_LIMIT = 240

SOURCE_LABELS = {"windows": "Windows reyestri (Uninstall)", "linux": "Linux paket menejeri"}
NOT_LISTED = ["Reyestrga yozilmagan (portativ) dasturlar va paket menejeridan tashqari o‘rnatilgan dasturlar ro‘yxatda yo‘q.",
              "Ro‘yxat tashkilotning ruxsat/taqiq ro‘yxati bilan bu yerda solishtirilmaydi va dastur zaifligi haqida xulosa chiqarilmaydi."]


def _text(value, limit):
    """Untrusted text from a device: printable, bounded, trimmed. ``None`` when it is not text or nothing is left."""
    if not isinstance(value, str) or "�" in value:
        return None
    cleaned = "".join(char for char in value if char.isprintable()).strip()
    return cleaned[:limit] or None


def _reason(item):
    return _text(item.get("reason"), _REASON_LIMIT) if isinstance(item, dict) else None


def _ref(item):
    proof = item.get("evidence") if isinstance(item, dict) else None
    proof = proof if isinstance(proof, dict) else {}
    return {"checkId": item.get("id") if isinstance(item, dict) else None, "sha256": proof.get("sha256"), "observedAt": proof.get("observedAt")}


def _source(kind, state, check, **extra):
    return {"kind": kind, "label": SOURCE_LABELS[kind], "state": state, "reason": None, "evidence": _ref(check) if check else None, "rows": 0, **extra}


def _windows(checks):
    found = [item for item in checks if isinstance(item, dict) and item.get("id") == "WIN-SOFTWARE"]
    if not found:
        return None, []
    if len(found) > 1:
        return _source("windows", "invalid", found[0], reason="Dasturlar ro‘yxati dalili takroriy yoki yaroqsiz; ro‘yxat ko‘rsatilmaydi."), []
    got = read_windows(checks, "WIN-SOFTWARE", "software")
    if got is None:
        why = {"permission_denied": "Dasturlar ro‘yxati o‘qilmadi: hisobda ruxsat yo‘q."}.get(found[0].get("outcome")) or _reason(found[0]) or "Dasturlar ro‘yxati o‘qilmadi."
        return _source("windows", "not_read", found[0], reason=why), []
    records, complete, item = got
    items, skipped = [], 0
    for row in records:
        name = _text(row.get("DisplayName"), _NAME_LIMIT)
        if name is None:
            skipped += 1
            continue
        hive = row.get("Hive")
        items.append({"name": name, "version": _text(row.get("DisplayVersion"), _VERSION_LIMIT), "publisher": _text(row.get("Publisher"), _PUBLISHER_LIMIT),
                      "arch": "64" if hive == "64" else "32" if hive == "32" else None, "origin": "windows"})
    hives = (item.get("evidence") or {}).get("details", {}).get("hivesRead")
    if complete and (type(hives) is not int or hives < 1 or not any(row.get("arch") == "64" for row in items)):
        # An empty main registry key is not an empty machine: a working Windows lists programs in the 64-bit Uninstall key.
        return _source("windows", "not_read", item, rows=len(records), skipped=skipped,
                       reason="Reyestrning asosiy (64-bit) Uninstall bo‘limidan dastur o‘qilmadi: bu dasturlar yo‘qligini emas, ro‘yxat o‘qilmaganini bildiradi."), []
    state = "read" if complete else "partial"
    reason = None if complete else (_reason(item) or "Dasturlar ro‘yxati to‘liq emas (kesilgan yoki yaroqsiz yozuvlar); ko‘rsatilgan qatorlar o‘qilgani, qolganlari noma’lum.")
    return _source(state=state, kind="windows", check=item, rows=len(records), skipped=skipped, reason=reason), items


def _linux(checks):
    source = read_raw(checks, "LIN-PACKAGES")
    if source.state == "missing":
        return None, []
    if not source.ok:
        outcome, why = unusable_text(source, "Paketlar ro‘yxati")
        state = "not_applicable" if source.state == "absent" else "not_read"
        return _source("linux", state, source.item, reason=why), []
    rows, invalid, manager, _not_installed = parse_packages(source.text)
    if not rows or manager is None:
        return _source("linux", "not_read", source.item, invalid=invalid,
                       reason="Paketlar ro‘yxati ishonchli emas (bo‘sh javob yoki paket menejeri bir ma’noli emas): bu paketlar yo‘qligini emas, ro‘yxat o‘qilmaganini bildiradi."), []
    items = []
    for name, version in rows:
        name, version = _text(name, _NAME_LIMIT), _text(version, _VERSION_LIMIT)
        if name:
            items.append({"name": name, "version": version, "publisher": None, "arch": None, "origin": manager})
    reason = f"{invalid} ta qator yaroqsiz bo‘lgani uchun o‘tkazib yuborildi; ro‘yxat to‘liq emas." if invalid else None
    return _source("linux", "partial" if invalid else "read", source.item, rows=len(rows), invalid=invalid, manager=manager, reason=reason), items


def device_software(device) -> dict:
    """The software list view of one stored device. Pure: it reads ``device`` and returns a new dict."""
    checks = device.get("checks") if isinstance(device, dict) and isinstance(device.get("checks"), list) else []
    sources, items = [], []
    for reader in (_windows, _linux):
        try:
            source, rows = reader(checks)
        except (TypeError, AttributeError, KeyError, ValueError):
            continue  # evidence of an unexpected shape lists nothing
        if source is not None:
            sources.append(source)
            items.extend(rows)
    counted = {}
    for row in items:
        key = (row["origin"], row["name"].casefold(), row["version"], row["publisher"], row["arch"])
        if key in counted:
            counted[key]["repeats"] += 1
        else:
            counted[key] = {**row, "repeats": 0}
    unique = sorted(counted.values(), key=lambda row: (row["name"].casefold(), row["version"] or ""))
    return {"schema": SCHEMA, "deviceId": device.get("id") if isinstance(device, dict) else None, "sources": sources,
            "items": unique[:MAX_ITEMS], "total": len(unique), "repeated": sum(row["repeats"] for row in unique), "viewLimited": len(unique) > MAX_ITEMS,
            "complete": bool(sources) and all(source["state"] == "read" for source in sources if source["state"] != "not_applicable") and any(source["state"] == "read" for source in sources),
            "limits": list(NOT_LISTED)}
