"""Windows controls WIN-02, WIN-03, WIN-04, WIN-06, WIN-09, WIN-11, WIN-12, WIN-13, WIN-15 and WIN-17 (TZ section 9).

Nothing here opens a connection. Every control reads checks the audit already stored for the device (the read-only CIM and
registry answers of ``collectors`` and ``windows_extended``, whose evidence method is ``winrm_https_cim``) and writes a
derived ``WIN-*`` check that names the checks it was read from by SHA-256, the way the camera, printer and web controls do.

Rules shared by every control:

* A source is used only when exactly one check of its id exists, it was *observed* and its evidence has the expected
  method and query. A missing, failed, duplicated or malformed source leaves the control ``not_checked`` (or the source's
  own ``permission_denied`` / ``error``); it is never a pass.
* ``pass`` needs every input of the rule to be known and complete. A truncated list, an invalid row or a value that could
  not be read leaves the control without a pass. What was not looked at is written into the text of the verdict.
* Signed facts (operating-system support dates, security-update catalogue, security product names) come only from the
  verified knowledge package pinned for the audit. A device or build the package does not name is *unknown*.
* Judgements that depend on the organisation (allowed programs, allowed administrators, inactivity period, password
  minimums) are not made here: the control stays ``observed`` with the facts, and ``windows_policy`` applies the organisation
  policy when results are read. Without a policy the audit only reports what it saw.
* Registry names of programs, account names and share names are values the device reports about itself. No password hash,
  recovery key or other secret is ever read, so none can be stored.
"""
from __future__ import annotations

from datetime import date, datetime, timezone
import re

from .camera_controls import single, unavailable
from .device_controls import guarded
from .network import check, evidence, finding
from .windows_time import TICKS_PER_SECOND, timestamp_ticks

DERIVED_METHOD = "windows_control_analysis"
RAW_METHOD = "winrm_https_cim"
CATALOGUE_FRESH_DAYS = 45
SENSE_SERVICE = "sense"
TITLES = {
    "WIN-02": "Windows qo‘llab-quvvatlash holati",
    "WIN-03": "Yetishmayotgan xavfsizlik yangilanishlari",
    "WIN-04": "O‘rnatilgan dasturlar va versiyalar",
    "WIN-06": "Antivirus mavjudligi (Security Center va xizmatlar)",
    "WIN-09": "EDR mavjudligi va kuzatiladigan holati",
    "WIN-11": "Lokal administratorlar",
    "WIN-12": "Faol bo‘lmagan lokal hisoblar",
    "WIN-13": "Lokal parol siyosati",
    "WIN-15": "Ortiqcha papka ruxsatlari",
    "WIN-17": "RDP xavfsizlik konfiguratsiyasi",
}
CONTROL_IDS = tuple(TITLES)
# Raw checks of the Windows collector. A device with none of them was not read through WinRM and gets no derived control.
RAW_IDS = frozenset({"WIN-OS", "WIN-OSBUILD", "WIN-COMPUTER", "WIN-UPDATES", "WIN-DEFENDER", "WIN-FIREWALL", "WIN-BITLOCKER",
                     "WIN-LOCALACCOUNTS", "WIN-SHARES", "WIN-SERVICES", "WIN-SMB", "WIN-SOFTWARE", "WIN-RDP", "WIN-LOCALADMINS",
                     "WIN-SHAREACL", "WIN-ANTIVIRUS", "WIN-LOGINPROFILES", "WIN-EXTENDED"})

_BUILD = re.compile(r"[0-9]{1,6}\.[0-9]{1,6}\.[0-9]{1,6}")
_KB = re.compile(r"KB[0-9]{6,8}")
_SID = re.compile(r"S-1-[0-9]{1,10}(?:-[0-9]{1,10}){0,15}")
_MAX_LISTED = 200

# Well known SIDs and relative identifiers that must never belong to the local administrators group or have write access to a share.
_EVERYONE, _AUTHENTICATED_USERS = "S-1-1-0", "S-1-5-11"
_BROAD_ADMIN_SIDS = {_EVERYONE: "Everyone", _AUTHENTICATED_USERS: "Authenticated Users", "S-1-5-32-545": "Users"}
_BROAD_ADMIN_RIDS = {"501": "Guest", "513": "Domain Users", "514": "Domain Guests"}
_BROAD_SHARE_SIDS = {_EVERYONE: "Everyone", _AUTHENTICATED_USERS: "Authenticated Users"}
# Share access mask: Read 0x1200A9, Change 0x1301BF, Full Control 0x1F01FF; any bit below grants more than reading
# (write data, append, write extended attributes, delete child, write attributes, delete, write DACL, write owner, generic write/all).
_FULL_CONTROL, _CHANGE = 0x1F01FF, 0x1301BF
_GENERIC_ALL = 0x10000000
_WRITE_BITS = 0x00000002 | 0x00000004 | 0x00000010 | 0x00000040 | 0x00000100 | 0x00010000 | 0x00040000 | 0x00080000 | 0x40000000 | _GENERIC_ALL
_ACCESS_ALLOWED, _ACCESS_DENIED = 0, 1
# Win32_Service.State / StartMode values the audit understands.
_RUNNING, _STOPPED = "running", "stopped"
_ON_DEMAND_START = {"manual", "disabled"}
SENSE_NOT_ONBOARDED = ("Sense xizmati to‘xtagan va qo‘lda ishga tushadigan (yoki o‘chirilgan) rejimda: Defender for Endpoint ulanmagan bo‘lishi mumkin. "
                       "Bu xizmat EDR mahsuloti sifatida hisoblanmadi.")


class Context:
    def __init__(self, ip: str, checks: list, knowledge, today: date, titles=None):
        self.ip, self.checks, self.knowledge, self.today = ip, checks, knowledge, today
        self.titles = titles or TITLES
        self.results: list[dict] = []
        self.findings: list[dict] = []

    def derive(self, identifier, outcome, reason, sources=(), details=None):
        refs = []
        for item in sources:
            ref = {"checkId": item["id"], "sha256": (item.get("evidence") or {}).get("sha256")}
            if ref not in refs:
                refs.append(ref)
        if not refs:
            item = check(identifier, self.titles[identifier], outcome, reason=reason)
        else:
            proof = evidence(DERIVED_METHOD, self.ip, {"control": identifier, "sources": refs, **(details or {})})
            item = check(identifier, self.titles[identifier], outcome, proof, reason)
        item["port"] = 0
        self.results.append(item)
        return item

    def add_finding(self, code, title, severity, item, recommendation, confidence="confirmed"):
        record = finding(self.ip, 0, code, title, severity, item["evidence"], recommendation, confidence)
        self.findings.append(record)
        return record

    def read(self, identifier, query):
        return read(self.checks, identifier, query)

    def unusable(self, identifier, raw_id, what):
        """The control cannot be judged because its source ``raw_id`` is absent, failed, duplicated or malformed."""
        outcome, reason = unavailable(self.checks, raw_id, what)
        return self.derive(identifier, outcome, reason)


def read(checks, identifier, query):
    """(rows, complete, check) of exactly one observed ``winrm_https_cim`` check of ``query``; None otherwise.

    ``complete`` is true only when the collector reported nothing wrong with the answer (no truncation, no invalid or duplicated row)."""
    found = [item for item in checks if item.get("id") == identifier]
    if len(found) != 1:
        return None
    item = found[0]
    proof = item.get("evidence")
    details = proof.get("details") if isinstance(proof, dict) else None
    if (item.get("outcome") != "observed" or not isinstance(proof, dict) or proof.get("method") != RAW_METHOD
            or proof.get("source") != "network" or not isinstance(details, dict) or details.get("query") != query
            or not isinstance(details.get("records"), list) or not all(isinstance(row, dict) for row in details["records"])):
        return None
    return details["records"], item.get("reason") == "" and details.get("truncated") is False, item


def _listed(values, limit=8):
    shown = ", ".join(str(value) for value in values[:limit])
    return shown + (f" va yana {len(values) - limit} ta" if len(values) > limit else "")


def _provenance(record):
    return {"knowledgeSequence": record.get("knowledgeSequence"), "knowledgeSha256": record.get("knowledgeSha256"),
            "dataSchemaVersion": record.get("dataSchemaVersion")}


def _lookup(ctx, name, *args):
    """(value, None) from the pinned package, or (None, (outcome, reason)) when the package is absent, fails or has no record."""
    function = getattr(ctx.knowledge, name, None)
    if function is None:
        return None, ("not_checked", "Faol imzolangan oflayn bilim bazasi (1.5 sxema, Windows yozuvlari) mavjud emas; holat baholanmadi.")
    try:
        return function(*args), None
    except Exception:
        return None, ("error", "Bilim bazasini tekshirishda xato; holat tasdiqlanmadi.")


# ---- Operating system identity ---------------------------------------------------------------------------------------

def os_identity(checks):
    """(caption, three-part version, WIN-OS check) from one complete OS record, or None."""
    got = read(checks, "WIN-OS", "os")
    if got is None or not got[1] or len(got[0]) != 1:
        return None
    row = got[0][0]
    caption, version = row.get("Caption"), row.get("Version")
    if not isinstance(caption, str) or not caption.strip() or not isinstance(version, str) or not _BUILD.fullmatch(version.strip()):
        return None
    return caption.strip(), version.strip(), got[2]


def _revision(checks, build):
    """(UBR, check) when the registry revision belongs to the same build line as the CIM version, else (None, None)."""
    got = read(checks, "WIN-OSBUILD", "osBuild")
    if got is None or not got[1] or len(got[0]) != 1:
        return None, None
    row = got[0][0]
    revision = row.get("UBR")
    if (row.get("CurrentBuildNumber") != build.split(".")[2] or row.get("CurrentBuildNumberResult") != 0
            or row.get("UBRResult") != 0 or type(revision) is not int or not 0 <= revision <= 999_999):
        return None, None
    return revision, got[2]


# ---- WIN-02 ----------------------------------------------------------------------------------------------------------

def os_support(ctx: Context):
    identity = os_identity(ctx.checks)
    if identity is None:
        return ctx.unusable("WIN-02", "WIN-OS", "Windows nomi va versiyasi")
    caption, build, source = identity
    record, failure = _lookup(ctx, "windows_lifecycle_for", build, caption)
    if failure:
        return ctx.derive("WIN-02", failure[0], failure[1])
    if not record:
        return ctx.derive("WIN-02", "not_checked", "Imzolangan bazada bu Windows versiyasi (build) uchun hayotiy sikl yozuvi yo‘q; qo‘llab-quvvatlash holati noma’lum.")
    end = date.fromisoformat(record["endOfSupport"])
    details = {"windowsBuild": build, "caption": caption, "product": record["product"], "endOfSupport": record["endOfSupport"],
               "recordSource": record["source"], "evaluatedOn": ctx.today.isoformat(), **_provenance(record)}
    if ctx.today > end:
        item = ctx.derive("WIN-02", "finding", f"{record['product']} uchun ishlab chiqaruvchi qo‘llab-quvvatlashi {record['endOfSupport']} sanada tugagan (imzolangan baza yozuvi).",
                          [source], details)
        ctx.add_finding("WIN-02", "Windows ishlab chiqaruvchi qo‘llab-quvvatlashidan chiqqan", "Yuqori", item,
                        "Qurilmani qo‘llab-quvvatlanadigan Windows versiyasiga o‘tkazish yoki xavfni qoplovchi chora (ajratish, kuzatuv) rejasini tuzing.")
        return item
    left = (end - ctx.today).days
    return ctx.derive("WIN-02", "pass", f"Imzolangan bazaga ko‘ra {record['product']} qo‘llab-quvvatlash muddati {record['endOfSupport']} gacha tugamagan ({left} kun qoldi). "
                      "Bu yangilanishlar o‘rnatilganini bildirmaydi.", [source], {**details, "daysLeft": left})


# ---- WIN-03 ----------------------------------------------------------------------------------------------------------

def _installed_updates(ctx):
    """(set of KB numbers, check, usable). The list is usable only when every row names a valid KB and nothing was cut."""
    got = ctx.read("WIN-UPDATES", "updates")
    if got is None:
        return set(), None, False
    rows, complete, item = got
    numbers = [row.get("HotFixID").strip().upper() if isinstance(row.get("HotFixID"), str) else None for row in rows]
    valid = all(number is not None and _KB.fullmatch(number) for number in numbers)
    return {number for number in numbers if number and _KB.fullmatch(number)}, item, complete and valid


def missing_updates(ctx: Context):
    identity = os_identity(ctx.checks)
    if identity is None:
        return ctx.unusable("WIN-03", "WIN-OS", "Windows nomi va versiyasi")
    _caption, build, os_check = identity
    catalogue, failure = _lookup(ctx, "windows_updates_for", build)
    if failure:
        return ctx.derive("WIN-03", failure[0], failure[1])
    if not catalogue:
        return ctx.derive("WIN-03", "not_checked", "Imzolangan bazada bu Windows versiyasi (build) uchun yangilanishlar katalogi yo‘q; yetishmayotgan yangilanishlar baholanmadi.")
    installed, updates_check, listed = _installed_updates(ctx)
    revision, build_check = _revision(ctx.checks, build)
    if not listed and revision is None:
        outcome, reason = unavailable(ctx.checks, "WIN-UPDATES", "O‘rnatilgan yangilanishlar ro‘yxati")
        return ctx.derive("WIN-03", outcome, reason + " Registry revizyasi (UBR) ham o‘qilmadi; yangilanishlar solishtirilmadi.")
    present, missing, unconfirmed = [], [], []
    for update in catalogue["updates"]:
        kb, minimum = update["kb"], update["minimumRevision"]
        if listed and kb in installed:
            present.append(kb)
        elif revision is not None and minimum is not None:
            if revision >= minimum:
                present.append(kb)
            else:
                missing.append(update)
        else:
            unconfirmed.append(update)
    sources = [os_check] + [item for item in (updates_check if listed else None, build_check) if item is not None]
    age = (ctx.today - date.fromisoformat(catalogue["catalogueDate"])).days
    details = {"windowsBuild": build, "revision": revision, "catalogueDate": catalogue["catalogueDate"], "catalogueAgeDays": age,
               "catalogueSource": catalogue["source"], "listedUpdates": len(catalogue["updates"]), "installedUpdatesRead": len(installed) if listed else None,
               "satisfied": len(present), "missing": [{"kb": item["kb"], "releasedOn": item["releasedOn"], "minimumRevision": item["minimumRevision"]} for item in missing[:_MAX_LISTED]],
               "unconfirmed": [{"kb": item["kb"], "releasedOn": item["releasedOn"], "minimumRevision": item["minimumRevision"]} for item in unconfirmed[:_MAX_LISTED]],
               "evaluatedOn": ctx.today.isoformat(), **_provenance(catalogue)}
    if missing:
        names = _listed([item["kb"] for item in missing])
        item = ctx.derive("WIN-03", "finding", f"Imzolangan katalogdagi {len(missing)} ta xavfsizlik yangilanishi o‘rnatilmagan: {names}. "
                          f"Registry revizyasi {revision}, yangilanish uchun kamida {missing[0]['minimumRevision']} kerak. Katalog sanasi: {catalogue['catalogueDate']}.",
                          sources, details)
        ctx.add_finding("WIN-03", "Xavfsizlik yangilanishlari o‘rnatilmagan", "Yuqori", item,
                        f"Yangilanishlarni ({names}) sinovdan o‘tkazib o‘rnatish rejasini tuzing. Audit hech narsa o‘rnatmaydi va qurilmaga yozmaydi.")
        return item
    if unconfirmed:
        names = _listed([item["kb"] for item in unconfirmed])
        return ctx.derive("WIN-03", "observed", f"Katalogdagi {len(unconfirmed)} ta yangilanish ({names}) o‘rnatilgan yangilanishlar ro‘yxatida topilmadi va registry revizyasi bilan tasdiqlanmadi; "
                          "u almashtirilgan yangi yangilanish bilan qoplangan bo‘lishi mumkin, shu sababli yetishmaydi deb hisoblanmadi.", sources, details)
    if age < 0 or age > CATALOGUE_FRESH_DAYS:
        return ctx.derive("WIN-03", "observed", f"Katalogdagi barcha {len(present)} ta yangilanish o‘rnatilgan, lekin katalog sanasi {catalogue['catalogueDate']} "
                          f"audit sanasidan {abs(age)} kun {'keyin' if age < 0 else 'oldin'}: {CATALOGUE_FRESH_DAYS} kundan eski yoki noaniq katalog bilan ‘o‘tdi’ deb belgilanmaydi.", sources, details)
    return ctx.derive("WIN-03", "pass", f"Imzolangan katalogdagi barcha {len(present)} ta xavfsizlik yangilanishi o‘rnatilgan (katalog sanasi {catalogue['catalogueDate']}). "
                      "Katalogda ko‘rsatilmagan yangilanishlar baholanmadi.", sources, details)


# ---- WIN-04 ----------------------------------------------------------------------------------------------------------

def software_inventory(ctx: Context):
    got = ctx.read("WIN-SOFTWARE", "software")
    if got is None:
        return ctx.unusable("WIN-04", "WIN-SOFTWARE", "O‘rnatilgan dasturlar ro‘yxati")
    rows, complete, source = got
    if not complete:
        return ctx.derive("WIN-04", "not_checked", f"Dasturlar ro‘yxati to‘liq emas ({source.get('reason') or 'kesilgan yoki yaroqsiz yozuvlar'}): {len(rows)} ta yozuv o‘qildi, "
                          "shu sababli tashkilot ro‘yxatlari bilan solishtirish va xulosa chiqarilmadi.", [source], {"programCount": len(rows)})
    hives = {"64": 0, "32": 0}
    for row in rows:
        if row.get("Hive") in hives:
            hives[row["Hive"]] += 1
    read_hives = source["evidence"]["details"].get("hivesRead")
    if type(read_hives) is not int or read_hives < 1 or not hives["64"]:
        # An empty answer is not an empty machine: a working Windows lists programs in the main Uninstall key, so a list without any
        # entry of it means the key was not found or read, and no inventory (and no allow list judgement) can rest on it.
        return ctx.derive("WIN-04", "not_checked", f"Reyestrning asosiy (64-bit) Uninstall bo‘limidan birorta ham dastur o‘qilmadi (o‘qilgan bo‘limlar: {read_hives if type(read_hives) is int else 'noma’lum'}, "
                          f"dasturlar: {len(rows)}). Bu dasturlar yo‘qligini emas, ro‘yxat o‘qilmaganini bildiradi; tashkilot ro‘yxatlari bilan solishtirilmadi.", [source],
                          {"programCount": len(rows), "hives": hives, "hivesRead": read_hives if type(read_hives) is int else None})
    return ctx.derive("WIN-04", "observed", f"Reyestrdagi Uninstall bo‘limidan {len(rows)} ta dastur o‘qildi (64-bit: {hives['64']}, 32-bit: {hives['32']}). "
                      "Tashkilot ruxsat/taqiq ro‘yxati (Sozlamalar › Siyosat) berilmaguncha dasturlar baholanmaydi. Reyestrga yozilmagan (portativ) dasturlar ro‘yxatda yo‘q.",
                      [source], {"programCount": len(rows), "hives": hives, "automaticRemoval": False})


# ---- WIN-06 and WIN-09: security products -----------------------------------------------------------------------------

def _center_state(value):
    """Security Center product state as (switch, signatures): switch is on/off/snoozed/expired, signatures is current/outdated (None when unknown)."""
    if type(value) is not int or not 0 <= value <= 0xFFFFFF:
        return None, None
    switch = {1: "on", 0: "off", 2: "snoozed", 3: "expired"}.get((value >> 12) & 0xF)
    signatures = {0x00: "current", 0x10: "outdated"}.get(value & 0xFF)
    return switch, signatures


def _service_state(row):
    """True for a running service, False for a stopped one, None for any other state (starting, stopping, paused, unknown): that is not a verdict."""
    state = row.get("State")
    folded = state.strip().casefold() if isinstance(state, str) else None
    return True if folded == _RUNNING else False if folded == _STOPPED else None


def _start_mode(row):
    """Win32_Service.StartMode folded to lower case (auto, manual, disabled, boot, system); None when it is absent or not text."""
    mode = row.get("StartMode")
    return mode.strip().casefold() if isinstance(mode, str) and mode.strip() else None


FACTS_NOTE = ("installed: mahsulot belgisi topildi; active: xizmat/Security Center holati; updated: mahsulotning o‘z imzo holati e’loni (Security Center); "
              "inScope: mahsulotning o‘z real-time himoyasi shu qurilmada yoqilgani. O‘qilmagan yoki o‘zaro mos kelmagan holat null (noma’lum) bo‘ladi.")


def _detections(ctx: Context, role):
    """(detections, source checks, notes). Each detection is {product, vendor, how, running} for one product of ``role``.

    Sources: Windows services whose exact name the signed package gives for the product, Security Center names the package
    gives, the Microsoft Defender for Endpoint service (EDR) and the Microsoft Defender record (antivirus). A product seen
    through two sources keeps both states; the caller treats a disagreement as unknown."""
    found, sources, notes = {}, [], []
    records, provenance = None, {}
    function = getattr(ctx.knowledge, "security_products", None)
    if function is not None:
        try:
            records, provenance = function()
        except Exception:
            notes.append("imzolangan mahsulot ro‘yxatini o‘qib bo‘lmadi")

    def add(product, vendor, how, running, state, updated=None, scope=None):
        entry = found.setdefault(product, _new_entry(product, vendor))
        entry["how"].append(how)
        entry["running"].append((running, state))
        entry["updated"].append(updated)
        entry["scope"].append(scope)

    services = ctx.read("WIN-SERVICES", "services")
    if services is not None:
        sources.append(services[2])
        for row in services[0]:
            name = row.get("Name")
            if not isinstance(name, str):
                continue
            if role == "edr" and name.strip().casefold() == SENSE_SERVICE:
                running = _service_state(row)
                if running is False and _start_mode(row) in _ON_DEMAND_START:
                    # Windows ships the Sense service in manual (trigger start) mode and keeps it stopped until the device is onboarded to
                    # Microsoft Defender for Endpoint, so a stopped Sense service with a manual or disabled start mode is not a failed EDR.
                    if SENSE_NOT_ONBOARDED not in notes:
                        notes.append(SENSE_NOT_ONBOARDED)
                else:
                    # Stopped with the automatic start mode (as after onboarding) is a failure; Stopped with any other or an unreadable start mode is unknown.
                    if running is False and _start_mode(row) != "auto":
                        running = None
                    add("Microsoft Defender for Endpoint", "Microsoft", "service:Sense", running, row.get("State"))
            product = records.product_for_service(name) if records else None
            if product is not None and product["role"] == role:
                add(product["product"], product["vendor"], f"service:{name.strip()}", _service_state(row), row.get("State"))
    center = ctx.read("WIN-ANTIVIRUS", "antivirus")
    if center is not None:
        sources.append(center[2])
        for row in center[0]:
            name = row.get("displayName")
            product = records.product_for_center(name) if records else None
            switch, signatures = _center_state(row.get("productState"))
            running = None if switch is None else switch == "on"
            # The product's own signature claim (Security Center) is the only "updated" evidence; an unreadable state stays unknown.
            updated = None if signatures is None else signatures == "current"
            if product is not None and product["role"] == role:
                add(product["product"], product["vendor"], "securityCenter", running, f"{switch or 'noma’lum'}/{signatures or 'noma’lum'}", updated)
            elif role == "antivirus" and product is None and isinstance(name, str):
                # Security Center lists the products that registered themselves as antivirus; the product's own claim is recorded as such.
                add(name.strip(), None, "securityCenter", running, f"{switch or 'noma’lum'}/{signatures or 'noma’lum'}", updated)
    if role == "antivirus":
        defender = ctx.read("WIN-DEFENDER", "defender")
        if defender is not None and len(defender[0]) == 1 and defender[1] and isinstance(defender[0][0].get("AntivirusEnabled"), bool):
            sources.append(defender[2])
            realtime = defender[0][0].get("RealTimeProtectionEnabled")
            add("Microsoft Defender Antivirus", "Microsoft", "defender", defender[0][0]["AntivirusEnabled"], "AntivirusEnabled", None, realtime if isinstance(realtime, bool) else None)
    # The signed list counts only when the package carries product records: a package of lifecycle, update or risky-service records alone does not name any product.
    return found, sources, notes, bool(records is not None and records.products), provenance, services is not None, center is not None, services is not None and services[1]


def _new_entry(product, vendor):
    return {"product": product, "vendor": vendor, "how": [], "running": [], "updated": [], "scope": []}


def _fact(values):
    """One separate fact of a product (``updated`` or ``inScope``): True or False only when every source that could say agrees; otherwise None (unknown)."""
    known = {value for value in values if isinstance(value, bool)}
    return next(iter(known)) if len(known) == 1 else None


def _verdict(entries):
    """"on", "off" or "conflict" for one product from the states every source reported; None when no source could say."""
    states = {running for running, _state in entries["running"] if running is not None}
    if not states:
        return None
    return "conflict" if len(states) > 1 else ("on" if True in states else "off")


def _merge_defender(found):
    """Security Center names Defender ``Windows Defender``; it is the same product as the Microsoft Defender record."""
    for name in [name for name in found if name.casefold() == "windows defender"]:
        center = found.pop(name)
        entry = found.setdefault("Microsoft Defender Antivirus", _new_entry("Microsoft Defender Antivirus", "Microsoft"))
        for key in ("how", "running", "updated", "scope"):
            entry[key].extend(center[key])


def _answer(value):
    return "ha" if value is True else "yo‘q" if value is False else "noma’lum"


def _facts_text(detected):
    """The separate facts of each product in plain words, so the administrator sees "unknown" where nothing was evidenced (inScope is the product's real-time protection)."""
    shown = [f"{item['product']} (faol: {_answer(item['active'])}, imzolar yangi: {_answer(item['updated'])}, real-time himoya: {_answer(item['inScope'])})" for item in detected[:4]]
    return " Alohida holatlar: " + "; ".join(shown) + (f" va yana {len(detected) - 4} ta" if len(detected) > 4 else "") + "."


def _products_control(ctx: Context, identifier, role, noun, finding_title, recommendation):
    found, sources, notes, signed, provenance, has_services, has_center, services_complete = _detections(ctx, role)
    if role == "antivirus":
        _merge_defender(found)
    if not sources:
        outcome, reason = unavailable(ctx.checks, "WIN-SERVICES", "Windows xizmatlari ro‘yxati")
        return ctx.derive(identifier, outcome, reason + " Security Center va Defender yozuvlari ham o‘qilmadi.")
    # Installed, active, updated and in scope are four separate facts: only "installed" follows from the detection itself; the others are None when not evidenced.
    detected = [{"product": entry["product"], "vendor": entry["vendor"], "sources": sorted(set(entry["how"])),
                 "state": _verdict(entry), "reported": [state for _running, state in entry["running"]],
                 "installed": True, "active": {"on": True, "off": False}.get(_verdict(entry)), "updated": _fact(entry["updated"]), "inScope": _fact(entry["scope"])}
                for entry in found.values()]
    details = {"role": role, "factsNote": FACTS_NOTE, "detected": detected[:_MAX_LISTED], "signedProductList": signed, "servicesRead": has_services, "servicesComplete": services_complete,
               "securityCenterRead": has_center, "notes": notes, **{key: value for key, value in provenance.items() if signed}}
    onboarding = " " + SENSE_NOT_ONBOARDED if SENSE_NOT_ONBOARDED in notes else ""
    if not detected:
        scope = "Windows xizmatlari" if has_services else ""
        scope += (" va " if scope and has_center else "") + ("Security Center" if has_center else "")
        limit = ("" if signed else " Imzolangan mahsulot ro‘yxati (1.5 sxema) yo‘q, shu sababli faqat " +
                 ("Microsoft Defender for Endpoint xizmati (Sense) tekshirildi." if role == "edr" else "Security Center va Defender yozuvi tekshirildi."))
        partial = " Ba’zi manbalar to‘liq emas (kesilgan yoki yaroqsiz yozuvlar)." if any(item.get("reason") for item in sources) else ""
        return ctx.derive(identifier, "observed", f"Tekshirilgan manbalarda ({scope}) {noun} aniqlanmadi. Bu {noun} yo‘qligining isboti emas: ro‘yxatda yo‘q mahsulot "
                          f"yoki o‘qilmagan manba bo‘lishi mumkin.{partial}{limit}{onboarding}", sources, details)
    on = [item for item in detected if item["state"] == "on"]
    off = [item for item in detected if item["state"] == "off"]
    unknown = [item for item in detected if item["state"] in (None, "conflict")]
    names = _listed([f"{item['product']} ({'ishlayapti' if item['state'] == 'on' else 'ishlamayapti' if item['state'] == 'off' else 'holati noaniq'})" for item in detected])
    # One working antivirus is enough (Windows turns Defender off when another product is on); an EDR agent that is installed but stopped is a gap (the Defender for Endpoint service stopped in manual mode is not onboarded, not stopped).
    if role == "edr" and on and not off and not unknown and not services_complete:
        # "No stopped EDR service" needs the whole services list; a cut or partly invalid list cannot show that.
        return ctx.derive(identifier, "observed", f"{noun[0].upper()}{noun[1:]} ishlayotgani ko‘rindi: {names}. Lekin Windows xizmatlari ro‘yxati to‘liq emas (kesilgan yoki yaroqsiz yozuv bor), "
                          "shu sababli to‘xtagan boshqa EDR xizmati yo‘qligi tasdiqlanmadi. O‘tdi deb belgilanmadi.", sources, details)
    if on and (role == "antivirus" or (not off and not unknown)):
        return ctx.derive(identifier, "pass", f"{noun[0].upper()}{noun[1:]} aniqlandi va ishlayapti: {names}. Bu mahsulotning o‘z/Windows e’lon qilgan holati; himoya samaradorligini isbotlamaydi.{_facts_text(detected)}{onboarding}", sources, details)
    if off and (role == "edr" or not on):
        item = ctx.derive(identifier, "finding", f"{noun[0].upper()}{noun[1:]} aniqlandi, lekin ishlamayapti: {names}.{_facts_text(detected)}", sources, details)
        ctx.add_finding(identifier, finding_title, "Yuqori" if role == "edr" else "O‘rta", item, recommendation)
        return item
    return ctx.derive(identifier, "observed", f"{noun[0].upper()}{noun[1:]} aniqlandi, lekin manbalar holat bo‘yicha bir-biriga mos kelmadi yoki holat o‘qilmadi: {names}. Xulosa chiqarilmadi.{_facts_text(detected)}{onboarding}", sources, details)


def antivirus_presence(ctx: Context):
    return _products_control(ctx, "WIN-06", "antivirus", "antivirus mahsuloti", "Antivirus o‘rnatilgan, lekin ishlamayapti",
                             "Antivirus xizmati nega to‘xtaganini aniqlang va ishga tushiring; boshqa antivirus ishlayotganini tasdiqlang. Audit hech narsani yoqmaydi.")


def edr_presence(ctx: Context):
    return _products_control(ctx, "WIN-09", "edr", "EDR mahsuloti", "EDR o‘rnatilgan, lekin ishlamayapti",
                             "EDR xizmati nega to‘xtaganini aniqlang va tashkilot tartibi bo‘yicha qayta ishga tushiring; audit hech narsani yoqmaydi.")


# ---- WIN-11 ----------------------------------------------------------------------------------------------------------

def _broad_member(row):
    sid = row.get("SID")
    if sid in _BROAD_ADMIN_SIDS:
        return _BROAD_ADMIN_SIDS[sid]
    if isinstance(sid, str) and sid.startswith("S-1-5-21-") and sid.rsplit("-", 1)[-1] in _BROAD_ADMIN_RIDS:
        return _BROAD_ADMIN_RIDS[sid.rsplit("-", 1)[-1]]
    return None


def local_administrators(ctx: Context):
    got = ctx.read("WIN-LOCALADMINS", "localAdmins")
    if got is None:
        return ctx.unusable("WIN-11", "WIN-LOCALADMINS", "Lokal administratorlar guruhi")
    rows, complete, source = got
    groups = (source["evidence"]["details"].get("groups"))
    if not complete or groups != 1:
        why = source.get("reason") or ("administratorlar guruhi bir marta topilmadi" if groups != 1 else "ro‘yxat to‘liq emas")
        return ctx.derive("WIN-11", "not_checked", f"Lokal administratorlar ro‘yxati to‘liq o‘qilmadi ({why}); xulosa chiqarilmadi.", [source], {"memberCount": len(rows)})
    if not rows:
        # A working Administrators group always holds at least the built-in account, so no members at all is a read that returned nothing.
        return ctx.derive("WIN-11", "not_checked", "Lokal administratorlar guruhi a’zolari ro‘yxati bo‘sh qaytdi. Ishlayotgan Windowsda bu guruhda kamida bitta a’zo bo‘ladi, "
                          "shu sababli bu o‘qilmagan dalil deb hisoblandi; xulosa chiqarilmadi.", [source], {"memberCount": 0})
    members = [{"name": row["Name"], "domain": row["Domain"], "sid": row["SID"], "class": row["Class"], "disabled": row["Disabled"]} for row in rows]
    broad = [(f"{row['Domain'] + chr(92) if row['Domain'] else ''}{row['Name']}", label) for row in rows if (label := _broad_member(row))]
    details = {"memberCount": len(rows), "members": members[:_MAX_LISTED], "broadMembers": [name for name, _ in broad], "policyApplied": False}
    if broad:
        names = _listed([f"{name} ({label})" for name, label in broad])
        item = ctx.derive("WIN-11", "finding", f"Lokal administratorlar guruhida keng qamrovli yoki mehmon hisob bor: {names}. "
                          "Bu tashkilot siyosatidan qat’i nazar xavfli: shu guruhning hamma a’zolari administrator huquqiga ega bo‘ladi.", [source], details)
        ctx.add_finding("WIN-11", "Lokal administratorlar guruhida keng qamrovli hisob", "Yuqori", item,
                        "Bu a’zoni guruhdan olib tashlash zarurligini administrator bilan kelishing. Audit guruhni o‘zgartirmaydi.")
        return item
    names = _listed([f"{row['Domain'] + chr(92) if row['Domain'] else ''}{row['Name']}" for row in rows])
    return ctx.derive("WIN-11", "observed", f"Lokal administratorlar guruhida {len(rows)} ta a’zo bor: {names}. Tashkilot ruxsat etgan ro‘yxat (Sozlamalar › Siyosat) berilmaguncha "
                      "a’zolar tasdiqlangan deb baholanmaydi.", [source], details)


# ---- WIN-12 ----------------------------------------------------------------------------------------------------------

def _profile_days(rows, computer, captured):
    """{account name (casefold): whole days since the last logon} for local profiles whose last logon time was readable."""
    days = {}
    for row in rows:
        name = row.get("Name")
        if not isinstance(name, str) or "\\" not in name:
            continue
        domain, _, account = name.partition("\\")
        ticks = timestamp_ticks(row.get("LastLogon"))
        if domain.casefold() != computer.casefold() or not account or ticks is None or ticks <= 0 or ticks > captured:
            continue
        days[account.casefold()] = (captured - ticks) // (86400 * TICKS_PER_SECOND)
    return days


def inactive_accounts(ctx: Context):
    accounts = ctx.read("WIN-LOCALACCOUNTS", "localAccounts")
    if accounts is None:
        return ctx.unusable("WIN-12", "WIN-LOCALACCOUNTS", "Lokal hisoblar ro‘yxati")
    rows, complete, source = accounts
    if not complete:
        return ctx.derive("WIN-12", "not_checked", "Lokal hisoblar ro‘yxati to‘liq emas; faol bo‘lmagan hisoblar baholanmadi.", [source], {"accountCount": len(rows)})
    typed = [row for row in rows if isinstance(row.get("Name"), str) and isinstance(row.get("Disabled"), bool)]
    if not rows or len(typed) != len(rows) or len({row["Name"].casefold() for row in rows}) != len(rows):
        return ctx.derive("WIN-12", "not_checked", "Lokal hisoblar ro‘yxatida nomi yoki holati noaniq yoki takrorlangan yozuv bor; xulosa chiqarilmadi.", [source], {"accountCount": len(rows)})
    sources, days = [source], {}
    computer = ctx.read("WIN-COMPUTER", "computer")
    profiles = ctx.read("WIN-LOGINPROFILES", "loginProfiles")
    name = computer[0][0].get("Name") if computer is not None and len(computer[0]) == 1 else None
    captured = timestamp_ticks(profiles[2]["evidence"].get("observedAt")) if profiles is not None else None
    last_read = False
    if profiles is not None and profiles[1] and isinstance(name, str) and name.strip() and captured:
        days = _profile_days(profiles[0], name.strip(), captured)
        sources.extend([profiles[2], computer[2]])
        last_read = True
    enabled = [row for row in rows if not row["Disabled"]]
    listed = [{"name": row["Name"], "sid": row.get("SID"), "disabled": row["Disabled"],
               "daysSinceLogon": days.get(row["Name"].casefold()) if not row["Disabled"] else None} for row in rows]
    known = [row for row in listed if row["daysSinceLogon"] is not None]
    details = {"accountCount": len(rows), "enabledCount": len(enabled), "disabledCount": len(rows) - len(enabled), "accounts": listed[:_MAX_LISTED],
               "lastLogonRead": last_read, "lastLogonKnownFor": len(known), "policyApplied": False}
    text = (f"{len(rows)} ta lokal hisob: {len(enabled)} tasi faol, {len(rows) - len(enabled)} tasi o‘chirilgan. "
            + (f"Faol hisoblardan {len(known)} tasi uchun oxirgi kirish vaqti o‘qildi; boshqalari uchun noma’lum (kirish tarixi yo‘q yoki o‘qilmadi). " if last_read
               else "Oxirgi kirish vaqti o‘qilmadi. ")
            + "Faol bo‘lmaslik muddati (Sozlamalar › Siyosat) berilmaguncha hisoblar baholanmaydi.")
    return ctx.derive("WIN-12", "observed", text, sources, details)


# ---- WIN-13 ----------------------------------------------------------------------------------------------------------

def password_policy(ctx: Context):
    """Local password policy is not exposed through read-only CIM; it comes from an operator-supplied ``secedit /export`` result."""
    return ctx.derive("WIN-13", "not_checked", "Lokal parol siyosati (minimal uzunlik, muddat, tarix, bloklash) jonli WinRM CIM orqali faqat o‘qish rejimida olinmaydi. "
                      "Administrator ``secedit /export`` natijasini oflayn dalil faylidagi windows.passwordPolicy bo‘limi sifatida import qilsa, u tashkilot mezoni bilan solishtiriladi.")


# ---- WIN-15 ----------------------------------------------------------------------------------------------------------

def _access_label(mask):
    if mask & _GENERIC_ALL or (mask & _FULL_CONTROL) == _FULL_CONTROL:
        return "Full Control"
    if (mask & _CHANGE) == _CHANGE:
        return "Change"
    return "yozish ruxsati" if mask & _WRITE_BITS else None


def share_exposure(rows):
    """([(share, trustee, access)], [shares not evaluated]) judged from the share security descriptors."""
    excessive, unevaluated = [], []
    for row in rows:
        share = row["Share"]
        if row["Result"] != 0 or row["AceCount"] < 0 or len(row["Aces"]) != row["AceCount"]:
            # AceCount -1 is a DACL the CIM answer did not carry. An absent DACL (everyone has full access) cannot be told apart from an
            # empty one (nobody has access) in that answer, so it is never judged: neither a finding nor a pass.
            unevaluated.append(share)
        else:
            denied = {ace["Sid"] for ace in row["Aces"] if ace["Type"] == _ACCESS_DENIED}
            # Only plain allow (0) and deny (1) entries have a meaning this control understands. An entry of any other type (object,
            # callback, audit ...) could grant or take away access in a way that is not judged here, so the share stays unevaluated.
            if any(ace["Type"] not in (_ACCESS_ALLOWED, _ACCESS_DENIED) for ace in row["Aces"]):
                unevaluated.append(share)
            for ace in row["Aces"]:
                label = _access_label(ace["Mask"]) if ace["Type"] == _ACCESS_ALLOWED and ace["Sid"] in _BROAD_SHARE_SIDS else None
                if label and ace["Sid"] in denied:
                    unevaluated.append(share)
                elif label:
                    excessive.append((share, _BROAD_SHARE_SIDS[ace["Sid"]], label))
    return excessive, sorted(set(unevaluated), key=str.casefold)


def share_permissions(ctx: Context):
    got = ctx.read("WIN-SHAREACL", "shareAcl")
    if got is None:
        return ctx.unusable("WIN-15", "WIN-SHAREACL", "Ulashuvlarning ruxsat ro‘yxati")
    rows, complete, source = got
    excessive, unevaluated = share_exposure(rows)
    shares = ctx.read("WIN-SHARES", "shares")
    sources, absent = [source], []
    if shares is not None and shares[1]:
        covered = {row["Share"].casefold() for row in rows}
        absent = sorted({row.get("Name") for row in shares[0] if isinstance(row.get("Name"), str) and type(row.get("Type")) is int
                         and row["Type"] & 0x7FFFFFFF == 0 and row["Name"].casefold() not in covered}, key=str.casefold)
        sources.append(shares[2])
    details = {"shareCount": len(rows), "excessive": [{"share": share, "trustee": trustee, "access": access} for share, trustee, access in excessive[:_MAX_LISTED]],
               "notEvaluated": unevaluated[:_MAX_LISTED], "withoutDescriptor": absent[:_MAX_LISTED], "listComplete": complete, "sharesListRead": shares is not None and shares[1]}
    if excessive:
        text = _listed([f"{share}: {trustee} — {access}" for share, trustee, access in excessive])
        item = ctx.derive("WIN-15", "finding", f"Ulashuvlarda Everyone/Authenticated Users uchun haddan ortiq ruxsat bor: {text}.", sources, details)
        ctx.add_finding("WIN-15", "Ulashuvda hamma uchun yozish yoki to‘liq ruxsat", "Yuqori", item,
                        "Ulashuv ruxsatini kerakli guruhlar bilan cheklang (Everyone o‘rniga aniq guruh, Full Control o‘rniga Change yoki Read). Audit ruxsatlarni o‘zgartirmaydi.")
        return item
    if not rows:
        if not complete:
            return ctx.derive("WIN-15", "not_checked", f"Ulashuvlarning ruxsat ro‘yxatidan birorta ham yaroqli yozuv olinmadi ({source.get('reason') or 'sabab ko‘rsatilmagan'}); xulosa chiqarilmadi.",
                              sources, details)
        return ctx.derive("WIN-15", "not_checked", "Ulashuvlarning ruxsat ro‘yxati bo‘sh qaytdi; ulashuv yo‘qligi yoki o‘qilmaganligi tasdiqlanmadi.", sources, details)
    if not complete or unevaluated or absent or shares is None or not shares[1]:
        why = []
        if not complete:
            why.append(f"ro‘yxat to‘liq emas ({source.get('reason') or 'sabab ko‘rsatilmagan'})")
        if unevaluated:
            why.append(f"{len(unevaluated)} ta ulashuvda ruxsat o‘qilmadi, ruxsat ro‘yxati qaytmadi yoki rad etuvchi yozuv bor ({_listed(unevaluated, 4)})")
        if absent:
            why.append(f"{len(absent)} ta ulashuv uchun ruxsat ro‘yxati qaytmadi ({_listed(absent, 4)})")
        if shares is None or not shares[1]:
            why.append("ulashuvlarning umumiy ro‘yxati (WIN-SHARES) to‘liq o‘qilmadi")
        return ctx.derive("WIN-15", "observed", "Haddan ortiq ruxsat topilmadi, lekin tekshiruv to‘liq emas: " + "; ".join(why) + ". Shu sababli o‘tdi deb belgilanmadi.", sources, details)
    return ctx.derive("WIN-15", "pass", f"{len(rows)} ta ulashuvning hammasida Everyone yoki Authenticated Users uchun yozish/to‘liq ruxsat yo‘q. Papka (NTFS) ruxsatlari alohida tekshirilmadi.", sources, details)


# ---- WIN-17 ----------------------------------------------------------------------------------------------------------

# StdRegProv return values: 0 read, 2 the key or value is not set, 5 access denied; anything else means the value could not be read.
_REG_READ, _REG_NOT_SET, _REG_DENIED = 0, 2, 5
# Values each RDP setting may hold (REG_DWORD). A value outside its domain is not a known state and is never judged.
_RDP_DOMAINS = {"fDenyTSConnections": (0, 1), "UserAuthentication": (0, 1), "SecurityLayer": (0, 1, 2), "MinEncryptionLevel": (1, 2, 3, 4)}


def _rdp_values(rows):
    """(effective, unknown, denied, readings, malformed).

    ``effective`` maps a judged setting to ``(value, "Policy" | "Local")`` when its effective value is known and inside the
    domain of the setting; the Group Policy value overrides the local one. A setting that is set but could not be read or holds a
    value outside its domain is listed in ``unknown`` with a reason: it is never replaced by another source. A setting that is not
    set anywhere is simply absent. ``readings`` keeps every row that was read, for the evidence; ``malformed`` is true when a stored
    row has no usable source, name or result."""
    denied, malformed, readings, state = False, False, {}, {}
    for row in rows:
        origin, name, result = row.get("Source"), row.get("Name"), row.get("Result")
        if origin not in ("Local", "Policy") or not isinstance(name, str) or type(result) is not int:
            malformed = True
        elif result == _REG_DENIED:
            denied = True
        elif result == _REG_READ:
            readings[(origin, name)] = row.get("Value")
            state[(origin, name)] = ("value", row.get("Value"))
        elif result == _REG_NOT_SET:
            state[(origin, name)] = ("unset", None)
        else:
            state[(origin, name)] = ("unreadable", result)
    effective, unknown = {}, {}
    for name, domain in _RDP_DOMAINS.items():
        for origin in ("Policy", "Local"):
            kind, value = state.get((origin, name), ("unset", None))
            if kind == "unset":
                continue
            if kind == "unreadable":
                unknown[name] = f"{origin} qiymati o‘qilmadi (reyestr xato kodi {value if type(value) is int else '?'})"
            elif type(value) is not int or value not in domain:
                shown = f" ({value})" if type(value) is int else ""
                unknown[name] = f"{origin} qiymati{shown} ruxsat etilgan oraliqdan tashqarida yoki butun son emas"
            else:
                effective[name] = (value, origin)
            break
    return effective, unknown, denied, readings, malformed


def rdp_configuration(ctx: Context):
    got = ctx.read("WIN-RDP", "rdp")
    if got is None:
        return ctx.unusable("WIN-17", "WIN-RDP", "RDP reyestr sozlamalari")
    rows, complete, source = got
    effective, unknown, denied, readings, malformed = _rdp_values(rows)
    port = readings.get(("Local", "PortNumber"))
    details = {"values": {name: {"value": value, "source": origin} for name, (value, origin) in sorted(effective.items())},
               "unknown": dict(sorted(unknown.items())), "port": port if type(port) is int and 0 < port < 65536 else None, "listComplete": complete}
    if denied:
        return ctx.derive("WIN-17", "permission_denied", "RDP sozlamalarini o‘qishga reyestr ruxsati berilmadi.", [source], details)
    if not complete or malformed:
        return ctx.derive("WIN-17", "not_checked", "RDP sozlamalari ro‘yxati to‘liq emas yoki yaroqsiz yozuv bor; xulosa chiqarilmadi.", [source], details)
    deny = effective.get("fDenyTSConnections")
    if deny is None:
        why = (f"fDenyTSConnections: {unknown['fDenyTSConnections']}" if "fDenyTSConnections" in unknown
               else "fDenyTSConnections reyestrda belgilanmagan")
        return ctx.derive("WIN-17", "not_checked", f"RDP yoqilganmi yoki yo‘qmi aniqlanmadi ({why}); xulosa chiqarilmadi.", [source], details)
    if deny[0] == 1:
        return ctx.derive("WIN-17", "pass", f"RDP o‘chirilgan (fDenyTSConnections=1, manba: {deny[1]}); NLA va shifrlash sozlamalari qo‘llanmaydi. Tarmoq darajasida port ochiqligi alohida tekshiriladi.", [source], details)
    # RDP is enabled: the three security settings decide. One that is set but unreadable or out of range makes the whole verdict unknown.
    bad = {name: unknown[name] for name in ("UserAuthentication", "SecurityLayer", "MinEncryptionLevel") if name in unknown}
    nla, layer, level = (effective.get(name) for name in ("UserAuthentication", "SecurityLayer", "MinEncryptionLevel"))
    weak = []
    if nla is not None and nla[0] == 0:
        weak.append(("NLA (tarmoq darajasida autentifikatsiya) talab qilinmaydi: UserAuthentication=0", "Yuqori"))
    if layer is not None and layer[0] == 0:
        weak.append(("RDP xavfsizlik qatlami TLS emas: SecurityLayer=0", "O‘rta"))
    if level is not None and level[0] < 3:
        weak.append((f"Shifrlash darajasi yuqori emas: MinEncryptionLevel={level[0]} (3 — High yoki 4 — FIPS kerak)", "O‘rta"))
    if weak:
        item = ctx.derive("WIN-17", "finding", "RDP yoqilgan va xavfsizlik sozlamalari zaif: " + "; ".join(text for text, _ in weak) + ".", [source], details)
        ctx.add_finding("WIN-17", "RDP xavfsizlik sozlamalari zaif", "Yuqori" if any(level == "Yuqori" for _, level in weak) else "O‘rta", item,
                        "NLA ni talab qiling, xavfsizlik qatlamini TLS (SecurityLayer=2) va shifrlash darajasini High (3) qiling; RDP kerak bo‘lmasa o‘chiring. Audit sozlamani o‘zgartirmaydi.")
        return item
    if bad:
        text = "; ".join(f"{name}: {why}" for name, why in bad.items())
        return ctx.derive("WIN-17", "not_checked", f"RDP yoqilgan, lekin xavfsizlik sozlamasi o‘qilmadi yoki tanilmagan qiymatga ega ({text}); xulosa chiqarilmadi.", [source], details)
    missing = [name for name, value in (("UserAuthentication", nla), ("SecurityLayer", layer), ("MinEncryptionLevel", level)) if value is None]
    if missing or layer[0] != 2:
        why = (f"{', '.join(missing)} qiymati reyestrda yo‘q (Windows standart qiymati qo‘llanadi va baholanmadi)" if missing
               else "SecurityLayer=1 (kelishuv): TLS majburiy emas, mijoz eski RDP xavfsizlik qatlamiga tushishi mumkin")
        return ctx.derive("WIN-17", "observed", f"RDP yoqilgan; NLA va shifrlash darajasida zaiflik topilmadi, lekin {why}. O‘tdi deb belgilanmadi.", [source], details)
    return ctx.derive("WIN-17", "pass", "RDP yoqilgan: NLA talab qilinadi, xavfsizlik qatlami TLS va shifrlash darajasi yuqori. Foydalanuvchilar ro‘yxati va tarmoq ruxsatlari alohida tekshirilmaydi.", [source], details)


STEPS = (
    (os_support, ("WIN-02",)), (missing_updates, ("WIN-03",)), (software_inventory, ("WIN-04",)), (antivirus_presence, ("WIN-06",)),
    (edr_presence, ("WIN-09",)), (local_administrators, ("WIN-11",)), (inactive_accounts, ("WIN-12",)), (password_policy, ("WIN-13",)),
    (share_permissions, ("WIN-15",)), (rdp_configuration, ("WIN-17",)),
)


def windows_checks(ip: str, checks: list, knowledge=None, today: date | None = None):
    """(derived WIN-* checks, findings) of one device read through WinRM; ([], []) for a device that was not."""
    if not any(item.get("id") in RAW_IDS for item in checks):
        return [], []
    ctx = Context(ip, checks, knowledge, today or datetime.now(timezone.utc).date())
    for step, identifiers in STEPS:
        guarded(ctx, step, identifiers)
    return ctx.results, ctx.findings
