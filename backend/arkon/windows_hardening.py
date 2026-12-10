"""Windows controls WIN-18 ... WIN-33 (TZ section 9, with 10.1 for the Windows side): BitLocker, USB, GPO, Security log, UAC, services, start-up,
scheduled tasks, Secure Boot, TPM, Credential Guard, LAPS, backup, time, screen lock and legacy protocols.

Like ``windows_controls`` nothing here opens a connection: every control reads the raw checks the audit already stored
(``windows_hardening_read`` and the first two passes) and writes a derived ``WIN-*`` check that names its sources by SHA-256.

Rules shared with ``windows_controls`` (a source is usable only when exactly one observed, complete check exists) and these:

* A registry value is *read* (result 0), *not set* (2), *denied* (5) or *unreadable*; "not set" is never taken for a safe or an unsafe value
  unless the control says so, and a value that was denied or unreadable is never a pass.
* ``pass`` needs every input of the rule to be explicitly known. The controls that depend on the organisation (USB, GPO list, Security log
  size, services, start-up, tasks, TPM requirement, backup age, screen lock) stay ``observed`` until ``windows_hardening_policy`` applies the
  organisation policy to the copy that is read; with no policy the audit only reports what it saw.
* Controls whose live evidence can never prove the whole requirement (a registry policy is not proof that LAPS stored a password, a shadow
  copy is not a backup, a path pattern is not proof of a compromise) never pass from live evidence alone.
* Task arguments and start-up command lines are not stored (only the program path), and no key protector, recovery password, LAPS password or
  hash is ever read.
"""
from __future__ import annotations

from datetime import date, datetime, timezone
import ntpath
import re

from .camera_controls import unavailable
from .device_controls import guarded
from .windows_controls import Context, RAW_IDS as FIRST_PASS_RAW_IDS, _listed, _service_state, _start_mode
from .windows_hardening_read import RAW_IDS as HARDENING_RAW_IDS
from .windows_time import TICKS_PER_SECOND, timestamp_ticks

TITLES = {
    "WIN-18": "BitLocker holati",
    "WIN-19": "USB saqlash qurilmalari siyosati",
    "WIN-20": "Amalda qo‘llanilgan guruh siyosatlari (GPO)",
    "WIN-21": "Xavfsizlik hodisalari jurnali sozlamalari",
    "WIN-22": "UAC sozlamalari",
    "WIN-23": "Keraksiz va xavfli xizmatlar",
    "WIN-24": "Avtomatik ishga tushuvchi dasturlar",
    "WIN-25": "Rejalashtirilgan vazifalar konfiguratsiyasi",
    "WIN-26": "Secure Boot holati",
    "WIN-27": "TPM mavjudligi va holati",
    "WIN-28": "Credential Guard holati",
    "WIN-29": "Windows LAPS holati",
    "WIN-30": "Zaxira nusxalash holati",
    "WIN-31": "Vaqt sinxronizatsiyasi",
    "WIN-32": "Ekran avtomatik bloklash siyosati",
    "WIN-33": "Eskirgan va xavfli tarmoq protokollari",
}
HARDENING_CONTROL_IDS = tuple(TITLES)
_MAX_LISTED = 200
_PASS_NAMES = {"WIN-SETTINGS": "settings", "WIN-USERSETTINGS": "settings", "WIN-AUTORUNKEYS": "settings", "WIN-STARTUPCOMMANDS": "settings",
               "WIN-EVENTLOG": "settings", "WIN-NETBIOS": "settings", "WIN-SHADOWCOPIES": "settings"}

# ---- shared reading --------------------------------------------------------------------------------------------------

_REG_READ, _REG_NOT_SET, _REG_DENIED = 0, 2, 5


def _unusable(ctx: Context, identifier, raw_id, what):
    """The control cannot be judged because ``raw_id`` is absent, failed, duplicated or malformed; a failed pass is named in the reason."""
    outcome, reason = unavailable(ctx.checks, raw_id, what)
    failed = [item for item in ctx.checks if item.get("id") == "WIN-HARDENING-" + _PASS_NAMES.get(raw_id, "classes").upper()]
    if len(failed) == 1 and failed[0].get("outcome") != "observed" and not any(item.get("id") == raw_id for item in ctx.checks):
        outcome, reason = failed[0].get("outcome") or "not_checked", f"{what} o‘qilmadi: {failed[0].get('reason') or 'sabab ko‘rsatilmagan'}"
    return ctx.derive(identifier, outcome if outcome in ("not_checked", "permission_denied", "error") else "not_checked", reason)


class Registry:
    """The ``WIN-SETTINGS`` answers: ``state(id)`` is ``("value", v)``, ``("unset", None)``, ``("denied", None)`` or ``("unknown", None)``."""

    def __init__(self, rows, complete, source):
        self.complete, self.source = complete, source
        self.rows, self.repeated = {}, set()
        for row in rows:
            identifier = row.get("Id")
            if identifier in self.rows:
                self.repeated.add(identifier)
            self.rows[identifier] = row

    def state(self, identifier):
        row = self.rows.get(identifier)
        if row is None or identifier in self.repeated:
            return "unknown", None
        result = row.get("Result")
        if result == _REG_READ:
            return "value", row.get("Value")
        return {_REG_NOT_SET: ("unset", None), _REG_DENIED: ("denied", None)}.get(result, ("unknown", None))

    def number(self, identifier):
        kind, value = self.state(identifier)
        return value if kind == "value" and type(value) is int else None

    def text(self, identifier):
        kind, value = self.state(identifier)
        return value if kind == "value" and isinstance(value, str) else None

    def denied(self, *identifiers):
        return any(self.state(identifier)[0] == "denied" for identifier in identifiers)


def _registry(ctx: Context, identifier):
    got = ctx.read("WIN-SETTINGS", "settings")
    if got is None:
        _unusable(ctx, identifier, "WIN-SETTINGS", "Windows xavfsizlik sozlamalari (reyestr)")
        return None
    return Registry(*got)


def first_set(registry, names):
    """(name, kind, value) of the first of ``names`` that is set; a higher-priority value that could not be read stops the search (it could override the rest)."""
    for name in names:
        kind, value = registry.state(name)
        if kind != "unset":
            return name, kind, value
    return None, "unset", None


def _shown(kind, value):
    return str(value) if kind == "value" else {"unset": "belgilanmagan", "denied": "ruxsat rad etildi"}.get(kind, "o‘qilmadi")


_WRITABLE_SEGMENTS = {"appdata", "downloads", "desktop", "documents", "music", "pictures", "videos", "temp", "tmp"}
_WRITABLE_VARIABLES = ("%temp%", "%tmp%", "%appdata%", "%localappdata%", "%userprofile%", "%public%", "%homepath%", "%downloads%")


def user_writable(path):
    """True when the program path is clearly inside a place an ordinary user can write to (user profile folders, Temp, Public).

    A path that cannot be placed (relative, a bare file name, ``ProgramData`` or any vendor folder) is never called writable."""
    if not isinstance(path, str) or not path.strip():
        return False
    text = path.strip().replace("/", "\\").casefold()
    if text.startswith(_WRITABLE_VARIABLES):
        # The variable is not expanded here, so a ".." segment after it cannot be placed.
        return ".." not in text.split("\\")
    # ".." segments are resolved first: C:\Program Files\..\Users\bob\x.exe is a user folder, C:\Users\bob\AppData\..\..\..\Windows\x.exe is not.
    text = ntpath.normpath(text)
    parts = [part for part in text.split("\\") if part]
    if len(parts) < 3 or not (re.fullmatch(r"[a-z]:", parts[0]) or text.startswith("\\\\")):
        return False
    if parts[1] == "users" and parts[2] == "public":
        return True
    if parts[1] == "users" and len(parts) > 3 and parts[3] in _WRITABLE_SEGMENTS:
        return True
    if parts[1] == "windows" and parts[2] == "temp":
        return True
    return any(part in ("temp", "tmp") for part in parts[1:-1])


# ---- WIN-18 ----------------------------------------------------------------------------------------------------------

# Win32_EncryptableVolume.GetEncryptionMethod: 0 none, 1/2 AES with diffuser (retired), 3/4 AES-CBC, 5 hardware, 6/7 XTS-AES.
_METHODS = {0: "shifrlanmagan", 1: "AES-128 (diffuser bilan, eskirgan)", 2: "AES-256 (diffuser bilan, eskirgan)", 3: "AES-CBC 128", 4: "AES-CBC 256",
            5: "apparat shifrlash", 6: "XTS-AES 128", 7: "XTS-AES 256"}
_STRONG_METHODS = frozenset({3, 4, 6, 7})


def bitlocker(ctx: Context):
    got = ctx.read("WIN-BITLOCKER", "bitlocker")
    if got is None:
        return ctx.unusable("WIN-18", "WIN-BITLOCKER", "BitLocker holati")
    rows, complete, source = got
    methods, drive = ctx.read("WIN-BITLOCKERMETHOD", "bitlockerMethod"), ctx.read("WIN-SYSTEMDRIVE", "systemDrive")
    method_of = {}
    if methods is not None and methods[1]:
        method_of = {row["DriveLetter"].casefold(): row for row in methods[0]}
    system = drive[0][0]["SystemDrive"].casefold() if drive is not None and drive[1] and len(drive[0]) == 1 else None
    volumes = []
    for row in rows[:_MAX_LISTED]:
        letter = row.get("DriveLetter") if isinstance(row.get("DriveLetter"), str) else ""
        found = method_of.get(letter.strip().casefold())
        volumes.append({"drive": letter.strip(), "protection": row.get("ProtectionStatus"), "conversion": row.get("ConversionStatus"),
                        "method": found.get("Method") if found is not None and found.get("Result") == 0 else None,
                        "methodRead": found is not None and found.get("Result") == 0})
    sources = [source] + [item[2] for item in (methods if methods is not None and methods[1] else None, drive if system else None) if item is not None]
    operating = next((item for item in volumes if system and item["drive"].casefold() == system), None)
    details = {"systemDrive": system, "volumes": volumes, "volumeCount": len(rows), "listComplete": complete, "keysRead": False}
    if system is None:
        return ctx.derive("WIN-18", "observed", f"{len(rows)} ta jild o‘qildi, lekin Windows o‘rnatilgan (tizim) disk aniqlanmadi; tizim diskining shifrlanishi baholanmadi. "
                          "Kalitlar va tiklash parollari o‘qilmaydi.", sources, details)
    if operating is None:
        return ctx.derive("WIN-18", "not_checked", f"Tizim diski ({system.upper()}) BitLocker jildlari ro‘yxatida yo‘q; uning holati noma’lum.", sources, details)
    protection, conversion, method = operating["protection"], operating["conversion"], operating["method"]
    name = _METHODS.get(method, "noma’lum") if operating["methodRead"] else "o‘qilmadi"
    drive_text = system.upper()
    if protection == 0:
        item = ctx.derive("WIN-18", "finding", f"Tizim diskida ({drive_text}) BitLocker himoyasi yoqilmagan (ProtectionStatus=0, ConversionStatus={conversion}). Shifrlash usuli: {name}. "
                          "Himoya to‘xtatilgan (suspend) yoki disk shifrlanmagan bo‘lishi mumkin. Kalitlar o‘qilmadi.", sources, details)
        ctx.add_finding("WIN-18", "Tizim diski BitLocker bilan himoyalanmagan", "O‘rta", item,
                        "Tizim diskida BitLocker himoyasini yoqish yoki to‘xtatilganini tiklash haqida qaror qiling. Audit hech narsani yoqmaydi va kalitlarni o‘qimaydi.")
        return item
    if protection == 1 and conversion == 1:
        if not complete or methods is None or not methods[1]:
            return ctx.derive("WIN-18", "observed", f"Tizim diski ({drive_text}) himoyalangan va to‘liq shifrlangan; lekin jildlar yoki shifrlash usuli ro‘yxati to‘liq o‘qilmadi, shu sababli o‘tdi deb belgilanmadi.", sources, details)
        if method in _STRONG_METHODS:
            return ctx.derive("WIN-18", "pass", f"Tizim diski ({drive_text}) BitLocker bilan himoyalangan va to‘liq shifrlangan; usul: {name}. Boshqa jildlar alohida ko‘rsatilgan, kalitlar o‘qilmadi.", sources, details)
        why = ("usul apparat shifrlashga tayanadi va tekshirilmadi" if method == 5 else "usul eskirgan (diffuser)" if method in (1, 2)
               else "usul o‘qilmadi yoki himoya bilan mos kelmaydi")
        return ctx.derive("WIN-18", "observed", f"Tizim diski ({drive_text}) himoyalangan va to‘liq shifrlangan, lekin shifrlash usuli: {name} ({why}). O‘tdi deb belgilanmadi.", sources, details)
    state = "shifrlash davom etmoqda yoki to‘xtatilgan" if conversion in (2, 3, 4, 5) else "holati aniq emas"
    return ctx.derive("WIN-18", "observed", f"Tizim diskining ({drive_text}) BitLocker holati aniq emas: ProtectionStatus={protection}, ConversionStatus={conversion} ({state}). O‘tdi deb belgilanmadi.", sources, details)


# ---- WIN-19 ----------------------------------------------------------------------------------------------------------

_USB_NAMES = ("usb.start", "usb.denyAll", "usb.denyRead", "usb.denyWrite", "usb.denyExecute", "usb.writeProtect")


def usb_state(registry):
    """("blocked" | "readOnly" | "allowed" | "unknown", exact) of removable storage from the USBSTOR start value and the restriction policies.

    ``exact`` is false when a restriction was seen but another value that could add one was not readable ("at least")."""
    states = {name: registry.state(name) for name in _USB_NAMES}
    number = {name: (value if kind == "value" and type(value) is int else None) for name, (kind, value) in states.items()}
    unread = [name for name, (kind, _value) in states.items() if kind in ("denied", "unknown") and name != "usb.denyExecute"]
    if number["usb.start"] == 4 or number["usb.denyAll"] == 1 or number["usb.denyRead"] == 1:
        return "blocked", not unread
    if number["usb.denyWrite"] == 1 or number["usb.writeProtect"] == 1:
        return "readOnly", not unread
    if unread or states["usb.start"][0] != "value" or number["usb.start"] not in (0, 1, 2, 3):
        return "unknown", False
    return "allowed", True


def usb_policy(ctx: Context):
    registry = _registry(ctx, "WIN-19")
    if registry is None:
        return None
    state, exact = usb_state(registry)
    facts = {name: _shown(*registry.state(name)) for name in _USB_NAMES}
    details = {"state": state, "exact": exact, "values": facts, "listComplete": registry.complete, "policyApplied": False}
    text = {"blocked": "USB saqlash qurilmalari bloklangan (USBSTOR drayveri o‘chirilgan yoki o‘qishga taqiq qo‘yilgan).",
            "readOnly": "USB saqlash qurilmalariga yozish taqiqlangan (faqat o‘qish).",
            "allowed": "USB saqlash qurilmalari cheklanmagan: USBSTOR drayveri yoqilgan va taqiq siyosatlari belgilanmagan.",
            "unknown": "USB saqlash siyosati to‘liq aniqlanmadi: ba’zi qiymatlar o‘qilmadi yoki ruxsat rad etildi."}[state]
    if state in ("blocked", "readOnly") and not exact:
        text += " Ba’zi qiymatlar o‘qilmadi, shu sababli bu eng kamida shu daraja."
    return ctx.derive("WIN-19", "observed", text + " Tashkilot talabi (Sozlamalar › Siyosat) berilmaguncha baholanmaydi.", [registry.source], details)


# ---- WIN-20 ----------------------------------------------------------------------------------------------------------

def group_policies(ctx: Context):
    got = ctx.read("WIN-GPO", "gpo")
    if got is None:
        return _unusable(ctx, "WIN-20", "WIN-GPO", "Qo‘llanilgan guruh siyosatlari (RSoP)")
    rows, complete, source = got
    applied, blocked, off, unknown = [], [], [], []
    for row in rows:
        name = row["Name"]
        enabled, denied, allowed = row.get("Enabled"), row.get("AccessDenied"), row.get("FilterAllowed")
        if enabled is True and denied is False and allowed is True:
            applied.append(name)
        elif denied is True or allowed is False:
            blocked.append(name)
        elif enabled is False:
            off.append(name)
        else:
            unknown.append(name)
    details = {"applied": applied[:_MAX_LISTED], "appliedCount": len(applied), "denied": blocked[:_MAX_LISTED], "disabled": off[:_MAX_LISTED],
               "unknownFlags": unknown[:_MAX_LISTED], "listComplete": complete, "origin": "rsop", "policyApplied": False}
    if not rows:
        return ctx.derive("WIN-20", "not_checked", "RSoP ma’lumotlari bo‘sh qaytdi: guruh siyosati qo‘llanmagan yoki RSoP ma’lumoti yaratilmagan. "
                          "`gpresult /x` natijasini oflayn dalil fayliga (windows.gpresultXml) qo‘shing.", [source], details)
    if not complete:
        return ctx.derive("WIN-20", "observed", f"{len(rows)} ta GPO yozuvi o‘qildi, lekin ro‘yxat to‘liq emas (kesilgan, takrorlangan yoki yaroqsiz yozuv bor); tashkilot ro‘yxati bilan solishtirilmaydi.",
                          [source], details)
    text = f"Amalda qo‘llanilgan {len(applied)} ta GPO: {_listed(applied) or '—'}."
    if blocked:
        text += f" Ruxsat yoki filtr sababli qo‘llanmagan: {_listed(blocked)}."
    return ctx.derive("WIN-20", "observed", text + " Tashkilot talab qilgan GPO ro‘yxati (Sozlamalar › Siyosat) berilmaguncha baholanmaydi.", [source], details)


# ---- WIN-21 ----------------------------------------------------------------------------------------------------------

def security_log(ctx: Context):
    got = ctx.read("WIN-EVENTLOG", "eventLog")
    if got is None:
        return _unusable(ctx, "WIN-21", "WIN-EVENTLOG", "Xavfsizlik jurnali sozlamalari")
    rows, complete, source = got
    found = [row for row in rows if row["LogfileName"].casefold() == "security"]
    if len(found) != 1 or not complete:
        return ctx.derive("WIN-21", "not_checked", "Security jurnali sozlamasi bir marta to‘liq o‘qilmadi; xulosa chiqarilmadi.", [source], {"logCount": len(rows)})
    row = found[0]
    megabytes = row["MaxFileSize"] // (1024 * 1024)
    details = {"log": "Security", "maxFileSizeBytes": row["MaxFileSize"], "maxFileSizeMB": megabytes, "overwritePolicy": row["OverWritePolicy"],
               "overwriteOutDatedDays": row["OverWriteOutDated"], "eventsRead": False, "auditPolicyRead": False, "policyApplied": False}
    when = {"whenneeded": "kerak bo‘lganda eng eskilarini almashtiradi", "outdated": f"{row['OverWriteOutDated']} kundan eski yozuvlarni almashtiradi" if row["OverWriteOutDated"] is not None else "eski yozuvlarni almashtiradi",
            "never": "to‘lganda hodisalarni almashtirmaydi (qo‘lda tozalash kerak)"}[row["OverWritePolicy"]]
    return ctx.derive("WIN-21", "observed", f"Security jurnali eng ko‘pi bilan {megabytes} MB, to‘lganda {when}. Hodisalar mazmuni o‘qilmaydi; audit siyosati (auditpol) jonli o‘qilmaydi va oflayn import qilinadi. "
                      "Tashkilot mezoni (Sozlamalar › Siyosat) berilmaguncha baholanmaydi.", [source], details)


# ---- WIN-22 ----------------------------------------------------------------------------------------------------------

def uac(ctx: Context):
    registry = _registry(ctx, "WIN-22")
    if registry is None:
        return None
    (lua_kind, lua), (prompt_kind, prompt) = registry.state("uac.enableLua"), registry.state("uac.adminPrompt")
    details = {"enableLua": lua if lua_kind == "value" else None, "consentPromptBehaviorAdmin": prompt if prompt_kind == "value" else None, "listComplete": registry.complete}
    sources = [registry.source]
    if lua_kind == "denied" or prompt_kind == "denied":
        return ctx.derive("WIN-22", "permission_denied", "UAC sozlamalarini o‘qishga reyestr ruxsati berilmadi.", sources, details)
    if lua_kind != "value" or lua not in (0, 1):
        return ctx.derive("WIN-22", "not_checked", f"EnableLUA qiymati aniqlanmadi ({_shown(lua_kind, lua)}); UAC holati baholanmadi.", sources, details)
    if lua == 0:
        item = ctx.derive("WIN-22", "finding", "UAC o‘chirilgan (EnableLUA=0): administratorlar ham to‘liq huquq bilan ishlaydi va vakolat oshirish so‘rovi yo‘q. O‘zgartirish qayta yuklashdan keyin kuchga kiradi.", sources, details)
        ctx.add_finding("WIN-22", "UAC o‘chirilgan", "Yuqori", item, "UAC ni yoqish (EnableLUA=1) va qurilmani qayta yuklash haqida qaror qiling; audit sozlamani o‘zgartirmaydi.")
        return item
    if prompt_kind != "value" or type(prompt) is not int or not 0 <= prompt <= 5:
        return ctx.derive("WIN-22", "observed", f"UAC yoqilgan (EnableLUA=1), lekin administrator so‘rovi rejimi aniqlanmadi ({_shown(prompt_kind, prompt)}); o‘tdi deb belgilanmadi.", sources, details)
    if prompt == 0:
        item = ctx.derive("WIN-22", "finding", "UAC yoqilgan, lekin tasdiqlash rejimidagi administrator uchun so‘rov o‘chirilgan (ConsentPromptBehaviorAdmin=0): vakolat jimgina oshiriladi.", sources, details)
        ctx.add_finding("WIN-22", "UAC administrator so‘rovi o‘chirilgan", "O‘rta", item,
                        "Administrator uchun so‘rov rejimini yoqish haqida qaror qiling (masalan, xavfsiz ish stolida rozilik). Audit sozlamani o‘zgartirmaydi.")
        return item
    if prompt == 5:
        return ctx.derive("WIN-22", "observed", "UAC yoqilgan; administrator so‘rovi faqat Windows tarkibiga kirmaydigan dasturlar uchun (5). Bu standart rejim; o‘tdi deb belgilanmadi.", sources, details)
    return ctx.derive("WIN-22", "pass", f"UAC yoqilgan va administrator uchun so‘rov rejimi {prompt} (rozilik yoki hisob ma’lumoti so‘raladi). Joriy sessiya holati va qayta yuklash kerakligi alohida tekshirilmaydi.", sources, details)


# ---- WIN-23 ----------------------------------------------------------------------------------------------------------

_SERVICE_SEVERITY = {"Yuqori": 3, "O‘rta": 2, "Past": 1}


def service_enabled(row):
    """True when the service runs or starts by itself, False when it is stopped and set to manual or disabled, None when its state is not a verdict."""
    state, mode = _service_state(row), _start_mode(row)
    if state is True or mode in ("auto", "boot", "system"):
        return True
    if state is False and mode in ("manual", "disabled"):
        return False
    return None


def risky_services(ctx: Context):
    got = ctx.read("WIN-SERVICES", "services")
    if got is None:
        return ctx.unusable("WIN-23", "WIN-SERVICES", "Windows xizmatlari ro‘yxati")
    rows, complete, source = got
    if not rows:
        # A running Windows always has services: an empty answer is a failed or filtered read, never "no risky service". It is not a result.
        return ctx.derive("WIN-23", "not_checked", "Xizmatlar ro‘yxati bo‘sh qaytdi. Ishlayotgan Windowsda xizmatlar har doim bo‘ladi, shu sababli ro‘yxat to‘liq o‘qilmagan deb hisoblandi; "
                          "keraksiz yoki xavfli xizmat yo‘qligi tasdiqlanmadi.", [source], {"serviceCount": 0, "listComplete": complete, "signedListRead": False, "policyApplied": False})
    records, provenance = None, {}
    function = getattr(ctx.knowledge, "security_products", None)
    if function is not None:
        try:
            records, provenance = function()
        except Exception:
            records = None
    signed = records is not None and bool(getattr(records, "service_rules", None))
    hits, unclear = [], []
    for row in rows:
        name = row.get("Name")
        rule = records.service_for(name) if signed and isinstance(name, str) else None
        if rule is None:
            continue
        state = service_enabled(row)
        entry = {"service": name, "classification": rule["classification"], "severity": rule["severity"], "reason": rule["rationale"],
                 "state": row.get("State"), "startMode": row.get("StartMode")}
        if state is True:
            hits.append(entry)
        elif state is None and _start_mode(row) != "disabled":
            unclear.append(entry)
    details = {"serviceCount": len(rows), "signedListRead": signed, "signedRuleCount": len(records.service_rules) if signed else 0, "hits": hits[:_MAX_LISTED],
               "unclear": unclear[:_MAX_LISTED], "listComplete": complete, "policyApplied": False, **({key: value for key, value in provenance.items()} if signed else {})}
    if not signed:
        return ctx.derive("WIN-23", "observed", f"{len(rows)} ta xizmat o‘qildi. Imzolangan keraksiz/xavfli xizmatlar ro‘yxati (1.5 sxema, windows-service) mavjud emas, shu sababli xizmatlar baholanmadi. "
                          "Tashkilot taqiqlagan xizmatlar (Sozlamalar › Siyosat) bo‘lsa, ular alohida solishtiriladi.", [source], details)
    if hits:
        worst = max(hits, key=lambda entry: _SERVICE_SEVERITY[entry["severity"]])["severity"]
        names = _listed([f"{entry['service']} ({entry['classification'] == 'dangerous' and 'xavfli' or 'keraksiz'})" for entry in hits])
        item = ctx.derive("WIN-23", "finding", f"Imzolangan ro‘yxatdagi {len(hits)} ta xizmat yoqilgan: {names}. Ro‘yxat sababi: {hits[0]['reason']}", [source], details)
        ctx.add_finding("WIN-23", "Keraksiz yoki xavfli xizmat yoqilgan", worst, item,
                        "Xizmat kerak emasligini tasdiqlab, uni to‘xtatish va o‘chirish haqida qaror qiling; kerak bo‘lsa, istisnoni Sozlamalar › Siyosatda yozing. Audit xizmatni to‘xtatmaydi.")
        return item
    if unclear or not complete:
        return ctx.derive("WIN-23", "observed", "Imzolangan ro‘yxatdagi yoqilgan xizmat topilmadi, lekin " + (f"{len(unclear)} ta xizmatning holati noaniq" if unclear else "xizmatlar ro‘yxati to‘liq emas")
                          + ". O‘tdi deb belgilanmadi.", [source], details)
    return ctx.derive("WIN-23", "pass", f"Imzolangan ro‘yxatdagi {len(records.service_rules)} ta xizmatdan birortasi yoqilmagan (xizmatlar ro‘yxati to‘liq). Ro‘yxatda yo‘q xizmatlar baholanmadi.", [source], details)


# ---- WIN-24 and WIN-25 -----------------------------------------------------------------------------------------------

_SYSTEM_ACCOUNTS = frozenset({"system", "nt authority\\system", "s-1-5-18", "localsystem"})


def _entries(ctx: Context):
    """(entries, complete, sources) of the start-up places: the four Run keys and Win32_StartupCommand."""
    keys, startup = ctx.read("WIN-AUTORUNKEYS", "autorunKeys"), ctx.read("WIN-STARTUPCOMMANDS", "startupCommands")
    entries, seen, sources, complete = [], {}, [], True
    for got, label in ((keys, "key"), (startup, "command")):
        if got is None:
            complete = False
            continue
        sources.append(got[2])
        complete = complete and got[1]
        for row in got[0]:
            where = row.get("Source") if label == "key" else row.get("Location")
            machine = label == "key" or str(where).upper().startswith(("HKLM", "COMMON"))
            identity = (row["Name"].casefold(), row["Path"].casefold())
            if identity in seen:
                # The same entry is listed by the Run key and by Win32_StartupCommand; it is one entry and machine-wide if either says so.
                seen[identity]["machine"] = seen[identity]["machine"] or machine
                continue
            seen[identity] = {"name": row["Name"], "path": row["Path"], "hasArguments": row["HasArguments"], "where": where, "machine": machine,
                              "writable": user_writable(row["Path"])}
            entries.append(seen[identity])
    return entries, complete, sources


def autoruns(ctx: Context):
    entries, complete, sources = _entries(ctx)
    if not sources:
        return _unusable(ctx, "WIN-24", "WIN-AUTORUNKEYS", "Avtomatik ishga tushuvchi dasturlar")
    risky = [entry for entry in entries if entry["machine"] and entry["writable"]]
    details = {"entryCount": len(entries), "entries": entries[:_MAX_LISTED], "machineWideFromWritablePath": [entry["name"] for entry in risky][:_MAX_LISTED],
               "runKeysRead": ctx.read("WIN-AUTORUNKEYS", "autorunKeys") is not None, "startupCommandsRead": ctx.read("WIN-STARTUPCOMMANDS", "startupCommands") is not None,
               "listComplete": complete, "arguments": "not-stored", "userRunKeysRead": False, "policyApplied": False}
    if risky:
        names = _listed([f"{entry['name']} ({entry['path']})" for entry in risky])
        item = ctx.derive("WIN-24", "finding", f"Barcha foydalanuvchilar uchun avtomatik ishga tushadigan {len(risky)} ta dastur oddiy foydalanuvchi yoza oladigan joydan ishlaydi: {names}. "
                          "Bu yo‘l shakliga asoslangan taxmin; dasturning zararli ekani tasdiqlanmagan.", sources, details)
        ctx.add_finding("WIN-24", "Umumiy avtomatik ishga tushish foydalanuvchi yoza oladigan joydan", "O‘rta", item,
                        "Bu yozuvlarni egasi bilan tekshiring: dastur Program Files kabi faqat administrator yoza oladigan joyga ko‘chirilishi yoki olib tashlanishi kerak. Audit reyestrni o‘zgartirmaydi.",
                        "suspected")
        return item
    missing = "" if complete else " Ro‘yxat to‘liq emas (Run kalitlari yoki Win32_StartupCommand o‘qilmadi, kesildi yoki yaroqsiz yozuv bor)."
    return ctx.derive("WIN-24", "observed", f"{len(entries)} ta avtomatik ishga tushuvchi yozuv o‘qildi; yo‘li aniq yozish mumkin bo‘lgan umumiy yozuv topilmadi.{missing} "
                      "Faqat dastur yo‘li saqlanadi (argumentlar saqlanmaydi); foydalanuvchining shaxsiy Run kalitlari va xizmat/drayverlar bu ro‘yxatda emas. "
                      "Tashkilot ruxsat etgan ro‘yxat (Sozlamalar › Siyosat) berilmaguncha baholanmaydi.", sources, details)


def scheduled_tasks(ctx: Context):
    got = ctx.read("WIN-SCHEDULEDTASKS", "scheduledTasks")
    if got is None:
        return _unusable(ctx, "WIN-25", "WIN-SCHEDULEDTASKS", "Rejalashtirilgan vazifalar")
    rows, complete, source = got
    tasks, risky = [], []
    for row in rows:
        full = row["Path"] + row["Name"] if row["Path"].endswith("\\") else row["Path"] + "\\" + row["Name"]
        system = row["UserId"].casefold() in _SYSTEM_ACCOUNTS
        enabled = row["State"] != "disabled"
        writable = [path for path in row["Programs"] if path and user_writable(path)]
        entry = {"task": full, "state": row["State"], "system": system, "highest": row["RunLevel"] == "highest", "programs": [path for path in row["Programs"] if path][:4],
                 "writableProgram": bool(writable)}
        tasks.append(entry)
        if system and enabled and writable:
            risky.append({**entry, "writable": writable})
    details = {"taskCount": len(rows), "tasks": tasks[:_MAX_LISTED], "systemFromWritablePath": [entry["task"] for entry in risky][:_MAX_LISTED], "listComplete": complete,
               "arguments": "not-stored", "policyApplied": False}
    if risky:
        names = _listed([f"{entry['task']} ({entry['writable'][0]})" for entry in risky])
        item = ctx.derive("WIN-25", "finding", f"SYSTEM huquqi bilan ishlaydigan {len(risky)} ta vazifa oddiy foydalanuvchi yoza oladigan joydagi dasturni ishga tushiradi: {names}. "
                          "Foydalanuvchi shu faylni almashtirsa, SYSTEM huquqini olishi mumkin. Bu yo‘l shakliga asoslangan taxmin.", [source], details)
        ctx.add_finding("WIN-25", "SYSTEM vazifasi foydalanuvchi yoza oladigan joydagi dasturni ishga tushiradi", "Yuqori", item,
                        "Vazifaning dasturini faqat administrator yoza oladigan papkaga ko‘chirish yoki vazifani olib tashlash haqida qaror qiling. Audit vazifani o‘zgartirmaydi.", "suspected")
        return item
    note = "" if complete else " Ro‘yxat to‘liq emas (kesilgan yoki yaroqsiz yozuv bor)."
    return ctx.derive("WIN-25", "observed", f"{len(rows)} ta rejalashtirilgan vazifa o‘qildi; SYSTEM huquqida foydalanuvchi yoza oladigan joydan ishlaydigan vazifa topilmadi.{note} Bu zararsizlikning isboti emas: faqat dastur yo‘li "
                      "baholanadi (argumentlar saqlanmaydi, vazifa ichidagi skriptlar o‘qilmaydi). Tashkilot ruxsat etgan ro‘yxat (Sozlamalar › Siyosat) berilmaguncha baholanmaydi.", [source], details)


# ---- WIN-26 ----------------------------------------------------------------------------------------------------------

def secure_boot(ctx: Context):
    registry = _registry(ctx, "WIN-26")
    if registry is None:
        return None
    kind, value = registry.state("boot.secureBoot")
    details = {"uefiSecureBootEnabled": value if kind == "value" else None, "listComplete": registry.complete}
    sources = [registry.source]
    if kind == "denied":
        return ctx.derive("WIN-26", "permission_denied", "Secure Boot holatini o‘qishga reyestr ruxsati berilmadi.", sources, details)
    if kind == "value" and value == 1:
        return ctx.derive("WIN-26", "pass", "Secure Boot yoqilgan (UEFISecureBootEnabled=1). Bu qiymat oxirgi yuklanishdagi holat; firmware sozlamasi jonli tekshirilmadi.", sources, details)
    if kind == "value" and value == 0:
        item = ctx.derive("WIN-26", "finding", "Secure Boot o‘chirilgan (UEFISecureBootEnabled=0): yuklash zanjiri imzolar bilan himoyalanmagan.", sources, details)
        ctx.add_finding("WIN-26", "Secure Boot o‘chirilgan", "O‘rta", item, "Firmware (UEFI) sozlamasida Secure Boot ni yoqish haqida qaror qiling. Audit firmware sozlamasini o‘zgartirmaydi.")
        return item
    why = ("reyestrda bu qiymat yo‘q: qurilma eski BIOS (legacy) rejimida yoki Secure Boot qo‘llanmaydi, yoki qiymat o‘qilmadi" if kind == "unset"
           else "qiymat o‘qilmadi yoki kutilmagan")
    return ctx.derive("WIN-26", "not_checked", f"Secure Boot holati aniqlanmadi: {why}.", sources, details)


# ---- WIN-27 ----------------------------------------------------------------------------------------------------------

def tpm(ctx: Context):
    got = ctx.read("WIN-TPM", "tpm")
    if got is None:
        return _unusable(ctx, "WIN-27", "WIN-TPM", "TPM holati")
    rows, complete, source = got
    if not complete or len(rows) > 1:
        return ctx.derive("WIN-27", "not_checked", "TPM javobi to‘liq emas yoki takrorlangan; xulosa chiqarilmadi.", [source], {"instanceCount": len(rows), "listComplete": complete})
    if not rows:
        return ctx.derive("WIN-27", "observed", "Win32_Tpm klassi javob berdi, lekin TPM nusxasi yo‘q: qurilmada TPM yo‘q yoki firmware uni ko‘rsatmaydi. "
                          "TPM talabi (Sozlamalar › Siyosat) berilmaguncha baholanmaydi.", [source], {"instanceCount": 0, "present": False, "listComplete": True, "policyApplied": False})
    row = rows[0]
    enabled = row["IsEnabled"] if row["IsEnabledResult"] == 0 else None
    active = row["IsActivated"] if row["IsActivatedResult"] == 0 else None
    spec = row["SpecVersion"]
    major = spec.split(".", 1)[0].strip() if spec else ""
    details = {"instanceCount": 1, "present": True, "isEnabled": enabled, "isActivated": active, "specVersion": spec or None, "specMajor": int(major) if major.isdigit() else None,
               "listComplete": True, "policyApplied": False}
    sources = [source]
    if enabled is False or active is False:
        what = "yoqilmagan" if enabled is False else "faollashtirilmagan"
        item = ctx.derive("WIN-27", "finding", f"TPM mavjud, lekin {what} (IsEnabled={enabled}, IsActivated={active}): kalitlarni apparat himoyasiga olish mumkin emas.", sources, details)
        ctx.add_finding("WIN-27", "TPM yoqilmagan yoki faollashtirilmagan", "O‘rta", item, "TPM ni firmware sozlamasida yoqish va Windowsda faollashtirish haqida qaror qiling. Audit TPM ni boshqarmaydi.")
        return item
    if enabled is True and active is True and details["specMajor"] is not None and details["specMajor"] >= 2:
        return ctx.derive("WIN-27", "pass", f"TPM mavjud, yoqilgan va faollashtirilgan; spetsifikatsiya: {spec}. Egalik sirlari o‘qilmadi.", sources, details)
    return ctx.derive("WIN-27", "observed", f"TPM mavjud (spetsifikatsiya: {spec or 'noma’lum'}), lekin holati to‘liq aniqlanmadi yoki 2.0 dan eski: yoqilgan={enabled}, faollashtirilgan={active}. O‘tdi deb belgilanmadi.", sources, details)


# ---- WIN-28 ----------------------------------------------------------------------------------------------------------

_GUARD_SERVICES = {1: "Credential Guard", 2: "HVCI (xotira yaxlitligi)", 3: "System Guard", 4: "SMM himoyasi"}


def credential_guard(ctx: Context):
    got = ctx.read("WIN-DEVICEGUARD", "deviceGuard")
    if got is None:
        return _unusable(ctx, "WIN-28", "WIN-DEVICEGUARD", "Device Guard / Credential Guard holati")
    rows, complete, source = got
    if not complete or len(rows) != 1:
        return ctx.derive("WIN-28", "not_checked", "Device Guard javobi bir marta to‘liq o‘qilmadi; Credential Guard holati aniqlanmadi.", [source], {"instanceCount": len(rows), "listComplete": complete})
    row = rows[0]
    running, configured = row["Running"], row["Configured"]
    details = {"vbsStatus": row["VbsStatus"], "running": [_GUARD_SERVICES.get(code, f"kod {code}") for code in running], "configured": [_GUARD_SERVICES.get(code, f"kod {code}") for code in configured],
               "credentialGuardRunning": 1 in running, "credentialGuardConfigured": 1 in configured, "listComplete": True, "policyApplied": False}
    if 1 in running:
        return ctx.derive("WIN-28", "pass", "Credential Guard ishlayapti (SecurityServicesRunning ichida 1). Bu Windows e’lon qilgan holat; kalitlar o‘qilmadi.", [source], details)
    if 1 in configured:
        item = ctx.derive("WIN-28", "finding", "Credential Guard sozlangan, lekin ishlamayapti (SecurityServicesConfigured ichida 1 bor, SecurityServicesRunning ichida yo‘q): qayta yuklash yoki apparat talabi yetishmasligi mumkin.",
                          [source], details)
        ctx.add_finding("WIN-28", "Credential Guard sozlangan, lekin ishlamayapti", "O‘rta", item, "Credential Guard nega ishga tushmaganini (qayta yuklash, virtualizatsiya, firmware) tekshiring. Audit sozlamani o‘zgartirmaydi.")
        return item
    return ctx.derive("WIN-28", "observed", "Credential Guard ishlamayapti va sozlanmagan. Bu har qurilma uchun talab emas (Windows nashri va apparatga bog‘liq); tashkilot talabi (Sozlamalar › Siyosat) berilmaguncha baholanmaydi.", [source], details)


# ---- WIN-29 ----------------------------------------------------------------------------------------------------------

_LAPS_KEYS = (("laps.gpoBackup", "guruh siyosati"), ("laps.cspBackup", "MDM/CSP siyosati"), ("laps.configBackup", "mahalliy sozlama"))
_LAPS_TARGETS = {0: "o‘chirilgan", 1: "Microsoft Entra ID", 2: "Active Directory"}


def laps(ctx: Context):
    registry = _registry(ctx, "WIN-29")
    if registry is None:
        return None
    states = {name: registry.state(name) for name, _label in _LAPS_KEYS + (("laps.legacy", ""),)}
    details = {"sources": {name: _shown(*state) for name, state in states.items()}, "attributeChecked": False, "passwordRead": False, "listComplete": registry.complete}
    sources = [registry.source]
    chosen, chosen_kind, chosen_value = first_set(registry, [name for name, _label in _LAPS_KEYS])
    effective = (dict(_LAPS_KEYS)[chosen], chosen_value) if chosen is not None and chosen_kind == "value" else None
    legacy = states["laps.legacy"]
    if chosen is not None and chosen_kind != "value":
        # The policy that decides (the highest-priority one that is set) could not be read; a lower one must not stand in for it.
        outcome = "permission_denied" if chosen_kind == "denied" else "not_checked"
        return ctx.derive("WIN-29", outcome, f"Windows LAPS siyosati ({dict(_LAPS_KEYS)[chosen]}) o‘qilmadi; holat aniqlanmadi.", sources, details)
    if effective is not None:
        label, value = effective
        details.update(source=label, backupDirectory=value)
        if value == 0:
            item = ctx.derive("WIN-29", "finding", f"Windows LAPS siyosati o‘chirilgan ({label}: BackupDirectory=0): lokal administrator paroli boshqarilmaydi.", sources, details)
            ctx.add_finding("WIN-29", "Windows LAPS o‘chirilgan", "O‘rta", item, "Lokal administrator parolini LAPS bilan boshqarishni yoqish haqida qaror qiling. Audit parolni o‘qimaydi va hech narsani yoqmaydi.")
            return item
        if value in (1, 2):
            return ctx.derive("WIN-29", "observed", f"Windows LAPS siyosati sozlangan ({label}): parol {_LAPS_TARGETS[value]} ga yoziladi. Bu reyestrdagi siyosat; parol haqiqatan saqlanganini "
                              "msLAPS-PasswordExpirationTime atributi (oflayn dalil, windows.laps) tasdiqlaydi. Parolning o‘zi hech qachon o‘qilmaydi. O‘tdi deb belgilanmadi.", sources, details)
    if legacy[0] == "value" and legacy[1] == 1:
        return ctx.derive("WIN-29", "observed", "Eski Microsoft LAPS (AdmPwd) siyosati yoqilgan; Windows LAPS siyosati topilmadi. Parol saqlanganini AD atributi tasdiqlaydi (oflayn dalil). O‘tdi deb belgilanmadi.", sources, details)
    if any(state[0] == "denied" for state in states.values()):
        return ctx.derive("WIN-29", "permission_denied", "LAPS siyosati kalitlarini o‘qishga reyestr ruxsati berilmadi.", sources, details)
    if any(state[0] == "unknown" for state in states.values()) or effective is not None:
        return ctx.derive("WIN-29", "not_checked", "LAPS siyosati qiymatlari to‘liq o‘qilmadi yoki kutilmagan qiymat bor; holat aniqlanmadi.", sources, details)
    computer = ctx.read("WIN-COMPUTER", "computer")
    joined = computer[0][0].get("PartOfDomain") if computer is not None and len(computer[0]) == 1 else None
    if joined is True and registry.complete:
        item = ctx.derive("WIN-29", "finding", "Kompyuter domenga qo‘shilgan, lekin Windows LAPS va eski LAPS siyosati reyestrning hujjatlashtirilgan joylarida topilmadi. "
                          "Boshqa vosita lokal administrator parolini boshqarayotgan bo‘lishi mumkin.", sources + [computer[2]], details)
        ctx.add_finding("WIN-29", "LAPS siyosati topilmadi", "O‘rta", item, "Lokal administrator parolini LAPS bilan boshqarish yoki boshqa vosita bilan boshqarilishini tasdiqlash haqida qaror qiling. Audit hech narsani sozlamaydi.", "suspected")
        return item
    return ctx.derive("WIN-29", "observed", "LAPS siyosati topilmadi; kompyuter domenga qo‘shilmagan yoki holati noma’lum (Entra ID va boshqa vositalar bu ro‘yxatda ko‘rinmaydi). O‘tdi deb belgilanmadi.", sources, details)


# ---- WIN-30 ----------------------------------------------------------------------------------------------------------

def backup(ctx: Context):
    got = ctx.read("WIN-SHADOWCOPIES", "shadowCopies")
    if got is None:
        return _unusable(ctx, "WIN-30", "WIN-SHADOWCOPIES", "VSS soya nusxalari")
    rows, complete, source = got
    captured = timestamp_ticks(source["evidence"].get("observedAt"))
    stamps = [ticks for row in rows if (ticks := timestamp_ticks(row["InstallDate"])) is not None and ticks > 0 and (captured is None or ticks <= captured)]
    newest = max(stamps) if stamps else None
    age = (captured - newest) // (86400 * TICKS_PER_SECOND) if newest is not None and captured else None
    details = {"shadowCopyCount": len(rows), "newestShadowCopyAgeDays": age, "datesRead": len(stamps), "listComplete": complete, "backupSoftwareRead": False, "policyApplied": False}
    if not rows:
        return ctx.derive("WIN-30", "observed", "VSS soya nusxalari topilmadi. Bu zaxira yo‘qligining isboti emas: zaxira boshqa vosita bilan olinishi mumkin. Zaxira holati oflayn dalil (windows.backup) bilan tasdiqlanadi.", [source], details)
    when = f"eng yangisi {age} kun oldin" if age is not None else "sanalari o‘qilmadi"
    return ctx.derive("WIN-30", "observed", f"{len(rows)} ta VSS soya nusxasi bor ({when}). Soya nusxa to‘liq zaxira nusxa emas: u disk buzilishi yoki o‘chirilishidan himoya qilmaydi. "
                      "Zaxira holati faqat oflayn dalil (windows.backup) bilan baholanadi; bu natija o‘tdi bermaydi.", [source], details)


# ---- WIN-31 ----------------------------------------------------------------------------------------------------------

_TIME_TYPES = {"ntp": "NTP", "nt5ds": "NT5DS", "allsync": "AllSync", "nosync": "NoSync"}


def time_sync(ctx: Context):
    registry = _registry(ctx, "WIN-31")
    if registry is None:
        return None
    services = ctx.read("WIN-SERVICES", "services")
    row = None
    if services is not None and services[1]:
        found = [item for item in services[0] if isinstance(item.get("Name"), str) and item["Name"].casefold() == "w32time"]
        row = found[0] if len(found) == 1 else None
    chosen_type, type_kind, _ = first_set(registry, ("time.policyType", "time.type"))
    chosen_server, server_kind, _ = first_set(registry, ("time.policyServer", "time.server"))
    sync_type = registry.text(chosen_type) if chosen_type and type_kind == "value" else None
    server = registry.text(chosen_server) if chosen_server and server_kind == "value" else None
    folded = _TIME_TYPES.get(sync_type.strip().casefold()) if sync_type else None
    running, mode = (_service_state(row), _start_mode(row)) if row is not None else (None, None)
    skew = _clock_skew(ctx)
    details = {"type": folded or sync_type, "typeSource": "policy" if chosen_type == "time.policyType" else "local" if chosen_type else None,
               "ntpServerConfigured": bool(server and server.strip()), "serviceRunning": running, "serviceStartMode": mode, "serviceRead": row is not None, "clockSkewSeconds": skew[0],
               "clockSkewNote": skew[1], "listComplete": registry.complete}
    sources = [registry.source] + ([services[2]] if row is not None else [])
    text_skew = f" Audit kompyuteri soatiga nisbatan farq: {skew[0]:+.1f} s ({skew[1]})." if skew[0] is not None else ""
    if type_kind == "denied":
        return ctx.derive("WIN-31", "permission_denied", "Vaqt sinxronizatsiyasi sozlamalarini o‘qishga reyestr ruxsati berilmadi.", sources, details)
    problems = []
    if folded == "NoSync":
        problems.append("sinxronizatsiya turi NoSync (vaqt manbasi yo‘q)")
    if row is not None and mode == "disabled":
        problems.append("Windows Time xizmati o‘chirilgan (Disabled)")
    elif row is not None and running is False and mode == "auto":
        problems.append("Windows Time xizmati avtomatik ishga tushishi kerak, lekin to‘xtagan")
    if problems:
        item = ctx.derive("WIN-31", "finding", "Vaqt sinxronizatsiyasi ishlamaydi: " + "; ".join(problems) + "." + text_skew, sources, details)
        ctx.add_finding("WIN-31", "Vaqt sinxronizatsiyasi o‘chirilgan yoki ishlamayapti", "O‘rta", item,
                        "Vaqt manbasini (domen yoki NTP server) sozlash va Windows Time xizmatini yoqish haqida qaror qiling. Audit sozlamani o‘zgartirmaydi.")
        return item
    ready = folded in ("NT5DS", "AllSync") or (folded == "NTP" and details["ntpServerConfigured"])
    if row is None or not ready or running is not True:
        why = ("Windows Time xizmati ro‘yxatda topilmadi yoki holati noaniq" if row is None else "sinxronizatsiya turi yoki NTP server reyestrda aniq emas" if not ready
               else "Windows Time xizmati hozir ishlamayapti (u talab bo‘yicha ishga tushadigan bo‘lishi mumkin)")
        return ctx.derive("WIN-31", "observed", f"Vaqt sinxronizatsiyasi tasdiqlanmadi: {why}.{text_skew} O‘tdi deb belgilanmadi.", sources, details)
    return ctx.derive("WIN-31", "pass", f"Windows Time xizmati ishlayapti va sinxronizatsiya turi {folded}{' (server ko‘rsatilgan)' if folded == 'NTP' else ''}.{text_skew} "
                      "Soat farqi faqat axborot uchun: audit kompyuteri soati ham noto‘g‘ri bo‘lishi mumkin.", sources, details)


def _clock_skew(ctx: Context):
    """(seconds the device clock is ahead of the audit computer, note) from one complete probe; (None, why) otherwise."""
    got = ctx.read("WIN-CLOCK", "clock")
    if got is None or not got[1] or len(got[0]) != 1:
        return None, "o‘lchanmadi"
    row = got[0][0]
    remote, start, end = (timestamp_ticks(row[field]) for field in ("RemoteUtc", "ProbeStartUtc", "ProbeEndUtc"))
    if None in (remote, start, end) or end < start:
        return None, "o‘lchash yaroqsiz"
    trip = (end - start) / TICKS_PER_SECOND
    # The remote clock has whole-second resolution and the probe took ``trip`` seconds: the difference below that is not a measurement.
    skew = (remote - (start + end) // 2) / TICKS_PER_SECOND
    if trip > 5:
        return None, f"so‘rov juda sekin ({trip:.1f} s)"
    note = "Kerberos chegarasi 5 daqiqa dan oshgan" if abs(skew) > 300 else f"aniqlik ±{max(1.0, trip):.1f} s"
    return round(skew, 1), note


# ---- WIN-32 ----------------------------------------------------------------------------------------------------------

def _digits(value):
    return int(value) if isinstance(value, str) and value.isascii() and value.isdigit() and len(value) <= 6 else None


def screen_lock_users(ctx: Context):
    """[{sid, state, timeoutSeconds, ...}] for the loaded user hives of one complete ``WIN-USERSETTINGS`` read; None when it was not read."""
    got = ctx.read("WIN-USERSETTINGS", "userSettings")
    if got is None:
        return None, None
    rows, complete, source = got
    grouped = {}
    for row in rows:
        grouped.setdefault(row["Sid"], {})[(row["Area"], row["Name"])] = row
    users = []
    for sid, values in sorted(grouped.items()):
        def pick(name):
            """(kind, value) of one value: the policy copy overrides the user's own."""
            for area in ("policy", "user"):
                row = values.get((area, name))
                if row is not None and row["Result"] == 0:
                    return "value", row["Value"]
                if row is not None and row["Result"] != 2:
                    return "unknown", None
            return "unset", None
        (active_kind, active), (secure_kind, secure), (time_kind, timeout) = pick("ScreenSaveActive"), pick("ScreenSaverIsSecure"), pick("ScreenSaveTimeOut")
        seconds = _digits(timeout) if time_kind == "value" else None
        kinds = (active_kind, secure_kind, time_kind)
        if "unknown" in kinds or (time_kind == "value" and seconds is None) or (time_kind == "unset" and active_kind == "value" and active == "1" and secure_kind == "value" and secure == "1"):
            # A screen saver that is on and secure but has no timeout value runs at the Windows default; that period is not read here.
            state = "unknown"
        elif active_kind == "value" and active == "1" and secure_kind == "value" and secure == "1" and seconds:
            state = "locks"
        else:
            state = "noLock"
        users.append({"sid": sid, "state": state, "timeoutSeconds": seconds, "active": active if active_kind == "value" else None, "secure": secure if secure_kind == "value" else None})
    return users, (source, complete)


def screen_lock(ctx: Context):
    registry = _registry(ctx, "WIN-32")
    if registry is None:
        return None
    users, users_source = screen_lock_users(ctx)
    kind, machine = registry.state("lock.inactivity")
    seconds = machine if kind == "value" and type(machine) is int and machine > 0 else None
    details = {"machineInactivitySeconds": seconds, "machineValue": _shown(kind, machine), "users": (users or [])[:_MAX_LISTED], "loadedUserCount": len(users) if users is not None else None,
               "userSettingsRead": users is not None, "userListComplete": bool(users_source and users_source[1]), "listComplete": registry.complete, "policyApplied": False}
    sources = [registry.source] + ([users_source[0]] if users_source else [])
    if kind == "denied":
        return ctx.derive("WIN-32", "permission_denied", "Ekran bloklash sozlamalarini o‘qishga reyestr ruxsati berilmadi.", sources, details)
    if seconds is None and not users:
        why = "kompyuter darajasida InactivityTimeoutSecs belgilanmagan" + ("" if users_source else "; foydalanuvchi sozlamalari o‘qilmadi") + ("; yuklangan foydalanuvchi yo‘q" if users_source else "")
        return ctx.derive("WIN-32", "not_checked", f"Ekran bloklash muddati aniqlanmadi: {why}.", sources, details)
    parts = []
    if seconds is not None:
        parts.append(f"kompyuter darajasida {seconds} soniyadan keyin bloklanadi (InactivityTimeoutSecs)")
    for user in (users or [])[:3]:
        parts.append(f"{user['sid']}: " + (f"parol bilan himoyalangan ekran saqlovchi, {user['timeoutSeconds']} s" if user["state"] == "locks" else "bloklash yoqilmagan" if user["state"] == "noLock" else "holati o‘qilmadi"))
    return ctx.derive("WIN-32", "observed", "Ekran bloklash: " + "; ".join(parts) + ". Faqat yuklangan foydalanuvchi to‘plamlari o‘qiladi. Tashkilot muddati (Sozlamalar › Siyosat) berilmaguncha baholanmaydi.", sources, details)


# ---- WIN-33 ----------------------------------------------------------------------------------------------------------

_LEVEL = {"enabled": 3, "unknown": 2, "default": 1, "disabled": 0}
_WORST = lambda states: max(states, key=_LEVEL.get)  # noqa: E731


def _tls(registry, protocol):
    states = []
    for role in ("Server", "Client"):
        (e_kind, enabled), (d_kind, disabled_default) = (registry.state(f"tls.{protocol}.{role}.{name}") for name in ("Enabled", "DisabledByDefault"))
        if e_kind in ("denied", "unknown") or d_kind in ("denied", "unknown"):
            states.append("unknown")
        elif e_kind == "value" and enabled == 0:
            states.append("disabled")
        elif e_kind == "value" and enabled == 1 and not (d_kind == "value" and disabled_default == 1):
            states.append("enabled")
        else:
            states.append("default")
    return _WORST(states)


def legacy_components(ctx: Context, registry):
    """[(name, state, detail, severity)] with state enabled, disabled, default (OS default, not proven safe) or unknown."""
    parts = []
    smb = ctx.read("WIN-SMB", "smb")
    smb_server = None
    if smb is not None and smb[1] and len(smb[0]) == 1 and isinstance(smb[0][0].get("EnableSMB1Protocol"), bool):
        smb_server = "enabled" if smb[0][0]["EnableSMB1Protocol"] else "disabled"
    parts.append(("SMBv1 server", smb_server or "unknown", "MSFT_SmbServerConfiguration.EnableSMB1Protocol", "Yuqori"))
    kind, start = registry.state("legacy.smb1Client")
    parts.append(("SMBv1 mijoz (mrxsmb10)", "unknown" if kind in ("denied", "unknown") else "disabled" if kind == "value" and start == 4 else "enabled" if kind == "value" and start in (0, 1, 2, 3)
                  else "default", f"Start={_shown(kind, start)}", "Yuqori"))
    kind, multicast = registry.state("legacy.llmnr")
    parts.append(("LLMNR", "unknown" if kind in ("denied", "unknown") else "disabled" if kind == "value" and multicast == 0 else "enabled" if kind == "value" and multicast == 1 else "default",
                  f"EnableMulticast={_shown(kind, multicast)}", "O‘rta"))
    netbios = ctx.read("WIN-NETBIOS", "netbios")
    if netbios is None or not netbios[1] or not netbios[0]:
        nb_state = "unknown"
    else:
        options = [row.get("TcpipNetbiosOptions") for row in netbios[0]]
        nb_state = "enabled" if 1 in options else "disabled" if all(option == 2 for option in options) else "unknown" if any(option is None for option in options) else "default"
    parts.append(("NetBIOS over TCP/IP", nb_state, "TcpipNetbiosOptions", "O‘rta"))
    (off_kind, off), (svc_kind, svc) = registry.state("legacy.wpadOff"), registry.state("legacy.wpadService")
    if off_kind == "value" and off == 1 or svc_kind == "value" and svc == 4:
        wpad = "disabled"
    elif off_kind == "value" and off == 0:
        wpad = "enabled"
    elif "denied" in (off_kind, svc_kind) or "unknown" in (off_kind, svc_kind):
        wpad = "unknown"
    else:
        wpad = "default"
    parts.append(("WPAD", wpad, f"DisableWpad={_shown(off_kind, off)}, WinHttpAutoProxySvc Start={_shown(svc_kind, svc)}", "O‘rta"))
    for protocol, severity in (("SSL 2.0", "Yuqori"), ("SSL 3.0", "Yuqori"), ("TLS 1.0", "O‘rta"), ("TLS 1.1", "O‘rta")):
        parts.append((protocol, _tls(registry, protocol), "SCHANNEL Server/Client Enabled va DisabledByDefault", severity))
    kind, level = registry.state("legacy.lmCompat")
    parts.append(("NTLMv1 / LM", "unknown" if kind in ("denied", "unknown") or (kind == "value" and (type(level) is not int or not 0 <= level <= 5)) else
                  "enabled" if kind == "value" and level < 3 else "disabled" if kind == "value" and level == 5 else "default", f"LmCompatibilityLevel={_shown(kind, level)}", "Yuqori"))
    return parts


_REQUIRED_OFF = ("SMBv1 server", "SMBv1 mijoz (mrxsmb10)", "LLMNR", "NetBIOS over TCP/IP", "WPAD", "TLS 1.0", "TLS 1.1", "NTLMv1 / LM")
_STATE_TEXT = {"enabled": "yoqilgan", "disabled": "o‘chirilgan", "default": "aniq o‘chirilmagan (Windows standarti)", "unknown": "o‘qilmadi"}


def legacy_protocols(ctx: Context):
    registry = _registry(ctx, "WIN-33")
    if registry is None:
        return None
    parts = legacy_components(ctx, registry)
    smb, netbios = ctx.read("WIN-SMB", "smb"), ctx.read("WIN-NETBIOS", "netbios")
    sources = [registry.source] + [item[2] for item in (smb, netbios) if item is not None]
    details = {"components": [{"name": name, "state": state, "evidence": how} for name, state, how, _severity in parts], "listComplete": registry.complete}
    enabled = [(name, severity) for name, state, _how, severity in parts if state == "enabled"]
    if enabled:
        worst = "Yuqori" if any(severity == "Yuqori" for _name, severity in enabled) else "O‘rta"
        names = _listed([name for name, _severity in enabled])
        item = ctx.derive("WIN-33", "finding", f"Eskirgan yoki xavfli protokol aniq yoqilgan: {names}.", sources, details)
        ctx.add_finding("WIN-33", "Eskirgan yoki xavfli tarmoq protokoli yoqilgan", worst, item,
                        "Moslikni tekshirgach bu protokollarni o‘chirish haqida qaror qiling (SMBv1, LLMNR, NetBIOS, WPAD, TLS 1.0/1.1, NTLMv1). Audit hech narsani o‘chirmaydi.")
        return item
    by_name = {name: state for name, state, _how, _severity in parts}
    if registry.complete and all(by_name[name] == "disabled" for name in _REQUIRED_OFF):
        return ctx.derive("WIN-33", "pass", "SMBv1 (server, mijoz), LLMNR, NetBIOS, WPAD, TLS 1.0/1.1 va NTLMv1 aniq o‘chirilgan.", sources, details)
    open_items = [f"{name}: {_STATE_TEXT[by_name[name]]}" for name in _REQUIRED_OFF if by_name[name] != "disabled"]
    return ctx.derive("WIN-33", "observed", f"Aniq yoqilgan eskirgan protokol topilmadi, lekin {len(open_items)} tasi o‘chirilgani tasdiqlanmadi: {_listed(open_items, 6)}. O‘tdi deb belgilanmadi.", sources, details)


STEPS = (
    (bitlocker, ("WIN-18",)), (usb_policy, ("WIN-19",)), (group_policies, ("WIN-20",)), (security_log, ("WIN-21",)), (uac, ("WIN-22",)), (risky_services, ("WIN-23",)),
    (autoruns, ("WIN-24",)), (scheduled_tasks, ("WIN-25",)), (secure_boot, ("WIN-26",)), (tpm, ("WIN-27",)), (credential_guard, ("WIN-28",)), (laps, ("WIN-29",)),
    (backup, ("WIN-30",)), (time_sync, ("WIN-31",)), (screen_lock, ("WIN-32",)), (legacy_protocols, ("WIN-33",)),
)


def hardening_checks(ip: str, checks: list, knowledge=None, today: date | None = None):
    """(derived WIN-18 ... WIN-33 checks, findings) of one device read through the hardening passes; ([], []) for a device that did not run them."""
    if not any(item.get("id") in FIRST_PASS_RAW_IDS or item.get("id") in HARDENING_RAW_IDS or str(item.get("id", "")).startswith("WIN-HARDENING-") for item in checks):
        return [], []
    ctx = Context(ip, checks, knowledge, today or datetime.now(timezone.utc).date(), TITLES)
    for step, identifiers in STEPS:
        guarded(ctx, step, identifiers)
    return ctx.results, ctx.findings
