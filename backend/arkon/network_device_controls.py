"""Offline assessment of network-device settings that answer NET-10 … NET-13 and NET-15.

The input is the allowlisted ``network`` section of operator-supplied device evidence. Nothing here reads a
device: no standard SNMP MIB gives a trustworthy answer for time synchronization, logging or backups, so the
settings come from an exported configuration. Every missing, mistyped or contradictory value is
``not_checked``; a statement is only judged when the whole value it depends on is present and well formed.
"""
from __future__ import annotations

from datetime import date, datetime, timezone

_Assessment = tuple[str, dict[str, object], str]
_MAX_HOSTS = 16


def _hosts(value: object) -> list[str] | None:
    """A bounded list of distinct printable host names or addresses; None when it is not such a list.

    The same server written twice counts once: a repeated entry is not a second time source or log sink."""
    if type(value) is not list or len(value) > _MAX_HOSTS:
        return None
    names = []
    for item in value:
        if type(item) is not str or not item.strip() or len(item) > 253 or not item.isprintable() or item != item.strip():
            return None
        if item.casefold() not in {name.casefold() for name in names}:
            names.append(item)
    return names


def _vlans(value: object) -> list[int] | None:
    if type(value) is not list or not 1 <= len(value) <= 4094:
        return None
    if any(type(item) is not int or not 1 <= item <= 4094 for item in value):
        return None
    return sorted(set(value))


def time_sync(settings: dict) -> _Assessment:
    servers, synchronized = _hosts(settings.get("ntpServers")), settings.get("ntpSynchronized")
    if servers is None or (synchronized is not None and type(synchronized) is not bool):
        return "not_checked", {}, "NTP serverlari ro‘yxati (ntpServers) yaroqli ko‘rinishda berilmagan."
    details = {"ntpServerCount": len(servers)}
    if not servers:
        return "finding", details, "Dalilda NTP serveri sozlanmagan: qurilma vaqti tashqi manbaga bog‘lanmagan."
    if synchronized is None:
        return "observed", details, f"{len(servers)} ta NTP serveri sozlangan; qurilmaning amaldagi sinxronlik holati dalilda yo‘q."
    details["ntpSynchronized"] = synchronized
    if synchronized:
        return "pass", details, f"{len(servers)} ta NTP serveri sozlangan va qurilma sinxronlangan deb ko‘rsatilgan."
    return "finding", details, "NTP serveri sozlangan, ammo dalilda qurilma sinxronlanmagan deb ko‘rsatilgan."


def security_logging(settings: dict) -> _Assessment:
    enabled, servers = settings.get("loggingEnabled"), settings.get("syslogServers")
    if type(enabled) is not bool:
        return "not_checked", {}, "Jurnal yuritish holati (loggingEnabled) true yoki false sifatida berilmagan."
    remote = None if servers is None else _hosts(servers)
    if servers is not None and remote is None:
        return "not_checked", {}, "Syslog serverlari ro‘yxati (syslogServers) yaroqli ko‘rinishda berilmagan."
    details = {"loggingEnabled": enabled}
    if remote is not None:
        details["syslogServerCount"] = len(remote)
    if not enabled:
        return "finding", details, "Dalilda xavfsizlik jurnali yuritilishi o‘chirilgan."
    if remote:
        return "pass", details, f"Jurnal yoqilgan va {len(remote)} ta masofaviy syslog serveriga yuboriladi."
    if remote == []:
        return "observed", details, "Jurnal yoqilgan, ammo masofaviy syslog serveri yo‘q: yozuvlar faqat qurilmaning o‘zida saqlanadi."
    return "observed", details, "Jurnal yoqilgan; masofaviy yuborish haqida dalil yo‘q."


def _backup_date(value: object) -> str | None:
    if type(value) is not str or len(value) > 40:
        return None
    try:
        moment = datetime.fromisoformat(value.replace("Z", "+00:00")) if "T" in value else datetime.combine(date.fromisoformat(value), datetime.min.time(), timezone.utc)
    except ValueError:
        return None
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    if moment > datetime.now(timezone.utc):
        return None
    return moment.date().isoformat()


def config_backup(settings: dict) -> _Assessment:
    enabled, last = settings.get("configBackupEnabled"), settings.get("lastConfigBackupAt")
    if type(enabled) is not bool:
        return "not_checked", {}, "Konfiguratsiya zaxirasi holati (configBackupEnabled) true yoki false sifatida berilmagan."
    if not enabled:
        return "finding", {"configBackupEnabled": False}, "Dalilda konfiguratsiyani zaxiralash yoqilmagan."
    details = {"configBackupEnabled": True}
    if last is None:
        return "observed", details, "Zaxiralash yoqilgan; so‘nggi muvaffaqiyatli nusxa sanasi dalilda yo‘q."
    day = _backup_date(last)
    if day is None:
        return "not_checked", {}, "So‘nggi zaxira sanasi (lastConfigBackupAt) yaroqsiz yoki kelajakda."
    details["lastConfigBackupDate"] = day
    return "observed", details, (f"Zaxiralash yoqilgan, so‘nggi nusxa sanasi {day}. Nusxaning yangiligi va tiklanishi tashkilot mezoni bilan alohida baholanadi.")


def management_separation(settings: dict) -> _Assessment:
    vlan, users, acl = settings.get("managementVlanId"), _vlans(settings.get("userVlanIds")), settings.get("managementAclBound")
    if type(vlan) is not int or not 1 <= vlan <= 4094 or users is None:
        return "not_checked", {}, "Boshqaruv VLAN identifikatori va foydalanuvchi VLAN ro‘yxati (userVlanIds) yaroqli ko‘rinishda kerak."
    if acl is not None and type(acl) is not bool:
        return "not_checked", {}, "managementAclBound true yoki false bo‘lishi kerak."
    details = {"managementVlanId": vlan, "userVlanCount": len(users)}
    if vlan in users:
        return "finding", details, f"Boshqaruv VLAN ({vlan}) foydalanuvchi VLANlari ro‘yxatida ham bor: boshqaruv tarmog‘i ajratilmagan."
    if acl is True:
        details["managementAclBound"] = True
        return "pass", details, f"Boshqaruv VLAN ({vlan}) foydalanuvchi VLANlaridan alohida va boshqaruv interfeysiga ACL biriktirilgan."
    return "observed", details, ("Boshqaruv VLAN foydalanuvchi VLANlaridan alohida, ammo boshqaruv interfeysiga ACL biriktirilgani dalilda " +
                                 ("yo‘q." if acl is False else "ko‘rsatilmagan."))


def access_authorization(settings: dict) -> _Assessment:
    central, roles = settings.get("centralAuthentication"), settings.get("roleBasedAccess")
    for name, value in (("centralAuthentication", central), ("roleBasedAccess", roles)):
        if value is not None and type(value) is not bool:
            return "not_checked", {}, f"{name} true yoki false bo‘lishi kerak."
    if central is None and roles is None:
        return "not_checked", {}, "Markaziy autentifikatsiya (centralAuthentication) va rollar bo‘yicha ruxsat (roleBasedAccess) dalilda yo‘q."
    details = {key: value for key, value in (("centralAuthentication", central), ("roleBasedAccess", roles)) if value is not None}
    missing = [text for text, value in (("markaziy autentifikatsiya (RADIUS/TACACS+/AD)", central), ("rollar bo‘yicha ruxsat", roles)) if value is False]
    if missing:
        return "finding", details, "Dalilda yo‘q: " + " va ".join(missing) + ". Qurilmaga kirish alohida hisoblar va vakolat darajalari bilan boshqarilishi kerak."
    if central and roles:
        return "pass", details, "Dalilda markaziy autentifikatsiya va rollar bo‘yicha ruxsat yoqilgan."
    return "observed", details, "Dalilning faqat bir qismi berilgan: " + ("rollar bo‘yicha ruxsat" if roles is None else "markaziy autentifikatsiya") + " haqida ma’lumot yo‘q."


_CONTROLS = (
    ("NET-10", "Vaqt sinxronizatsiyasi (NTP)", time_sync, {"ntpServers", "ntpSynchronized"}),
    ("NET-11", "Xavfsizlik jurnallari holati", security_logging, {"loggingEnabled", "syslogServers"}),
    ("NET-12", "Konfiguratsiya zaxirasi holati", config_backup, {"configBackupEnabled", "lastConfigBackupAt"}),
    ("NET-13", "Boshqaruv tarmog‘ining ajratilganligi", management_separation, {"userVlanIds"}),
    ("NET-15", "Qurilmaga kirish va vakolat siyosati", access_authorization, {"centralAuthentication", "roleBasedAccess"}),
)


def evaluate_network_device_controls(settings: object) -> list[tuple[str, str, str, dict, str]]:
    """A control is reported only when the evidence addresses it; a file that never mentions it says nothing."""
    fields = settings if isinstance(settings, dict) else {}
    return [(identifier, title, *evaluator(fields)) for identifier, title, evaluator, keys in _CONTROLS if keys & set(fields)]
