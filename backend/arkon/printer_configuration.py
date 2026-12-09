"""Settings of printers and IT IoT devices from operator-supplied equipment evidence (``arkon-device-evidence-v1``).

Two sections: ``printer`` and ``iot``. Only the allowlisted fields below are read and stored; every other field of the
supplied object is ignored and never copied. A value of the wrong type or outside its range, a missing field and a field
that contradicts another one leave the control ``not_checked`` with no details: nothing is guessed or defaulted. An
assessment applies to what the operator reported, taken from the device's own configuration; the audit has not observed
the device and no password, document or job is read.

The facts here are the ones the standard SNMP MIBs and the TCP/HTTP observations cannot show (document retention and
encryption, SNMP versions and default communities, authentication configuration, cloud/P2P/remote-support services).
The two sections that existed before (``retainCompletedJobs`` and ``cloudServiceEnabled``) keep their controls, which are
always produced; every other control is produced only when at least one of its fields is in the file.
"""
from __future__ import annotations

from .camera_configuration import _bool, _int, _missing, _require

_Assessment = tuple[str, dict, str]
_Control = tuple[str, str, str, dict, str]
_MAX_HOURS = 8760


def _present(settings, *keys) -> bool:
    return isinstance(settings, dict) and any(key in settings for key in keys)


def _flag(settings, key, enabled, disabled, missing) -> _Assessment:
    value = _bool(settings, key)
    if value is None:
        return _missing(missing)
    return "observed", {key: value}, enabled if value else disabled


def _any_enabled(settings, names: dict, missing: str, ok: str, bad: str) -> _Assessment:
    """finding when any named service is reported enabled, pass when every one is reported disabled, otherwise not_checked."""
    values = {key: _bool(settings, key) for key in names}
    on = [key for key, value in values.items() if value]
    if on:
        return "finding", {key: True for key in on}, bad + ": " + ", ".join(names[key] for key in on) + "."
    if any(value is None for value in values.values()):
        return _missing(missing)
    return "pass", {key: False for key in names}, ok


def _printer_legacy(settings) -> _Assessment:
    names = {"telnetEnabled": "Telnet", "ftpEnabled": "FTP", "lpdEnabled": "LPD (eski chop etish)", "rawPrintEnabled": "RAW/JetDirect (eski chop etish)"}
    return _any_enabled(settings, names, "Telnet, FTP, LPD va RAW chop etish bo‘yicha to‘rttala aniq qiymat yetishmaydi.",
                        "Telnet, FTP, LPD va RAW chop etish o‘chirilgan deb ko‘rsatilgan.", "Eskirgan yoki shifrlanmagan xizmat yoqilgan deb ko‘rsatilgan")


def _https_only(settings) -> _Assessment:
    return _require(settings, "managementHttpsOnly", "Boshqaruv interfeysi faqat HTTPS orqali ishlashi ko‘rsatilgan.",
                    "Boshqaruv interfeysi HTTPS bo‘lmagan kanal orqali ham ochiq deb ko‘rsatilgan.", "Boshqaruv interfeysi kanali bo‘yicha aniq qiymat yetishmaydi.")


def _snmp(settings) -> _Assessment:
    names = {"snmpV1V2cEnabled": "SNMPv1/v2c yoqilgan (community qiymati ochiq yuboriladi)", "snmpDefaultCommunityInUse": "standart community qiymati ishlatilmoqda"}
    return _any_enabled(settings, names, "SNMPv1/v2c va standart community bo‘yicha ikkala aniq qiymat yetishmaydi.",
                        "SNMPv1/v2c o‘chirilgan va standart community ishlatilmayotgani ko‘rsatilgan.", "SNMP xavfsizligi yetarli emas deb ko‘rsatilgan")


def _authentication(settings) -> _Assessment:
    default, required = _bool(settings, "factoryDefaultCredentialsInUse"), _bool(settings, "managementAuthenticationRequired")
    if default is True or required is False:
        found = []
        if default is True:
            found.append("zavod hisob ma’lumotlari hali ishlatilmoqda")
        if required is False:
            found.append("boshqaruv interfeysi autentifikatsiyasiz ochiq")
        details = {key: value for key, value in (("factoryDefaultCredentialsInUse", default), ("managementAuthenticationRequired", required)) if value is not None}
        return "finding", details, "Autentifikatsiya sozlamasi yetarli emas deb ko‘rsatilgan: " + ", ".join(found) + "."
    if default is None or required is None:
        return _missing("Zavod hisob ma’lumotlari va boshqaruv autentifikatsiyasi bo‘yicha ikkala aniq qiymat yetishmaydi.")
    return ("pass", {"factoryDefaultCredentialsInUse": False, "managementAuthenticationRequired": True},
            "Zavod hisob ma’lumotlari ishlatilmayotgani va boshqaruv autentifikatsiyasi talab qilinishi ko‘rsatilgan (parol sinalmadi).")


def _document_storage(settings) -> _Assessment:
    encrypted = _bool(settings, "documentStorageEncrypted")
    hours, limit = _int(settings, "completedJobRetentionHours", 0, _MAX_HOURS), _int(settings, "maxCompletedJobRetentionHours", 0, _MAX_HOURS)
    details = {key: value for key, value in (("documentStorageEncrypted", encrypted), ("completedJobRetentionHours", hours), ("maxCompletedJobRetentionHours", limit)) if value is not None}
    for key, value in (("documentStorageEncrypted", encrypted), ("completedJobRetentionHours", hours), ("maxCompletedJobRetentionHours", limit)):
        if key in settings and value is None:
            return _missing(f"{key} qiymati yaroqsiz (mantiqiy qiymat yoki 0–{_MAX_HOURS} oralig‘idagi butun son kerak); xulosa chiqarilmadi.")
    problems = []
    if encrypted is False:
        problems.append("hujjat xotirasi shifrlanmagan")
    if hours is not None and limit is not None and hours > limit:
        problems.append(f"yakunlangan ishlar {hours} soat saqlanadi, chegara {limit} soat")
    if problems:
        return "finding", details, "Hujjat saqlash xavfsizligi yetarli emas deb ko‘rsatilgan: " + "; ".join(problems) + "."
    if encrypted is True and hours is not None and limit is not None:
        return "pass", details, f"Hujjat xotirasi shifrlangan, yakunlangan ishlar {hours} soat saqlanadi (chegara {limit} soat)."
    if details:
        return "observed", details, "Hujjat saqlash sozlamalarining bir qismi ko‘rsatilgan; to‘liq xulosa uchun shifrlash, saqlash muddati va chegara birga kerak."
    return _missing("Hujjat saqlash sozlamalari bo‘yicha yaroqli qiymat yetishmaydi.")


def _printer(settings) -> list[_Control]:
    controls = [("PRN-COMPLETED-JOBS", "Yakunlangan chop etish ishlarini saqlash", *_flag(
        settings, "retainCompletedJobs",
        "Yakunlangan chop etish ishlarini saqlash sozlamasi yoqilgan.",
        "Yakunlangan chop etish ishlarini saqlash sozlamasi o‘chirilgan.",
        "Yakunlangan chop etish ishlarini saqlash sozlamasi bo‘yicha aniq qiymat yetishmaydi."))]
    for keys, identifier, title, evaluator in (
            (("telnetEnabled", "ftpEnabled", "lpdEnabled", "rawPrintEnabled"), "PRN-LEGACY-PROTOCOLS", "Printerdagi eskirgan protokollar", _printer_legacy),
            (("managementHttpsOnly",), "PRN-MANAGEMENT-CHANNEL", "Printer boshqaruv interfeysi kanali", _https_only),
            (("snmpV1V2cEnabled", "snmpDefaultCommunityInUse"), "PRN-SNMP-CONFIG", "Printer SNMP sozlamasi", _snmp),
            (("factoryDefaultCredentialsInUse", "managementAuthenticationRequired"), "PRN-AUTHENTICATION-CONFIG", "Printer autentifikatsiya konfiguratsiyasi", _authentication),
            (("documentStorageEncrypted", "completedJobRetentionHours", "maxCompletedJobRetentionHours"), "PRN-DOCUMENT-STORAGE", "Printerda hujjat saqlash xavfsizligi", _document_storage)):
        if _present(settings, *keys):
            controls.append((identifier, title, *evaluator(settings)))
    return controls


def _iot_legacy(settings) -> _Assessment:
    names = {"telnetEnabled": "Telnet", "ftpEnabled": "FTP", "httpEnabled": "shifrlanmagan HTTP"}
    return _any_enabled(settings, names, "Telnet, FTP va HTTP xizmatlari bo‘yicha uchala aniq qiymat yetishmaydi.",
                        "Telnet, FTP va shifrlanmagan HTTP o‘chirilgan deb ko‘rsatilgan.", "Eskirgan yoki shifrlanmagan xizmat yoqilgan deb ko‘rsatilgan")


def _iot_external(settings) -> _Assessment:
    names = {"p2pEnabled": "P2P xizmati", "remoteSupportEnabled": "ishlab chiqaruvchining masofaviy qo‘llab-quvvatlash kanali", "ddnsEnabled": "dinamik DNS"}
    return _any_enabled(settings, names, "P2P, masofaviy qo‘llab-quvvatlash va dinamik DNS bo‘yicha uchala aniq qiymat yetishmaydi.",
                        "P2P, masofaviy qo‘llab-quvvatlash va dinamik DNS o‘chirilgan deb ko‘rsatilgan.", "Tashqi xizmat yoqilgan deb ko‘rsatilgan")


def _iot(settings) -> list[_Control]:
    controls = [("IOT-CLOUD-SERVICE", "IoT bulut xizmati sozlamasi", *_flag(
        settings, "cloudServiceEnabled",
        "Qurilma konfiguratsiyasida bulut xizmati yoqilgan.",
        "Qurilma konfiguratsiyasida bulut xizmati o‘chirilgan.",
        "Qurilmaning bulut xizmati sozlamasi bo‘yicha aniq qiymat yetishmaydi."))]
    for keys, identifier, title, evaluator in (
            (("p2pEnabled", "remoteSupportEnabled", "ddnsEnabled"), "IOT-EXTERNAL-SERVICES", "IoT tashqi xizmatlar sozlamasi", _iot_external),
            (("telnetEnabled", "ftpEnabled", "httpEnabled"), "IOT-LEGACY-PROTOCOLS", "IoT eskirgan protokollar", _iot_legacy),
            (("managementHttpsOnly",), "IOT-MANAGEMENT-CHANNEL", "IoT boshqaruv interfeysi kanali", _https_only),
            (("factoryDefaultCredentialsInUse", "managementAuthenticationRequired"), "IOT-AUTHENTICATION-CONFIG", "IoT autentifikatsiya konfiguratsiyasi", _authentication)):
        if _present(settings, *keys):
            controls.append((identifier, title, *evaluator(settings)))
    return controls


EVALUATORS = {"printer": _printer, "iot": _iot}
