"""Settings of cameras and recorders (NVR/DVR) from operator-supplied equipment evidence (``arkon-device-evidence-v1``).

Two sections: ``recorder`` for an NVR/DVR and ``camera`` for a camera. Only the allowlisted fields below are read
and stored; every other field of the supplied object is ignored and never copied. A value of the wrong type or
outside its range, a missing field and a field that contradicts another one leave the control ``not_checked``
with no details: nothing is guessed or defaulted. An assessment applies to what the operator reported, taken from
the device's own configuration; the audit has not observed the device.

The facts here are the ones the standard ONVIF reads cannot show (disk health, log forwarding, configuration
backup, cloud and P2P services, factory credentials) plus the settings an operator exported from the device.
"""
from __future__ import annotations

from datetime import date

_Assessment = tuple[str, dict, str]
_Control = tuple[str, str, str, dict, str]
_DISK_STATES = ("healthy", "degraded", "failed", "missing")
_MAX_DISKS = 64


def _bool(settings, key):
    value = settings.get(key) if isinstance(settings, dict) else None
    return value if type(value) is bool else None


def _int(settings, key, low, high):
    value = settings.get(key) if isinstance(settings, dict) else None
    return value if type(value) is int and low <= value <= high else None


def _missing(text):
    return "not_checked", {}, text


def _require(settings, key, ok_text, bad_text, missing_text, good=True) -> _Assessment:
    """pass when the flag equals ``good``, finding when it does not, not_checked when it is not a JSON boolean."""
    value = _bool(settings, key)
    if value is None:
        return _missing(missing_text)
    return ("pass" if value is good else "finding"), {key: value}, ok_text if value is good else bad_text


def _ntp(settings):
    return _require(settings, "ntpEnabled", "NTP orqali vaqt sinxronizatsiyasi yoqilgan deb ko‘rsatilgan.",
                    "NTP orqali vaqt sinxronizatsiyasi o‘chirilgan deb ko‘rsatilgan.", "NTP sozlamasi bo‘yicha aniq qiymat yetishmaydi.")


def _security_log(settings):
    enabled, forwarded = _bool(settings, "securityLogEnabled"), _bool(settings, "logForwardingConfigured")
    if enabled is None:
        return _missing("Xavfsizlik jurnali yoqilganligi bo‘yicha aniq qiymat yetishmaydi.")
    if enabled is False:
        return "finding", {"securityLogEnabled": False}, "Xavfsizlik jurnali o‘chirilgan deb ko‘rsatilgan."
    if forwarded is None:
        return "observed", {"securityLogEnabled": True}, "Xavfsizlik jurnali yoqilgan; tashqi jurnal serveriga yuborilishi bo‘yicha qiymat yo‘q."
    if forwarded:
        return "pass", {"securityLogEnabled": True, "logForwardingConfigured": True}, "Xavfsizlik jurnali yoqilgan va tashqi jurnal serveriga yuboriladi."
    return ("observed", {"securityLogEnabled": True, "logForwardingConfigured": False},
            "Xavfsizlik jurnali faqat qurilmada saqlanadi, tashqi jurnal serveriga yuborilmaydi.")


def _backup(settings):
    configured = _bool(settings, "configurationBackupConfigured")
    if configured is None:
        return _missing("Konfiguratsiya zaxirasi bo‘yicha aniq qiymat yetishmaydi.")
    if not configured:
        return "finding", {"configurationBackupConfigured": False}, "Konfiguratsiya zaxirasi sozlanmagan deb ko‘rsatilgan."
    text = settings.get("lastBackupDate") if isinstance(settings, dict) else None
    try:
        last = date.fromisoformat(text) if isinstance(text, str) and len(text) == 10 else None
    except ValueError:
        last = None
    details = {"configurationBackupConfigured": True}
    if last is None:
        return "pass", details, "Konfiguratsiya zaxirasi sozlangan; oxirgi zaxira sanasi ko‘rsatilmagan yoki yaroqsiz."
    return "pass", {**details, "lastBackupDate": last.isoformat()}, f"Konfiguratsiya zaxirasi sozlangan; oxirgi zaxira sanasi {last.isoformat()}."


def _admins(settings):
    count = _int(settings, "adminAccountCount", 0, 1000)
    if count is None:
        return _missing("Administrator hisoblari soni bo‘yicha yaroqli qiymat yetishmaydi.")
    limit = _int(settings, "maxAdminAccounts", 1, 1000)
    details = {"adminAccountCount": count}
    if limit is None:
        return "observed", details, f"Administrator hisoblari soni {count} deb ko‘rsatilgan; dalilda ruxsat etilgan eng ko‘p son berilmagan."
    details["maxAdminAccounts"] = limit
    if count > limit:
        return "finding", details, f"Administrator hisoblari {count} ta, dalilda ko‘rsatilgan chegara {limit}."
    return "pass", details, f"Administrator hisoblari {count} ta, dalilda ko‘rsatilgan chegara {limit} dan oshmaydi."


def _channels(settings):
    count = _int(settings, "channelCount", 1, 4096)
    connected = _int(settings, "channelsConnected", 0, 4096)
    if count is None or connected is None or connected > count:
        return _missing("Kanallar soni va ulangan kanallar soni bo‘yicha mos yaroqli qiymatlar yetishmaydi.")
    details = {"channelCount": count, "channelsConnected": connected}
    if connected < count:
        return "finding", details, f"{count} kanaldan {count - connected} tasi kameraga ulanmagan deb ko‘rsatilgan."
    return "pass", details, f"Barcha {count} kanal ulangan deb ko‘rsatilgan."


def _recording(settings):
    count = _int(settings, "channelCount", 1, 4096)
    recording = _int(settings, "channelsRecording", 0, 4096)
    if count is None or recording is None or recording > count:
        return _missing("Kanallar soni va yozayotgan kanallar soni bo‘yicha mos yaroqli qiymatlar yetishmaydi.")
    details = {"channelCount": count, "channelsRecording": recording}
    if recording < count:
        return "finding", details, f"{count} kanaldan {count - recording} tasi hozir yozmayapti deb ko‘rsatilgan."
    return "pass", details, f"Barcha {count} kanal yozmoqda deb ko‘rsatilgan."


def _disks(settings):
    rows = settings.get("disks") if isinstance(settings, dict) else None
    if not isinstance(rows, list) or not 1 <= len(rows) <= _MAX_DISKS:
        return _missing(f"Disklar ro‘yxati (1–{_MAX_DISKS} ta) yetishmaydi yoki yaroqsiz.")
    slots, counts = set(), {state: 0 for state in _DISK_STATES}
    for row in rows:
        slot = row.get("slot") if isinstance(row, dict) else None
        state = row.get("state") if isinstance(row, dict) else None
        if (not isinstance(slot, str) or not 1 <= len(slot) <= 40 or not slot.isprintable() or slot in slots
                or state not in counts or set(row) - {"slot", "state"}):
            return _missing("Disklar ro‘yxatida yaroqsiz, takrorlangan yoki noma’lum holatli yozuv bor.")
        slots.add(slot)
        counts[state] += 1
    details = {"diskCount": len(rows), "states": counts}
    bad = len(rows) - counts["healthy"]
    if bad:
        return "finding", details, f"{len(rows)} diskdan {bad} tasi sog‘lom emas (degraded, failed yoki missing)."
    return "pass", details, f"Barcha {len(rows)} disk sog‘lom deb ko‘rsatilgan."


def _effective_retention(settings):
    days = _int(settings, "effectiveRetentionDays", 0, 36500)
    if days is None:
        return _missing("Amaldagi saqlash muddati (eng eski yozuv yoshi, kun) bo‘yicha yaroqli qiymat yetishmaydi.")
    required = _int(settings, "requiredRetentionDays", 1, 3650)
    details = {"effectiveRetentionDays": days}
    if required is None:
        return "observed", details, f"Eng eski saqlangan yozuv {days} kunlik; dalilda talab qilingan muddat berilmagan."
    details["requiredRetentionDays"] = required
    if days < required:
        return "finding", details, f"Amaldagi saqlash muddati {days} kun, dalilda ko‘rsatilgan talab {required} kun."
    return "pass", details, f"Amaldagi saqlash muddati {days} kun, dalilda ko‘rsatilgan talab {required} kundan kam emas."


def _recorder(settings) -> list[_Control]:
    return [
        ("NVR-CHANNELS", "NVR kanallari holati", *_channels(settings)),
        ("NVR-RECORDING", "Video yozuv holati", *_recording(settings)),
        ("NVR-DISKS", "NVR disklari holati", *_disks(settings)),
        ("NVR-EFFECTIVE-RETENTION", "Amaldagi saqlash muddati", *_effective_retention(settings)),
        ("NVR-ADMIN-ACCOUNTS", "Administrator hisoblari soni", *_admins(settings)),
        ("NVR-SECURITY-LOG", "Xavfsizlik jurnali", *_security_log(settings)),
        ("NVR-CONFIG-BACKUP", "Konfiguratsiya zaxirasi", *_backup(settings)),
        ("NVR-NTP", "NTP vaqt sinxronizatsiyasi", *_ntp(settings)),
    ]


def _cloud(settings):
    cloud, p2p = _bool(settings, "cloudServiceEnabled"), _bool(settings, "p2pEnabled")
    on = {key: value for key, value in (("cloudServiceEnabled", cloud), ("p2pEnabled", p2p)) if value}
    if on:
        names = " va ".join({"cloudServiceEnabled": "bulut xizmati", "p2pEnabled": "P2P xizmati"}[key] for key in on)
        return "finding", {key: True for key in on}, f"Qurilmada {names} yoqilgan deb ko‘rsatilgan."
    if cloud is None or p2p is None:
        return _missing("Bulut va P2P xizmatlari bo‘yicha ikkala aniq qiymat yetishmaydi.")
    return "pass", {"cloudServiceEnabled": False, "p2pEnabled": False}, "Bulut va P2P xizmatlari o‘chirilgan deb ko‘rsatilgan."


def _default_account(settings):
    return _require(settings, "factoryDefaultCredentialsInUse", "Zavod hisob ma’lumotlari ishlatilmayotgani ko‘rsatilgan (parol sinalmadi).",
                    "Zavod hisob ma’lumotlari hali ishlatilayotgani ko‘rsatilgan.",
                    "Zavod hisob ma’lumotlari bo‘yicha aniq qiymat yetishmaydi.", good=False)


def _legacy(settings):
    names = {"telnetEnabled": "Telnet", "ftpEnabled": "FTP", "httpEnabled": "shifrlanmagan HTTP"}
    values = {key: _bool(settings, key) for key in names}
    on = [key for key, value in values.items() if value]
    if on:
        return "finding", {key: True for key in on}, "Eskirgan yoki shifrlanmagan xizmat yoqilgan deb ko‘rsatilgan: " + ", ".join(names[key] for key in on) + "."
    if any(value is None for value in values.values()):
        return _missing("Telnet, FTP va HTTP xizmatlari bo‘yicha uchala aniq qiymat yetishmaydi.")
    return "pass", {key: False for key in names}, "Telnet, FTP va shifrlanmagan HTTP o‘chirilgan deb ko‘rsatilgan."


def _stream(settings):
    encrypted, multicast = _bool(settings, "streamEncryptionEnabled"), _bool(settings, "multicastEnabled")
    if encrypted is False or multicast is True:
        found = []
        if encrypted is False:
            found.append("video oqimi shifrlanmaydi")
        if multicast is True:
            found.append("multicast yoqilgan")
        details = {key: value for key, value in (("streamEncryptionEnabled", encrypted), ("multicastEnabled", multicast)) if value is not None}
        return "finding", details, "Video uzatish himoyasi yetarli emas deb ko‘rsatilgan: " + ", ".join(found) + "."
    if encrypted is None or multicast is None:
        return _missing("Oqim shifrlanishi va multicast bo‘yicha ikkala aniq qiymat yetishmaydi.")
    return "pass", {"streamEncryptionEnabled": True, "multicastEnabled": False}, "Video oqimi shifrlanadi va multicast o‘chirilgan deb ko‘rsatilgan."


def _management(settings):
    return _require(settings, "managementHttpsOnly", "Boshqaruv interfeysi faqat HTTPS orqali ishlashi ko‘rsatilgan.",
                    "Boshqaruv interfeysi HTTPS bo‘lmagan kanal orqali ham ochiq deb ko‘rsatilgan.", "Boshqaruv interfeysi kanali bo‘yicha aniq qiymat yetishmaydi.")


def _camera(settings) -> list[_Control]:
    return [
        ("CAMERA-LEGACY-PROTOCOLS", "Eskirgan boshqaruv protokollari", *_legacy(settings)),
        ("CAMERA-STREAM-PROTECTION", "Video uzatish himoyasi", *_stream(settings)),
        ("CAMERA-MANAGEMENT-CHANNEL", "Boshqaruv interfeysi kanali", *_management(settings)),
        ("CAMERA-DEFAULT-ACCOUNT", "Zavod hisob ma’lumotlari", *_default_account(settings)),
        ("CAMERA-CLOUD-P2P", "Bulut va P2P xizmatlari", *_cloud(settings)),
        ("CAMERA-ADMIN-ACCOUNTS", "Administrator hisoblari soni", *_admins(settings)),
        ("CAMERA-SECURITY-LOG", "Xavfsizlik jurnali", *_security_log(settings)),
        ("CAMERA-CONFIG-BACKUP", "Konfiguratsiya zaxirasi", *_backup(settings)),
        ("CAMERA-NTP", "NTP vaqt sinxronizatsiyasi", *_ntp(settings)),
    ]


EVALUATORS = {"recorder": _recorder, "camera": _camera}
