"""SET-01: ``Umumiy`` sozlamalar — til, mavzu va ilova ichidagi bildirishnoma tanlovlari.

* ``language`` (REP-10, QA-18): ``uz`` (o‘zbek, lotin — manba va standart) yoki ``ru`` (rus). Tanlov interfeysga darhol qo‘llanadi va API xabarlari tilini belgilaydi;
  hisobot tili alohida (hisobot shablonidagi standart til va har bir hisobotdagi tanlov). Boshqa til saqlanmaydi.
* ``theme``: ``system`` (operatsion tizim tanlovi), ``light`` yoki ``dark``. Bu tashkilot standarti; har bir kompyuter
  o‘z tanlovini brauzerda alohida saqlashi mumkin (interfeys shuni ko‘rsatadi).
* ``notifications``: faqat ilova ichidagi qisqa xabarlar. Ogohlantirish bannerlari (eskirgan baza, tugagan litsenziya,
  yetarli bo‘lmagan dalil) bu tanlovlarga bog‘liq emas va doim ko‘rinadi — ularni o‘chirish haqiqatni yashirish bo‘lardi.
"""
from __future__ import annotations

from . import i18n

LANGUAGES = tuple({"code": code, "name": i18n.NAMES[code], "available": True} for code in i18n.LANGUAGES)
AVAILABLE_LANGUAGES = {item["code"] for item in LANGUAGES if item["available"]}
THEMES = ("system", "light", "dark")
THEME_NAMES = {"system": "Tizim tanlovi", "light": "Yorug‘", "dark": "Qorong‘i"}
NOTIFICATIONS = (
    ("auditFinished", "Audit tugaganda xabar berish"),
    ("highFindings", "Kritik va yuqori topilmalar haqida xabar berish"),
    ("licenseExpiry", "Litsenziya muddati yaqinlashganda xabar berish"),
    ("knowledgeStale", "Zaiflik bazasi eskirganda xabar berish"),
)
NOTIFICATION_KEYS = tuple(key for key, _ in NOTIFICATIONS)
DEFAULT_NOTIFICATIONS = {key: True for key in NOTIFICATION_KEYS}
DEFAULT_THEME = "system"
DEFAULT_LANGUAGE = "uz"
# A licence this close to its end triggers the (optional) in-app notice.
LICENSE_WARNING_DAYS = 30


def validate_language(value):
    if not isinstance(value, str) or value not in AVAILABLE_LANGUAGES:
        raise ValueError("Til «uz» (o‘zbekcha) yoki «ru» (ruscha) bo‘lishi kerak.")
    return value


def validate_theme(value):
    if not isinstance(value, str) or value not in THEMES:
        raise ValueError("Mavzu «system», «light» yoki «dark» bo‘lishi kerak.")
    return value


def validate_notifications(value):
    """Return a complete mapping (every known key, booleans). Unknown keys and non-boolean values are refused, never ignored."""
    if value is None:
        return dict(DEFAULT_NOTIFICATIONS)
    if not isinstance(value, dict):
        raise ValueError("Bildirishnoma sozlamalari obyekt bo‘lishi kerak.")
    unknown = sorted(str(key) for key in value if key not in DEFAULT_NOTIFICATIONS)
    if unknown:
        raise ValueError("Noma’lum bildirishnoma turi: " + ", ".join(unknown[:5]) + ".")
    result = dict(DEFAULT_NOTIFICATIONS)
    for key, item in value.items():
        if not isinstance(item, bool):
            raise ValueError(f"Bildirishnoma «{key}» faqat yoqilgan yoki o‘chirilgan bo‘lishi mumkin.")
        result[key] = item
    return result


def validate_general(merged):
    """Normalise the SET-01 fields of a settings mapping in place (called by ``Store.save_settings``)."""
    merged["language"] = validate_language(merged.get("language", DEFAULT_LANGUAGE))
    merged["theme"] = validate_theme(merged.get("theme", DEFAULT_THEME))
    merged["notifications"] = validate_notifications(merged.get("notifications"))
    return merged


def catalogue():
    """What the settings form offers: languages (only the available ones are selectable), themes and notification kinds."""
    return {"languages": [dict(item) for item in LANGUAGES],
            "themes": [{"code": code, "name": THEME_NAMES[code]} for code in THEMES],
            "notifications": [{"key": key, "label": label} for key, label in NOTIFICATIONS],
            "licenseWarningDays": LICENSE_WARNING_DAYS}
