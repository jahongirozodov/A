"""SET-17: hisobot shabloni — tashkilot nomi, logotip, standart til/tur/format va bo‘limlarni yoqish/o‘chirish.

* Logotip faqat PNG yoki JPEG, hajmi ≤ 256 KiB, o‘lchami 16–3000 px. Fayl haqiqatan rasm ekani Pillow bilan tekshiriladi (kengaytma yetarli emas),
  animatsiyali, SVG, GIF va WebP rad etiladi. Saqlashdan oldin rasm qayta kodlanadi (PNG, eng uzun tomoni ≤ 512 px): EXIF, ilova qatlamlari va
  oxiriga qo‘shilgan ortiqcha baytlar tashlanadi. Logotip shifrlangan lokal omborda saqlanadi, hech qayerdan yuklanmaydi.
* Til (REP-10): ``uz`` (o‘zbekcha, standart) yoki ``ru`` (ruscha). Standart til shu shablonda; har bir hisobot so‘rovida ``language`` bilan boshqa til tanlanadi.
* Bo‘limlar: faqat qo‘shimcha jadvallar o‘chirilishi mumkin. Xulosa (qamrov ko‘rsatkichlari), topilmalar, istisnolar va «Qamrov va cheklovlar» hamda
  SHA-256 yozuvi shablon bilan yashirilmaydi; o‘chirilgan bo‘limlar hisobotning cheklovlar ro‘yxatida nomi bilan ko‘rsatiladi.
* REP-11: majburiy bo‘limlar (audit doirasi, qamrov, metodologiya, ma’lumotlar sanasi, cheklovlar) har bir hisobotda bor; ularni yashirishga urinish rad etiladi.
  Operator qolgan bo‘limlarni tanlaydi va tartiblaydi (``sectionOrder``).
* REP-12: tashkilot rekvizitlari (manzil, STIR, telefon, e-pochta, mas’ul shaxs) va logotip.
* REP-17: maxfiylik belgisi (masalan «Maxfiy», «Xizmat uchun») va niqoblashning standart tanlovi.
* REP-01: audit yakunida avtomatik hisobot (``autoReport``): yoqilgan/o‘chirilgan, turlari va formatlari.
"""
from __future__ import annotations

import copy
import hashlib
import io
import re

from . import i18n

LOGO_UPLOAD_MAX = 256 * 1024
LOGO_MIN_BYTES = 64
LOGO_MIN_SIDE, LOGO_MAX_SIDE, LOGO_MAX_PIXELS = 16, 3000, 9_000_000
LOGO_OUTPUT_SIDE = 512
LOGO_TYPES = {"PNG": "image/png", "JPEG": "image/jpeg"}
LOGO_EXTENSIONS = {".png": "PNG", ".jpg": "JPEG", ".jpeg": "JPEG"}
PNG_MAGIC, JPEG_MAGIC = b"\x89PNG\r\n\x1a\n", b"\xff\xd8\xff"
LANGUAGES = ("uz", "ru")
FORMATS = ("pdf", "docx", "html", "xlsx", "csv", "json")
FORMAT_NAMES = {"pdf": "PDF", "docx": "Word (DOCX)", "html": "HTML", "xlsx": "Excel (XLSX)", "csv": "CSV", "json": "JSON"}
# Tables a template may leave out. Every one that is left out is named in the report's own limitations.
SECTIONS = (("assets", "Aktivlar"), ("checks", "Nazoratlar"), ("actions", "Bartaraf etish rejasi"), ("comparison", "Taqqoslash"),
            ("requirements", "Tashkilot talablari"), ("candidates", "CVE nomzodlari"),
            ("connections", "Ulanish usuli va hisob vakolati"), ("vulnerabilities", "Zaiflik yozuvlari va veb-xizmatlar"))
SECTION_KEYS = tuple(key for key, _ in SECTIONS)
SECTION_LABELS = dict(SECTIONS)
# REP-11: every content section an operator may choose and order in the constructor (the mandatory ones are not among them: they are always there).
CONTENT = (("summary", "Umumiy xulosa"), ("topRisks", "Asosiy xavflar"), ("trend", "Oldingi audit bilan dinamika"), ("gaps", "Qamrovdagi bo‘shliqlar"),
           ("findings", "Topilmalar va dalillar"), ("devices", "Qurilmalar bo‘yicha xulosa"), ("findingDetails", "Topilma tafsilotlari"), ("assets", "Aktivlar"),
           ("topology", "Tarmoq tuzilishi (topologiya)"), ("checks", "Nazoratlar"), ("actions", "Bartaraf etish rejasi"), ("candidates", "CVE nomzodlari"), ("connections", "Ulanish usuli va hisob vakolati"),
           ("vulnerabilities", "Zaiflik yozuvlari va veb-xizmatlar"), ("exceptions", "Istisnolar"), ("complianceDocs", "Hujjatlar bo‘yicha muvofiqlik"),
           ("requirements", "Tashkilot talablari"), ("comparison", "Taqqoslash"))
CONTENT_KEYS = tuple(key for key, _ in CONTENT)
CONTENT_LABELS = dict(CONTENT)
# Table title in the report -> section key. A title that is not listed here is never left out.
TITLE_SECTIONS = {
    "Aktivlar": "assets", "Nazoratlar": "checks", "Bartaraf etish rejasi": "actions", "Taqqoslash": "comparison",
    "Tashkilot talablari": "requirements", "CVE nomzodlari": "candidates",
    "Taqqoslash xulosasi": "comparison", "O‘zgarishlar ro‘yxati": "comparison", "Reja xulosasi": "actions", "Topilmalar jarayoni (izoh va yopish dalili)": "actions",
    "Hujjatlar bo‘yicha muvofiqlik": "requirements",
    "Ulanish usuli va hisob vakolati": "connections", "Vakolat sabab bo‘lgan cheklovlar (ta’sirlangan tekshiruvlar)": "connections",
    "Zaiflik yozuvlari va ishonchlilik": "vulnerabilities", "Qayta tekshiruvlar (yangi dalil)": "vulnerabilities", "Ichki veb-xizmatlar": "vulnerabilities",
}
KEPT_ALWAYS = "Xulosa, topilmalar, istisnolar, qamrov va cheklovlar hamda SHA-256 yozuvi shablon bilan yashirilmaydi."
# REP-11: sections no template, option or constructor choice may take out of a report. ``limitations`` is always the last one.
MANDATORY = (("scope", "Audit doirasi"), ("coverage", "Qamrov ko‘rsatkichlari"), ("methodology", "Metodologiya"), ("dataDate", "Ma’lumotlar sanasi"),
             ("limitations", "Qamrov va cheklovlar"))
MANDATORY_KEYS = tuple(key for key, _ in MANDATORY)
MANDATORY_LABELS = dict(MANDATORY)
MANDATORY_TITLES = tuple(label for _, label in MANDATORY)
# REP-12: the organisation's requisites: key -> (label, longest value)
REQUISITES = {"address": ("Manzil", 300), "taxId": ("STIR", 40), "phone": ("Telefon", 40), "email": ("E-pochta", 120),
              "contactPerson": ("Mas’ul shaxs", 120), "contactRole": ("Lavozimi", 120)}
# REP-17: the markings offered by default; any short plain text is accepted too
MARKINGS = ("Maxfiy", "Xizmat uchun", "Ichki foydalanish uchun")
MARKING_MAX, NOTICE_MAX = 40, 300
MASK_KEYS = ("ip", "hostname", "username")
MASK_LABELS = {"ip": "IP-manzillar", "hostname": "Qurilma nomlari", "username": "Foydalanuvchi nomlari"}
AUTO_DEFAULT_TYPES = ["management", "technical"]
DEFAULT_TEMPLATE = {"organizationName": "", "logo": None, "defaultLanguage": "uz", "defaultType": "technical", "defaultFormats": ["pdf"],
                    "sections": {key: True for key in SECTION_KEYS}, "requisites": {key: "" for key in REQUISITES},
                    "confidentiality": {"marking": "", "notice": ""}, "masking": {key: False for key in MASK_KEYS},
                    "autoReport": {"enabled": True, "types": list(AUTO_DEFAULT_TYPES), "formats": []}, "sectionOrder": []}
_NAME = re.compile(r"[\x00-\x1f\x7f<>\"'`]")
_TEXT = re.compile(r"[\x00-\x1f\x7f<>]")


def effective(value):
    """The stored template with every missing field filled in (a settings record from before SET-17 has none)."""
    result = copy.deepcopy(DEFAULT_TEMPLATE)
    if isinstance(value, dict):
        for key in ("organizationName", "logo", "defaultLanguage", "defaultType", "defaultFormats"):
            if key in value:
                result[key] = value[key]
        if isinstance(value.get("sections"), dict):
            result["sections"] = {key: value["sections"].get(key, True) is not False for key in SECTION_KEYS}
        for key, names, kind in (("requisites", REQUISITES, str), ("confidentiality", ("marking", "notice"), str), ("masking", MASK_KEYS, bool)):
            if isinstance(value.get(key), dict):
                result[key] = {name: value[key][name] if isinstance(value[key].get(name), kind) else result[key][name] for name in names}
        auto = value.get("autoReport")
        if isinstance(auto, dict):
            result["autoReport"] = {"enabled": auto.get("enabled") is not False, "types": list(auto["types"]) if isinstance(auto.get("types"), list) else result["autoReport"]["types"],
                                    "formats": list(auto["formats"]) if isinstance(auto.get("formats"), list) else []}
        if isinstance(value.get("sectionOrder"), list):
            result["sectionOrder"] = [item for item in value["sectionOrder"] if item in CONTENT_KEYS]
    return result


def _plain_text(value, label, limit):
    if not isinstance(value, str) or len(value.strip()) > limit or _TEXT.search(value):
        raise ValueError(f"{label} {limit} belgigacha oddiy matn bo‘lishi kerak.")
    return value.strip()


def validate(value, *, current_logo=None):
    """A complete, normalised template. The logo is not part of it: it changes only through its own upload and removal."""
    from .reports import FORMATS as ALL_FORMATS, REPORT_TYPES
    if not isinstance(value, dict):
        raise ValueError("Hisobot shabloni JSON obyekt bo‘lishi kerak.")
    unknown = sorted(set(value) - {"organizationName", "defaultLanguage", "defaultType", "defaultFormats", "sections", "requisites", "confidentiality", "masking",
                                   "autoReport", "sectionOrder"})
    if unknown:
        raise ValueError("Shablonda noma’lum maydon: " + ", ".join(str(item) for item in unknown[:5]) + (". Logotip alohida yuklanadi." if "logo" in unknown else "."))
    name = value.get("organizationName", "")
    if not isinstance(name, str) or len(name.strip()) > 200 or _NAME.search(name):
        raise ValueError("Tashkilot nomi 200 belgigacha oddiy matn bo‘lishi kerak.")
    language = value.get("defaultLanguage", "uz")
    if language not in LANGUAGES:
        raise ValueError("Hisobot tili «uz» (o‘zbekcha) yoki «ru» (ruscha) bo‘lishi kerak.")
    kind = value.get("defaultType", "technical")
    if kind not in REPORT_TYPES:
        raise ValueError("Standart hisobot turi noto‘g‘ri.")
    formats = value.get("defaultFormats", ["pdf"])
    if not isinstance(formats, list) or not 1 <= len(formats) <= len(FORMATS) or any(item not in FORMATS for item in formats) or len(set(formats)) != len(formats):
        raise ValueError("Standart eksport formatlari ro‘yxati bo‘sh bo‘lmasligi va faqat PDF, DOCX, HTML, XLSX, CSV, JSON dan iborat bo‘lishi kerak.")
    sections = value.get("sections", {})
    if isinstance(sections, dict):
        hidden = [MANDATORY_LABELS[key] for key in MANDATORY_KEYS if sections.get(key) is False]
        if hidden:  # REP-11: the mandatory sections are the scope, the coverage, the method, the date of the data and the limitations
            raise ValueError("Majburiy bo‘limni yashirib bo‘lmaydi: " + ", ".join(hidden) + ".")
    if not isinstance(sections, dict) or set(sections) - set(SECTION_KEYS) - set(MANDATORY_KEYS) or any(not isinstance(item, bool) for item in sections.values()):
        raise ValueError("Bo‘limlar faqat ma’lum nomlar va yoqilgan/o‘chirilgan qiymatlardan iborat bo‘lishi kerak.")
    requisites = value.get("requisites", {})
    if not isinstance(requisites, dict) or set(requisites) - set(REQUISITES):
        raise ValueError("Rekvizitlar maydonlari: " + ", ".join(REQUISITES) + ".")
    requisites = {key: _plain_text(requisites.get(key, ""), REQUISITES[key][0], REQUISITES[key][1]) for key in REQUISITES}
    confidentiality = value.get("confidentiality", {})
    if not isinstance(confidentiality, dict) or set(confidentiality) - {"marking", "notice"}:
        raise ValueError("Maxfiylik maydonlari: marking, notice.")
    confidentiality = {"marking": _plain_text(confidentiality.get("marking", ""), "Maxfiylik belgisi", MARKING_MAX),
                       "notice": _plain_text(confidentiality.get("notice", ""), "Maxfiylik eslatmasi", NOTICE_MAX)}
    masking = value.get("masking", {})
    if not isinstance(masking, dict) or set(masking) - set(MASK_KEYS) or any(not isinstance(item, bool) for item in masking.values()):
        raise ValueError("Niqoblash tanlovi: ip, hostname, username (yoqilgan/o‘chirilgan).")
    auto = value.get("autoReport", {})
    if not isinstance(auto, dict) or set(auto) - {"enabled", "types", "formats"} or not isinstance(auto.get("enabled", True), bool):
        raise ValueError("Avtomatik hisobot: enabled, types, formats.")
    types = auto.get("types", list(AUTO_DEFAULT_TYPES))
    if not isinstance(types, list) or not 1 <= len(types) <= len(REPORT_TYPES) or any(item not in REPORT_TYPES for item in types) or len(set(types)) != len(types):
        raise ValueError("Avtomatik hisobot turlari ro‘yxati bo‘sh bo‘lmasligi va faqat ma’lum hisobot turlaridan iborat bo‘lishi kerak.")
    auto_formats = auto.get("formats", [])
    if not isinstance(auto_formats, list) or len(auto_formats) > len(FORMATS) or any(item not in FORMATS for item in auto_formats) or len(set(auto_formats)) != len(auto_formats):
        raise ValueError("Avtomatik hisobot formatlari faqat PDF, DOCX, HTML, XLSX, CSV, JSON dan iborat bo‘lishi kerak (bo‘sh bo‘lsa standart formatlar olinadi).")
    order = value.get("sectionOrder", [])
    if not isinstance(order, list) or len(order) > len(CONTENT_KEYS) or any(item not in CONTENT_KEYS for item in order) or len(set(order)) != len(order):
        raise ValueError("Bo‘limlar tartibi faqat ma’lum bo‘lim nomlaridan, takrorlanmasdan iborat bo‘lishi kerak.")
    return {"organizationName": name.strip(), "logo": current_logo if isinstance(current_logo, dict) else None, "defaultLanguage": language,
            "defaultType": kind, "defaultFormats": list(formats), "sections": {key: sections.get(key, True) for key in SECTION_KEYS}, "requisites": requisites,
            "confidentiality": confidentiality, "masking": {key: masking.get(key, False) for key in MASK_KEYS},
            "autoReport": {"enabled": auto.get("enabled", True), "types": list(types), "formats": list(auto_formats)}, "sectionOrder": list(order)}


def normalise_logo(filename, blob):
    """Validate an uploaded logo and return its stored form ``{png, width, height, sha256, size, name, originalFormat, originalSize}``. Raises ``ValueError``."""
    if not isinstance(blob, bytes) or len(blob) < LOGO_MIN_BYTES:
        raise ValueError("Logotip fayli bo‘sh yoki juda kichik.")
    if len(blob) > LOGO_UPLOAD_MAX:
        raise ValueError("Logotip hajmi 256 KiB dan oshmasligi kerak.")
    name = str(filename or "")
    extension = "." + name.rsplit(".", 1)[-1].lower() if "." in name else ""
    if extension not in LOGO_EXTENSIONS:
        raise ValueError("Logotip faqat PNG yoki JPEG fayl bo‘lishi mumkin (SVG, GIF, WebP qabul qilinmaydi).")
    detected = "PNG" if blob.startswith(PNG_MAGIC) else "JPEG" if blob.startswith(JPEG_MAGIC) else None
    if detected is None or detected != LOGO_EXTENSIONS[extension]:
        raise ValueError("Fayl mazmuni kengaytmasiga mos emas yoki PNG/JPEG emas.")
    try:
        from PIL import Image, UnidentifiedImageError
    except ImportError as error:  # Pillow is a pinned requirement; without it nothing is stored rather than stored unchecked
        raise ValueError("Rasmni tekshirish kutubxonasi (Pillow) mavjud emas; logotip qabul qilinmadi.") from error
    try:
        with Image.open(io.BytesIO(blob)) as probe:
            width, height, image_format = probe.width, probe.height, probe.format
            frames = getattr(probe, "n_frames", 1)
            if image_format not in LOGO_TYPES or image_format != detected:
                raise ValueError("Fayl mazmuni kengaytmasiga mos emas yoki PNG/JPEG emas.")
            if frames != 1 or getattr(probe, "is_animated", False):
                raise ValueError("Animatsiyali rasm logotip bo‘la olmaydi.")
            if not LOGO_MIN_SIDE <= width <= LOGO_MAX_SIDE or not LOGO_MIN_SIDE <= height <= LOGO_MAX_SIDE or width * height > LOGO_MAX_PIXELS:
                raise ValueError(f"Logotip o‘lchami {LOGO_MIN_SIDE}–{LOGO_MAX_SIDE} piksel oralig‘ida bo‘lishi kerak.")
            probe.verify()
        with Image.open(io.BytesIO(blob)) as image:
            image.load()
            converted = image.convert("RGBA")
    except ValueError:
        raise
    except (UnidentifiedImageError, OSError, SyntaxError, Image.DecompressionBombError, EOFError) as error:
        raise ValueError("Fayl buzilgan yoki yaroqli rasm emas.") from error
    if max(converted.size) > LOGO_OUTPUT_SIDE:
        converted.thumbnail((LOGO_OUTPUT_SIDE, LOGO_OUTPUT_SIDE), Image.Resampling.LANCZOS)
    output = io.BytesIO()
    converted.save(output, format="PNG", optimize=True)
    png = output.getvalue()
    return {"png": png, "width": converted.width, "height": converted.height, "sha256": hashlib.sha256(png).hexdigest(), "size": len(png),
            "name": re.sub(r"[^A-Za-z0-9._ -]", "_", name.rsplit("/", 1)[-1])[:120] or "logo" + extension,
            "originalFormat": detected, "originalSize": len(blob)}


def hidden_titles(template, titles):
    """Which of ``titles`` the template leaves out (only titles with a known section can be left out)."""
    sections = effective(template)["sections"]
    return [title for title in titles if TITLE_SECTIONS.get(title) and not sections.get(TITLE_SECTIONS[title], True)]


def disabled_note(titles):
    return ("Hisobot shabloniga ko‘ra bu bo‘limlar chiqarilmagan: " + ", ".join(titles)
            + ". Ular audit ma’lumotlarida saqlanadi (JSON eksportida to‘liq). " + KEPT_ALWAYS)


def catalogue():
    from .report_sections import KIND_SECTIONS
    from .reports import REPORT_TYPES
    return {"typeSections": {kind: list(keys) for kind, keys in KIND_SECTIONS.items()}, "sections": [{"key": key, "label": label} for key, label in SECTIONS],
            "content": [{"key": key, "label": label} for key, label in CONTENT], "mandatory": [{"key": key, "label": label} for key, label in MANDATORY],
            "requisites": [{"key": key, "label": label, "maxLength": limit} for key, (label, limit) in REQUISITES.items()], "markings": list(MARKINGS),
            "markingMax": MARKING_MAX, "noticeMax": NOTICE_MAX, "masking": [{"key": key, "label": MASK_LABELS[key]} for key in MASK_KEYS], "formats": [{"key": key, "label": FORMAT_NAMES[key]} for key in FORMATS],
            "types": [{"key": key, "label": label} for key, label in REPORT_TYPES.items()], "languages": [{"code": code, "name": i18n.NAMES[code], "available": True} for code in LANGUAGES],
            "logo": {"maxBytes": LOGO_UPLOAD_MAX, "types": ["PNG", "JPEG"], "minSide": LOGO_MIN_SIDE, "maxSide": LOGO_MAX_SIDE, "outputSide": LOGO_OUTPUT_SIDE},
            "kept": KEPT_ALWAYS}
