"""SET-17: hisobot shabloni — tashkilot nomi, logotip, standart til/tur/format va bo‘limlarni yoqish/o‘chirish.

* Logotip faqat PNG yoki JPEG, hajmi ≤ 256 KiB, o‘lchami 16–3000 px. Fayl haqiqatan rasm ekani Pillow bilan tekshiriladi (kengaytma yetarli emas),
  animatsiyali, SVG, GIF va WebP rad etiladi. Saqlashdan oldin rasm qayta kodlanadi (PNG, eng uzun tomoni ≤ 512 px): EXIF, ilova qatlamlari va
  oxiriga qo‘shilgan ortiqcha baytlar tashlanadi. Logotip shifrlangan lokal omborda saqlanadi, hech qayerdan yuklanmaydi.
* Til: hozircha faqat o‘zbek tili (boshqa tarjima yo‘q).
* Bo‘limlar: faqat qo‘shimcha jadvallar o‘chirilishi mumkin. Xulosa (qamrov ko‘rsatkichlari), topilmalar, istisnolar va «Qamrov va cheklovlar» hamda
  SHA-256 yozuvi shablon bilan yashirilmaydi; o‘chirilgan bo‘limlar hisobotning cheklovlar ro‘yxatida nomi bilan ko‘rsatiladi.
"""
from __future__ import annotations

import hashlib
import io
import re

LOGO_UPLOAD_MAX = 256 * 1024
LOGO_MIN_BYTES = 64
LOGO_MIN_SIDE, LOGO_MAX_SIDE, LOGO_MAX_PIXELS = 16, 3000, 9_000_000
LOGO_OUTPUT_SIDE = 512
LOGO_TYPES = {"PNG": "image/png", "JPEG": "image/jpeg"}
LOGO_EXTENSIONS = {".png": "PNG", ".jpg": "JPEG", ".jpeg": "JPEG"}
PNG_MAGIC, JPEG_MAGIC = b"\x89PNG\r\n\x1a\n", b"\xff\xd8\xff"
LANGUAGES = ("uz",)
FORMATS = ("pdf", "docx", "html", "xlsx", "csv", "json")
FORMAT_NAMES = {"pdf": "PDF", "docx": "Word (DOCX)", "html": "HTML", "xlsx": "Excel (XLSX)", "csv": "CSV", "json": "JSON"}
# Tables a template may leave out. Every one that is left out is named in the report's own limitations.
SECTIONS = (("assets", "Aktivlar"), ("checks", "Nazoratlar"), ("actions", "Bartaraf etish rejasi"), ("comparison", "Taqqoslash"),
            ("requirements", "Tashkilot talablari"), ("candidates", "CVE nomzodlari"),
            ("connections", "Ulanish usuli va hisob vakolati"), ("vulnerabilities", "Zaiflik yozuvlari va veb-xizmatlar"))
SECTION_KEYS = tuple(key for key, _ in SECTIONS)
SECTION_LABELS = dict(SECTIONS)
# Table title in the report -> section key. A title that is not listed here is never left out.
TITLE_SECTIONS = {
    "Aktivlar": "assets", "Nazoratlar": "checks", "Bartaraf etish rejasi": "actions", "Taqqoslash": "comparison",
    "Tashkilot talablari": "requirements", "CVE nomzodlari": "candidates",
    "Ulanish usuli va hisob vakolati": "connections", "Vakolat sabab bo‘lgan cheklovlar (ta’sirlangan tekshiruvlar)": "connections",
    "Zaiflik yozuvlari va ishonchlilik": "vulnerabilities", "Qayta tekshiruvlar (yangi dalil)": "vulnerabilities", "Ichki veb-xizmatlar": "vulnerabilities",
}
KEPT_ALWAYS = "Xulosa, topilmalar, istisnolar, qamrov va cheklovlar hamda SHA-256 yozuvi shablon bilan yashirilmaydi."
DEFAULT_TEMPLATE = {"organizationName": "", "logo": None, "defaultLanguage": "uz", "defaultType": "technical", "defaultFormats": ["pdf"],
                    "sections": {key: True for key in SECTION_KEYS}}
_NAME = re.compile(r"[\x00-\x1f\x7f<>\"'`]")


def effective(value):
    """The stored template with every missing field filled in (a settings record from before SET-17 has none)."""
    result = {**DEFAULT_TEMPLATE, "sections": dict(DEFAULT_TEMPLATE["sections"]), "defaultFormats": list(DEFAULT_TEMPLATE["defaultFormats"])}
    if isinstance(value, dict):
        for key in result:
            if key in value:
                result[key] = value[key]
        if isinstance(value.get("sections"), dict):
            result["sections"] = {key: value["sections"].get(key, True) is not False for key in SECTION_KEYS}
    return result


def validate(value, *, current_logo=None):
    """A complete, normalised template. The logo is not part of it: it changes only through its own upload and removal."""
    from .reports import REPORT_TYPES
    if not isinstance(value, dict):
        raise ValueError("Hisobot shabloni JSON obyekt bo‘lishi kerak.")
    unknown = sorted(set(value) - {"organizationName", "defaultLanguage", "defaultType", "defaultFormats", "sections"})
    if unknown:
        raise ValueError("Shablonda noma’lum maydon: " + ", ".join(str(item) for item in unknown[:5]) + (". Logotip alohida yuklanadi." if "logo" in unknown else "."))
    name = value.get("organizationName", "")
    if not isinstance(name, str) or len(name.strip()) > 200 or _NAME.search(name):
        raise ValueError("Tashkilot nomi 200 belgigacha oddiy matn bo‘lishi kerak.")
    language = value.get("defaultLanguage", "uz")
    if language not in LANGUAGES:
        raise ValueError("Hozircha faqat o‘zbek tilida hisobot beriladi: boshqa til tarjimasi tayyor emas.")
    kind = value.get("defaultType", "technical")
    if kind not in REPORT_TYPES:
        raise ValueError("Standart hisobot turi noto‘g‘ri.")
    formats = value.get("defaultFormats", ["pdf"])
    if not isinstance(formats, list) or not 1 <= len(formats) <= len(FORMATS) or any(item not in FORMATS for item in formats) or len(set(formats)) != len(formats):
        raise ValueError("Standart eksport formatlari ro‘yxati bo‘sh bo‘lmasligi va faqat PDF, DOCX, HTML, XLSX, CSV, JSON dan iborat bo‘lishi kerak.")
    sections = value.get("sections", {})
    if not isinstance(sections, dict) or set(sections) - set(SECTION_KEYS) or any(not isinstance(item, bool) for item in sections.values()):
        raise ValueError("Bo‘limlar faqat ma’lum nomlar va yoqilgan/o‘chirilgan qiymatlardan iborat bo‘lishi kerak.")
    return {"organizationName": name.strip(), "logo": current_logo if isinstance(current_logo, dict) else None, "defaultLanguage": language,
            "defaultType": kind, "defaultFormats": list(formats), "sections": {key: sections.get(key, True) for key in SECTION_KEYS}}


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
    from .reports import REPORT_TYPES
    return {"sections": [{"key": key, "label": label} for key, label in SECTIONS], "formats": [{"key": key, "label": FORMAT_NAMES[key]} for key in FORMATS],
            "types": [{"key": key, "label": label} for key, label in REPORT_TYPES.items()], "languages": [{"code": "uz", "name": "O‘zbekcha (lotin)", "available": True}],
            "logo": {"maxBytes": LOGO_UPLOAD_MAX, "types": ["PNG", "JPEG"], "minSide": LOGO_MIN_SIDE, "maxSide": LOGO_MAX_SIDE, "outputSide": LOGO_OUTPUT_SIDE},
            "kept": KEPT_ALWAYS}
