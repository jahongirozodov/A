"""Offline assessment of allowlisted Windows configuration evidence."""


_SECURE_BOOT_ASSESSMENTS = {
    "enabled": ("pass", "Taqdim etilgan dalilda Secure Boot yoqilgan."),
    "disabled": ("finding", "Taqdim etilgan dalilda Secure Boot o‘chirilgan."),
    "unsupported": ("not_applicable", "Dalilda platforma Secure Boot funksiyasini qo‘llamasligi ko‘rsatilgan."),
    "unknown": ("not_checked", "Secure Boot holati taqdim etilgan dalilda aniqlanmagan."),
}


def _uac_policy(value: object) -> bool | None:
    if type(value) is bool:
        return value
    if type(value) is int and value in (0, 1):
        return bool(value)
    return None


def _uac_status(enabled: bool | None) -> tuple[str, dict, str]:
    if enabled is None:
        return "not_checked", {}, "UAC siyosatini baholash uchun EnableLUA qiymati yetishmaydi."
    state = "yoqilgan" if enabled else "o‘chirilgan"
    return "pass" if enabled else "finding", {"enableLua": enabled}, (
        f"Dalilda UAC siyosati {state}. Qurilmaning amaldagi holati alohida tekshiriladi."
    )


def _admin_prompt(enabled: bool | None, value: object) -> tuple[str, dict, str]:
    valid_mode = type(value) is int and 0 <= value <= 5
    details = {"enableLua": enabled} if enabled is not None else {}
    if valid_mode:
        details["consentPromptBehaviorAdmin"] = value

    if enabled is False:
        return "not_applicable", details, "Dalilda umumiy UAC siyosati o‘chirilgan. Administrator so‘rovi siyosati qo‘llanmaydi."
    if enabled is None or not valid_mode:
        return "not_checked", details, "Administrator so‘rovi siyosatini baholash uchun yaroqli EnableLUA va so‘rov rejimi dalili kerak."
    if value == 0:
        return "finding", details, "Dalilda tasdiqlash rejimidagi administrator uchun vakolat oshirish so‘rovi o‘chirilgan."
    if value == 5:
        return "observed", details, "Dalilda Windows tarkibiga kirmaydigan dasturlar uchun tasdiqlash so‘rovi sozlangan."
    return "pass", details, "Dalilda tasdiqlash rejimidagi administrator uchun rozilik yoki hisob ma’lumoti so‘rovi sozlangan."


def _secure_boot_status(value: object) -> tuple[str, dict, str]:
    if type(value) is str and value in _SECURE_BOOT_ASSESSMENTS:
        assessment, reason = _SECURE_BOOT_ASSESSMENTS[value]
        return assessment, {"secureBoot": value}, reason
    return "not_checked", {}, "Secure Boot holati uchun yaroqli dalil yetishmaydi."


def evaluate_windows_configuration(settings: object) -> list[tuple[str, str, str, dict, str]]:
    """Return control assessments of the supplied file evidence."""
    fields = settings if isinstance(settings, dict) else {}
    enabled = _uac_policy(fields.get("enableLua"))
    return [
        ("WIN-UAC-ENABLELUA", "UAC tasdiqlash rejimi siyosati", *_uac_status(enabled)),
        ("WIN-UAC-ADMIN-PROMPT", "Administrator uchun UAC so‘rovi siyosati",
         *_admin_prompt(enabled, fields.get("consentPromptBehaviorAdmin"))),
        ("WIN-SECURE-BOOT", "Secure Boot holati", *_secure_boot_status(fields.get("secureBoot"))),
    ]
