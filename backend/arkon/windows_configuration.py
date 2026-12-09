"""Offline assessment of allowlisted Windows configuration evidence."""
from .windows_import_evidence import evaluate_audit_policy, evaluate_backup, evaluate_gpresult, evaluate_laps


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


# Values of the ``[System Access]`` section of ``secedit /export`` (WIN-13): name in the file -> allowed range. A value outside
# its range, or of the wrong type, is not stored: a damaged number must never look like a policy.
_PASSWORD_NUMBERS = {"minimumPasswordLength": (0, 128), "maximumPasswordAge": (-1, 999), "minimumPasswordAge": (0, 999),
                     "passwordHistorySize": (0, 24), "lockoutBadCount": (0, 999)}
_PASSWORD_SWITCHES = ("passwordComplexity", "clearTextPassword")


def _password_policy(value: object) -> tuple[str, dict, str]:
    """Local password policy exported by ``secedit``. Read as facts here; the organisation limits are applied by ``windows_policy``."""
    if not isinstance(value, dict):
        return "not_checked", {}, "Lokal parol siyosati bo‘limi obyekt emas."
    result = {}
    for name, (lower, upper) in _PASSWORD_NUMBERS.items():
        number = value.get(name)
        result[name] = number if type(number) is int and lower <= number <= upper else None
    for name in _PASSWORD_SWITCHES:
        switch = value.get(name)
        result[name] = switch if type(switch) is bool else bool(switch) if type(switch) is int and switch in (0, 1) else None
    known = {name: item for name, item in result.items() if item is not None}
    if not known:
        return "not_checked", {}, "Lokal parol siyosatining birorta qiymati yaroqli emas."
    return "observed", {"passwordPolicy": result, "format": "secedit"}, (
        f"Lokal parol siyosatining {len(known)} ta qiymati o‘qildi (secedit natijasi). Tashkilot mezoni (Sozlamalar › Siyosat) berilmaguncha baholanmaydi."
    )


def evaluate_windows_configuration(settings: object) -> list[tuple[str, str, str, dict, str]]:
    """Return control assessments of the supplied file evidence."""
    fields = settings if isinstance(settings, dict) else {}
    enabled = _uac_policy(fields.get("enableLua"))
    results = [
        ("WIN-UAC-ENABLELUA", "UAC tasdiqlash rejimi siyosati", *_uac_status(enabled)),
        ("WIN-UAC-ADMIN-PROMPT", "Administrator uchun UAC so‘rovi siyosati",
         *_admin_prompt(enabled, fields.get("consentPromptBehaviorAdmin"))),
        ("WIN-SECURE-BOOT", "Secure Boot holati", *_secure_boot_status(fields.get("secureBoot"))),
    ]
    if "passwordPolicy" in fields:
        results.append(("WIN-13", "Lokal parol siyosati", *_password_policy(fields["passwordPolicy"])))
    # Exports of the Windows tools (WIN-20, WIN-21, WIN-29, WIN-30); each is read as text or a small object and never executed.
    for name, evaluator in (("gpresultXml", evaluate_gpresult), ("auditPolicyCsv", evaluate_audit_policy), ("laps", evaluate_laps), ("backup", evaluate_backup)):
        if name in fields:
            results.append(evaluator(fields[name]))
    return results
