"""Baseline controls evaluated from existing Linux collector evidence."""
from __future__ import annotations

import re

from .network import check, finding


_CONDITIONAL_ROOT = {"prohibit-password", "without-password", "forced-commands-only"}
_RESTRICTED_SETTING = {"no": "pass", "yes": "finding"}
_OBSERVED_SETTING = {"yes": "yoqilgan", "no": "o‘chirilgan"}
_UNUSABLE = "Nazorat uchun to‘liq, bir ma’noli dalil yetarli emas."
_SSH_SCOPE = "Baholash SSHD umumiy sozlamasiga tegishli. Match bloklari uchun alohida dalil kerak."
_SELINUX_SCOPE = "AppArmor uchun alohida dalil kerak."
_SSH_SEPARATOR = r"[ \t]+"


def _completed_output(proof: dict) -> str:
    details = proof.get("details")
    if not isinstance(details, dict):
        return ""
    exit_code = details.get("exitCode")
    output = details.get("output")
    if (type(exit_code) is int and exit_code == 0 and details.get("truncated") is False
            and details.get("outputAltered") is not True and isinstance(output, str)):
        return output
    return ""


def _single_value(output: str, key: str, separator: str) -> str | None:
    prefix = re.compile(rf"{key}(?=$|[\t =])", re.IGNORECASE)
    candidates = [line for line in output.splitlines() if prefix.match(line)]
    if len(candidates) == 1:
        match = re.fullmatch(rf"{key}{separator}(\S+)", candidates[0])
        if match:
            return match.group(1)
    return None


def _setting_observation(identifier: str, title: str, value: str | None, proof: dict, scope: str) -> dict:
    state = _OBSERVED_SETTING.get(value)
    if state is None:
        return check(identifier, title, "not_checked", proof, f"{_UNUSABLE} {scope}")
    return check(identifier, title, "observed", proof, f"Sozlama {state}. {scope}")


def _ssh_limit_observations(port: int, output: str, proof: dict) -> list[dict]:
    observations = []
    for identifier, field, title, minimum, unit, label in (
        ("LIN-SSH-MAX-AUTH-TRIES", "maxauthtries", "SSHD autentifikatsiya urinishlari chegarasi", 1, "attempts", "ta urinish"),
        ("LIN-SSH-LOGIN-GRACE", "logingracetime", "SSHD autentifikatsiya muddati", 0, "seconds", "soniya"),
    ):
        value = _single_value(output, field, _SSH_SEPARATOR)
        if value is not None and re.fullmatch(r"[0-9]{1,10}", value):
            number = int(value)
            if minimum <= number <= 2_147_483_647:
                reason = "Autentifikatsiya muddati cheklanmagan." if number == 0 else f"Kuzatilgan chegara {number} {label}."
                item = check(identifier, title, "observed", proof, f"{reason} {_SSH_SCOPE}")
                item["measurement"] = {"value": number, "unit": unit}
                item["port"] = port
                observations.append(item)
                continue
        observations.append(check(identifier, title, "not_checked", proof, f"{_UNUSABLE} {_SSH_SCOPE}"))
    return observations


def _ssh_policy(ip: str, port: int, output: str, proof: dict) -> tuple[list[dict], list[dict]]:
    checks, findings = [], []
    for identifier, field, title, issue in (
        ("LIN-SSH-ROOT", "permitrootlogin", "SSHD root login siyosati",
         "SSHD umumiy konfiguratsiyasi root loginni ruxsatlaydi"),
        ("LIN-SSH-EMPTY-PASSWORD", "permitemptypasswords", "SSHD bo‘sh parol siyosati",
         "SSHD umumiy siyosatida bo‘sh parollarga ruxsat berilgan"),
    ):
        value = _single_value(output, field, _SSH_SEPARATOR)
        outcome = _RESTRICTED_SETTING.get(value, "not_checked")
        reason = _SSH_SCOPE
        if field == "permitrootlogin" and value in _CONDITIONAL_ROOT:
            outcome = "observed"
            reason = "SSHD umumiy sozlamasida root login shartlar bilan cheklangan. " + _SSH_SCOPE
        if outcome == "not_checked":
            reason = _UNUSABLE + " " + _SSH_SCOPE
        checks.append(check(identifier, title, outcome, proof, reason))
        if outcome == "finding":
            findings.append(finding(ip, port, identifier, issue, "O‘rta", proof,
                                    "Umumiy SSH siyosatini ko‘rib chiqing. " + _SSH_SCOPE))
    checks.extend(_ssh_limit_observations(port, output, proof))
    for identifier, field, title in (
        ("LIN-SSH-X11-FORWARDING", "x11forwarding", "SSHD X11 yo‘naltirish holati"),
        ("LIN-SSH-PUBLIC-KEY", "pubkeyauthentication", "SSHD ochiq kalit orqali autentifikatsiya"),
    ):
        checks.append(_setting_observation(identifier, title, _single_value(output, field, _SSH_SEPARATOR), proof, _SSH_SCOPE))
    return checks, findings


def evaluate_linux_controls(ip: str, port: int, identifier: str, proof: dict) -> tuple[list[dict], list[dict]]:
    output = _completed_output(proof)
    if identifier == "LIN-SSH":
        return _ssh_policy(ip, port, output, proof)

    if identifier == "LIN-TIME":
        outcome = {"yes": "pass", "no": "finding"}.get(_single_value(output, "NTPSynchronized", "="), "not_checked")
        title = "Vaqt sinxronizatsiyasi"
        reason = _UNUSABLE if outcome == "not_checked" else "Bu bir martalik vaqt sinxronizatsiyasi kuzatuvi."
        checks = [
            check(identifier, title, outcome, proof, reason),
            _setting_observation("LIN-TIME-NTP", "Systemd NTP xizmati sozlamasi",
                                 _single_value(output, "NTP", "="), proof,
                                 "Kuzatuv systemd vaqt xizmatining sozlamasiga tegishli."),
        ]
        findings = []
        if outcome == "finding":
            findings.append(finding(ip, port, identifier, "Systemd vaqt holati sinxronizatsiya bo‘lmaganini ko‘rsatdi",
                                    "Past", proof, "Vaqt xizmati, manbasi va xost siyosatini tekshiring."))
        return checks, findings

    if identifier == "LIN-SELINUX":
        outcome = {"Enforcing": "pass", "Permissive": "finding", "Disabled": "observed"}.get(output.strip(), "not_checked")
        reason = {"pass": "SELinux siyosati joriy paytda qo‘llanmoqda.",
                  "finding": "SELinux joriy paytda faqat qayd etish rejimida.",
                  "observed": "SELinux joriy paytda o‘chirilgan.",
                  "not_checked": _UNUSABLE}[outcome]
        checks = [check(identifier, "SELinux holati", outcome, proof, reason + " " + _SELINUX_SCOPE)]
        findings = []
        if outcome == "finding":
            findings.append(finding(ip, port, identifier, "SELinux faqat qayd etish rejimida", "O‘rta", proof,
                                    "SELinux rejimini tashkilotning xost siyosati bilan solishtiring."))
        return checks, findings

    return [], []
