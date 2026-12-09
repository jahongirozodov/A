"""Raw check ``WIN-DCSETTINGS`` of the domain-controller registry pass: row cleaning, completeness rules and the pass runner.

The constant script is ``windows_dc_scripts.WINDOWS_DC_SCRIPT``. The pass runs only when the first Windows pass reported the machine as a domain
controller; on any other machine it adds nothing. Its answer becomes one raw ``WIN-DCSETTINGS`` check (method ``winrm_https_cim``) whose evidence keeps
the cleaned rows; ``ad_host_controls`` judges AD-033, AD-034, AD-036, AD-037 and AD-044 from it and opens no connection.

A value is kept only when it has the type its table entry declares; a row that does not, a repeated row, an unknown id or a truncated answer makes the
whole answer "not complete" so that no control passes on it.
"""
from __future__ import annotations

from typing import Callable

from .network import check, evidence
from .windows_dc_scripts import DC_KEYS, DC_ROLES, DC_SETTINGS, DC_TITLES, WINDOWS_DC_SCRIPT
from .windows_extended import _int
from .windows_hardening_scripts import DWORD, ROW_LIMIT, STRING

IDENTIFIER = "WIN-DCSETTINGS"
TITLE = DC_TITLES["dcSettings"]
_FAILED = {"permission_denied": ("permission_denied", "Reyestrni o‘qishga ruxsat yo‘q."),
           "not_present": ("not_checked", "Bu Windows tizimida kerakli reyestr bo‘limi yoki CIM sinfi mavjud emas.")}


def _row(row):
    spec = DC_SETTINGS.get(row.get("Id")) if isinstance(row.get("Id"), str) else None
    result, value = _int(row.get("Result")), row.get("Value")
    if spec is None or result is None or not -1 <= result <= 0xFFFF:
        return None
    if result == 0:
        if spec[2] == DWORD and not (type(value) is int and 0 <= value <= 0xFFFFFFFF):
            return None
        if spec[2] == STRING and not (isinstance(value, str) and 0 < len(value) <= 512 and value.isprintable() and "�" not in value):
            return None
    return {"Id": row["Id"], "Result": result, "Value": value if result == 0 else None}


def interpret_dc_record(ip: str, record: dict):
    """(outcome, evidence or None, reason). An empty reason means a complete, clean answer."""
    status = record.get("status")
    if isinstance(status, str) and status in _FAILED:
        return _FAILED[status][0], None, _FAILED[status][1]
    if status != "observed":
        return "error", None, "CIM so‘rovi xato bilan tugadi."
    raw = record.get("data")
    if not isinstance(raw, list):
        return "not_checked", None, "Reyestr yozuvlari ro‘yxati noto‘g‘ri."
    clean = [_row(item) if isinstance(item, dict) else None for item in raw[:ROW_LIMIT]]
    rows = [row for row in clean if row is not None]
    truncated = True if len(raw) > ROW_LIMIT else record.get("truncated")
    proof = evidence("winrm_https_cim", ip, {"query": "dcSettings", "records": rows, "truncated": truncated if isinstance(truncated, bool) else None})
    problems = []
    if truncated is True:
        problems.append("ro‘yxat chegara sababli kesilgan")
    elif truncated is not False:
        problems.append("ro‘yxatning to‘liqligi tasdiqlanmagan")
    if len(rows) != len(raw):
        problems.append("ba’zi yozuvlar yaroqsiz")
    if len({row["Id"] for row in rows}) != len(rows):
        problems.append("yozuvlar takrorlangan")
    if {row["Id"] for row in rows} != set(DC_SETTINGS):
        problems.append("jadvaldagi ba’zi sozlamalar javobda yo‘q")
    return "observed", proof, ("Yozuvlar to‘liq emas: " + "; ".join(problems) + ".") if problems else ""


def domain_role(inventory):
    """The ``DomainRole`` of the machine from the first pass, or None when it was not read as exactly one clean record."""
    computer = inventory.get("computer") if isinstance(inventory, dict) else None
    if isinstance(computer, list) and len(computer) == 1 and isinstance(computer[0], dict):
        role = computer[0].get("DomainRole")
        return role if type(role) is int and 0 <= role <= 5 else None
    return None


def dc_pass(ip: str, payload: dict, timeout: float, credential: dict, gate: Callable[[], bool], run_process: Callable, inventory: dict) -> dict:
    """The registry pass of a domain controller. A failure here never changes the earlier passes: it is one honest check."""
    role = domain_role(inventory)
    if role is None:
        # No check is stored for a machine whose role is unknown (it is probably not a controller, and a workstation must not show a controller row); the limitation
        # says what was not done, and the AD controls that need the values say "not read" for a controller that was reached through LDAP.
        return {"checks": [], "inventory": {}, "limitations": ["Domen kontrolleri reyestr sozlamalari bajarilmadi: mashina roli (DomainRole) o‘qilmadi, bu mashina domen kontrolleri ekani tasdiqlanmadi."]}
    if role not in DC_ROLES:
        return {"checks": [], "inventory": {}, "limitations": []}
    if not gate():
        return {"checks": [check(IDENTIFIER, TITLE, "not_checked", reason="Audit to‘xtatilgan.")], "inventory": {}, "limitations": []}
    request = {**payload, "budgetSeconds": max(3.0, timeout - 6.0)}
    try:
        answer, outcome, reason = run_process(WINDOWS_DC_SCRIPT, request, timeout, credential)
    finally:
        request.clear()
    if answer is None:
        return {"checks": [check(IDENTIFIER, TITLE, outcome, reason=reason)], "inventory": {}, "limitations": [reason]}
    records = answer.get("records") if isinstance(answer, dict) else None
    if not isinstance(answer, dict) or answer.get("connected") is not True or not isinstance(records, list):
        return {"checks": [check(IDENTIFIER, TITLE, "error", reason="DC sozlamalarini o‘qish uchun WinRM HTTPS ulanishi yoki CIM javobi tasdiqlanmadi.")], "inventory": {},
                "limitations": ["Domen kontrolleri reyestr sozlamalari bajarilmadi."]}
    mine = [item for item in records if isinstance(item, dict) and item.get("key") in DC_KEYS]
    if len(mine) != 1:
        text = "DC sozlamalari natijasi takrorlangan, yagona kuzatuv tasdiqlanmadi." if mine else "DC sozlamalari yozuv qaytarmadi."
        return {"checks": [check(IDENTIFIER, TITLE, "not_checked", reason=text)], "inventory": {}, "limitations": [text]}
    try:
        outcome, proof, reason = interpret_dc_record(ip, mine[0])
    except Exception:
        return {"checks": [check(IDENTIFIER, TITLE, "error", reason="DC sozlamalari javobi yaroqsiz shaklda keldi; yozuvlar baholanmadi.")], "inventory": {},
                "limitations": ["Domen kontrolleri reyestr sozlamalari yaroqsiz javob qaytardi."]}
    return {"checks": [check(IDENTIFIER, TITLE, outcome, proof, reason)], "inventory": {}, "limitations": []}
