"""SET-08: «Tekshirish» — saqlangan hisobni bitta nishonda sinab ko‘rish (faqat o‘qish).

Sinov audit emas: u bitta IP manzilga, bitta hisob bilan, audit ishlatadigan o‘sha o‘qish yo‘li orqali ulanadi
(``collectors.collect_for_host``). Ya’ni ulanish usuli ``connection_methods`` qoidasi bilan bir marta tanlanadi, muvaffaqiyatsizlik sababi
``connection_errors`` jadvalidan olinadi va hisob huquqi darajasi ``account_privilege`` bilan faqat bajarilgan o‘qishlardan baholanadi.

Chegaralar (kodda tekshiriladi):

* nishon aniq IP manzil bo‘lishi kerak (nom, CIDR, diapazon emas) va hisobning doirasida bo‘lishi, istisnolarda va tashkilot
  sozlamasidagi doiradan (belgilangan bo‘lsa) tashqarida qolmasligi kerak;
* operator ruxsatni aniq tasdiqlaydi; tasdiqsiz hech narsa yuborilmaydi;
* paroldan boshqa usul, boshqa hisob, parolni taxmin qilish yoki zaifroq usulga o‘tish yo‘q: urinish bitta;
* natija saqlanmaydi (faqat jurnalga «kim, qaysi hisob, qaysi nishon, natija» yoziladi) va unda hisob qiymatlari bo‘lmaydi.
"""
from __future__ import annotations

import ipaddress
import json
from datetime import datetime, timezone
from typing import Callable

from . import egress, netsource
from .scope import address_in_scope

TESTABLE = ("windows", "ssh", "ad")
KIND_LABELS = {"windows": "Windows (WinRM HTTPS · CIM)", "ssh": "Linux (SSH)", "ad": "Active Directory (LDAPS)"}
STATUS_LABELS = {"connected": "Ulandi", "failed": "Ulanmadi", "not_attempted": "Sinab ko‘rilmadi"}
SECRET_KEYS = ("password", "privateKey", "privateKeyPassword", "privateKeyPassphrase", "authKey", "privKey", "authPassword", "privPassword", "community",
               "token", "clientKey", "clientKeyPassword")
DEFAULT_TIMEOUT = 15.0
MAX_LISTED = 10
NOTE = ("Sinov faqat o‘qiydi: hech narsa yozilmaydi, parol taxmin qilinmaydi, zaifroq usulga o‘tilmaydi. Natija saqlanmaydi va unda hisob "
        "qiymatlari yo‘q; faqat jurnalga qayd etiladi.")


def clean_target(value) -> str:
    """The one address to test, as text. Names, ranges, networks and zone IDs are refused."""
    if not isinstance(value, str) or not value.strip():
        raise ValueError("Sinov nishoni sifatida bitta IP manzil kiriting.")
    text = value.strip()
    if len(text) > 64 or "%" in text or "/" in text or "," in text or " " in text:
        raise ValueError("Sinov nishoni bitta IP manzil bo‘lishi kerak (nom, tarmoq yoki diapazon emas).")
    try:
        address = ipaddress.ip_address(text)
    except ValueError as error:
        raise ValueError("Sinov nishoni to‘g‘ri IP manzil emas. Nomni emas, IP manzilni kiriting.") from error
    if address.is_unspecified or address.is_multicast:
        raise ValueError("Bunday manzil sinov nishoni bo‘la olmaydi.")
    return str(address)


def check_allowed(credential, target: str, settings) -> None:
    """Refuse a target outside the account's scope, in the exclusions, or outside the organisation's configured scope."""
    if not isinstance(credential, dict) or credential.get("kind") not in TESTABLE:
        raise ValueError("Bu hisob turi (SNMPv3, ONVIF, RESTCONF) uchun alohida ulanish sinovi yo‘q: u audit paytida o‘qish bilan tekshiriladi. Hech narsa yuborilmadi.")
    scope = credential.get("scope") or credential.get("scopes") or []
    if not scope:
        raise ValueError("Hisobning doirasi belgilanmagan; sinov nishoni uchun hisob doirasi kerak. Hech narsa yuborilmadi.")
    if not address_in_scope(target, scope):
        raise ValueError("Nishon bu hisobning doirasida emas. Hisob faqat o‘z doirasidagi qurilmaga ulanadi. Hech narsa yuborilmadi.")
    exclusions = (settings or {}).get("exclude") or []
    if exclusions and address_in_scope(target, exclusions):
        raise ValueError("Nishon istisnolar ro‘yxatida. Hech narsa yuborilmadi.")
    organisation = (settings or {}).get("scope")
    if isinstance(organisation, str) and organisation.strip() and not address_in_scope(target, organisation):
        raise ValueError("Nishon Sozlamalardagi tashkilot doirasidan tashqarida. Avval doirani kengaytiring yoki boshqa nishon tanlang. Hech narsa yuborilmadi.")


def _secret_values(credential: dict) -> list[str]:
    return [value for key in SECRET_KEYS for value in [credential.get(key)] if isinstance(value, str) and len(value) >= 4]


def _scrub(result: dict, credential: dict) -> dict:
    """Defence in depth: no stored secret value may appear anywhere in the answer, whatever a library put into an error text."""
    text = json.dumps(result, ensure_ascii=False)
    secrets = [value for value in _secret_values(credential) if value in text or json.dumps(value)[1:-1] in text]
    if not secrets:
        return result
    for value in secrets:
        text = text.replace(value, "[yashirilgan]").replace(json.dumps(value)[1:-1], "[yashirilgan]")
    return json.loads(text)


def _privilege(entry: dict) -> dict | None:
    value = entry.get("privilege")
    if not isinstance(value, dict):
        return None
    return {"level": value.get("level"), "label": value.get("label"), "text": value.get("text"), "answered": value.get("answered", 0),
            "denied": value.get("denied", 0), "undecided": value.get("undecided", 0), "note": value.get("note"),
            "affected": [{key: row.get(key) for key in ("id", "title", "outcome", "reason")} for row in (value.get("affected") or [])[:MAX_LISTED]
                         if isinstance(row, dict)],
            "affectedMore": max(0, len(value.get("affected") or []) - MAX_LISTED)}


def describe(entry: dict, collected: dict, credential: dict, target: str, source: str | None, at: str) -> dict:
    """The answer shown to the operator, built only from the fixed-vocabulary connection record and the privilege evaluation."""
    status = entry.get("status") if entry.get("status") in STATUS_LABELS else "not_attempted"
    failure = entry.get("failure") if isinstance(entry.get("failure"), dict) else None
    checks = [item for item in collected.get("checks", []) if isinstance(item, dict)]
    counts: dict[str, int] = {}
    for item in checks:
        counts[str(item.get("outcome"))] = counts.get(str(item.get("outcome")), 0) + 1
    return {
        "ok": status == "connected", "status": status, "statusLabel": STATUS_LABELS[status],
        "credential": {"id": credential.get("id"), "name": credential.get("name"), "kind": credential.get("kind"), "kindLabel": KIND_LABELS.get(credential.get("kind"))},
        "target": target, "port": entry.get("port"), "protocol": entry.get("protocol"),
        "method": {"id": entry.get("method"), "label": entry.get("methodLabel"), "allowed": list(entry.get("allowedMethods") or []),
                   "allowedByDefault": bool(entry.get("allowedByDefault")), "refused": list(entry.get("refusedMethods") or []), "noDowngrade": True},
        "accountType": {"id": entry.get("accountType"), "label": entry.get("accountTypeLabel")},
        "failure": ({key: failure.get(key) for key in ("code", "label", "cause", "advice", "determinable", "stage") if key in failure} if failure else None),
        "reason": entry.get("reason") or None,
        "privilege": _privilege(entry),
        "readCounts": counts, "sourceAddress": source, "at": at,
        "networkRequests": status != "not_attempted" and not (failure or {}).get("stage") == "configuration", "readOnly": True, "stored": False, "note": NOTE,
    }


def run(credential: dict, target, settings: dict, *, confirmed, timeout: float = DEFAULT_TIMEOUT,
        collector: Callable | None = None, network: dict | None = None, now: Callable[[], datetime] | None = None) -> dict:
    """Test one stored account against one target. ``credential`` is the full vault record (with secrets); it is never returned.

    Raises ``ValueError`` (nothing is sent) when the target, the scope or the confirmation is not acceptable."""
    ip = clean_target(target)
    check_allowed(credential, ip, settings)
    if confirmed is not True:
        raise ValueError("Sinovdan oldin tasdiqlang: bu qurilmaga o‘qish uchun ulanishga ruxsat berilgan.")
    if collector is None:
        from .collectors import collect_for_host as collector
    source = (network or {}).get("sourceAddress")
    at = (now or (lambda: datetime.now(timezone.utc)))().isoformat(timespec="seconds").replace("+00:00", "Z")
    with egress.allowed([ip]), netsource.bound(source):  # SEC-16: exactly this one operator-chosen, in-scope target, only for this test
        collected = collector(ip, [dict(credential)], timeout, lambda: True)
    entries = [item for item in collected.get("connections", []) if isinstance(item, dict)]
    if entries:
        entry = entries[0]
    else:  # the collector gave no connection record at all: say so instead of inventing a result
        entry = {"status": "not_attempted", "reason": "Ulanish yozuvi qaytmadi; natija noma’lum.",
                 "method": None, "methodLabel": None, "allowedMethods": [], "refusedMethods": []}
    return _scrub(describe(entry, collected, credential, ip, source, at), credential)


def summary_for_log(result: dict) -> dict:
    """The few fixed fields written to the event log: no secret, no user name."""
    return {"kind": result["credential"]["kind"], "target": result["target"], "status": result["status"], "method": result["method"]["id"],
            "privilege": (result.get("privilege") or {}).get("level"), "failure": (result.get("failure") or {}).get("code")}
