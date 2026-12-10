"""CON-02, CON-03, CON-05, CON-06, CON-08: which connection method a stored account may use, which one is chosen, and the record of that choice.

Rules (all of them are checked in code and tests):

* The operator decides which methods are allowed (``allowedMethods`` on the credential). Without a decision the safe default applies:
  Windows ``negotiate``; SSH the methods whose secret is stored (key first); AD ``ldaps_simple`` (a simple bind inside a verified TLS channel).
* The **strongest allowed** method is chosen once. A failed attempt is **never** retried with a weaker method, with another account or with a changed
  protection setting: no downgrade, no bypass, no second password try (repeating a wrong password could lock the account).
* Some methods are never used at all and are refused already when the credential is saved: Windows ``basic`` (clear text), ``digest``, ``credssp``
  (hands the credential on to the remote machine) and anything over plain HTTP; SSH ``none`` and keyboard-interactive; LDAP without TLS.
* The choice, the allowed set, the refused requests, the account type and the outcome are stored in the audit as a ``connections`` entry with its own
  evidence record (``connection_method``). It contains no user name, no password and no key.
"""
from __future__ import annotations

from .network import evidence

KINDS = ("windows", "ssh", "ad")
SELECTION_RULE = ("Ruxsat etilgan usullardan eng kuchlisi bir marta tanlanadi; muvaffaqiyatsiz urinishdan keyin zaifroq usulga, boshqa hisobga yoki "
                  "himoyasi pasaytirilgan sozlamaga o‘tilmaydi.")

# strength: a bigger number is chosen first. ``wire`` is the value the constant script / client library understands.
METHODS = {
    "windows": {
        "kerberos": {"label": "Kerberos", "strength": 3, "wire": "Kerberos",
                     "note": "Domen hisobi va host nomi (SPN) kerak; IP manzil bo‘yicha ulanishda ko‘pincha ishlamaydi."},
        "negotiate": {"label": "Negotiate (Kerberos yoki NTLM)", "strength": 2, "wire": "Negotiate",
                      "note": "Windows o‘zi mos protokolni kelishadi; standart usul."},
        "ntlm": {"label": "NTLM", "strength": 1, "wire": "NtlmDomain", "note": "Lokal hisoblar va domensiz muhit uchun; Kerberos mavjud bo‘lmaganda."},
    },
    "ssh": {
        "publickey": {"label": "Ochiq kalit", "strength": 2, "wire": "publickey", "note": "Shaxsiy kalit shifrlangan omborda saqlanadi."},
        "password": {"label": "Parol", "strength": 1, "wire": "password", "note": "Faqat saqlangan parol bilan; taxmin qilinmaydi."},
    },
    "ad": {
        "ldaps_simple": {"label": "LDAPS (tekshirilgan TLS ichida oddiy bind)", "strength": 1, "wire": "SIMPLE",
                         "note": "Sertifikat va nom tekshiriladi; shifrlanmagan LDAP ishlatilmaydi."},
    },
}
# Methods that are refused with a stated reason. They are rejected when a credential is saved and, defensively, once more when one is chosen.
REFUSED = {
    "windows": {
        "basic": "Basic: parol deyarli ochiq shaklda uzatiladi; ARKON uni hech qachon, HTTP orqali ham, HTTPS orqali ham ishlatmaydi.",
        "digest": "Digest: zaif autentifikatsiya; ARKON ishlatmaydi.",
        "credssp": "CredSSP: hisob ma’lumotini masofaviy kompyuterga topshiradi (delegatsiya); ARKON ishlatmaydi.",
        "http": "WinRM HTTP (shifrlanmagan): ARKON faqat HTTPS orqali ulanadi.",
    },
    "ssh": {
        "none": "Autentifikatsiyasiz kirish ishlatilmaydi.",
        "keyboard-interactive": "Interaktiv so‘rov (masalan, bir martalik kod) avtomatik auditda ishlatilmaydi.",
        "agent": "SSH agent va tizim kalitlari ishlatilmaydi: faqat omborda saqlangan kalit yoki parol.",
    },
    "ad": {
        "ldap": "Shifrlanmagan LDAP: parol tarmoqda ochiq ketadi; ARKON faqat tekshirilgan LDAPS ishlatadi.",
        "ntlm": "NTLM bind ishlatilmaydi.",
        "anonymous": "Anonim bind ishlatilmaydi.",
    },
}
ACCOUNT_TYPES = {"domain": "Domen hisobi", "local": "Lokal hisob", "unknown": "Noma’lum"}
PROTOCOLS = {"windows": "WinRM HTTPS · CIM", "ssh": "SSH", "ad": "LDAPS"}
DEFAULT_PORTS = {"windows": 5986, "ssh": 22, "ad": 636}
SETTING_KEYS = ("allowedMethods", "accountType", "transport")
MAX_METHODS = 8

# The two pieces of PowerShell shared by every constant WinRM script (first pass, extended, hardening, domain controller). They are kept here once so that the
# method chosen by ``select`` is the method of **every** session ARKON opens to the machine, and so that a failed session reports why. The ``-Authentication`` value
# is checked against the same three names again inside the script. Nothing here changes configuration.
POWERSHELL_AUTHENTICATION = r'''    $authentication = [string]$payload.authentication
    if (@('Kerberos','Negotiate','NtlmDomain') -notcontains $authentication) {throw 'Authentication method is not allowed.'}
'''
POWERSHELL_FAILURE = r'''    $message = [string]$_.Exception.Message
    if ($message.Length -gt 600) {$message = $message.Substring(0,600)}
    @{connected=$false;errorType=$_.Exception.GetType().Name;errorHResult=[int]$_.Exception.HResult;errorText=$message;records=$records} | ConvertTo-Json -Depth 8 -Compress
'''


def catalog(kind: str) -> list[dict]:
    """What the credential form may offer: allowed methods, strongest first, and the refused ones with their reason."""
    allowed = [{"id": name, "label": item["label"], "note": item["note"], "strength": item["strength"]} for name, item in METHODS[kind].items()]
    allowed.sort(key=lambda item: -item["strength"])
    return allowed


def refused(kind: str) -> list[dict]:
    return [{"id": name, "reason": text} for name, text in REFUSED[kind].items()]


def full_catalog() -> dict:
    return {"kinds": {kind: {"methods": catalog(kind), "refused": refused(kind), "protocol": PROTOCOLS[kind], "defaultPort": DEFAULT_PORTS[kind]} for kind in KINDS},
            "accountTypes": dict(ACCOUNT_TYPES), "rule": SELECTION_RULE}


# --- account shape (CON-06) -------------------------------------------------------------------------------------------------------------------

def account_shape(kind: str, username) -> str:
    """``domain`` (UPN), ``local`` (bare name or ``.\\name``) or ``ambiguous`` (``NAME\\user``: a domain *or* the machine name). Only the form is judged."""
    if not isinstance(username, str) or not username.strip():
        return "ambiguous"
    name = username.strip()
    if kind == "ad":
        return "domain"
    if "@" in name:
        return "domain"
    if "\\" in name:
        prefix = name.split("\\", 1)[0]
        return "local" if prefix in {".", "localhost"} else "ambiguous"
    return "local"


def _normalize_methods(kind: str, raw) -> list[str]:
    if not isinstance(raw, list) or not raw or len(raw) > MAX_METHODS:
        raise ValueError("Ruxsat etilgan ulanish usullari bo‘sh bo‘lmagan ro‘yxat bo‘lishi kerak.")
    result = []
    for item in raw:
        name = item.strip().lower() if isinstance(item, str) else None
        if not name:
            raise ValueError("Ulanish usuli matn bo‘lishi kerak.")
        if name in REFUSED[kind]:
            raise ValueError(f"Usul qabul qilinmaydi. {REFUSED[kind][name]}")
        if name not in METHODS[kind]:
            raise ValueError(f"Ulanish usuli «{name[:40]}» bu hisob turi uchun mavjud emas.")
        if name not in result:
            result.append(name)
    return result


def normalize_settings(kind: str, record: dict, value: dict) -> None:
    """Validate and normalise the connection settings of a credential **in place** (``value`` is the merged record, ``record`` what the caller sent).

    A setting sent as ``None`` or an empty string is cleared (back to the default). Raises ``ValueError`` with an Uzbek message."""
    present = [key for key in SETTING_KEYS if value.get(key) not in (None, "", [])]
    if kind not in KINDS:
        if present:
            raise ValueError("Ulanish usuli va hisob turi faqat Windows, SSH va Active Directory hisobiga tegishli.")
        for key in SETTING_KEYS:
            value.pop(key, None)
        return
    for key in SETTING_KEYS:
        if key in record and record[key] in (None, "", []):
            value.pop(key, None)
    if "allowedMethods" in value:
        value["allowedMethods"] = _normalize_methods(kind, value["allowedMethods"])
    if "transport" in value:
        transport = value["transport"].strip().lower() if isinstance(value["transport"], str) else None
        if kind != "windows":
            raise ValueError("Transport faqat Windows hisobiga tegishli.")
        if transport in {"http", "https+basic"}:
            raise ValueError(f"Transport qabul qilinmaydi. {REFUSED['windows']['http']}")
        if transport != "https":
            raise ValueError("Windows transporti faqat «https» bo‘lishi mumkin.")
        value["transport"] = "https"
    if "accountType" in value:
        declared = value["accountType"].strip().lower() if isinstance(value["accountType"], str) else None
        if declared not in {"domain", "local"}:
            raise ValueError("Hisob turi «domain» yoki «local» bo‘lishi kerak.")
        if kind == "ad" and declared == "local":
            raise ValueError("Active Directory hisobi har doim domen hisobi: lokal hisob turi qabul qilinmaydi.")
        shape = account_shape(kind, value.get("username"))
        if kind == "windows" and value.get("username"):
            if declared == "domain" and shape == "local":
                raise ValueError("Domen hisobi uchun foydalanuvchi nomi DOMEN\\foydalanuvchi yoki foydalanuvchi@domen.uz shaklida bo‘lishi kerak.")
            if declared == "local" and shape == "domain":
                raise ValueError("Lokal hisob uchun foydalanuvchi@domen shaklidagi nom mos kelmaydi; foydalanuvchi, .\\foydalanuvchi yoki QURILMA\\foydalanuvchi yozing.")
        if kind == "ssh" and value.get("username") and declared == "domain" and shape == "local":
            raise ValueError("SSH domen hisobi uchun foydalanuvchi@domen.uz yoki DOMEN\\foydalanuvchi shaklidan foydalaning.")
        value["accountType"] = declared


def declared_account_type(kind: str, credential: dict) -> tuple[str, str]:
    """(type, source) before any connection: the operator's choice, else the form of the user name, else unknown. Never a guess about rights."""
    declared = credential.get("accountType")
    if declared in {"domain", "local"}:
        return declared, "operator"
    if kind == "ad":
        return "domain", "protocol"
    shape = account_shape(kind, credential.get("username"))
    if shape in {"domain", "local"}:
        return shape, "username_form"
    return "unknown", "unresolved"


def windows_account(credential: dict, computer_row) -> tuple[str, str, str]:
    """(type, source, note) of a Windows account once the machine's own computer record is known.

    ``NAME\\user`` is a domain account when NAME is the machine's domain, a local account when NAME is the machine's own name. Anything else stays unknown."""
    kind, source = declared_account_type("windows", credential)
    username = credential.get("username") if isinstance(credential.get("username"), str) else ""
    prefix = username.split("\\", 1)[0].casefold() if "\\" in username else ""
    row = computer_row if isinstance(computer_row, dict) else {}
    machine = str(row.get("Name") or "").casefold()
    domain = str(row.get("Domain") or "").casefold()
    domain_short = domain.split(".", 1)[0]
    joined = row.get("PartOfDomain") is True
    seen = ""
    if prefix and prefix not in {".", "localhost"}:
        if machine and prefix == machine:
            seen = "local"
        elif joined and domain and prefix in {domain, domain_short}:
            seen = "domain"
    if source == "unresolved":
        return (seen, "evidence", "") if seen else ("unknown", "unresolved", "Hisob nomidagi old qism domen yoki qurilma nomi ekani qurilma ma’lumotidan tasdiqlanmadi.")
    if seen and seen != kind:
        label = "lokal" if seen == "local" else "domen"
        return kind, source, f"Hisob nomining old qismi qurilma ma’lumotiga ko‘ra {label} hisobni ko‘rsatadi, lekin hisob turi boshqacha belgilangan; hisob turini tekshiring."
    return kind, source, ""


def windows_environment(computer_row) -> dict:
    """CON-02: whether the machine is a member of a domain, from its own computer record. Never guessed (no record, no answer)."""
    row = computer_row if isinstance(computer_row, dict) else None
    if row is None or not isinstance(row.get("PartOfDomain"), bool):
        return {"kind": "unknown", "label": "Noma’lum", "note": "Kompyuter yozuvida domen a’zoligi o‘qilmadi."}
    name = row.get("Domain") if isinstance(row.get("Domain"), str) and row["Domain"].strip() else None
    role = row.get("DomainRole") if type(row.get("DomainRole")) is int and 0 <= row["DomainRole"] <= 5 else None
    result = {"kind": "domain" if row["PartOfDomain"] else "workgroup", "label": "Domen a’zosi" if row["PartOfDomain"] else "Domensiz (ishchi guruh)",
              "name": name[:120] if name else None}
    if role is not None:
        result["domainRole"] = role
        result["controller"] = role in (4, 5)
    return result


# --- choosing one method (CON-08) -------------------------------------------------------------------------------------------------------------

def _present_secrets(kind: str, credential: dict) -> set[str]:
    if kind == "windows":
        return {"kerberos", "negotiate", "ntlm"} if credential.get("password") else set()
    if kind == "ssh":
        found = set()
        if credential.get("privateKey"):
            found.add("publickey")
        if credential.get("password"):
            found.add("password")
        return found
    return {"ldaps_simple"} if credential.get("password") else set()


def select(kind: str, credential: dict) -> dict:
    """The one method this attempt will use. ``chosen`` is ``None`` (with ``problem``) when no allowed method can be used with the stored secrets.

    No fallback list is returned: a caller has exactly one method to try."""
    catalog_for_kind = METHODS[kind]
    requested = credential.get("allowedMethods") if isinstance(credential.get("allowedMethods"), list) else None
    refused_requests = []
    secrets = _present_secrets(kind, credential)
    if requested:
        allowed = []
        for item in requested:
            name = item.strip().lower() if isinstance(item, str) else ""
            if name in REFUSED[kind]:
                refused_requests.append({"id": name, "reason": REFUSED[kind][name]})
            elif name in catalog_for_kind and name not in allowed:
                allowed.append(name)
        defaulted = False
    elif kind == "windows":
        allowed, defaulted = ["negotiate"], True
    elif kind == "ssh":
        allowed, defaulted = sorted(secrets, key=lambda name: -catalog_for_kind[name]["strength"]), True
    else:
        allowed, defaulted = ["ldaps_simple"], True
    usable = [name for name in allowed if name in secrets]
    usable.sort(key=lambda name: -catalog_for_kind[name]["strength"])
    chosen = usable[0] if usable else None
    problem = None
    if chosen is None:
        if not allowed:
            problem = "Ruxsat etilgan ulanish usuli qolmadi: so‘ralgan usullar qabul qilinmaydi."
        elif kind == "ssh":
            problem = "SSH uchun ruxsat etilgan usulga mos kalit yoki parol omborda yo‘q; usul almashtirilmaydi."
        else:
            problem = "Ulanish uchun parol kiritilmagan."
    return {"kind": kind, "allowed": allowed, "defaulted": defaulted, "chosen": chosen,
            "label": catalog_for_kind[chosen]["label"] if chosen else None, "wire": catalog_for_kind[chosen]["wire"] if chosen else None,
            "refused": refused_requests, "problem": problem}


def safe_port(credential: dict, kind: str):
    value = credential.get("port") or DEFAULT_PORTS[kind]
    return value if type(value) is int and 1 <= value <= 65535 else None


def entry(kind: str, ip: str, credential: dict, selection: dict, *, status: str, port=None, failure=None, privilege=None, environment=None,
          account=None, reason: str = "") -> dict:
    """The stored ``connections`` item of one attempt: fixed vocabulary only, no user name, no secret, with its own evidence record."""
    account_type, source, note = account if account else (*declared_account_type(kind, credential), "")
    details = {"kind": kind, "protocol": PROTOCOLS[kind], "port": port if port is not None else safe_port(credential, kind), "status": status,
               "method": selection.get("chosen"), "methodLabel": selection.get("label"), "allowedMethods": list(selection.get("allowed") or []),
               "allowedByDefault": bool(selection.get("defaulted")), "refusedMethods": list(selection.get("refused") or []),
               "neverUsed": sorted(REFUSED[kind]), "noDowngrade": True, "selectionRule": SELECTION_RULE,
               "accountType": account_type, "accountTypeLabel": ACCOUNT_TYPES[account_type], "accountTypeSource": source}
    if note:
        details["accountTypeNote"] = note
    if reason:
        details["reason"] = reason[:300]
    if failure:
        details["failure"] = {key: failure[key] for key in ("code", "label", "cause", "advice", "determinable", "stage", "port", "hresult", "ldapSubcode",
                                                               "observedBy", "errorType") if key in failure}
    if privilege:
        details["privilege"] = privilege
    if environment:
        details["environment"] = environment
    credential_id = credential.get("id")
    if isinstance(credential_id, str) and credential_id:
        details["credentialId"] = credential_id[:80]
    record = dict(details)
    record["evidence"] = evidence("connection_method", ip, details)
    return record


def public_summary(connections) -> list[dict]:
    """A compact copy for lists and exports (without the nested evidence record)."""
    return [{key: value for key, value in item.items() if key != "evidence"} for item in connections or [] if isinstance(item, dict)]
