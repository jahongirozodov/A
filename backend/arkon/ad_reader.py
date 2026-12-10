"""Bounded, read-only LDAP search used by the Active Directory directory reader (TZ section 7, 8.1).

Every search goes through :meth:`Reader.search`, which:

* requests only attributes of the explicit allow-list ``ATTRIBUTES`` and refuses (``ValueError``) any attribute or filter that names a
  secret (passwords, hashes, LAPS/gMSA passwords, key material, BitLocker recovery data, trust authentication blobs);
* never dereferences aliases, never follows referrals and never expands ranged attributes;
* pages with a cookie and stops at a row limit, a global row and query budget, the collector deadline or an audit stop, and says so
  (``truncated``) instead of presenting a partial answer as complete;
* turns access denial, a missing object, a size limit and any other server answer into an explicit outcome.

Attribute values the audit does not understand are dropped, never passed on. Binary attributes (security descriptors, DNS zone
properties, SIDs) are returned as raw bytes under ``raw`` for the strict parsers in ``ad_values``.
"""
from __future__ import annotations

import re
import time
from collections.abc import Mapping
from datetime import datetime, timezone
from typing import Callable

from .ad_values import FILETIME_EPOCH, boolean, integer, interval, sid_text
from .network import clean_text

PAGED_CONTROL = "1.2.840.113556.1.4.319"
LIST_LIMIT = 50  # values kept of one multi-valued attribute (the true count is kept beside it)

# attribute -> kind. ``binary`` values are returned raw; every other kind is normalised here. ``interval`` is a negative duration in 100 ns ticks
# (``ad_values.interval``), ``bool`` an LDAP boolean.
ATTRIBUTES = {
    # RootDSE
    "defaultNamingContext": "text", "rootDomainNamingContext": "text", "configurationNamingContext": "text",
    "schemaNamingContext": "text", "serverName": "text", "domainFunctionality": "int",
    "forestFunctionality": "int", "domainControllerFunctionality": "int",
    # objects
    "cn": "text", "name": "text", "ou": "text", "sAMAccountName": "text", "dNSHostName": "text", "displayName": "text",
    "employeeID": "text", "objectSid": "sid", "securityIdentifier": "sid", "objectClass": "textlist",
    "userAccountControl": "int", "lastLogonTimestamp": "int", "pwdLastSet": "int", "adminCount": "int",
    "primaryGroupID": "int", "groupType": "int", "whenCreated": "time", "whenChanged": "time",
    "operatingSystem": "text", "operatingSystemVersion": "text",
    "servicePrincipalName": "textlist", "msDS-AllowedToDelegateTo": "textlist", "msDS-AllowedToActOnBehalfOfOtherIdentity": "binary",
    "trustPartner": "text", "trustDirection": "int", "trustType": "int", "trustAttributes": "int", "flatName": "text",
    "fSMORoleOwner": "text", "msDS-Behavior-Version": "int", "serverReference": "text", "options": "int",
    "nCName": "text", "dnsRoot": "text", "nETBIOSName": "text", "systemFlags": "int", "trustParent": "text",
    "dnsProperty": "binary", "nTSecurityDescriptor": "binary", "msDS-NCReplInboundNeighbors": "textlist",
    # fine-grained password settings objects (msDS-PasswordSettings): the policy values only, never an account secret
    "msDS-MinimumPasswordLength": "int", "msDS-PasswordHistoryLength": "int", "msDS-PasswordComplexityEnabled": "bool",
    "msDS-PasswordReversibleEncryptionEnabled": "bool", "msDS-MaximumPasswordAge": "interval", "msDS-MinimumPasswordAge": "interval",
    "msDS-LockoutThreshold": "int", "msDS-LockoutDuration": "interval", "msDS-LockoutObservationWindow": "interval",
    "msDS-PasswordSettingsPrecedence": "int", "msDS-PSOAppliesTo": "textlist", "msDS-ResultantPSO": "text",
    # Kerberos encryption types published on accounts
    "msDS-SupportedEncryptionTypes": "int",
    # Active Directory Certificate Services (templates and enrollment services in the Configuration partition)
    "certificateTemplates": "textlist", "msPKI-Certificate-Name-Flag": "int", "msPKI-Enrollment-Flag": "int", "msPKI-Private-Key-Flag": "int",
    "msPKI-RA-Signature": "int", "msPKI-Template-Schema-Version": "int", "pKIExtendedKeyUsage": "textlist",
    "msPKI-Certificate-Application-Policy": "textlist", "flags": "int", "lDAPDisplayName": "text",
    # LAPS: only the expiry timestamps (SECRET_ATTRIBUTE refuses every password attribute; see EXPIRY_ONLY)
    "ms-Mcs-AdmPwdExpirationTime": "int", "msLAPS-PasswordExpirationTime": "int",
    # Group Policy objects and their links
    "gPLink": "text", "gPOptions": "int", "gPCFileSysPath": "text", "gPCFunctionalityVersion": "int", "gPCMachineExtensionNames": "text",
    "gPCUserExtensionNames": "text", "gPCWQLFilter": "text", "versionNumber": "int", "msWMI-Name": "text", "msWMI-Parm2": "text",
}
_CANONICAL = {name.casefold(): name for name in ATTRIBUTES}
# Names (case-insensitive, without ``;options``) that carry a secret. The match is by name pattern and is not an allow-list: the
# allow-list is ATTRIBUTES. This list exists so a future edit that adds a secret attribute fails loudly in tests and at run time.
SECRET_ATTRIBUTE = re.compile(
    r"^(unicodepwd|dbcspwd|ntpwdhistory|lmpwdhistory|supplementalcredentials|userpassword|unixuserpassword|userparameters|"
    r"priorvalue|currentvalue|trustauthincoming|trustauthoutgoing|initialauthincoming|initialauthoutgoing|"
    r"ms-mcs-admpwd[a-z]*|mslaps-(encrypted)?password[a-z]*|msds-managedpassword[a-z]*|msds-groupmsamembership|msds-keycredentiallink|"
    r"msfve-[a-z]+|mstpm-[a-z]+|ms-ds-[a-z-]*password[a-z-]*|[a-z-]*secret[a-z-]*)$", re.IGNORECASE)
# The only two names that match SECRET_ATTRIBUTE and are still readable: the *expiry time* of a LAPS password (legacy and Windows LAPS). They are exact names; the
# password attributes themselves (ms-Mcs-AdmPwd, msLAPS-Password, msLAPS-EncryptedPassword and its history) stay refused.
EXPIRY_ONLY = frozenset({"ms-mcs-admpwdexpirationtime", "mslaps-passwordexpirationtime"})


def secret_name(name) -> bool:
    """True when ``name`` is an attribute whose value is a secret (an exact LAPS expiry-time name is not)."""
    base = str(name).partition(";")[0]
    return base.casefold() not in EXPIRY_ONLY and SECRET_ATTRIBUTE.match(base) is not None


# The attribute name of each filter item: "(" [!] name [;option] [:matching-rule] operator. Values (escaped by ``escape_filter``) are not names.
_FILTER_NAME = re.compile(r"\(\s*!?\s*([A-Za-z][A-Za-z0-9-]*)(?:;[A-Za-z0-9=-]+)?(?::[^=()]*)?(?=\s*[=<>~:])")
SCOPES = ("BASE", "LEVEL", "SUBTREE")
_DENIED = {"InsufficientAccess", "InvalidCredentials", "StrongerAuthRequired"}


class Result:
    def __init__(self):
        self.rows: list[dict] = []
        self.count = 0
        self.outcome = "observed"
        self.truncated = False
        self.pages = 0
        self.reason = ""
        self.referrals = False

    @property
    def complete(self) -> bool:
        return self.outcome == "observed" and not self.truncated


def escape_filter(value) -> str:
    """The text escaped for use as an LDAP filter value (RFC 4515)."""
    return "".join({"\\": "\\5c", "*": "\\2a", "(": "\\28", ")": "\\29", "\x00": "\\00"}.get(ch, ch) for ch in str(value))


def check_request(attributes, query):
    """ValueError when a requested attribute is not on the allow-list or a name in the filter is a secret attribute."""
    for name in attributes:
        base = str(name).partition(";")[0]
        if secret_name(base) or base.casefold() not in _CANONICAL or ";" in str(name):
            raise ValueError("AD so‘rovida ruxsat etilmagan atribut: " + clean_text(name, 80))
    for name in _FILTER_NAME.findall(query):
        if secret_name(name):
            raise ValueError("AD filtrida maxfiy atribut nomi bor.")


def _lookup(mapping, name):
    if not isinstance(mapping, Mapping):
        return None, None
    folded = name.casefold()
    for key in mapping:
        base, _, option = str(key).partition(";")
        if base.casefold() == folded:
            return mapping[key], option
    return None, None


def _text(value):
    if isinstance(value, bytes):
        value = value.decode("utf-8", "replace")
    return clean_text(value, 2048) if isinstance(value, str) else None


def normalise(entry) -> dict:
    """One search result entry as ``{"dn", "a", "raw", "counts", "partial"}`` with allow-listed, typed values only."""
    attributes = entry.get("attributes") if isinstance(entry.get("attributes"), Mapping) else {}
    raw_attributes = entry.get("raw_attributes")
    row = {"dn": _text(entry.get("dn")) or None, "a": {}, "raw": {}, "counts": {}, "partial": []}
    for name, kind in ATTRIBUTES.items():
        value, option = _lookup(attributes, name)
        if kind == "binary":
            raw, option = _lookup(raw_attributes, name)
            if raw is None and isinstance(value, (bytes, bytearray)):
                raw = [bytes(value)]
            if isinstance(raw, (bytes, bytearray)):
                raw = [bytes(raw)]
            if isinstance(raw, list) and raw and all(isinstance(item, (bytes, bytearray)) for item in raw):
                row["raw"][name] = [bytes(item) for item in raw[:LIST_LIMIT]]
                row["counts"][name] = len(raw)
            if option and option.lower().startswith("range=") and not option.endswith("-*"):
                row["partial"].append(name)
            continue
        if value is None:
            continue
        if option and option.lower().startswith("range=") and not option.endswith("-*"):
            row["partial"].append(name)
        if kind == "textlist":
            items = value if isinstance(value, list) else [value]
            texts = [text for text in (_text(item) for item in items) if text]
            row["counts"][name] = len(texts)
            row["a"][name] = texts[:LIST_LIMIT]
            continue
        if isinstance(value, list):
            if len(value) != 1:
                row["partial"].append(name)  # several values of a single-valued attribute: ambiguous, so unknown
                continue
            value = value[0]
        if kind == "interval":
            raw, _ = _lookup(raw_attributes, name)
            number = interval(raw[0]) if isinstance(raw, list) and len(raw) == 1 else None
            number = interval(value) if number is None else number
            if number is not None:
                row["a"][name] = number
        elif kind == "bool":
            flag = boolean(value)
            if flag is not None:
                row["a"][name] = flag
        elif kind == "int":
            if isinstance(value, datetime):
                value = int((value.astimezone(timezone.utc) - FILETIME_EPOCH).total_seconds() * 10_000_000) if value.tzinfo else None
            number = integer(value)
            if number is not None:
                row["a"][name] = number
        elif kind == "time":
            if isinstance(value, datetime):
                text = (value.astimezone(timezone.utc) if value.tzinfo else value.replace(tzinfo=timezone.utc)).strftime("%Y%m%d%H%M%S.0Z")
            else:
                text = _text(value)
            if text:
                row["a"][name] = text
        elif kind == "sid":
            sid = sid_text(value)
            if sid is None:
                raw, _ = _lookup(raw_attributes, name)
                sid = sid_text(raw[0]) if isinstance(raw, list) and len(raw) == 1 else None
            if sid is not None:
                row["a"][name] = sid
        else:
            text = _text(value)
            if text:
                row["a"][name] = text
    return row


class Reader:
    def __init__(self, connection, ldap3, gate: Callable[[], bool], deadline: float, *, max_queries=150, max_rows=20000):
        self.connection, self.ldap3, self.gate, self.deadline = connection, ldap3, gate, deadline
        self.queries_left, self.rows_left = max_queries, max_rows
        self.queries = 0

    def _stopped(self) -> bool:
        return not self.gate() or time.monotonic() >= self.deadline

    def search(self, base, query, attributes, *, scope="SUBTREE", limit=250, page=250, controls=None,
               on_row: Callable[[dict], None] | None = None) -> Result:
        """Run one bounded search. With ``on_row`` the rows are handed over one by one and not kept (``count`` still counts them)."""
        check_request(attributes, query)
        if scope not in SCOPES:
            raise ValueError("AD qidiruv doirasi noto‘g‘ri.")
        result = Result()
        ldap3, connection = self.ldap3, self.connection
        cookie, seen_cookies = None, set()
        paged = scope != "BASE"
        while result.count < limit:
            if self._stopped():
                result.truncated = True
                result.reason = result.reason or "Audit to‘xtatilgan yoki collector vaqti tugagan."
                break
            if self.queries_left <= 0 or self.rows_left <= 0:
                result.truncated = True
                result.outcome = "not_checked" if not result.count else result.outcome
                result.reason = "AD so‘rovlari soni yoki yozuvlar umumiy chegarasiga yetildi."
                break
            self.queries_left -= 1
            self.queries += 1
            size = 1 if scope == "BASE" else max(1, min(page, limit - result.count, self.rows_left))
            options = {"search_scope": getattr(ldap3, scope), "dereference_aliases": ldap3.DEREF_NEVER, "attributes": list(attributes),
                       "size_limit": 0 if paged else 2, "time_limit": max(1, min(5, int(self.deadline - time.monotonic())))}
            if paged:
                options.update(paged_size=size, paged_cookie=cookie)
            if controls:
                options["controls"] = controls
            result.pages += 1
            try:
                connection.search(base, query, **options)
            except Exception as error:  # a directory answer is classified, never allowed to stop the audit of the host
                name = type(error).__name__
                if any(token in name for token in _DENIED):
                    result.outcome, result.reason = "permission_denied", "Hisobning bu ma’lumotni o‘qishga ruxsati yetarli emas."
                elif "NoSuchObject" in name:
                    result.outcome, result.reason = "not_checked", "So‘ralgan katalog obyekti bu DCda topilmadi."
                elif "SizeLimit" in name or "TimeLimit" in name or "AdminLimit" in name:
                    result.truncated, result.reason = True, "Server o‘lcham yoki vaqt chegarasini qo‘lladi."
                else:
                    result.outcome, result.reason = "error", f"Katalog so‘rovi bajarilmadi ({name})."
                break
            response = connection.response if isinstance(connection.response, list) else []
            entries = [item for item in response if isinstance(item, Mapping) and item.get("type", "searchResEntry") == "searchResEntry"]
            result.referrals |= any(isinstance(item, Mapping) and item.get("type") == "searchResRef" for item in response)
            outcome = connection.result if isinstance(connection.result, Mapping) else {}
            code = outcome.get("result", 0)
            if code == 50:
                result.outcome, result.reason = "permission_denied", "Hisobning bu ma’lumotni o‘qishga ruxsati yetarli emas."
                break
            if code == 32:
                result.outcome, result.reason = "not_checked", "So‘ralgan katalog obyekti bu DCda topilmadi."
                break
            if code in (3, 4, 11):
                result.truncated, result.reason = True, "Server o‘lcham yoki vaqt chegarasini qo‘lladi."
            elif code not in (0, None):
                result.outcome, result.reason = "error", f"Katalog so‘rovi xato kodi bilan tugadi ({clean_text(code, 12)})."
                break
            taken = entries[:size]
            if len(entries) > size:
                result.truncated = True
            for entry in taken:
                row = normalise(entry)
                result.count += 1
                self.rows_left -= 1
                if on_row is not None:
                    on_row(row)
                else:
                    result.rows.append(row)
            controls_value = outcome.get("controls")
            control = controls_value.get(PAGED_CONTROL, {}) if isinstance(controls_value, Mapping) else {}
            value = control.get("value", {}) if isinstance(control, Mapping) else {}
            cookie = value.get("cookie") if isinstance(value, Mapping) else None
            if not paged or not cookie:
                cookie = None
                break
            key = bytes(cookie) if isinstance(cookie, (bytes, bytearray)) else str(cookie)
            if key in seen_cookies:  # a server that repeats a cookie would page forever
                result.truncated, result.reason = True, "Server sahifa belgisini takrorladi."
                break
            seen_cookies.add(key)
        if cookie:
            result.truncated = True
            result.reason = result.reason or "Natija chegaraga yetgani uchun to‘liq o‘qilmadi."
        if result.referrals:
            result.truncated = True  # referrals are never followed, so what they point to was not read
            result.reason = result.reason or "Katalog boshqa serverga yo‘naltirdi (yo‘naltirishlarga ergashilmaydi)."
        return result
