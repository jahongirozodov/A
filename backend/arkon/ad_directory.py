"""Read-only Active Directory directory collection for AD-001 ... AD-024 (TZ section 7).

One LDAPS connection that the collector already verified and bound is used for a fixed plan of bounded, paged, allow-listed searches
(``ad_reader.Reader``): RootDSE, the domain head, forest partitions, FSMO owners, sites and directory service agents, domain controller
accounts, trusts, replication neighbours, AD-integrated DNS zones, privileged groups with their nested members, OU delegations
(DACL only) and aggregates of the user and computer accounts. Everything is a *raw* check named ``AD-DIR-*`` with evidence method
``ldaps_directory``; ``ad_controls`` judges AD-001 ... AD-024 from those checks without any further connection.

Rules:

* Nothing is written, no referral is followed, no secret attribute is requested (``ad_reader.check_request``). A password hash, LAPS or gMSA
  password, key or recovery data is not on the allow-list, so it can neither be asked for nor stored.
* A section is ``observed`` only when its search finished without a limit being hit and answered with the objects a directory always
  has (the RootDSE, the domain head, users, computers, domain controllers, sites, OUs, groups). Truncated, denied, damaged, missing
  and *empty* answers give ``not_checked`` / ``permission_denied`` / ``error`` and ``complete: false``; the part that was read stays
  in the evidence. An empty answer is "not read", never "nothing there": the account may simply not see the objects. Only a list that
  may legitimately be empty (the trusts, once the container they live in was read) can be observed with zero entries. A privileged group
  with no members (an empty Schema Admins is normal) is read as empty only when this same read returned members for Domain Admins or
  Administrators (``membership_proven``); otherwise every empty group is "not read".
* Large account sets are aggregated while they stream in (counts, age buckets, bounded samples), so a snapshot never holds a whole
  directory. Counts are exact; samples are bounded and say so.
"""
from __future__ import annotations

import heapq
from datetime import datetime, timezone
from typing import Callable

from . import ad_values as v
from .ad_reader import Reader, escape_filter
from .ad_security_read import LEGACY_EXPIRY, OVERDUE_DAYS, SECURITY_TITLES, WINDOWS_EXPIRY, read_security
from .network import check, evidence

METHOD = "ldaps_directory"
TITLES = {
    "AD-DIR-ROOT": "Katalog xizmati metama’lumoti (RootDSE)", "AD-DIR-DOMAIN": "Domen obyekti", "AD-DIR-PARTITIONS": "Forest domenlari",
    "AD-DIR-FSMO": "FSMO rollari egalari", "AD-DIR-SITES": "Saytlar va katalog nusxalari", "AD-DIR-DCS": "Domen kontroller hisoblari",
    "AD-DIR-TRUSTS": "Domen trust obyektlari", "AD-DIR-REPLICATION": "Kiruvchi replikatsiya holati", "AD-DIR-DNS": "AD-integratsiyalangan DNS zonalari",
    "AD-DIR-PRIVILEGED": "Imtiyozli guruhlar a’zoligi", "AD-DIR-DELEGATION": "OU delegatsiyasi (DACL)", "AD-DIR-USERS": "Foydalanuvchi hisoblari (jamlanma)",
    "AD-DIR-COMPUTERS": "Kompyuter hisoblari (jamlanma)", "AD-DIR-GROUPS": "Guruhlar soni", **SECURITY_TITLES,
}
SECTION_IDS = tuple(TITLES)
EMPTY_ANSWER = ("Katalog bo‘sh yoki o‘qib bo‘lmaydigan javob qaytardi. Bunday obyektlar domenda doim bo‘ladi, shu sababli bu «yo‘q» degani emas: "
                "hisob ularni ko‘rmayotgan bo‘lishi mumkin. Ro‘yxat o‘qilmagan deb olinadi.")
EDGES = (30, 45, 60, 90, 120, 180, 270, 365, 730)  # inactivity thresholds (days) the stored age counts support
SAMPLE = 30           # entries kept per flag
DUPLICATE_KEYS = 60_000  # distinct display names / employee IDs / host names tracked while looking for duplicates
OLDEST = 100          # least recently used accounts kept
MAX_USERS = 50_000
MAX_COMPUTERS = 50_000
MAX_GROUPS = 100_000
MAX_MEMBERS = 3000    # members kept across all privileged groups
NODE_LIMIT = 1500     # members read of one group
MAX_DEPTH = 8
MAX_DELEGATIONS = 300
MAX_OUS = 3000
RESET_PASSWORD = "00299570-246d-11d0-a768-00aa006e0529"
MEMBER_PROPERTY = "bf9679c0-0de6-11d0-a285-00aa003049e2"
STANDARD_RIDS = {498, 512, 516, 519, 521}
STANDARD_SIDS = {"S-1-5-18", "S-1-5-32-544", "S-1-3-0", "S-1-5-10", "S-1-5-9"}

# (key, label, selector, scope). The selector is a SID, a domain RID, or ``("name", sAMAccountName)`` for a group that has no fixed RID.
# sAMAccountName is unique in a domain, so a name selects one group. The last three groups do not exist in every domain (DnsAdmins comes
# with the DNS server role, Key Admins and Enterprise Key Admins with the Windows Server 2016 schema): see ``SUPPLEMENTARY``.
PRIVILEGED = (
    ("administrators", "Administrators", "S-1-5-32-544", "builtin"), ("accountOperators", "Account Operators", "S-1-5-32-548", "builtin"),
    ("serverOperators", "Server Operators", "S-1-5-32-549", "builtin"), ("printOperators", "Print Operators", "S-1-5-32-550", "builtin"),
    ("backupOperators", "Backup Operators", "S-1-5-32-551", "builtin"), ("domainAdmins", "Domain Admins", 512, "domain"),
    ("schemaAdmins", "Schema Admins", 518, "root"), ("enterpriseAdmins", "Enterprise Admins", 519, "root"),
    ("groupPolicyCreatorOwners", "Group Policy Creator Owners", 520, "domain"),
    ("dnsAdmins", "DnsAdmins", ("name", "DnsAdmins"), "domain"), ("keyAdmins", "Key Admins", 526, "domain"),
    ("enterpriseKeyAdmins", "Enterprise Key Admins", 527, "root"),
)
SUPPLEMENTARY = frozenset({"dnsAdmins", "keyAdmins", "enterpriseKeyAdmins"})  # a group that is not found does not make the whole section incomplete
PRIMARY_GROUP_RIDS = (512, 518, 519, 520, 526, 527)  # global/universal groups an account can have as its primary group
NEVER_EMPTY = frozenset({"domainAdmins", "administrators"})  # a domain always has at least the built-in Administrator in these; zero members is "not read"
_ROOT = ["defaultNamingContext", "rootDomainNamingContext", "configurationNamingContext", "schemaNamingContext", "serverName", "dNSHostName",
         "domainFunctionality", "forestFunctionality", "domainControllerFunctionality"]
_ACCOUNT = ["sAMAccountName", "objectSid", "objectClass", "userAccountControl", "lastLogonTimestamp", "pwdLastSet", "whenCreated",
            "adminCount", "servicePrincipalName"]
_GROUP = ["sAMAccountName", "objectSid", "objectClass", "cn"]


def membership_proven(groups):
    """True when the membership search (``memberOf``) returned members for a group a domain always has members in (Domain Admins, Administrators):
    the search works for this account on this connection, so an empty answer for another group can be read as an empty group. Accounts found only
    through their primary group do not count: they come from another search. ``groups`` are the stored group records; the judgement is repeated
    on them wherever an empty group would be accepted."""
    return any(isinstance(item, dict) and item.get("applicable") and item.get("found") and item.get("complete") and item.get("key") in NEVER_EMPTY
               and isinstance(item.get("members"), list) and any(isinstance(member, dict) and not member.get("primary") for member in item["members"]) for item in groups)


def _record(row):
    return row if isinstance(row, dict) and isinstance(row.get("a"), dict) else None


def _kind(row):
    classes = {text.casefold() for text in row["a"].get("objectClass", [])}
    if "computer" in classes:
        return "computer"
    if "group" in classes:
        return "group"
    if "foreignsecurityprincipal" in classes:
        return "fsp"
    if "user" in classes:
        return "user"
    return "other"


def _activity(row, now):
    """(days since last activity, True when the account never logged on and the age is that of its creation); (None, False) when unknown."""
    stamp = v.filetime(row["a"].get("lastLogonTimestamp"))
    if stamp is not None:
        return v.age_days(stamp, now), False
    created = v.generalized_time(row["a"].get("whenCreated"))
    return (v.age_days(created, now), True) if created is not None else (None, False)


class Accounts:
    """Streaming aggregate of a user or computer scan: exact counts, cumulative inactivity counts, bounded samples."""

    FLAGS = ("pwdNeverExpires", "pwdNotRequired", "reversibleEncryption", "desOnly", "noPreauth", "unconstrainedDelegation",
             "constrainedDelegation", "constrainedToDc", "protocolTransition", "rbcd")

    def __init__(self, kind, now, dc_hosts=None):
        """``dc_hosts``: short host names of the domain controllers (None when the controllers were not read completely)."""
        self.kind, self.now, self.dc_hosts = kind, now, dc_hosts
        self.targets_truncated = 0  # accounts whose constrained-delegation target list is longer than the part kept (so not fully compared)
        self.total = self.enabled = self.disabled = self.unknown = self.service = self.dc = self.never = 0
        self.aged = {edge: 0 for edge in EDGES}
        self.never_aged = {edge: 0 for edge in EDGES}
        self.oldest: list = []
        self.flags = {name: {"count": 0, "service": 0, "samples": []} for name in self.FLAGS}
        self.os: dict[str, int] = {}
        self.duplicates: dict[str, list] = {}
        self.admin_count = {"count": 0, "samples": []}
        self.rbcd_unreadable = 0
        # LAPS expiry timestamps of the enabled, non-controller Windows computers. Only the *time* is read; a password attribute is never requested.
        self.laps = {"eligible": 0, "legacy": 0, "windows": 0, "covered": 0, "uncovered": 0, "unreadable": 0, "overdue": 0, "osUnknown": 0, "otherOs": 0,
                     "samples": [], "overdueAfterDays": OVERDUE_DAYS}
        self.duplicates_capped = False  # True once a key could not be tracked: duplicates beyond the cap may be missed
        self._seq = 0

    def add(self, row):
        row = _record(row)
        if row is None:
            return
        self.total += 1
        a = row["a"]
        uac = a.get("userAccountControl")
        sam = a.get("sAMAccountName")
        if type(uac) is not int or not sam or row["partial"] and "userAccountControl" in row["partial"]:
            self.unknown += 1
            return
        disabled = bool(uac & v.ACCOUNTDISABLE)
        if disabled:
            self.disabled += 1
            return
        self.enabled += 1
        is_dc = bool(uac & v.SERVER_TRUST_ACCOUNT)
        spn = row["counts"].get("servicePrincipalName", 0)
        service = self.kind == "user" and spn > 0
        sample = {"sam": sam, "sid": a.get("objectSid"), "service": service}
        if is_dc:
            self.dc += 1
        if service:
            self.service += 1
        if self.kind == "computer":
            name = a.get("operatingSystem") or "noma’lum"
            if name in self.os or len(self.os) < 40:
                self.os[name] = self.os.get(name, 0) + 1
            else:
                self.os["boshqa"] = self.os.get("boshqa", 0) + 1
        self._flag("pwdNeverExpires", bool(uac & v.DONT_EXPIRE_PASSWORD) and self.kind == "user", sample, service)
        self._flag("pwdNotRequired", bool(uac & v.PASSWD_NOTREQD), sample, service)
        self._flag("reversibleEncryption", bool(uac & v.ENCRYPTED_TEXT_PWD_ALLOWED), sample, service)
        self._flag("desOnly", bool(uac & v.USE_DES_KEY_ONLY), sample, service)
        self._flag("noPreauth", bool(uac & v.DONT_REQ_PREAUTH), sample, service)
        self._flag("unconstrainedDelegation", bool(uac & v.TRUSTED_FOR_DELEGATION) and not is_dc, sample, service)
        targets = a.get("msDS-AllowedToDelegateTo") or []
        self._flag("constrainedDelegation", bool(targets) and not is_dc, {**sample, "targets": targets[:3], "targetCount": row["counts"].get("msDS-AllowedToDelegateTo", 0)}, service)
        if targets and not is_dc and self.dc_hosts is not None:
            if row["counts"].get("msDS-AllowedToDelegateTo", 0) > len(targets):
                self.targets_truncated += 1
            hits = [target for target in targets if spn_host(target) in self.dc_hosts]
            self._flag("constrainedToDc", bool(hits), {**sample, "targets": hits[:3]}, service)
        self._flag("protocolTransition", bool(uac & v.TRUSTED_TO_AUTH_FOR_DELEGATION) and not is_dc, sample, service)
        raw = row["raw"].get("msDS-AllowedToActOnBehalfOfOtherIdentity")
        if raw:
            allowed = v.parse_rbcd(raw[0]) if len(raw) == 1 else None
            if allowed is None:
                self.rbcd_unreadable += 1
            elif allowed:
                self._flag("rbcd", True, {**sample, "allowedCount": len(allowed), "allowed": allowed[:3]}, service)
        if self.kind == "user" and a.get("adminCount") == 1:
            self.admin_count["count"] += 1
            if len(self.admin_count["samples"]) < 500:
                self.admin_count["samples"].append({"sam": sam, "sid": a.get("objectSid")})
        if self.kind == "computer" and not is_dc:
            self._laps(row, sample)
        if is_dc:
            return  # a domain controller is judged by AD-003 ... AD-010, not by the inactivity of its account
        days, never = _activity(row, self.now)
        if days is None:
            self.unknown += 1
            return
        if never:
            self.never += 1
        for edge in EDGES:
            if days >= edge:
                self.aged[edge] += 1
                self.never_aged[edge] += int(never)
        if days >= EDGES[0]:
            self._seq += 1
            item = (days, self._seq, {"sam": sam, "sid": a.get("objectSid"), "days": days, "never": never, "service": service})
            if len(self.oldest) < OLDEST:
                heapq.heappush(self.oldest, item)
            elif item[:2] > self.oldest[0][:2]:
                heapq.heapreplace(self.oldest, item)
        key = a.get("displayName") if self.kind == "user" else a.get("dNSHostName")
        if self.kind == "user" and a.get("employeeID"):
            self._duplicate("employeeID:" + a["employeeID"].casefold(), sam)
        if key:
            self._duplicate(("displayName:" if self.kind == "user" else "dNSHostName:") + key.casefold(), sam)

    def _laps(self, row, sample):
        a, laps = row["a"], self.laps
        os_name = a.get("operatingSystem")
        if not isinstance(os_name, str) or not os_name.strip():
            laps["osUnknown"] += 1
            return
        if "windows" not in os_name.casefold():
            laps["otherOs"] += 1  # LAPS manages Windows local administrators only
            return
        laps["eligible"] += 1
        if LEGACY_EXPIRY in row["partial"] or WINDOWS_EXPIRY in row["partial"]:
            laps["unreadable"] += 1
            return
        stamps = {name: v.filetime(a.get(name)) for name in (LEGACY_EXPIRY, WINDOWS_EXPIRY)}
        legacy, windows = stamps[LEGACY_EXPIRY], stamps[WINDOWS_EXPIRY]
        laps["legacy"] += int(legacy is not None)
        laps["windows"] += int(windows is not None)
        known = [stamp for stamp in (legacy, windows) if stamp is not None]
        if not known:
            laps["uncovered"] += 1
            if len(laps["samples"]) < SAMPLE:
                laps["samples"].append({"sam": sample["sam"], "sid": sample["sid"], "os": os_name})
            return
        laps["covered"] += 1
        if v.age_days(max(known), self.now) >= OVERDUE_DAYS:
            laps["overdue"] += 1

    def _flag(self, name, condition, sample, service):
        if not condition:
            return
        entry = self.flags[name]
        entry["count"] += 1
        entry["service"] += int(service)
        if len(entry["samples"]) < SAMPLE:
            entry["samples"].append(sample)

    def _duplicate(self, key, sam):
        if key in self.duplicates or len(self.duplicates) < DUPLICATE_KEYS:
            self.duplicates.setdefault(key, []).append(sam)
        else:
            self.duplicates_capped = True

    def details(self):
        duplicates = [{"key": key.partition(":")[0], "value": key.partition(":")[2], "accounts": names[:5], "count": len(names)}
                      for key, names in self.duplicates.items() if len(names) > 1]
        duplicates.sort(key=lambda item: (-item["count"], item["key"], item["value"]))
        result = {"total": self.total, "enabled": self.enabled, "disabled": self.disabled, "unknown": self.unknown, "neverLoggedOn": self.never,
                  "agedAtLeast": {str(edge): count for edge, count in self.aged.items()}, "edges": list(EDGES),
                  "neverAgedAtLeast": {str(edge): count for edge, count in self.never_aged.items()},
                  "oldest": [item[2] for item in sorted(self.oldest, reverse=True)], "flags": self.flags, "rbcdUnreadable": self.rbcd_unreadable,
                  "duplicateCount": len(duplicates), "duplicates": duplicates[:50], "duplicatesCapped": self.duplicates_capped, "domainControllers": self.dc,
                  "dcHostsKnown": self.dc_hosts is not None, "targetsTruncated": self.targets_truncated}
        if self.kind == "user":
            result["service"] = self.service
            result["adminCount"] = self.admin_count
        else:
            result["operatingSystems"] = dict(sorted(self.os.items(), key=lambda item: (-item[1], item[0]))[:40])
            result["laps"] = self.laps
        return result


def spn_host(target):
    """The short host name (lower case) of a service principal name such as ``cifs/host.domain:445/domain``; None when it has none."""
    host = str(target).partition("/")[2].partition("/")[0].partition(":")[0].split(".")[0].casefold()
    return host or None


def _rdn_is(dn, index, kind, value):
    rdn = v.dn_rdn(dn, index) if dn else None
    return rdn is not None and rdn[0] == kind and rdn[1].casefold() == value


class Collector:
    def __init__(self, connection, ldap3, ip, base_dn, gate: Callable[[], bool], deadline: float, now: datetime | None = None,
                 max_queries=600, max_rows=150_000):
        self.ip, self.base, self.ldap3, self.gate = ip, base_dn, ldap3, gate
        self.now = now or datetime.now(timezone.utc)
        self.reader = Reader(connection, ldap3, gate, deadline, max_queries=max_queries, max_rows=max_rows)
        self.checks: list[dict] = []
        self.sections: dict[str, dict] = {}
        self.config = self.schema = self.root_nc = self.domain_sid = None
        self.dc_hosts: set[str] | None = None  # short names of the domain controllers once their accounts were read completely

    # ---- output ------------------------------------------------------------------------------------------------------

    def emit(self, identifier, outcome, details, reason=""):
        body = {"section": identifier, **details}
        self.sections[identifier] = body
        self.checks.append(check(identifier, TITLES[identifier], outcome, evidence(METHOD, self.ip, body), reason))
        return body

    def finish(self, identifier, result, details, reason="", count=None):
        """One section from a finished search: observed only for a complete answer; otherwise the part that was read is kept, marked incomplete.

        ``count`` is the number of usable objects the section holds when the directory is known to always have some (users, computers,
        domain controllers, sites ...): zero is then an answer that was not read, not an answer of "nothing"."""
        if result.outcome != "observed":
            return self.emit(identifier, result.outcome, {**details, "complete": False}, result.reason or reason)
        if result.truncated:
            return self.emit(identifier, "not_checked", {**details, "complete": False}, result.reason or "Natija chegaraga yetdi; ro‘yxat to‘liq emas.")
        if count is not None and count < 1:
            return self.emit(identifier, "not_checked", {**details, "complete": False}, EMPTY_ANSWER)
        return self.emit(identifier, "observed", {**details, "complete": True}, reason)

    def unavailable(self, identifier, reason, outcome="not_checked"):
        return self.emit(identifier, outcome, {"complete": False}, reason)

    def _one(self, result):
        return result.rows[0] if result.outcome == "observed" and not result.truncated and len(result.rows) == 1 and _record(result.rows[0]) else None

    def _single(self, identifier, result, text):
        """The one row of a base search; None after the section was stored as not read (denied, truncated, empty or ambiguous)."""
        row = self._one(result)
        if row is None:
            if result.outcome != "observed" or result.truncated:
                self.finish(identifier, result, {}, text)
            else:
                self.emit(identifier, "not_checked", {"complete": False}, f"{text} Katalog {len(result.rows)} ta yozuv qaytardi (bitta kutilgan); o‘qilmagan deb olinadi.")
        return row

    # ---- plan --------------------------------------------------------------------------------------------------------

    def run(self):
        self.root()
        self.domain()
        self.partitions()
        self.fsmo()
        self.sites()
        self.domain_controllers()
        self.trusts()
        self.replication()
        self.dns()
        self.privileged()
        self.delegation()
        self.accounts("AD-DIR-USERS", "user", "(&(objectCategory=person)(objectClass=user))", MAX_USERS,
                      _ACCOUNT + ["displayName", "employeeID", "msDS-AllowedToDelegateTo", "msDS-AllowedToActOnBehalfOfOtherIdentity"])
        self.accounts("AD-DIR-COMPUTERS", "computer", "(objectCategory=computer)", MAX_COMPUTERS,
                      _ACCOUNT + ["dNSHostName", "operatingSystem", "msDS-AllowedToDelegateTo", "msDS-AllowedToActOnBehalfOfOtherIdentity",
                                  LEGACY_EXPIRY, WINDOWS_EXPIRY])
        self.groups()
        read_security(self)
        return self.checks

    def root(self):
        result = self.reader.search("", "(objectClass=*)", _ROOT, scope="BASE")
        row = self._single("AD-DIR-ROOT", result, "RootDSE yagona yozuv sifatida o‘qilmadi.")
        if row is None:
            return
        a = row["a"]
        names = {name: (a[name] if v.split_dn(a.get(name)) else None)
                 for name in ("defaultNamingContext", "rootDomainNamingContext", "configurationNamingContext", "schemaNamingContext")}
        details = {**names, "dnsHostName": a.get("dNSHostName"), "serverName": a.get("serverName"),
                   **{name: a.get(name) for name in ("domainFunctionality", "forestFunctionality", "domainControllerFunctionality")}}
        if not (names["defaultNamingContext"] and names["configurationNamingContext"] and names["schemaNamingContext"]):
            self.emit("AD-DIR-ROOT", "not_checked", {**details, "complete": False}, "RootDSE da domen, konfiguratsiya yoki sxema nomlar konteksti yo‘q yoki yaroqsiz.")
            return
        self.config, self.schema = names["configurationNamingContext"], names["schemaNamingContext"]
        self.root_nc = names["rootDomainNamingContext"]
        self.emit("AD-DIR-ROOT", "observed", {**details, "complete": True})

    def domain(self):
        result = self.reader.search(self.base, "(objectClass=*)", ["name", "objectSid", "msDS-Behavior-Version", "fSMORoleOwner"], scope="BASE")
        row = self._single("AD-DIR-DOMAIN", result, "Domen obyekti yagona yozuv sifatida o‘qilmadi.")
        if row is None:
            return
        a = row["a"]
        sid, dns = a.get("objectSid"), v.dn_domain(self.base)
        if not sid or dns is None:
            self.emit("AD-DIR-DOMAIN", "not_checked", {"complete": False}, "Domen SID yoki nomi yaroqsiz.")
            return
        self.domain_sid = sid
        self.emit("AD-DIR-DOMAIN", "observed", {"dn": self.base, "name": a.get("name"), "sid": sid, "dnsName": dns, "level": a.get("msDS-Behavior-Version"),
                                                "pdcOwner": a.get("fSMORoleOwner"), "complete": True})

    def partitions(self):
        if not self.config:
            return self.unavailable("AD-DIR-PARTITIONS", "Konfiguratsiya nomlar konteksti noma’lum (RootDSE o‘qilmadi).")
        result = self.reader.search("CN=Partitions," + self.config, "(&(objectClass=crossRef)(systemFlags:1.2.840.113556.1.4.803:=2))",
                                    ["nCName", "dnsRoot", "nETBIOSName", "systemFlags"], scope="LEVEL", limit=500)
        domains = [{"nc": row["a"].get("nCName"), "dnsRoot": row["a"].get("dnsRoot"), "netbios": row["a"].get("nETBIOSName")}
                   for row in map(_record, result.rows) if row and row["a"].get("nCName") and row["a"].get("dnsRoot")]
        details = {"domains": domains, "count": len(domains)}
        if result.complete and len(domains) != len(result.rows):
            self.emit("AD-DIR-PARTITIONS", "not_checked", {**details, "complete": False}, "Ba’zi bo‘lim yozuvlarida nCName yoki dnsRoot yo‘q.")
            return
        self.finish("AD-DIR-PARTITIONS", result, details, count=len(domains))

    def fsmo(self):
        if not self.config or not self.schema:
            return self.unavailable("AD-DIR-FSMO", "Konfiguratsiya yoki sxema nomlar konteksti noma’lum (RootDSE o‘qilmadi).")
        heads = {"pdc": self.base, "rid": "CN=RID Manager$,CN=System," + self.base, "infrastructure": "CN=Infrastructure," + self.base,
                 "naming": "CN=Partitions," + self.config, "schema": self.schema}
        roles, unread, outcomes = {}, [], []
        for role, base in heads.items():
            result = self.reader.search(base, "(objectClass=*)", ["fSMORoleOwner"], scope="BASE")
            row = self._one(result)
            owner = row["a"].get("fSMORoleOwner") if row else None
            if owner and v.split_dn(owner):
                roles[role] = owner
            else:
                roles[role] = None
                unread.append(role)
                outcomes.append((result.outcome, result.reason))
        details = {"roles": roles, "unread": unread}
        if not unread:
            self.emit("AD-DIR-FSMO", "observed", {**details, "complete": True})
            return
        outcome = next((item[0] for item in outcomes if item[0] in {"permission_denied", "error"}), "not_checked")
        reason = next((item[1] for item in outcomes if item[1]), "") or "FSMO egasi yozilmagan."
        self.emit("AD-DIR-FSMO", outcome, {**details, "complete": False}, "Quyidagi FSMO rollari o‘qilmadi: " + ", ".join(unread) + ". " + reason)

    def sites(self):
        if not self.config:
            return self.unavailable("AD-DIR-SITES", "Konfiguratsiya nomlar konteksti noma’lum (RootDSE o‘qilmadi).")
        base = "CN=Sites," + self.config
        agents = self.reader.search(base, "(objectClass=nTDSDSA)", ["options", "msDS-Behavior-Version"], limit=500)
        servers = self.reader.search(base, "(objectClass=server)", ["dNSHostName", "serverReference"], limit=500)
        names = self.reader.search(base, "(objectClass=site)", ["cn"], scope="LEVEL", limit=500)
        by_server = {}
        for row in map(_record, servers.rows):
            if row and row["dn"] and v.dn_key(row["dn"]):
                by_server[v.dn_key(row["dn"])] = row
        dsas, invalid = [], 0
        for row in map(_record, agents.rows):
            ntds = row["dn"] if row else None
            server_dn = v.dn_parent(ntds) if ntds else None
            site = v.dn_rdn(server_dn, 2) if server_dn else None
            shape = server_dn and _rdn_is(server_dn, 1, "cn", "servers") and _rdn_is(server_dn, 3, "cn", "sites")
            if not row or not shape or not site or not _rdn_is(ntds, 0, "cn", "ntds settings"):
                invalid += 1
                continue
            server = by_server.get(v.dn_key(server_dn))
            options = row["a"].get("options")
            dsas.append({"ntds": ntds, "server": server_dn, "site": site[1], "dns": server["a"].get("dNSHostName") if server else None,
                         "computer": server["a"].get("serverReference") if server else None,
                         "gc": bool(options & 1) if type(options) is int else None})
        site_names = sorted({row["a"].get("cn") for row in map(_record, names.rows) if row and row["a"].get("cn")})
        details = {"dsas": dsas, "sites": site_names, "invalid": invalid}
        failed = next((r for r in (agents, servers, names) if r.outcome != "observed"), None)
        if failed is not None:
            self.emit("AD-DIR-SITES", failed.outcome, {**details, "complete": False}, failed.reason)
        elif agents.truncated or servers.truncated or names.truncated or invalid:
            reason = "Natija chegaraga yetdi." if (agents.truncated or servers.truncated or names.truncated) else "Ba’zi nTDSDSA yozuvlarining DN shakli kutilganidan farq qiladi."
            self.emit("AD-DIR-SITES", "not_checked", {**details, "complete": False}, reason)
        elif not dsas or not site_names:
            self.emit("AD-DIR-SITES", "not_checked", {**details, "complete": False}, EMPTY_ANSWER)
        else:
            self.emit("AD-DIR-SITES", "observed", {**details, "complete": True})

    def domain_controllers(self):
        result = self.reader.search(self.base, "(&(objectCategory=computer)(userAccountControl:1.2.840.113556.1.4.803:=8192))",
                                    ["sAMAccountName", "dNSHostName", "operatingSystem", "operatingSystemVersion", "userAccountControl", "whenCreated",
                                     "lastLogonTimestamp", "objectSid"], limit=250)
        dcs, invalid = [], 0
        for row in map(_record, result.rows):
            a = row["a"] if row else {}
            uac = a.get("userAccountControl")
            if not row or not row["dn"] or type(uac) is not int or not a.get("sAMAccountName"):
                invalid += 1
                continue
            logon = v.filetime(a.get("lastLogonTimestamp"))
            dcs.append({"dn": row["dn"], "sam": a["sAMAccountName"], "dns": a.get("dNSHostName"), "os": a.get("operatingSystem"),
                        "osVersion": a.get("operatingSystemVersion"), "uac": uac, "rodc": bool(uac & v.PARTIAL_SECRETS_ACCOUNT),
                        "disabled": bool(uac & v.ACCOUNTDISABLE), "sid": a.get("objectSid"), "lastLogon": v.iso(logon)})
        details = {"dcs": dcs, "count": len(dcs), "invalid": invalid}
        if result.outcome == "observed" and not result.truncated and invalid:
            self.emit("AD-DIR-DCS", "not_checked", {**details, "complete": False}, "Ba’zi DC yozuvlarida nom yoki hisob bayrog‘i yaroqsiz.")
            return
        section = self.finish("AD-DIR-DCS", result, details, count=len(dcs))
        if section["complete"]:
            self.dc_hosts = {name for item in dcs for name in ((item["dns"] or "").split(".")[0].casefold(), item["sam"].rstrip("$").casefold()) if name}

    def trusts(self):
        # No trust is a legitimate answer, so an empty list proves nothing by itself: the container the trust objects live in must have
        # been read first (the answer then comes from a directory that showed us the place where a trust would be).
        container = self.reader.search("CN=System," + self.base, "(objectClass=*)", ["cn"], scope="BASE")
        if self._one(container) is None:
            outcome = container.outcome if container.outcome in {"permission_denied", "error"} else "not_checked"
            self.emit("AD-DIR-TRUSTS", outcome, {"trusts": [], "count": 0, "invalid": 0, "complete": False},
                      container.reason or "CN=System konteyneri o‘qilmadi; trust obyektlari bor-yo‘qligini baholab bo‘lmaydi.")
            return
        result = self.reader.search("CN=System," + self.base, "(objectClass=trustedDomain)",
                                    ["trustPartner", "flatName", "trustDirection", "trustType", "trustAttributes", "securityIdentifier", "whenChanged"],
                                    scope="LEVEL", limit=250)
        rows, invalid = [], 0
        for row in map(_record, result.rows):
            a = row["a"] if row else {}
            direction, kind = a.get("trustDirection"), a.get("trustType")
            if not row or not a.get("trustPartner") or direction not in (0, 1, 2, 3) or type(kind) is not int:
                invalid += 1
                continue
            rows.append({"partner": a["trustPartner"], "flat": a.get("flatName"), "direction": direction, "type": kind,
                         "attributes": a.get("trustAttributes", 0) if type(a.get("trustAttributes", 0)) is int else None,
                         "sid": a.get("securityIdentifier"), "changed": a.get("whenChanged")})
        details = {"trusts": rows, "count": len(rows), "invalid": invalid}
        if result.outcome == "observed" and not result.truncated and invalid:
            self.emit("AD-DIR-TRUSTS", "not_checked", {**details, "complete": False}, "Ba’zi trust yozuvlari yaroqsiz (sherik nomi yoki yo‘nalishi noaniq).")
            return
        self.finish("AD-DIR-TRUSTS", result, details)

    def replication(self):
        heads = [("domain", self.base)] + ([("configuration", self.config), ("schema", self.schema)] if self.config and self.schema else [])
        neighbors, complete, problems = [], bool(self.config and self.schema), []
        contexts: dict[str, int | None] = {name: None for name, _base in heads}  # neighbours returned per naming context; None when the context was not read
        for name, base in heads:
            result = self.reader.search(base, "(objectClass=*)", ["msDS-NCReplInboundNeighbors"], scope="BASE")
            row = self._one(result)
            if row is None:
                complete = False
                problems.append(f"{name}: {result.reason or 'yozuv o‘qilmadi'}")
                continue
            values = row["a"].get("msDS-NCReplInboundNeighbors")
            contexts[name] = 0
            if not values:
                continue
            if row["counts"].get("msDS-NCReplInboundNeighbors", 0) != len(values):
                complete = False
                problems.append(f"{name}: sheriklar ro‘yxati chegaraga yetdi")
            parsed = v.parse_replication_neighbors(values)
            if parsed is None:
                complete = False
                problems.append(f"{name}: replikatsiya yozuvi yaroqsiz")
                continue
            contexts[name] = len(parsed)
            neighbors.extend({"context": name, "nc": item["pszNamingContext"], "source": item["pszSourceDsaDN"], "address": item["pszSourceDsaAddress"],
                              "lastSuccess": item["ftimeLastSyncSuccess"], "lastAttempt": item["ftimeLastSyncAttempt"],
                              "result": item["dwLastSyncResult"], "failures": item["cNumConsecutiveSyncFailures"]} for item in parsed)
        details = {"neighbors": neighbors[:200], "count": len(neighbors), "contexts": contexts}
        if complete:
            self.emit("AD-DIR-REPLICATION", "observed", {**details, "complete": True})
        else:
            self.emit("AD-DIR-REPLICATION", "not_checked", {**details, "complete": False}, "Replikatsiya holati to‘liq o‘qilmadi: " + "; ".join(problems or ["nomlar konteksti noma’lum"]) + ".")

    def dns(self):
        roots = [("domain", "CN=MicrosoftDNS,DC=DomainDnsZones," + self.base)]
        if self.root_nc and v.split_dn(self.root_nc):
            roots.append(("forest", "CN=MicrosoftDNS,DC=ForestDnsZones," + self.root_nc))
        zones, complete, problems, outcomes = [], True, [], []
        for partition, base in roots:
            result = self.reader.search(base, "(objectClass=dnsZone)", ["name", "dnsProperty"], scope="LEVEL", limit=2000)
            if result.outcome != "observed" or result.truncated:
                complete = False
                outcomes.append(result.outcome)
                problems.append(f"{partition}: {result.reason or 'zonalar to‘liq o‘qilmadi'}")
            for row in map(_record, result.rows):
                name = row["a"].get("name") if row else None
                if not name or name.startswith(".."):
                    continue
                mode = v.parse_dns_zone_update(row["raw"].get("dnsProperty"))
                zones.append({"name": name, "partition": partition, "update": v.ZONE_UPDATE.get(mode) if mode is not None else None})
        details = {"zones": zones, "count": len(zones)}
        if complete and zones:
            self.emit("AD-DIR-DNS", "observed", {**details, "complete": True})
        else:
            outcome = "permission_denied" if "permission_denied" in outcomes else "not_checked"
            self.emit("AD-DIR-DNS", outcome, {**details, "complete": False}, "DNS zonalari to‘liq o‘qilmadi: " + "; ".join(problems or ["AD-integratsiyalangan zona topilmadi"]) + ".")

    # ---- privileged groups -------------------------------------------------------------------------------------------

    def _member(self, row, path, primary=False):
        a, kind = row["a"], _kind(row)
        uac = a.get("userAccountControl")
        days, never = _activity(row, self.now) if kind in {"user", "computer"} else (None, False)
        return {"kind": kind, "sam": a.get("sAMAccountName") or a.get("cn"), "sid": a.get("objectSid"), "dn": row["dn"],
                "uac": uac if type(uac) is int else None, "days": days, "never": never,
                "service": kind == "user" and row["counts"].get("servicePrincipalName", 0) > 0, "path": path, "primary": primary}

    def _group(self, key, label, selector, scope):
        base = {"key": key, "label": label, "sid": None, "dn": None, "members": [], "complete": False, "applicable": True, "found": False, "nested": 0, "cycle": False,
                "absent": False, "supplementary": key in SUPPLEMENTARY}
        root_here = bool(self.root_nc) and v.dn_key(self.root_nc) == v.dn_key(self.base)
        if scope == "root" and not root_here:
            return {**base, "applicable": False, "reason": "Bu guruh faqat forest ildiz domenida bo‘ladi; shu DC orqali o‘qilmaydi."}
        if isinstance(selector, tuple):
            sid, condition = None, f"(sAMAccountName={escape_filter(selector[1])})"
        elif isinstance(selector, int):
            if not self.domain_sid:
                return {**base, "reason": "Domen SID noma’lum; guruh topilmadi."}
            sid = f"{self.domain_sid}-{selector}"
            condition = f"(objectSid={v.sid_filter(sid)})"
        else:
            sid = selector
            condition = f"(objectSid={v.sid_filter(sid)})"
        base["sid"] = sid
        found = self.reader.search(self.base, f"(&(objectClass=group){condition})", _GROUP, limit=2, page=2)
        row = self._one(found)
        if row is None:
            reason = found.reason or ("Guruh topilmadi." if not found.rows else "Bir nechta guruh topildi; xulosa chiqarilmadi.")
            # ``absent``: the directory answered cleanly and has no such group. Only the supplementary groups may be missing from a domain.
            absent = found.outcome == "observed" and not found.truncated and not found.rows
            return {**base, "reason": reason, "outcome": found.outcome if found.outcome != "observed" else "not_checked", "absent": absent,
                    "supplementary": key in SUPPLEMENTARY}
        base.update(found=True, dn=row["dn"], name=row["a"].get("sAMAccountName") or label)
        members, complete = base["members"], True
        visited = {v.dn_key(row["dn"])}
        queue = [(row["dn"], base["name"], [])]
        while queue:
            node_dn, node_name, path = queue.pop(0)
            if len(path) >= MAX_DEPTH:
                complete = False
                continue
            result = self.reader.search(self.base, f"(memberOf={escape_filter(node_dn)})", _ACCOUNT + ["cn"], limit=NODE_LIMIT, page=500)
            if result.outcome != "observed" or result.truncated:
                complete = False
            for item in map(_record, result.rows):
                if item is None:
                    continue
                member = self._member(item, path + [node_name])
                if len(members) >= MAX_MEMBERS:
                    complete = False
                    break
                members.append(member)
                if member["kind"] == "group":
                    child = v.dn_key(item["dn"])
                    base["nested"] += 1
                    if child in visited:
                        base["cycle"] = True
                    elif child:
                        visited.add(child)
                        queue.append((item["dn"], member["sam"] or "guruh", path + [node_name]))
            if len(members) >= MAX_MEMBERS:
                break
        if isinstance(selector, int) and selector in PRIMARY_GROUP_RIDS:
            primary = self.reader.search(self.base, f"(&(objectCategory=person)(primaryGroupID={selector}))", _ACCOUNT + ["cn"], limit=NODE_LIMIT, page=500)
            if primary.outcome != "observed" or primary.truncated:
                complete = False
            for item in map(_record, primary.rows):
                if item is not None and len(members) < MAX_MEMBERS:
                    members.append(self._member(item, [base["name"]], True))
                elif item is not None:
                    complete = False
        if complete and key in NEVER_EMPTY and not members:
            # The built-in Administrator is always in these groups. A clean but empty answer means the members were not visible to this account.
            complete = False
            base.update(reason=f"{label} guruhidan birorta a’zo qaytmadi. Bu guruhda doim a’zo bo‘ladi, shu sababli a’zolar ko‘rinmayotgan bo‘lishi mumkin; bo‘sh guruh deb olinmaydi.",
                        outcome="not_checked")
        base["complete"] = complete
        return base

    def privileged(self):
        groups = [self._group(*item) for item in PRIVILEGED]
        proven = membership_proven(groups)
        for item in groups:
            if item["applicable"] and item["found"] and item["complete"] and not item["members"] and not proven:
                # An empty group is "nothing there" only when this same read did return the members of a group that always has some. Without
                # that proof the empty answer may be the account's blindness to the membership attributes, not an empty group.
                item.update(complete=False, outcome="not_checked", reason=f"{item['label']} guruhidan birorta a’zo qaytmadi va shu o‘qishda a’zolik boshqa guruhlar (Domain Admins, Administrators) "
                            "bilan tasdiqlanmadi. Bo‘sh javob guruhning bo‘shligini isbotlamaydi: hisob a’zolikni ko‘rmayotgan bo‘lishi mumkin; bo‘sh guruh deb olinmaydi.")
        # A supplementary group the directory cleanly reports as absent stays in the list as not read (no control passes on it), but it does
        # not hide the groups that were read.
        unread = [item["label"] for item in groups if item["applicable"] and not item["complete"] and not (item["supplementary"] and item["absent"])]
        details = {"groups": groups, "domainSid": self.domain_sid, "membershipProven": proven, "absent": [item["label"] for item in groups if item["applicable"] and item["absent"] and item["supplementary"]]}
        if unread:
            outcome = next((item.get("outcome") for item in groups if item.get("outcome") in {"permission_denied", "error"}), "not_checked")
            self.emit("AD-DIR-PRIVILEGED", outcome, {**details, "complete": False}, "Quyidagi guruhlar to‘liq o‘qilmadi: " + ", ".join(unread) + ".")
        else:
            self.emit("AD-DIR-PRIVILEGED", "observed", {**details, "complete": True})

    # ---- OU delegation -----------------------------------------------------------------------------------------------

    @staticmethod
    def _rights(ace):
        mask, kind = ace["mask"], ace.get("objectType")
        labels = []
        if mask & v.GENERIC_ALL or mask & 0xF01FF == 0xF01FF:
            return ["To‘liq nazorat"]
        if mask & v.GENERIC_WRITE:
            labels.append("Barcha yozish huquqlari")
        if mask & v.WRITE_DACL:
            labels.append("Ruxsatlarni o‘zgartirish (WriteDACL)")
        if mask & v.WRITE_OWNER:
            labels.append("Egalikni olish (WriteOwner)")
        if mask & v.WRITE_PROPERTY:
            labels.append("Barcha xususiyatlarni yozish" if not kind else ("Guruh a’zoligini yozish" if kind == MEMBER_PROPERTY else f"Xususiyat yozish ({kind})"))
        if mask & v.CONTROL_ACCESS:
            labels.append("Barcha kengaytirilgan huquqlar" if not kind else ("Parolni tiklash" if kind == RESET_PASSWORD else f"Kengaytirilgan huquq ({kind})"))
        if mask & (v.CREATE_CHILD | v.DELETE_CHILD):
            labels.append("Ichki obyektlarni yaratish/o‘chirish" if not kind else f"Ichki obyekt turini yaratish/o‘chirish ({kind})")
        if mask & v.DELETE:
            labels.append("Obyektni o‘chirish")
        return labels

    def delegation(self):
        try:
            from ldap3.protocol.microsoft import security_descriptor_control
            control = security_descriptor_control(sdflags=0x04)
        except Exception:
            return self.unavailable("AD-DIR-DELEGATION", "DACL-only SD bayrog‘i boshqaruvi (ldap3) mavjud emas; OU delegatsiyasi o‘qilmadi.")
        counts = {"ous": 0, "unreadable": 0, "invalid": 0}
        delegations, total, trustees = [], [0], set()

        def one(row):
            record = _record(row)
            if record is None:
                return
            counts["ous"] += 1
            raw = record["raw"].get("nTSecurityDescriptor")
            if not raw or len(raw) != 1:
                counts["unreadable"] += 1
                return
            try:
                descriptor = v.parse_security_descriptor(raw[0])
            except ValueError:
                counts["invalid"] += 1
                return
            if not descriptor.get("daclPresent"):
                counts["unreadable"] += 1
                return
            per_trustee: dict[str, list] = {}
            for ace in descriptor["aces"]:
                if not ace.get("supported") or ace["type"] not in (v.ACE_ALLOW, v.ACE_ALLOW_OBJECT) or ace["flags"] & v.ACE_INHERITED:
                    continue
                sid = ace["sid"]
                if sid in STANDARD_SIDS or (sid.startswith("S-1-5-21-") and v.sid_rid(sid) in STANDARD_RIDS and len(sid.split("-")) >= 8):
                    continue
                for label in self._rights(ace):
                    per_trustee.setdefault(sid, [])
                    if label not in per_trustee[sid]:
                        per_trustee[sid].append(label)
            for sid, rights in per_trustee.items():
                total[0] += 1
                trustees.add(sid)
                if len(delegations) < MAX_DELEGATIONS:
                    delegations.append({"ou": record["dn"], "sid": sid, "rights": rights[:8], "broad": v.is_broad(sid)})

        result = self.reader.search(self.base, "(objectClass=organizationalUnit)", ["nTSecurityDescriptor"], limit=MAX_OUS, page=500, controls=[control], on_row=one)
        names = self._names(sorted(trustees)[:60]) if result.outcome == "observed" and trustees else {}
        details = {**counts, "delegations": delegations, "delegationCount": total[0], "trustees": {sid: names.get(sid) or v.well_known(sid) for sid in sorted(trustees)[:60]}}
        if result.outcome == "observed" and counts["ous"] and counts["unreadable"] == counts["ous"]:
            self.emit("AD-DIR-DELEGATION", "permission_denied", {**details, "complete": False},
                      "OU xavfsizlik deskriptori (DACL) o‘qilmadi: hisobda nTSecurityDescriptor o‘qish huquqi yo‘q yoki server uni qaytarmadi.")
            return
        if result.outcome == "observed" and not result.truncated and (counts["unreadable"] or counts["invalid"]):
            self.emit("AD-DIR-DELEGATION", "not_checked", {**details, "complete": False}, "Ba’zi OU lar uchun DACL o‘qilmadi yoki yaroqsiz.")
            return
        self.finish("AD-DIR-DELEGATION", result, details, count=counts["ous"])

    def _names(self, sids):
        names = {}
        for index in range(0, len(sids), 10):
            chunk = sids[index:index + 10]
            query = "(|" + "".join(f"(objectSid={v.sid_filter(sid)})" for sid in chunk) + ")"
            result = self.reader.search(self.base, query, ["sAMAccountName", "objectSid", "objectClass"], limit=20, page=20)
            for row in map(_record, result.rows):
                if row and row["a"].get("objectSid") in chunk and row["a"].get("sAMAccountName"):
                    names[row["a"]["objectSid"]] = row["a"]["sAMAccountName"]
        return names

    # ---- aggregates --------------------------------------------------------------------------------------------------

    def accounts(self, identifier, kind, query, limit, attributes):
        aggregate = Accounts(kind, self.now, self.dc_hosts)
        result = self.reader.search(self.base, query, attributes, limit=limit, page=1000, on_row=aggregate.add)
        self.finish(identifier, result, aggregate.details(), count=aggregate.total)

    def groups(self):
        counter = {"total": 0}

        def count(_row):
            counter["total"] += 1

        result = self.reader.search(self.base, "(objectClass=group)", ["cn"], limit=MAX_GROUPS, page=1000, on_row=count)
        self.finish("AD-DIR-GROUPS", result, {"total": counter["total"]}, count=counter["total"])


def collect_directory(connection, ldap3, ip, base_dn, gate, deadline, now=None, **limits):
    """The raw ``AD-DIR-*`` checks of one domain controller, plus a limitation text for the collector result."""
    collector = Collector(connection, ldap3, ip, base_dn, gate, deadline, now, **limits)
    checks = collector.run()
    return checks, collector.reader.queries
