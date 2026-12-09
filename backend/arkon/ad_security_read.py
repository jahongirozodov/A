"""Read-only directory sections for AD-031 ... AD-040, AD-042 and AD-043: password settings objects, Kerberos encryption types, AD CS templates, the LAPS
schema and Group Policy containers (TZ section 8, 8.1).

They run on the connection and the budget of ``ad_directory.Collector`` (one verified LDAPS bind, ``ad_reader.Reader``) and are stored the same way, as
raw ``AD-DIR-*`` checks with the method ``ldaps_directory``; ``ad_security_controls`` judges them without any further connection.

Rules (the same as ``ad_directory``):

* Nothing is written, no referral is followed and no secret attribute is requested: ``ad_reader.check_request`` refuses it. The only LAPS attributes are
  the two *expiry-time* attributes; a LAPS password, a key, a hash or a ticket is never asked for. No Kerberos ticket is requested and no certificate
  is enrolled: only the objects that *describe* a policy or a template are read.
* A section is ``observed`` with ``complete: true`` only when every search finished without a limit and every object had the fields the judgement
  needs. Truncated, denied, damaged and missing answers give ``not_checked`` / ``permission_denied`` / ``error`` and ``complete: false``; what was read
  stays in the evidence. A container a domain always has (the GPO container) that answers with nothing is "not read", never "empty". A list that may be
  legitimately empty (password settings objects, certificate authorities) is "empty" only after the container that would hold it was read.
* Whether an attribute that is absent is "not set" or "not readable" is not something an LDAP answer says. Where that matters (the effective password
  settings object of an account, the LAPS expiry of a computer) the section keeps the distinction out of the pass: absence is "not visible".
"""
from __future__ import annotations

from . import ad_values as v
from .ad_reader import escape_filter

SECURITY_TITLES = {
    "AD-DIR-PSO": "Maxsus parol siyosatlari obyektlari (PSO)",
    "AD-DIR-KERBEROS": "Kerberos shifrlash turlari va krbtgt hisobi",
    "AD-DIR-ADCS": "AD CS: sertifikat markazlari va shablonlar",
    "AD-DIR-LAPS": "LAPS sxemasi (parol atributlari o‘qilmaydi)",
    "AD-DIR-GPO": "Guruh siyosati obyektlari va ulanishlari",
}
PSO_FIELDS = {"msDS-MinimumPasswordLength": "minLength", "msDS-PasswordHistoryLength": "history", "msDS-PasswordComplexityEnabled": "complexity",
              "msDS-PasswordReversibleEncryptionEnabled": "reversible", "msDS-MaximumPasswordAge": "maxAge", "msDS-MinimumPasswordAge": "minAge",
              "msDS-LockoutThreshold": "lockoutThreshold", "msDS-LockoutDuration": "lockoutDuration", "msDS-LockoutObservationWindow": "lockoutWindow",
              "msDS-PasswordSettingsPrecedence": "precedence"}
LEGACY_EXPIRY, WINDOWS_EXPIRY = "ms-Mcs-AdmPwdExpirationTime", "msLAPS-PasswordExpirationTime"
OVERDUE_DAYS = 7  # a LAPS password that expired this long ago has not been rotated by the client
MAX_PSOS = 500
MAX_APPLIES = 20
MAX_PRIVILEGED_LISTED = 200
MAX_SERVICE_SAMPLES = 30
MAX_TEMPLATES = 500
MAX_CAS = 100
MAX_GPOS = 2000
MAX_GPO_LISTED = 500
MAX_LINK_POINTS = 5000
MAX_OUS = 3000
# Extended rights and OIDs (MS-ADTS 5.1.3.2.1 and the Certificate Services OID arc). A right that is named by another GUID is not an enrolment right.
ENROLL_RIGHT = "0e10c968-78fb-11d2-90d4-00805f689b19"
CLIENT_AUTH_EKUS = {"1.3.6.1.5.5.7.3.2": "Client Authentication", "1.3.6.1.5.2.3.4": "PKINIT Client Authentication", "1.3.6.1.4.1.311.20.2.2": "Smart Card Logon"}
ANY_PURPOSE_EKU = "2.5.29.37.0"
CERTIFICATE_REQUEST_AGENT_EKU = "1.3.6.1.4.1.311.20.2.1"
CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT = 0x1
CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT_ALT_NAME = 0x00010000
CT_FLAG_PEND_ALL_REQUESTS = 0x2  # msPKI-Enrollment-Flag: certificate manager approval
CT_FLAG_NO_SECURITY_EXTENSION = 0x00080000
# Principals that hold template rights in every deployment and are not what the ESC patterns are about.
_STANDARD_SIDS = {"S-1-5-18", "S-1-5-32-544", "S-1-3-0", "S-1-5-10", "S-1-5-9"}
_STANDARD_RIDS = {498, 512, 516, 517, 519, 521, 526, 527}
_KERBEROS_ACCOUNT = ["sAMAccountName", "objectSid", "userAccountControl", "msDS-SupportedEncryptionTypes"]


def _record(row):
    return row if isinstance(row, dict) and isinstance(row.get("a"), dict) else None


def _worst(results):
    """The outcome of the least successful search: a denial or an error outranks a limit."""
    for name in ("permission_denied", "error"):
        if any(item.outcome == name for item in results):
            return name
    return "not_checked"


def _incomplete(c, identifier, details, results, problems, fallback):
    reason = next((item.reason for item in results if item.reason), "") or fallback
    c.emit(identifier, _worst(results), {**details, "complete": False}, reason + (" " + "; ".join(problems) + "." if problems else ""))


# ---- AD-031, AD-032: password settings objects -----------------------------------------------------------------------

def _pso_row(row):
    a = row["a"]
    values = {key: a.get(name) for name, key in PSO_FIELDS.items()}
    applies = a.get("msDS-PSOAppliesTo") or []
    count = row["counts"].get("msDS-PSOAppliesTo", 0)
    return {"name": a.get("cn"), "dn": row["dn"], **values, "appliesTo": applies[:MAX_APPLIES], "appliesCount": count,
            "appliesTruncated": count > len(applies[:MAX_APPLIES]), "unknown": sorted(key for key, value in values.items() if value is None)}


def _effective_pso(c, psos_complete, count):
    """The password settings object the directory reports for each privileged account (``msDS-ResultantPSO``), or why that was not read."""
    if psos_complete and count == 0:
        return {"read": False, "reason": "no_pso", "accounts": [], "total": 0}
    groups = (c.sections.get("AD-DIR-PRIVILEGED") or {}).get("groups")
    if not isinstance(groups, list):
        return {"read": False, "reason": "privileged_unread", "accounts": [], "total": 0}
    privileged = {}
    for group in groups:
        for member in (group.get("members") or []) if isinstance(group, dict) else []:
            if isinstance(member, dict) and member.get("kind") == "user" and v.sid_text(member.get("sid")) and not (type(member.get("uac")) is int and member["uac"] & v.ACCOUNTDISABLE):
                privileged.setdefault(member["sid"], member.get("sam"))
    if not privileged:
        return {"read": False, "reason": "no_privileged_users", "accounts": [], "total": 0}
    seen = {}

    def one(row):
        record = _record(row)
        if record is not None and record["a"].get("objectSid"):
            seen[record["a"]["objectSid"]] = record["a"].get("msDS-ResultantPSO")

    result = c.reader.search(c.base, "(&(objectCategory=person)(objectClass=user)(adminCount=1))", ["sAMAccountName", "objectSid", "msDS-ResultantPSO"],
                             limit=20000, page=1000, on_row=one)
    accounts = [{"sam": sam, "sid": sid, "seen": sid in seen, "resultantPso": seen.get(sid)} for sid, sam in sorted(privileged.items(), key=lambda item: str(item[1]).casefold())]
    return {"read": result.complete, "reason": "" if result.complete else (result.reason or "adminCount=1 hisoblari to‘liq o‘qilmadi."), "total": len(accounts),
            "accounts": accounts[:MAX_PRIVILEGED_LISTED], "notSeen": sum(1 for item in accounts if not item["seen"])}


def password_settings(c):
    container = "CN=Password Settings Container,CN=System," + c.base
    probe = c.reader.search(container, "(objectClass=*)", ["cn"], scope="BASE")
    if c._one(probe) is None:
        outcome = probe.outcome if probe.outcome in {"permission_denied", "error"} else "not_checked"
        c.emit("AD-DIR-PSO", outcome, {"psos": [], "count": 0, "invalid": 0, "complete": False},
               (probe.reason or "Password Settings Container o‘qilmadi.") + " Bu konteyner odatda faqat Domain Admins uchun ochiq: «PSO yo‘q» deb olinmaydi.")
        return
    result = c.reader.search(container, "(objectClass=msDS-PasswordSettings)", ["cn", *PSO_FIELDS, "msDS-PSOAppliesTo"], scope="LEVEL", limit=MAX_PSOS)
    rows, invalid = [], 0
    for item in map(_record, result.rows):
        precedence = item["a"].get("msDS-PasswordSettingsPrecedence") if item else None
        if item is None or not item["dn"] or not item["a"].get("cn") or type(precedence) is not int or precedence < 1:
            invalid += 1
            continue
        rows.append(_pso_row(item))
    rows.sort(key=lambda row: (row["precedence"], row["name"].casefold()))
    precedences = [row["precedence"] for row in rows]
    details = {"psos": rows, "count": len(rows), "invalid": invalid, "duplicatePrecedence": len(set(precedences)) != len(precedences)}
    ok = result.outcome == "observed" and not result.truncated
    if ok and not invalid:
        details["effective"] = _effective_pso(c, True, len(rows))
        c.emit("AD-DIR-PSO", "observed", {**details, "complete": True})
        return
    details["effective"] = {"read": False, "reason": "psos_incomplete", "accounts": [], "total": 0}
    _incomplete(c, "AD-DIR-PSO", details, [result], ["Ba’zi PSO yozuvlarida nom yoki ustuvorlik yaroqsiz"] if ok and invalid else [],
                "PSO ro‘yxati to‘liq o‘qilmadi.")


# ---- AD-035: Kerberos ------------------------------------------------------------------------------------------------

class _Services:
    """Streaming count of the enabled accounts that have a service principal name, by the Kerberos encryption types they allow."""

    def __init__(self):
        self.total = self.unknown = 0
        self.classes = {name: 0 for name in ("default", "des", "rc4_only", "aes_and_rc4", "aes_only")}
        self.samples = {"des": [], "rc4_only": []}

    def add(self, row):
        record = _record(row)
        if record is None:
            return
        a = record["a"]
        uac, sam = a.get("userAccountControl"), a.get("sAMAccountName")
        if type(uac) is not int or not sam or record["partial"]:
            self.unknown += 1
            return
        if uac & v.ACCOUNTDISABLE:
            return
        self.total += 1
        kind = v.etype_class(a.get("msDS-SupportedEncryptionTypes")) if "msDS-SupportedEncryptionTypes" not in record["partial"] else None
        if kind is None:
            self.unknown += 1
            return
        self.classes[kind] += 1
        if kind in self.samples and len(self.samples[kind]) < MAX_SERVICE_SAMPLES:
            self.samples[kind].append({"sam": sam, "sid": a.get("objectSid"), "etypes": a.get("msDS-SupportedEncryptionTypes")})

    def details(self):
        return {"total": self.total, "unknown": self.unknown, "classes": self.classes, "samples": self.samples}


def _account_row(row):
    a = row["a"]
    value = a.get("msDS-SupportedEncryptionTypes")
    kind = v.etype_class(value) if "msDS-SupportedEncryptionTypes" not in row["partial"] else None
    return {"sam": a.get("sAMAccountName"), "sid": a.get("objectSid"), "etypes": value, "class": kind}


def kerberos(c):
    results, problems = [], []
    krbtgt = c.reader.search(c.base, "(&(objectCategory=person)(objectClass=user)(sAMAccountName=krbtgt))",
                             [*_KERBEROS_ACCOUNT, "pwdLastSet", "whenCreated"], limit=3, page=3)
    results.append(krbtgt)
    account = None
    if krbtgt.outcome == "observed" and not krbtgt.truncated and len(krbtgt.rows) == 1 and _record(krbtgt.rows[0]):
        a = krbtgt.rows[0]["a"]
        rid_ok = c.domain_sid is None or a.get("objectSid") == f"{c.domain_sid}-502"
        stamp = v.filetime(a.get("pwdLastSet"))
        if rid_ok and stamp is not None and type(a.get("userAccountControl")) is int:
            account = {**_account_row(krbtgt.rows[0]), "pwdLastSet": v.iso(stamp), "ageDays": v.age_days(stamp, c.now), "disabled": bool(a["userAccountControl"] & v.ACCOUNTDISABLE)}
    if account is None:
        problems.append("krbtgt hisobi bitta, yaroqli yozuv sifatida (RID 502, parol o‘zgargan vaqti bilan) o‘qilmadi")
    dcs = c.reader.search(c.base, "(&(objectCategory=computer)(userAccountControl:1.2.840.113556.1.4.803:=8192))", [*_KERBEROS_ACCOUNT, "dNSHostName"], limit=250)
    results.append(dcs)
    controllers = [{**_account_row(row), "dns": row["a"].get("dNSHostName")} for row in map(_record, dcs.rows) if row and row["a"].get("sAMAccountName")]
    if dcs.outcome == "observed" and not dcs.truncated and (not controllers or len(controllers) != len(dcs.rows)):
        problems.append("domen kontrollerlari hisoblari o‘qilmadi yoki ba’zilari yaroqsiz")
    services = _Services()
    spn = c.reader.search(c.base, "(&(objectCategory=person)(objectClass=user)(servicePrincipalName=*))", [*_KERBEROS_ACCOUNT, "servicePrincipalName"],
                          limit=50_000, page=1000, on_row=services.add)
    results.append(spn)
    details = {"krbtgt": account, "controllers": controllers, "services": services.details()}
    if all(item.outcome == "observed" and not item.truncated for item in results) and not problems:
        c.emit("AD-DIR-KERBEROS", "observed", {**details, "complete": True})
        return
    _incomplete(c, "AD-DIR-KERBEROS", details, [item for item in results if item.outcome != "observed" or item.truncated], problems, "Kerberos ma’lumotlari to‘liq o‘qilmadi.")


# ---- AD-039: AD CS ---------------------------------------------------------------------------------------------------

def _template_acl(raw):
    """Who can enrol or write to a template, from its DACL: ``{"broadEnroll", "broadWrite", "otherEnroll", "otherWrite", "denies"}`` (SIDs); None when the descriptor is damaged."""
    if not raw or len(raw) != 1:
        return None
    try:
        descriptor = v.parse_security_descriptor(raw[0])
    except ValueError:
        return None
    if not descriptor.get("daclPresent"):
        return None
    enroll, write, denies = {}, {}, 0
    if descriptor.get("nullDacl"):
        enroll["S-1-1-0"] = write["S-1-1-0"] = True  # an empty (NULL) DACL grants Everyone full access
    for ace in descriptor["aces"]:
        if not ace.get("supported"):
            continue
        if ace["type"] in (v.ACE_DENY, v.ACE_DENY_OBJECT):
            denies += 1
            continue
        sid, mask, kind = ace["sid"], ace["mask"], ace.get("objectType")
        if sid in _STANDARD_SIDS or (sid.startswith("S-1-5-21-") and len(sid.split("-")) >= 8 and v.sid_rid(sid) in _STANDARD_RIDS):
            continue
        if mask & v.GENERIC_ALL or mask & 0xF01FF == 0xF01FF:
            enroll[sid] = write[sid] = True
            continue
        if mask & v.CONTROL_ACCESS and (kind is None or kind.casefold() == ENROLL_RIGHT):
            enroll[sid] = True
        if mask & (v.GENERIC_WRITE | v.WRITE_DACL | v.WRITE_OWNER | v.WRITE_PROPERTY):
            write[sid] = True
    split = lambda found: ([sid for sid in sorted(found) if v.is_broad(sid)], len([sid for sid in found if not v.is_broad(sid)]))
    (broad_enroll, other_enroll), (broad_write, other_write) = split(enroll), split(write)
    return {"broadEnroll": broad_enroll, "broadWrite": broad_write, "otherEnroll": other_enroll, "otherWrite": other_write, "denies": denies}


def _eku_class(oids):
    """``no_eku`` (a template without extended key usage is valid for any purpose), ``any_purpose``, ``client_auth`` or ``other``."""
    if not oids:
        return "no_eku"
    if ANY_PURPOSE_EKU in oids:
        return "any_purpose"
    if any(oid in CLIENT_AUTH_EKUS for oid in oids):
        return "client_auth"
    return "other"


def _template(row, published):
    a = row["a"]
    ekus = a.get("pKIExtendedKeyUsage") or []
    policies = a.get("msPKI-Certificate-Application-Policy") or []
    oids = list(dict.fromkeys([*ekus, *policies]))
    name_flag, enroll_flag = a.get("msPKI-Certificate-Name-Flag"), a.get("msPKI-Enrollment-Flag")
    unknown = [name for name in ("msPKI-Certificate-Name-Flag", "msPKI-Enrollment-Flag", "msPKI-RA-Signature", "msPKI-Template-Schema-Version") if type(a.get(name)) is not int]
    return {"name": a.get("cn"), "displayName": a.get("displayName"), "dn": row["dn"], "schemaVersion": a.get("msPKI-Template-Schema-Version"), "nameFlag": name_flag,
            "enrollFlag": enroll_flag, "raSignatures": a.get("msPKI-RA-Signature"), "privateKeyFlag": a.get("msPKI-Private-Key-Flag"), "eku": oids[:20],
            "ekuCount": len(oids), "ekuClass": _eku_class(oids), "agentEku": CERTIFICATE_REQUEST_AGENT_EKU in oids,
            "enrolleeSuppliesSubject": bool(name_flag & CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT) if type(name_flag) is int else None,
            "managerApproval": bool(enroll_flag & CT_FLAG_PEND_ALL_REQUESTS) if type(enroll_flag) is int else None,
            "noSecurityExtension": bool(enroll_flag & CT_FLAG_NO_SECURITY_EXTENSION) if type(enroll_flag) is int else None,
            "published": a.get("cn") in published if published is not None and a.get("cn") else None,
            "publishedBy": sorted(published.get(a.get("cn"), []))[:10] if published is not None and a.get("cn") else [], "unknown": unknown}


def adcs(c):
    if not c.config:
        return c.unavailable("AD-DIR-ADCS", "Konfiguratsiya nomlar konteksti noma’lum (RootDSE o‘qilmadi).")
    try:
        from ldap3.protocol.microsoft import security_descriptor_control
        control = security_descriptor_control(sdflags=0x04)
    except Exception:
        return c.unavailable("AD-DIR-ADCS", "DACL-only SD bayrog‘i boshqaruvi (ldap3) mavjud emas; AD CS shablonlari o‘qilmadi.")
    pki = "CN=Public Key Services,CN=Services," + c.config
    services = c.reader.search("CN=Enrollment Services," + pki, "(objectClass=pKIEnrollmentService)", ["cn", "dNSHostName", "certificateTemplates"], scope="LEVEL", limit=MAX_CAS)
    probe = c.reader.search("CN=Enrollment Services," + pki, "(objectClass=*)", ["cn"], scope="BASE")
    if c._one(probe) is None:
        outcome = probe.outcome if probe.outcome in {"permission_denied", "error"} else "not_checked"
        c.emit("AD-DIR-ADCS", outcome, {"cas": [], "caCount": 0, "templates": [], "templateCount": 0, "complete": False},
               (probe.reason or "Enrollment Services konteyneri o‘qilmadi.") + " AD CS bor-yo‘qligini baholab bo‘lmaydi.")
        return
    cas, published, invalid = [], {}, 0
    for row in map(_record, services.rows):
        a = row["a"] if row else {}
        if not row or not row["dn"] or not a.get("cn"):
            invalid += 1
            continue
        names = a.get("certificateTemplates") or []
        cas.append({"name": a["cn"], "dns": a.get("dNSHostName"), "templates": names[:100], "templateCount": row["counts"].get("certificateTemplates", 0)})
        if row["counts"].get("certificateTemplates", 0) > len(names):
            invalid += 1  # a truncated publication list could hide a published template
        for name in names:
            published.setdefault(name, []).append(a["cn"])
    details = {"cas": cas, "caCount": len(cas), "invalid": invalid, "templates": [], "templateCount": 0, "templatesInvalid": 0, "aclUnreadable": 0, "complete": False}
    if services.outcome != "observed" or services.truncated or invalid:
        _incomplete(c, "AD-DIR-ADCS", details, [services], ["Ba’zi CA yozuvlari yaroqsiz yoki shablonlar ro‘yxati qisqargan"] if invalid and services.outcome == "observed" else [],
                    "Sertifikat markazlari to‘liq o‘qilmadi.")
        return
    if not cas:
        c.emit("AD-DIR-ADCS", "observed", {**details, "complete": True})
        return
    attributes = ["cn", "displayName", "flags", "msPKI-Certificate-Name-Flag", "msPKI-Enrollment-Flag", "msPKI-Private-Key-Flag", "msPKI-RA-Signature",
                  "msPKI-Template-Schema-Version", "pKIExtendedKeyUsage", "msPKI-Certificate-Application-Policy", "nTSecurityDescriptor"]
    result = c.reader.search("CN=Certificate Templates," + pki, "(objectClass=pKICertificateTemplate)", attributes, scope="LEVEL", limit=MAX_TEMPLATES, controls=[control])
    templates, bad, unreadable, trustees = [], 0, 0, set()
    for row in map(_record, result.rows):
        if row is None or not row["dn"] or not row["a"].get("cn"):
            bad += 1
            continue
        item = _template(row, published)
        acl = _template_acl(row["raw"].get("nTSecurityDescriptor"))
        item["acl"] = acl
        if acl is None:
            unreadable += 1
        else:
            trustees.update(acl["broadEnroll"] + acl["broadWrite"])
        if item["unknown"]:
            bad += 1
        templates.append(item)
    templates.sort(key=lambda item: item["name"].casefold())
    details.update(templates=templates, templateCount=len(templates), templatesInvalid=bad, aclUnreadable=unreadable,
                   trustees={sid: v.well_known(sid) for sid in sorted(trustees)[:60]})
    if result.outcome == "observed" and not result.truncated and not bad and not unreadable and templates:
        c.emit("AD-DIR-ADCS", "observed", {**details, "complete": True})
        return
    problems = []
    if result.outcome == "observed" and not result.truncated:
        if not templates:
            problems.append("CA bor, lekin bitta ham shablon qaytmadi (shablonlar konteyneri bo‘sh yoki hisobga ko‘rinmaydi)")
        if bad:
            problems.append("ba’zi shablonlarning bayroqlari yoki versiyasi o‘qilmadi")
        if unreadable:
            problems.append(f"{unreadable} ta shablonning DACL qismi o‘qilmadi yoki yaroqsiz")
    outcome = "permission_denied" if result.outcome == "observed" and templates and unreadable == len(templates) else None
    if outcome:
        c.emit("AD-DIR-ADCS", outcome, {**details, "complete": False}, "Shablonlarning xavfsizlik deskriptori (DACL) o‘qilmadi: hisobda nTSecurityDescriptor o‘qish huquqi yo‘q yoki server uni qaytarmadi.")
        return
    _incomplete(c, "AD-DIR-ADCS", details, [result], problems, "Sertifikat shablonlari to‘liq o‘qilmadi.")


# ---- AD-040: the LAPS schema -----------------------------------------------------------------------------------------

def laps_schema(c):
    if not c.schema:
        return c.unavailable("AD-DIR-LAPS", "Sxema nomlar konteksti noma’lum (RootDSE o‘qilmadi).")
    wanted = ("pwdLastSet", LEGACY_EXPIRY, WINDOWS_EXPIRY)
    query = "(&(objectClass=attributeSchema)(|" + "".join(f"(lDAPDisplayName={escape_filter(name)})" for name in wanted) + "))"
    result = c.reader.search(c.schema, query, ["lDAPDisplayName"], scope="LEVEL", limit=10)
    names = {row["a"].get("lDAPDisplayName", "").casefold() for row in map(_record, result.rows) if row}
    if result.outcome != "observed" or result.truncated:
        return c.emit("AD-DIR-LAPS", result.outcome if result.outcome != "observed" else "not_checked", {"complete": False},
                      result.reason or "Sxema atributlari to‘liq o‘qilmadi.")
    if "pwdlastset" not in names:
        # The schema answered without even an attribute every domain has: the account does not see the schema, so "no LAPS attribute" is not a finding.
        return c.emit("AD-DIR-LAPS", "not_checked", {"complete": False}, "Sxema o‘qildi, lekin har doim bor atribut (pwdLastSet) ham qaytmadi; sxema hisobga ko‘rinmayapti. "
                      "LAPS atributlari «yo‘q» deb olinmaydi.")
    c.emit("AD-DIR-LAPS", "observed", {"legacySchema": LEGACY_EXPIRY.casefold() in names, "windowsSchema": WINDOWS_EXPIRY.casefold() in names, "complete": True})


# ---- AD-042, AD-043: Group Policy containers -------------------------------------------------------------------------

def _gpo_row(row):
    a = row["a"]
    guid = v.gpo_guid(a.get("cn"))
    version = a.get("versionNumber")
    flags = a.get("flags")
    return {"guid": guid, "name": a.get("displayName"), "dn": row["dn"], "path": a.get("gPCFileSysPath"), "flags": flags if type(flags) is int else None,
            "computerDisabled": bool(flags & 2) if type(flags) is int else None, "userDisabled": bool(flags & 1) if type(flags) is int else None,
            "userVersion": version >> 16 if type(version) is int and version >= 0 else None, "computerVersion": version & 0xFFFF if type(version) is int and version >= 0 else None,
            "wmiFilter": a.get("gPCWQLFilter"), "machineExtensions": bool(a.get("gPCMachineExtensionNames")), "userExtensions": bool(a.get("gPCUserExtensionNames")),
            "changed": a.get("whenChanged")}


def group_policy(c):
    policies = c.reader.search("CN=Policies,CN=System," + c.base, "(objectClass=groupPolicyContainer)",
                               ["cn", "displayName", "gPCFileSysPath", "flags", "versionNumber", "gPCMachineExtensionNames", "gPCUserExtensionNames", "gPCWQLFilter", "whenChanged"],
                               scope="LEVEL", limit=MAX_GPOS, page=500)
    rows, invalid = [], 0
    for row in map(_record, policies.rows):
        if row is None or not row["dn"] or v.gpo_guid(row["a"].get("cn")) is None or not row["a"].get("displayName"):
            invalid += 1
            continue
        rows.append(_gpo_row(row))
    points, link_results, bad_links, link_count = [], [], 0, [0]

    def collect(kind):
        def one(row):
            nonlocal bad_links
            record = _record(row)
            if record is None or not record["dn"]:
                return
            links = v.parse_gplink(record["a"].get("gPLink", ""))
            if links is None:
                bad_links += 1
                return
            options = record["a"].get("gPOptions")
            link_count[0] += len(links)
            if links and len(points) < MAX_LINK_POINTS:
                points.append({"container": record["dn"], "kind": kind, "blockInheritance": bool(options & 1) if type(options) is int else None, "links": links[:50]})
        return one

    head = c.reader.search(c.base, "(objectClass=*)", ["gPLink", "gPOptions"], scope="BASE")
    link_results.append(head)
    if head.outcome == "observed" and not head.truncated and len(head.rows) == 1:
        collect("domain")(head.rows[0])
    else:
        bad_links += 1
    ous = c.reader.search(c.base, "(&(objectClass=organizationalUnit)(gPLink=*))", ["gPLink", "gPOptions"], limit=MAX_OUS, page=500, on_row=collect("ou"))
    link_results.append(ous)
    if c.config:
        sites = c.reader.search("CN=Sites," + c.config, "(&(objectClass=site)(gPLink=*))", ["gPLink", "gPOptions"], limit=500, on_row=collect("site"))
        link_results.append(sites)
    known = {row["guid"] for row in rows}
    linked = {link["guid"] for point in points for link in point["links"]}
    broken = sorted({link["guid"] for point in points for link in point["links"] if link["guid"] not in known})
    counts, enabled = {}, set()
    for point in points:
        for link in point["links"]:
            counts[link["guid"]] = counts.get(link["guid"], 0) + 1
            if not link["disabled"]:
                enabled.add(link["guid"])
    for row in rows:
        row["linkCount"], row["linkedEnabled"] = counts.get(row["guid"], 0), row["guid"] in enabled
    details = {"count": len(rows), "invalid": invalid, "gpos": rows[:MAX_GPO_LISTED], "gposTruncatedList": len(rows) > MAX_GPO_LISTED, "linkPoints": points, "linkCount": link_count[0],
               "malformedLinks": bad_links, "unlinked": sorted(known - linked)[:100], "unlinkedCount": len(known - linked), "brokenLinks": broken[:100]}
    ok = policies.outcome == "observed" and not policies.truncated and all(item.outcome == "observed" and not item.truncated for item in link_results)
    if ok and not invalid and not bad_links and rows:
        c.emit("AD-DIR-GPO", "observed", {**details, "complete": True})
        return
    if policies.outcome == "observed" and not policies.truncated and not rows and not invalid:
        from .ad_directory import EMPTY_ANSWER
        c.emit("AD-DIR-GPO", "not_checked", {**details, "complete": False}, EMPTY_ANSWER)
        return
    problems = []
    if invalid:
        problems.append(f"{invalid} ta GPO yozuvida nom yoki GUID yaroqsiz")
    if bad_links:
        problems.append("ba’zi gPLink qiymatlari yaroqsiz yoki o‘qilmadi")
    _incomplete(c, "AD-DIR-GPO", details, [item for item in [policies, *link_results] if item.outcome != "observed" or item.truncated], problems, "Guruh siyosati obyektlari to‘liq o‘qilmadi.")


STEPS = (("AD-DIR-PSO", password_settings), ("AD-DIR-KERBEROS", kerberos), ("AD-DIR-ADCS", adcs), ("AD-DIR-LAPS", laps_schema), ("AD-DIR-GPO", group_policy))


def read_security(c):
    """Run every section of this module on the collector ``c``; an unexpected failure of one becomes that section's ``error`` and never stops the others."""
    for identifier, step in STEPS:
        try:
            step(c)
        except Exception as error:  # a directory answer of an unexpected shape must not erase the sections already read
            c.emit(identifier, "error", {"complete": False}, f"Bo‘limni o‘qishda kutilmagan xato ({type(error).__name__}); natija baholanmadi.")
