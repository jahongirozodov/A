"""A small in-memory directory that answers LDAP searches the way ``ldap3`` returns them (``get_info=NONE``, ``auto_range=False``).

The directory evaluates real filters (AND, OR, NOT, equality, presence and the bit-AND matching rule), scopes and paging, returns
only the attributes a search asked for, and records every search so tests can assert what was requested. Secret attributes can be
stored on entries to prove they are never requested or stored. Nothing here talks to a network.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import re
import struct
import uuid

from backend.arkon import ad_values as v

NOW = datetime(2026, 12, 9, 12, 0, tzinfo=timezone.utc)
BASE = "DC=corp,DC=example,DC=test"
CONFIG = "CN=Configuration," + BASE
SCHEMA = "CN=Schema," + CONFIG
DOMAIN_SID = "S-1-5-21-111-222-333"
SECRET_VALUES = {"unicodePwd": "LDAP-SECRET-UNICODEPWD", "ms-Mcs-AdmPwd": "LAPS-SECRET-LEGACY", "msLAPS-Password": "LAPS-SECRET-NEW",
                 "msDS-ManagedPassword": "GMSA-SECRET", "supplementalCredentials": "SUPPLEMENTAL-SECRET", "ntPwdHistory": "HISTORY-SECRET"}
CONTROL_PAGED = "1.2.840.113556.1.4.319"


class LDAPInsufficientAccessRightsResult(Exception):
    pass


class LDAPNoSuchObjectResult(Exception):
    pass


def ticks(days_ago, now=NOW):
    moment = now - timedelta(days=days_ago)
    return int((moment - v.FILETIME_EPOCH).total_seconds() * 10_000_000)


def when(days_ago, now=NOW):
    return (now - timedelta(days=days_ago)).strftime("%Y%m%d%H%M%S.0Z")


def sid_bytes(sid):
    parts = sid.split("-")
    subs = [int(item) for item in parts[3:]]
    return bytes((1, len(subs))) + int(parts[2]).to_bytes(6, "big") + b"".join(item.to_bytes(4, "little") for item in subs)


def make_descriptor(aces, owner="S-1-5-32-544"):
    """A self-relative security descriptor: ``aces`` is ``[(type, flags, mask, sid, object_type_guid_or_None)]``."""
    body = b""
    for ace_type, flags, mask, sid, object_type in aces:
        sid_raw = sid_bytes(sid)
        if ace_type in (5, 6):
            object_flags = 1 if object_type else 0
            guid = uuid.UUID(object_type).bytes_le if object_type else b""
            content = struct.pack("<II", mask, object_flags) + guid + sid_raw
        else:
            content = struct.pack("<I", mask) + sid_raw
        body += struct.pack("<BBH", ace_type, flags, 4 + len(content)) + content
    acl = struct.pack("<BBHHH", 2, 0, 8 + len(body), len(aces), 0) + body
    owner_raw = sid_bytes(owner)
    dacl_offset = 20
    owner_offset = dacl_offset + len(acl)
    header = struct.pack("<BBHIIII", 1, 0, 0x8000 | 0x4, owner_offset, 0, 0, dacl_offset)
    return header + acl + owner_raw


def neighbor_xml(context, source, failures=0, result=0, success="2026-12-09T11:55:00Z"):
    return (f"<DS_REPL_NEIGHBOR><pszNamingContext>{context}</pszNamingContext><pszSourceDsaDN>{source}</pszSourceDsaDN>"
            f"<pszSourceDsaAddress>dc02.corp.example.test</pszSourceDsaAddress><ftimeLastSyncSuccess>{success}</ftimeLastSyncSuccess>"
            f"<ftimeLastSyncAttempt>{success}</ftimeLastSyncAttempt><dwLastSyncResult>{result}</dwLastSyncResult>"
            f"<cNumConsecutiveSyncFailures>{failures}</cNumConsecutiveSyncFailures></DS_REPL_NEIGHBOR>")


# ---- filters ---------------------------------------------------------------------------------------------------------

def _parse(text):
    position = 0

    def node():
        nonlocal position
        if text[position] != "(":
            raise ValueError("filter: '(' expected")
        position += 1
        mark = text[position]
        if mark in "&|":
            position += 1
            items = []
            while text[position] == "(":
                items.append(node())
            if text[position] != ")":
                raise ValueError("filter: ')' expected")
            position += 1
            return (mark, items)
        if mark == "!":
            position += 1
            item = node()
            position += 1
            return ("!", item)
        end = text.index(")", position)
        body = text[position:end]
        position = end + 1
        return ("item", body)

    result = node()
    if position != len(text):
        raise ValueError("filter: trailing text")
    return result


def _unescape(value):
    return re.sub(rb"\\([0-9a-fA-F]{2})", lambda match: bytes([int(match.group(1), 16)]), value.encode("utf-8"))


def _values(entry, name):
    for key, value in entry["attrs"].items():
        if key.casefold() == name.casefold():
            return value if isinstance(value, list) else [value]
    return []


def _matches(node, entry):
    kind, content = node
    if kind == "&":
        return all(_matches(item, entry) for item in content)
    if kind == "|":
        return any(_matches(item, entry) for item in content)
    if kind == "!":
        return not _matches(content, entry)
    found = re.fullmatch(r"([A-Za-z0-9-]+)(?::([0-9.]+):)?=(.*)", content)
    if not found:
        raise ValueError("filter item: " + content)
    name, rule, value = found.groups()
    values = _values(entry, name)
    if value == "*":
        return bool(values)
    raw = _unescape(value)
    if rule == "1.2.840.113556.1.4.803":
        return any(isinstance(item, int) and item & int(raw) == int(raw) for item in values)
    if name.casefold() == "objectsid":
        wanted = v.sid_from_bytes(raw)
        return wanted is not None and any(str(item).upper() == wanted for item in values)
    wanted = raw.decode("utf-8").casefold()
    if name.casefold() == "objectcategory":  # a server resolves a class name to the class object DN
        return any(str(item).casefold() == wanted or (v.dn_rdn(str(item)) or ("", ""))[1].casefold() == wanted for item in values)
    return any(str(item).casefold() == wanted for item in values)


class Entry(dict):
    pass


class Directory:
    def __init__(self):
        self.entries: list[dict] = []

    def add(self, dn, classes=(), raw=None, **attrs):
        entry = {"dn": dn, "attrs": {"objectClass": list(classes), **attrs}, "raw": raw or {}}
        self.entries.append(entry)
        return entry

    def select(self, base, query, scope):
        tree = _parse(query)
        key = v.dn_key(base) if base else ""
        chosen = []
        for entry in self.entries:
            dn_key = v.dn_key(entry["dn"]) if entry["dn"] else ""
            if scope == "BASE":
                inside = dn_key == key
            elif scope == "LEVEL":
                parent = v.dn_parent(entry["dn"]) if entry["dn"] else None
                inside = bool(parent) and v.dn_key(parent) == key
            else:
                inside = bool(key) and (dn_key == key or dn_key.endswith("," + key))
            if inside and _matches(tree, entry):
                chosen.append(entry)
        return chosen


class Connection:
    """The subset of ``ldap3.Connection`` the collector uses. ``hook(base, query, kwargs)`` may return an exception to raise, or a dict
    with ``response`` / ``result`` to answer with instead of the directory."""

    def __init__(self, directory, hook=None):
        self.directory, self.hook = directory, hook
        self.calls: list[tuple] = []
        self.response, self.result = [], {"result": 0}
        self.pages: dict = {}

    def bind(self):
        return True

    def unbind(self):
        return True

    def search(self, base, query, **kwargs):
        self.calls.append((base, query, kwargs))
        override = self.hook(base, query, kwargs) if self.hook else None
        if isinstance(override, Exception):
            raise override
        if isinstance(override, dict):
            self.response, self.result = override["response"], override.get("result", {"result": 0})
            return True
        scope = {1: "BASE", 2: "LEVEL", 3: "SUBTREE"}.get(kwargs.get("search_scope"), kwargs.get("search_scope"))
        scope = scope if isinstance(scope, str) else {"BASE": "BASE", "LEVEL": "LEVEL", "SUBTREE": "SUBTREE"}[str(scope)]
        chosen = self.directory.select(base, query, scope)
        wanted = [name.casefold() for name in kwargs["attributes"]]
        size = kwargs.get("paged_size")
        offset = 0
        if size:
            cookie = kwargs.get("paged_cookie")
            offset = int(cookie.decode()) if cookie else 0
        elif scope == "BASE" and kwargs.get("size_limit") and len(chosen) > kwargs["size_limit"]:
            chosen = chosen[:kwargs["size_limit"]]
        page = chosen[offset:offset + size] if size else chosen
        self.response = []
        for entry in page:
            attributes = {key: value for key, value in entry["attrs"].items() if key.casefold() in wanted}
            raw_attributes = {key: list(value) for key, value in entry["raw"].items() if key.casefold() in wanted}
            for key, value in entry["raw"].items():
                if key.casefold() in wanted:
                    attributes[key] = value[0] if len(value) == 1 else value
            self.response.append({"type": "searchResEntry", "dn": entry["dn"], "attributes": attributes, "raw_attributes": raw_attributes})
        self.result = {"result": 0}
        if size:
            more = offset + size < len(chosen)
            self.result["controls"] = {CONTROL_PAGED: {"value": {"cookie": str(offset + size).encode() if more else b""}}}
        return True


# ---- the lab forest --------------------------------------------------------------------------------------------------

def _user_class():
    return ["top", "person", "organizationalPerson", "user"]


def add_user(directory, sam, rid, uac=512, logon_days=1, created_days=800, groups=(), spn=(), classes=None, **extra):
    attrs = {"sAMAccountName": sam, "objectSid": f"{DOMAIN_SID}-{rid}", "userAccountControl": uac, "whenCreated": when(created_days),
             "pwdLastSet": ticks(30), "primaryGroupID": 513, "memberOf": list(groups), "objectCategory": "CN=Person,CN=Schema," + CONFIG, **extra}
    if logon_days is not None:
        attrs["lastLogonTimestamp"] = ticks(logon_days)
    if spn:
        attrs["servicePrincipalName"] = list(spn)
    attrs.update({name: value for name, value in SECRET_VALUES.items()})
    return directory.add(f"CN={sam},CN=Users,{BASE}", classes or _user_class(), **attrs)


def add_group(directory, name, sid, groups=(), container="CN=Users", **extra):
    return directory.add(f"CN={name},{container},{BASE}", ["top", "group"], sAMAccountName=name, cn=name, objectSid=sid, memberOf=list(groups),
                         objectCategory="CN=Group,CN=Schema," + CONFIG, **extra)


def add_computer(directory, name, rid, uac=4096, logon_days=2, created_days=900, os="Windows 11 Enterprise", **extra):
    attrs = {"sAMAccountName": name + "$", "dNSHostName": f"{name.lower()}.corp.example.test", "objectSid": f"{DOMAIN_SID}-{rid}",
             "userAccountControl": uac, "operatingSystem": os, "whenCreated": when(created_days), "pwdLastSet": ticks(20),
             "objectCategory": "CN=Computer,CN=Schema," + CONFIG, **extra}
    if logon_days is not None:
        attrs["lastLogonTimestamp"] = ticks(logon_days)
    attrs.update(SECRET_VALUES)
    return directory.add(f"CN={name},CN=Computers,{BASE}", ["top", "person", "organizationalPerson", "user", "computer"], **attrs)


def dn_of(*parts):
    return ",".join(parts)


def forest(**flags):
    """A one-domain forest with two DCs, a trust, nested privileged groups and a few deliberate weaknesses.

    ``flags`` switch pieces off: ``trusts=False``, ``dns=False``, ``extra_groups=False`` (no DnsAdmins, Key Admins, Enterprise Key Admins),
    ``replication_failure=True``, ``orphan_fsmo=True``."""
    d = Directory()
    site1, site2 = "CN=Default-First-Site-Name,CN=Sites," + CONFIG, "CN=Branch,CN=Sites," + CONFIG
    ntds1 = f"CN=NTDS Settings,CN=DC01,CN=Servers,{site1}"
    ntds2 = f"CN=NTDS Settings,CN=DC02,CN=Servers,{site2}"
    owner = "CN=NTDS Settings,CN=GONE,CN=Servers," + site1 if flags.get("orphan_fsmo") else ntds1
    neighbors = [neighbor_xml(BASE, ntds2, failures=7 if flags.get("replication_failure") else 0, result=8453 if flags.get("replication_failure") else 0)]
    d.add("", ["top"], defaultNamingContext=BASE, rootDomainNamingContext=BASE, configurationNamingContext=CONFIG, schemaNamingContext=SCHEMA,
          serverName=f"CN=DC01,CN=Servers,{site1}", dNSHostName="dc01.corp.example.test", domainFunctionality=7, forestFunctionality=7,
          domainControllerFunctionality=7)
    d.add(BASE, ["top", "domain", "domainDNS"], name="corp", objectSid=DOMAIN_SID, fSMORoleOwner=ntds1, **{"msDS-Behavior-Version": 7,
          "msDS-NCReplInboundNeighbors": neighbors, "minPwdLength": 14, "pwdProperties": 1, "pwdHistoryLength": 24, "lockoutThreshold": 5, "maxPwdAge": timedelta(days=42),
          "minPwdAge": timedelta(days=1), "lockoutDuration": timedelta(minutes=30), "lockOutObservationWindow": timedelta(minutes=30)})
    d.add(f"CN=RID Manager$,CN=System,{BASE}", ["rIDManager"], fSMORoleOwner=ntds1)
    d.add(f"CN=Infrastructure,{BASE}", ["infrastructureUpdate"], fSMORoleOwner=owner)
    d.add(f"CN=Partitions,{CONFIG}", ["crossRefContainer"], fSMORoleOwner=ntds1)
    d.add(SCHEMA, ["dMD"], fSMORoleOwner=ntds1, **{"msDS-NCReplInboundNeighbors": [neighbor_xml(SCHEMA, ntds2)]})
    d.add(CONFIG, ["configuration"], **{"msDS-NCReplInboundNeighbors": [neighbor_xml(CONFIG, ntds2)]})
    d.add(f"CN=CORP,CN=Partitions,{CONFIG}", ["crossRef"], nCName=BASE, dnsRoot="corp.example.test", nETBIOSName="CORP", systemFlags=3)
    d.add(f"CN=Configuration,CN=Partitions,{CONFIG}", ["crossRef"], nCName=CONFIG, dnsRoot="corp.example.test", systemFlags=1)
    d.add(f"CN=System,{BASE}", ["container"], cn="System")
    d.add("CN=Sites," + CONFIG, ["sitesContainer"])
    for site, name in ((site1, "Default-First-Site-Name"), (site2, "Branch")):
        d.add(site, ["site"], cn=name)
    for host, site, ntds, options in (("DC01", site1, ntds1, 1), ("DC02", site2, ntds2, 0)):
        d.add(f"CN={host},CN=Servers,{site}", ["server"], dNSHostName=f"{host.lower()}.corp.example.test",
              serverReference=f"CN={host},OU=Domain Controllers,{BASE}")
        d.add(ntds, ["nTDSDSA"], options=options, **{"msDS-Behavior-Version": 7})
    d.add(f"OU=Domain Controllers,{BASE}", ["organizationalUnit"], ou="Domain Controllers",
          raw={"nTSecurityDescriptor": [make_descriptor([(0, 0, 0x10000000, "S-1-5-18", None)])]})
    for host, rid, os, version in (("DC01", 1000, "Windows Server 2022 Standard", "10.0 (20348)"), ("DC02", 1001, "Windows Server 2012 R2 Standard", "6.3 (9600)")):
        d.add(f"CN={host},OU=Domain Controllers,{BASE}", ["top", "person", "organizationalPerson", "user", "computer"], sAMAccountName=host + "$",
              dNSHostName=f"{host.lower()}.corp.example.test", operatingSystem=os, operatingSystemVersion=version, objectSid=f"{DOMAIN_SID}-{rid}",
              userAccountControl=0x2000 | 0x80000, whenCreated=when(1500), lastLogonTimestamp=ticks(1), pwdLastSet=ticks(10),
              objectCategory="CN=Computer,CN=Schema," + CONFIG, **SECRET_VALUES)
    if flags.get("trusts", True):
        d.add(f"CN=partner.test,CN=System,{BASE}", ["trustedDomain"], trustPartner="partner.test", flatName="PARTNER", trustDirection=3, trustType=2,
              trustAttributes=0, securityIdentifier="S-1-5-21-900-901-902", whenChanged=when(100), trustAuthIncoming="TRUST-SECRET", trustAuthOutgoing="TRUST-SECRET")
        d.add(f"CN=sister.example.test,CN=System,{BASE}", ["trustedDomain"], trustPartner="sister.example.test", flatName="SISTER", trustDirection=3,
              trustType=2, trustAttributes=8, securityIdentifier="S-1-5-21-800-801-802", whenChanged=when(50))
    if flags.get("dns", True):
        zone = "CN=MicrosoftDNS,DC=DomainDnsZones," + BASE
        d.add(f"DC=corp.example.test,{zone}", ["dnsZone"], name="corp.example.test", raw={"dnsProperty": [struct.pack("<5I", 1, 0, 0, 1, 2) + bytes([flags.get("dns_update", 2)])]})
        d.add(f"DC=_msdcs.corp.example.test,{zone}", ["dnsZone"], name="_msdcs.corp.example.test", raw={"dnsProperty": [struct.pack("<5I", 1, 0, 0, 1, 2) + bytes([2])]})
    # groups
    admins = add_group(d, "Administrators", "S-1-5-32-544", container="CN=Builtin")
    for name, sid in (("Account Operators", "S-1-5-32-548"), ("Server Operators", "S-1-5-32-549"), ("Print Operators", "S-1-5-32-550"),
                      ("Backup Operators", "S-1-5-32-551")):
        add_group(d, name, sid, container="CN=Builtin")
    da_dn, ea_dn, sa_dn = f"CN=Domain Admins,CN=Users,{BASE}", f"CN=Enterprise Admins,CN=Users,{BASE}", f"CN=Schema Admins,CN=Users,{BASE}"
    add_group(d, "Domain Admins", f"{DOMAIN_SID}-512", groups=[admins["dn"]])
    add_group(d, "Enterprise Admins", f"{DOMAIN_SID}-519", groups=[admins["dn"]])
    add_group(d, "Schema Admins", f"{DOMAIN_SID}-518")
    add_group(d, "Group Policy Creator Owners", f"{DOMAIN_SID}-520")
    add_group(d, "Domain Users", f"{DOMAIN_SID}-513")
    if flags.get("extra_groups", True):
        add_group(d, "DnsAdmins", f"{DOMAIN_SID}-1150")
        add_group(d, "Key Admins", f"{DOMAIN_SID}-526")
        add_group(d, "Enterprise Key Admins", f"{DOMAIN_SID}-527")
    it_dn = f"CN=IT-Staff,CN=Users,{BASE}"
    helpers_dn = f"CN=Helpdesk,CN=Users,{BASE}"
    add_group(d, "IT-Staff", f"{DOMAIN_SID}-2001", groups=[da_dn])
    add_group(d, "Helpdesk", f"{DOMAIN_SID}-2002", groups=[it_dn])
    add_user(d, "Administrator", 500, uac=512 | 0x10000, logon_days=2, groups=[da_dn, ea_dn, sa_dn, admins["dn"]], adminCount=1, displayName="Built-in Administrator")
    add_user(d, "alice.admin", 1103, logon_days=3, groups=[da_dn], adminCount=1, displayName="Alice Karimova", employeeID="E-100")
    add_user(d, "bob.ops", 1104, logon_days=5, groups=[helpers_dn], displayName="Bob Ergashev", employeeID="E-101")
    add_user(d, "svc-sql", 1105, uac=512 | 0x10000, logon_days=1, groups=[it_dn], spn=["MSSQLSvc/sql01.corp.example.test:1433"], displayName="SQL service")
    add_user(d, "old.user", 1106, logon_days=200, displayName="Old User")
    add_user(d, "never.user", 1107, logon_days=None, created_days=400, displayName="Never User")
    add_user(d, "noreq", 1108, uac=512 | 0x20, logon_days=10, displayName="No Required")
    add_user(d, "roast", 1109, uac=512 | 0x400000, logon_days=10, displayName="Roastable")
    add_user(d, "deleg", 1110, uac=512 | 0x80000, logon_days=10, displayName="Delegating")
    add_user(d, "gone", 1111, uac=512 | 0x2, logon_days=900, displayName="Disabled")
    add_user(d, "alice.k", 1112, logon_days=4, displayName="Alice Karimova", employeeID="E-100")
    add_user(d, "stale.admin", 1113, logon_days=120, groups=[da_dn], adminCount=1, displayName="Stale Admin")
    # computers
    add_computer(d, "WS01", 2101)
    add_computer(d, "WS02", 2102, logon_days=400, created_days=900)
    add_computer(d, "OLDSRV", 2103, os="Windows Server 2008 R2", uac=4096 | 0x80000, logon_days=5)
    add_computer(d, "APP01", 2104, uac=4096, **{"msDS-AllowedToDelegateTo": ["cifs/file01.corp.example.test"]})
    add_computer(d, "RBCD01", 2105, raw={"msDS-AllowedToActOnBehalfOfOtherIdentity": [make_descriptor([(0, 0, 0xF01FF, f"{DOMAIN_SID}-1105", None)])]})
    # organisational units with a delegation
    helpers_sid = f"{DOMAIN_SID}-2002"
    d.add(f"OU=Finance,{BASE}", ["organizationalUnit"], ou="Finance", raw={"nTSecurityDescriptor": [make_descriptor([
        (0, 0, 0x10000000, "S-1-5-18", None), (0, 0, 0xF01FF, f"{DOMAIN_SID}-512", None),
        (5, 0, 0x100, helpers_sid, "00299570-246d-11d0-a768-00aa006e0529"),
        (0, 0x10, 0x10000000, "S-1-5-11", None), (0, 0, 0x20094, "S-1-5-11", None)])]})
    d.add(f"OU=Staff,OU=Finance,{BASE}", ["organizationalUnit"], ou="Staff", raw={"nTSecurityDescriptor": [make_descriptor([(0, 0, 0x20094, "S-1-5-11", None)])]})
    if flags.get("security", True):
        add_security(d, **flags)
    return d


# ---- security objects: password settings, Kerberos, AD CS, LAPS, Group Policy -------------------------------------------

PKI = "CN=Public Key Services,CN=Services," + CONFIG
PSO_CONTAINER = "CN=Password Settings Container,CN=System," + BASE
POLICIES = "CN=Policies,CN=System," + BASE
GPO_DEFAULT_DOMAIN = "{31B2F340-016D-11D2-945F-00C04FB984F9}"
GPO_DEFAULT_DC = "{6AC1786C-016F-11D2-945F-00C04FB984F9}"
GPO_HARDENING = "{A1B2C3D4-0000-4000-8000-000000000001}"
GPO_UNLINKED = "{A1B2C3D4-0000-4000-8000-000000000002}"
ENROLL = "0e10c968-78fb-11d2-90d4-00805f689b19"
CLIENT_AUTH, ANY_PURPOSE, SERVER_AUTH = "1.3.6.1.5.5.7.3.2", "2.5.29.37.0", "1.3.6.1.5.5.7.3.1"
DOMAIN_USERS, DOMAIN_COMPUTERS = f"{DOMAIN_SID}-513", f"{DOMAIN_SID}-515"


def gpo_dn(guid):
    return f"CN={guid},{POLICIES}"


def gplink(*items):
    """``[LDAP://dn;options]`` text of a gPLink value: items are ``(guid, options)``."""
    return "".join(f"[LDAP://{gpo_dn(guid)};{options}]" for guid, options in items)


def _entry(directory, dn):
    return next(entry for entry in directory.entries if entry["dn"] == dn)


def add_template(directory, name, *, name_flag=0, enroll_flag=0, ra=0, version=2, eku=(CLIENT_AUTH,), aces=(), **extra):
    """A certificate template; ``aces`` is ``make_descriptor`` input (the standard administrators are added)."""
    standard = [(0, 0, 0x10000000, "S-1-5-18", None), (0, 0, 0xF01FF, f"{DOMAIN_SID}-512", None), (0, 0, 0xF01FF, f"{DOMAIN_SID}-519", None)]
    return directory.add(f"CN={name},CN=Certificate Templates,{PKI}", ["pKICertificateTemplate"], cn=name, displayName=name, flags=131680,
                         **{"msPKI-Certificate-Name-Flag": name_flag, "msPKI-Enrollment-Flag": enroll_flag, "msPKI-RA-Signature": ra,
                            "msPKI-Template-Schema-Version": version, "pKIExtendedKeyUsage": list(eku), **extra},
                         raw={"nTSecurityDescriptor": [make_descriptor(standard + list(aces))]})


def enroll_ace(sid):
    return (5, 0, 0x100, sid, ENROLL)


def add_security(d, **flags):
    """Password settings, krbtgt and Kerberos encryption types, AD CS, the LAPS schema and Group Policy on top of ``forest`` (same lab, same names).

    ``flags`` switch pieces off: ``pso=False`` (no password settings object), ``adcs=False`` (no certificate authority), ``laps_schema=False``."""
    add_user(d, "krbtgt", 502, uac=514, logon_days=None, created_days=2000, displayName="krbtgt", pwdLastSet=ticks(400))
    _entry(d, f"CN=DC01,OU=Domain Controllers,{BASE}")["attrs"]["msDS-SupportedEncryptionTypes"] = 28
    _entry(d, f"CN=svc-sql,CN=Users,{BASE}")["attrs"]["msDS-SupportedEncryptionTypes"] = 4
    _entry(d, f"CN=alice.admin,CN=Users,{BASE}")["attrs"]["msDS-SupportedEncryptionTypes"] = 24
    d.add(PSO_CONTAINER, ["msDS-PasswordSettingsContainer"], cn="Password Settings Container")
    if flags.get("pso", True):
        d.add(f"CN=PSO-Admins,{PSO_CONTAINER}", ["msDS-PasswordSettings"], cn="PSO-Admins", **{
            "msDS-MinimumPasswordLength": 8, "msDS-PasswordHistoryLength": 5, "msDS-PasswordComplexityEnabled": "FALSE", "msDS-PasswordReversibleEncryptionEnabled": "TRUE",
            "msDS-MaximumPasswordAge": "-36288000000000", "msDS-MinimumPasswordAge": "-864000000000", "msDS-LockoutThreshold": 0, "msDS-LockoutDuration": "-18000000000",
            "msDS-LockoutObservationWindow": "-18000000000", "msDS-PasswordSettingsPrecedence": 10, "msDS-PSOAppliesTo": [f"CN=Domain Admins,CN=Users,{BASE}"]})
        _entry(d, f"CN=alice.admin,CN=Users,{BASE}")["attrs"]["msDS-ResultantPSO"] = f"CN=PSO-Admins,{PSO_CONTAINER}"
    d.add(PKI, ["container"], cn="Public Key Services")
    d.add("CN=Enrollment Services," + PKI, ["container"], cn="Enrollment Services")
    d.add("CN=Certificate Templates," + PKI, ["container"], cn="Certificate Templates")
    if flags.get("adcs", True):
        d.add(f"CN=CORP-CA,CN=Enrollment Services,{PKI}", ["pKIEnrollmentService"], cn="CORP-CA", dNSHostName="ca01.corp.example.test",
              certificateTemplates=["User", "WebServer-ESC1", "Machine", "OpenWrite", "ManagerApproval"])
        add_template(d, "User", name_flag=0x82000000, enroll_flag=0x20, version=1, eku=(CLIENT_AUTH, "1.3.6.1.5.5.7.3.4"), aces=[enroll_ace(DOMAIN_USERS)])
        add_template(d, "WebServer-ESC1", name_flag=1, version=2, eku=(CLIENT_AUTH,), aces=[enroll_ace("S-1-5-11")])
        add_template(d, "Machine", name_flag=0x20000000, version=1, eku=(CLIENT_AUTH, SERVER_AUTH), aces=[enroll_ace(DOMAIN_COMPUTERS)])
        add_template(d, "OpenWrite", name_flag=0, version=2, eku=(SERVER_AUTH,), aces=[(0, 0, 0xF01FF, DOMAIN_USERS, None)])
        add_template(d, "ManagerApproval", name_flag=1, enroll_flag=2, version=2, eku=(CLIENT_AUTH,), aces=[enroll_ace("S-1-5-11")])
        add_template(d, "AnyPurpose", name_flag=0, version=2, eku=(ANY_PURPOSE,), aces=[enroll_ace(DOMAIN_COMPUTERS)])
    d.add(f"CN=Pwd-Last-Set,{SCHEMA}", ["attributeSchema"], cn="Pwd-Last-Set", lDAPDisplayName="pwdLastSet")
    if flags.get("laps_schema", True):
        d.add(f"CN=ms-Mcs-AdmPwdExpirationTime,{SCHEMA}", ["attributeSchema"], cn="ms-Mcs-AdmPwdExpirationTime", lDAPDisplayName="ms-Mcs-AdmPwdExpirationTime")
        for name in ("WS01", "OLDSRV"):
            _entry(d, f"CN={name},CN=Computers,{BASE}")["attrs"]["ms-Mcs-AdmPwdExpirationTime"] = ticks(-20)
        _entry(d, f"CN=RBCD01,CN=Computers,{BASE}")["attrs"]["ms-Mcs-AdmPwdExpirationTime"] = ticks(30)  # an overdue timestamp: expired 30 days ago
    d.add(POLICIES, ["container"], cn="Policies")
    for guid, name, version, flags_value in ((GPO_DEFAULT_DOMAIN, "Default Domain Policy", 0x00020003, 0), (GPO_DEFAULT_DC, "Default Domain Controllers Policy", 0x00010002, 0),
                                              (GPO_HARDENING, "Workstation hardening", 0x00030005, 1), (GPO_UNLINKED, "Old test GPO", 0x00000001, 0)):
        attrs = {"cn": guid, "displayName": name, "gPCFileSysPath": f"\\\\corp.example.test\\sysvol\\corp.example.test\\Policies\\{guid}", "flags": flags_value,
                 "versionNumber": version, "gPCMachineExtensionNames": "[{35378EAC-683F-11D2-A89A-00C04FBBCFA2}{D02B1F72-3407-48AE-BA88-E8213C6761F1}]",
                 "whenChanged": when(30)}
        if guid == GPO_HARDENING:
            attrs["gPCWQLFilter"] = "[corp.example.test;{B1B2C3D4-0000-4000-8000-0000000000AA};0]"
        d.add(gpo_dn(guid), ["groupPolicyContainer"], **attrs)
    _entry(d, BASE)["attrs"]["gPLink"] = gplink((GPO_DEFAULT_DOMAIN, 0))
    _entry(d, f"OU=Domain Controllers,{BASE}")["attrs"]["gPLink"] = gplink((GPO_DEFAULT_DC, 0))
    _entry(d, f"OU=Finance,{BASE}")["attrs"]["gPLink"] = gplink((GPO_HARDENING, 2))
    _entry(d, f"OU=Finance,{BASE}")["attrs"]["gPOptions"] = 1
    return d


def connection(directory=None, hook=None, **flags):
    return Connection(directory or forest(**flags), hook)
