"""Strict, side-effect free parsers for the values Active Directory returns (TZ section 7).

Nothing here talks to a directory. Every parser either returns a value it fully understood or ``None``; a malformed SID, a damaged
security descriptor or an unknown binary layout is *unknown*, never a guess. Binary structures (SID, security descriptor, DNS zone
property, replication neighbour XML) are read with exact length checks and fixed bounds, so a hostile or damaged answer cannot cause
unbounded work or a wrong reading.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import re
import struct
import uuid
import xml.etree.ElementTree as ElementTree

FILETIME_EPOCH = datetime(1601, 1, 1, tzinfo=timezone.utc)
NEVER = (1 << 63) - 1

# userAccountControl bits the audit reads (MS-ADTS 2.2.16).
ACCOUNTDISABLE = 0x2
PASSWD_NOTREQD = 0x20
ENCRYPTED_TEXT_PWD_ALLOWED = 0x80
WORKSTATION_TRUST_ACCOUNT = 0x1000
SERVER_TRUST_ACCOUNT = 0x2000
DONT_EXPIRE_PASSWORD = 0x10000
TRUSTED_FOR_DELEGATION = 0x80000
USE_DES_KEY_ONLY = 0x200000
DONT_REQ_PREAUTH = 0x400000
TRUSTED_TO_AUTH_FOR_DELEGATION = 0x1000000
PARTIAL_SECRETS_ACCOUNT = 0x4000000

# trustAttributes bits (MS-ADTS 6.1.6.7.9).
TRUST_NON_TRANSITIVE = 0x1
TRUST_UPLEVEL_ONLY = 0x2
TRUST_QUARANTINED_DOMAIN = 0x4
TRUST_FOREST_TRANSITIVE = 0x8
TRUST_CROSS_ORGANIZATION = 0x10
TRUST_WITHIN_FOREST = 0x20
TRUST_TREAT_AS_EXTERNAL = 0x40

SID_PATTERN = re.compile(r"S-1-[0-9]{1,15}(?:-[0-9]{1,10}){1,15}")
_DIGITS = re.compile(r"-?[0-9]{1,19}")
_GENERALIZED = re.compile(r"([0-9]{4})([0-9]{2})([0-9]{2})([0-9]{2})([0-9]{2})([0-9]{2})(?:\.[0-9]+)?Z")

# Functional levels (domainFunctionality, forestFunctionality, domainControllerFunctionality) and the Windows Server release they mean.
FUNCTIONAL_LEVELS = {0: "Windows 2000", 1: "Windows Server 2003 (interim)", 2: "Windows Server 2003", 3: "Windows Server 2008",
                     4: "Windows Server 2008 R2", 5: "Windows Server 2012", 6: "Windows Server 2012 R2", 7: "Windows Server 2016",
                     10: "Windows Server 2025"}


def level_name(level) -> str:
    return FUNCTIONAL_LEVELS.get(level, f"noma’lum daraja ({level})") if type(level) is int else "noma’lum daraja"


# ---- numbers and times -----------------------------------------------------------------------------------------------

def integer(value, minimum=-(1 << 63), maximum=(1 << 63) - 1):
    """An int from an int, a digit string, ASCII digit bytes or a one-element list of those; None for anything else (bools included)."""
    if isinstance(value, list):
        if len(value) != 1:
            return None
        value = value[0]
    if isinstance(value, (bytes, bytearray)):
        try:
            value = bytes(value).decode("ascii")
        except UnicodeError:
            return None
    if isinstance(value, str):
        value = value.strip()
        if not _DIGITS.fullmatch(value):
            return None
        value = int(value)
    return value if type(value) is int and minimum <= value <= maximum else None


def filetime(value):
    """A UTC datetime from a FILETIME (100 ns ticks since 1601); None for 0 (never set), the 'never' maximum or an unusable value."""
    number = integer(value)
    if number is None or number <= 0 or number >= NEVER:
        return None
    try:
        return FILETIME_EPOCH + timedelta(microseconds=number // 10)
    except OverflowError:
        return None


def interval(value):
    """A negative number of 100 ns ticks (or 0) from an AD interval attribute such as ``maxPwdAge``; None for anything that is not an interval.

    The directory stores a duration as a negative 64 bit number (``-(ticks)``); the minimum value means "never" and 0 means "none". ``ldap3`` may hand
    the value over as that number, as digits (text or bytes) or, when it knows the attribute, as a ``timedelta`` (``timedelta.max`` for "never"). A positive
    number is an absolute time, not a duration, so it is refused."""
    if isinstance(value, list):
        if len(value) != 1:
            return None
        value = value[0]
    if isinstance(value, timedelta):
        if value < timedelta(0):
            return None
        if value == timedelta.max:
            return -(1 << 63)
        return -((value.days * 86_400 + value.seconds) * 10_000_000 + value.microseconds * 10)
    number = integer(value)
    return number if number is not None and number <= 0 else None


def boolean(value):
    """True or False from a bool or the LDAP booleans ``TRUE`` / ``FALSE`` (text or bytes, any case); None for anything else."""
    if isinstance(value, list):
        if len(value) != 1:
            return None
        value = value[0]
    if isinstance(value, (bytes, bytearray)):
        try:
            value = bytes(value).decode("ascii")
        except UnicodeError:
            return None
    if isinstance(value, bool):
        return value
    if isinstance(value, str) and value.strip().upper() in ("TRUE", "FALSE"):
        return value.strip().upper() == "TRUE"
    return None


def generalized_time(value):
    """A UTC datetime from LDAP generalized time (``20240131120000.0Z``) or an aware datetime object; None otherwise."""
    if isinstance(value, datetime):
        return value.astimezone(timezone.utc) if value.tzinfo else value.replace(tzinfo=timezone.utc)
    if isinstance(value, list) and len(value) == 1:
        value = value[0]
    if isinstance(value, bytes):
        try:
            value = value.decode("ascii")
        except UnicodeError:
            return None
    match = _GENERALIZED.fullmatch(value.strip()) if isinstance(value, str) else None
    if not match:
        return None
    try:
        return datetime(*map(int, match.groups()), tzinfo=timezone.utc)
    except ValueError:
        return None


def age_days(moment, now):
    """Whole days from ``moment`` to ``now`` (negative when ``moment`` is in the future); None without a moment."""
    return None if moment is None else (now - moment).days


def iso(moment):
    return None if moment is None else moment.astimezone(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def parse_iso(value):
    if not isinstance(value, str):
        return None
    try:
        result = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return result.astimezone(timezone.utc) if result.tzinfo else result.replace(tzinfo=timezone.utc)


# ---- distinguished names ---------------------------------------------------------------------------------------------

def _split(dn):
    parts, buffer, index = [], [], 0
    while index < len(dn):
        char = dn[index]
        if char == "\\" and index + 1 < len(dn):
            buffer.append(dn[index:index + 2])
            index += 2
            continue
        if char == ",":
            parts.append("".join(buffer))
            buffer = []
        else:
            buffer.append(char)
        index += 1
    parts.append("".join(buffer))
    return parts


def split_dn(dn):
    """The RDN texts of a DN, or None when the text is not a well-formed DN (empty part, no ``=``, over-long)."""
    if not isinstance(dn, str) or not dn.strip() or len(dn) > 2048 or not dn.isprintable():
        return None
    parts = [part.strip() for part in _split(dn)]
    return parts if all("=" in part and part.partition("=")[0].strip() and part.partition("=")[2].strip() for part in parts) else None


def dn_key(dn):
    """A comparable form of a DN (case, spacing around separators ignored); None for a malformed DN."""
    parts = split_dn(dn)
    if parts is None:
        return None
    return ",".join(f"{kind.strip().casefold()}={value.strip().casefold()}" for kind, _, value in (part.partition("=") for part in parts))


def dn_parent(dn):
    parts = split_dn(dn)
    return ",".join(parts[1:]) if parts and len(parts) > 1 else None


def _unescape(value):
    def one(match):
        token = match.group(1)
        return chr(int(token, 16)) if len(token) == 2 and all(c in "0123456789abcdefABCDEF" for c in token) else token
    return re.sub(r"\\([0-9a-fA-F]{2}|.)", one, value)


def dn_rdn(dn, index=0):
    """(attribute type in lower case, unescaped value) of the RDN at ``index``; None when absent or malformed."""
    parts = split_dn(dn)
    if parts is None or index >= len(parts):
        return None
    kind, _, value = parts[index].partition("=")
    return kind.strip().casefold(), _unescape(value.strip())


def dn_domain(dn):
    """``corp.example.local`` for ``DC=corp,DC=example,DC=local``; None when any part is not a DC component."""
    parts = split_dn(dn)
    if not parts:
        return None
    labels = []
    for part in parts:
        kind, _, value = part.partition("=")
        if kind.strip().casefold() != "dc":
            return None
        labels.append(_unescape(value.strip()))
    return ".".join(labels)


# ---- SIDs ------------------------------------------------------------------------------------------------------------

def sid_from_bytes(raw):
    """``S-1-5-21-...`` from a binary SID with an exact length; None for a damaged one."""
    if not isinstance(raw, (bytes, bytearray)):
        return None
    raw = bytes(raw)
    if len(raw) < 12 or raw[0] != 1:
        return None
    count = raw[1]
    if not 1 <= count <= 15 or len(raw) != 8 + 4 * count:
        return None
    authority = int.from_bytes(raw[2:8], "big")
    return "S-1-%d-%s" % (authority, "-".join(str(part) for part in struct.unpack("<%dI" % count, raw[8:])))


def sid_text(value):
    """A SID string from a string or a binary SID; None when it is neither a valid string nor a valid binary SID."""
    if isinstance(value, list):
        if len(value) != 1:
            return None
        value = value[0]
    if isinstance(value, (bytes, bytearray)):
        return sid_from_bytes(value)
    if isinstance(value, str):
        text = value.strip().upper()
        return text if SID_PATTERN.fullmatch(text) else None
    return None


def sid_filter(sid):
    """The escaped binary form used in an LDAP filter (``\\01\\05...``); raises ValueError for an invalid SID."""
    text = sid_text(sid)
    if text is None:
        raise ValueError("SID noto‘g‘ri.")
    parts = text.split("-")
    authority, subs = int(parts[2]), [int(part) for part in parts[3:]]
    if authority >= 1 << 48 or any(part >= 1 << 32 for part in subs):
        raise ValueError("SID noto‘g‘ri.")
    blob = bytes((1, len(subs))) + authority.to_bytes(6, "big") + b"".join(part.to_bytes(4, "little") for part in subs)
    return "".join(f"\\{byte:02x}" for byte in blob)


def sid_rid(sid):
    text = sid_text(sid)
    return int(text.rsplit("-", 1)[1]) if text else None


def sid_prefix(sid):
    text = sid_text(sid)
    return text.rsplit("-", 1)[0] if text else None


# ---- security descriptors --------------------------------------------------------------------------------------------

_MAX_ACES = 2000
SE_DACL_PRESENT = 0x0004
ACE_INHERITED = 0x10
ACE_ALLOW, ACE_DENY, ACE_ALLOW_OBJECT, ACE_DENY_OBJECT = 0, 1, 5, 6
# Access mask bits a delegation can use to take over an object.
GENERIC_ALL, GENERIC_WRITE = 0x10000000, 0x40000000
WRITE_DACL, WRITE_OWNER, DELETE = 0x00040000, 0x00080000, 0x00010000
CREATE_CHILD, DELETE_CHILD, WRITE_PROPERTY, CONTROL_ACCESS, SELF_WRITE = 0x1, 0x2, 0x20, 0x100, 0x8
OBJECT_TYPE_PRESENT, INHERITED_OBJECT_TYPE_PRESENT = 0x1, 0x2


def _guid(raw):
    return str(uuid.UUID(bytes_le=bytes(raw)))


def parse_security_descriptor(raw):
    """Owner, group and DACL of a self-relative security descriptor as plain values; ValueError when it is damaged.

    The result is ``{"ownerSid", "groupSid", "daclPresent", "nullDacl", "aces": [...]}``. An ACE has ``type``, ``flags``, ``mask``, ``sid``
    and, for object ACEs, ``objectType`` / ``inheritedObjectType`` GUIDs. Types other than allow/deny (audit, callback ...) are recorded
    with ``supported: False`` and never interpreted. The SACL is never read."""
    if not isinstance(raw, (bytes, bytearray)):
        raise ValueError("Xavfsizlik deskriptori bayt ketma-ketligi emas.")
    raw = bytes(raw)
    if len(raw) < 20 or len(raw) > 1 << 20 or raw[0] != 1:
        raise ValueError("Xavfsizlik deskriptori sarlavhasi yaroqsiz.")
    control = struct.unpack_from("<H", raw, 2)[0]
    owner_offset, group_offset, _sacl_offset, dacl_offset = struct.unpack_from("<IIII", raw, 4)

    def sid_at(offset):
        if offset == 0:
            return None
        if offset < 20 or offset + 8 > len(raw):
            raise ValueError("Deskriptordagi SID siljishi yaroqsiz.")
        size = 8 + 4 * raw[offset + 1]
        sid = sid_from_bytes(raw[offset:offset + size]) if offset + size <= len(raw) else None
        if sid is None:
            raise ValueError("Deskriptordagi SID yaroqsiz.")
        return sid

    result = {"ownerSid": sid_at(owner_offset), "groupSid": sid_at(group_offset), "daclPresent": bool(control & SE_DACL_PRESENT),
              "nullDacl": False, "aces": []}
    if not result["daclPresent"]:
        return result
    if dacl_offset == 0:
        result["nullDacl"] = True  # a present but empty (NULL) DACL grants everyone full access
        return result
    if dacl_offset < 20 or dacl_offset + 8 > len(raw):
        raise ValueError("DACL siljishi yaroqsiz.")
    _revision, _pad, acl_size, ace_count, _pad2 = struct.unpack_from("<BBHHH", raw, dacl_offset)
    if acl_size < 8 or dacl_offset + acl_size > len(raw) or ace_count > _MAX_ACES:
        raise ValueError("DACL o‘lchami yaroqsiz.")
    position, end = dacl_offset + 8, dacl_offset + acl_size
    for _ in range(ace_count):
        if position + 4 > end:
            raise ValueError("ACE sarlavhasi DACL chegarasidan chiqdi.")
        ace_type, flags, size = struct.unpack_from("<BBH", raw, position)
        if size < 4 or position + size > end:
            raise ValueError("ACE o‘lchami yaroqsiz.")
        body = raw[position + 4:position + size]
        ace = {"type": ace_type, "flags": flags, "supported": ace_type in (ACE_ALLOW, ACE_DENY, ACE_ALLOW_OBJECT, ACE_DENY_OBJECT)}
        if ace["supported"]:
            if len(body) < 4:
                raise ValueError("ACE niqobi yetishmaydi.")
            ace["mask"] = struct.unpack_from("<I", body, 0)[0]
            offset = 4
            if ace_type in (ACE_ALLOW_OBJECT, ACE_DENY_OBJECT):
                if len(body) < 8:
                    raise ValueError("Obyekt ACE bayroqlari yetishmaydi.")
                object_flags = struct.unpack_from("<I", body, 4)[0]
                offset = 8
                if object_flags & OBJECT_TYPE_PRESENT:
                    if len(body) < offset + 16:
                        raise ValueError("Obyekt ACE GUID yetishmaydi.")
                    ace["objectType"] = _guid(body[offset:offset + 16])
                    offset += 16
                if object_flags & INHERITED_OBJECT_TYPE_PRESENT:
                    if len(body) < offset + 16:
                        raise ValueError("Obyekt ACE GUID yetishmaydi.")
                    ace["inheritedObjectType"] = _guid(body[offset:offset + 16])
                    offset += 16
            if len(body) < offset + 8:
                raise ValueError("ACE SID yetishmaydi.")
            sid_size = 8 + 4 * body[offset + 1]
            sid = sid_from_bytes(body[offset:offset + sid_size]) if offset + sid_size <= len(body) else None
            if sid is None:
                raise ValueError("ACE SID yaroqsiz.")
            ace["sid"] = sid
        result["aces"].append(ace)
        position += size
    return result


def parse_rbcd(raw):
    """SIDs the resource-based constrained delegation descriptor allows (``msDS-AllowedToActOnBehalfOfOtherIdentity``); None when damaged."""
    try:
        descriptor = parse_security_descriptor(raw)
    except (ValueError, struct.error):
        return None
    return [ace["sid"] for ace in descriptor["aces"] if ace.get("supported") and ace["type"] in (ACE_ALLOW, ACE_ALLOW_OBJECT)]


# ---- DNS zone properties ---------------------------------------------------------------------------------------------

DSPROPERTY_ZONE_ALLOW_UPDATE = 2
ZONE_UPDATE = {0: "none", 1: "nonsecure_and_secure", 2: "secure_only"}


def parse_dns_zone_update(values):
    """The dynamic update mode of a zone from its ``dnsProperty`` values: 0 none, 1 nonsecure and secure, 2 secure only; None when it cannot be read.

    Each value is a DNS_PROPERTY structure (MS-DNSP 2.3.2.1): DataLength, NameLength, Flag, Version, Id (five little-endian DWORDs) then
    ``Data``. Only the allow-update property (Id 2) with a 1 or 4 byte value in 0..2 is accepted; a missing, repeated or inconsistent
    property leaves the mode unknown."""
    if not isinstance(values, list) or not values or len(values) > 64:
        return None
    found = []
    for value in values:
        if not isinstance(value, (bytes, bytearray)) or len(value) < 20 or len(value) > 4096:
            continue
        data_length, _name_length, _flag, _version, identifier = struct.unpack_from("<5I", bytes(value), 0)
        if identifier != DSPROPERTY_ZONE_ALLOW_UPDATE:
            continue
        if data_length not in (1, 4) or 20 + data_length > len(value):
            return None
        found.append(int.from_bytes(bytes(value[20:20 + data_length]), "little"))
    return found[0] if len(found) == 1 and found[0] in ZONE_UPDATE else None


# ---- replication neighbours ------------------------------------------------------------------------------------------

_NEIGHBOR_TEXT = ("pszNamingContext", "pszSourceDsaDN", "pszSourceDsaAddress", "ftimeLastSyncSuccess", "ftimeLastSyncAttempt")
_NEIGHBOR_NUMBERS = ("dwLastSyncResult", "cNumConsecutiveSyncFailures")


def parse_replication_neighbors(values):
    """Replication neighbours from ``msDS-NCReplInboundNeighbors`` XML values; None when any value is not the expected document.

    A DOCTYPE or entity declaration is refused before parsing. A neighbour needs the naming context, the failure counter and the last
    result; the optional times are read as ISO timestamps and left None when they do not parse."""
    if not isinstance(values, list) or not values or len(values) > 200:
        return None
    neighbors = []
    for value in values:
        text = value.decode("utf-8", "replace") if isinstance(value, (bytes, bytearray)) else value
        if not isinstance(text, str) or len(text) > 65536 or "<!DOCTYPE" in text.upper() or "<!ENTITY" in text.upper():
            return None
        try:
            root = ElementTree.fromstring(text.strip())
        except ElementTree.ParseError:
            return None
        if root.tag != "DS_REPL_NEIGHBOR":
            return None
        row = {}
        for name in _NEIGHBOR_TEXT:
            node = root.find(name)
            row[name] = node.text.strip() if node is not None and node.text and len(node.text) < 2048 else None
        for name in _NEIGHBOR_NUMBERS:
            node = root.find(name)
            row[name] = integer(node.text) if node is not None and node.text else None
        if row["pszNamingContext"] is None or row["dwLastSyncResult"] is None or row["cNumConsecutiveSyncFailures"] is None:
            return None
        neighbors.append(row)
    return neighbors


# ---- Kerberos encryption types ---------------------------------------------------------------------------------------

ETYPE_DES_CRC, ETYPE_DES_MD5, ETYPE_RC4, ETYPE_AES128, ETYPE_AES256, ETYPE_AES256_SK = 0x1, 0x2, 0x4, 0x8, 0x10, 0x20
ETYPE_DES = ETYPE_DES_CRC | ETYPE_DES_MD5
ETYPE_AES = ETYPE_AES128 | ETYPE_AES256
_ETYPE_MASK = ETYPE_DES | ETYPE_RC4 | ETYPE_AES | ETYPE_AES256_SK


def etype_class(value):
    """How ``msDS-SupportedEncryptionTypes`` reads for one account: ``"default"`` (attribute absent or 0: the domain default applies), ``"des"`` (DES is
    allowed), ``"rc4_only"`` (RC4 without AES), ``"aes_and_rc4"``, ``"aes_only"``; None for a value that is not a set of the known bits."""
    if value is None:
        return "default"
    if type(value) is not int or value < 0 or value & ~_ETYPE_MASK:
        return None
    if value == 0:
        return "default"
    if value & ETYPE_DES:
        return "des"
    if value & ETYPE_RC4:
        return "aes_and_rc4" if value & ETYPE_AES else "rc4_only"
    return "aes_only" if value & ETYPE_AES else None


# ---- Group Policy links ----------------------------------------------------------------------------------------------

_GPLINK = re.compile(r"\[LDAP://([^;\]]{1,1024});([0-9]{1,3})\]", re.IGNORECASE)
GPLINK_DISABLED, GPLINK_ENFORCED = 0x1, 0x2
_GPO_DN = re.compile(r"cn=(\{[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\}),cn=policies,cn=system,", re.IGNORECASE)


def parse_gplink(text):
    """The links of a ``gPLink`` value as ``[{"guid", "disabled", "enforced", "dn"}]``; None when the text is not made only of ``[LDAP://dn;options]`` items.

    ``guid`` is the GPO's GUID in braces, upper case, taken from a ``CN={GUID},CN=Policies,CN=System,...`` DN; a link to anything else is malformed."""
    if not isinstance(text, str) or len(text) > 65536:
        return None
    body = text.strip()
    if not body:
        return []
    links, position = [], 0
    for match in _GPLINK.finditer(body):
        if match.start() != position:
            return None
        position = match.end()
        dn, options = match.group(1), int(match.group(2))
        guid = _GPO_DN.match(dn)
        if guid is None or options > 3:
            return None
        links.append({"guid": guid.group(1).upper(), "disabled": bool(options & GPLINK_DISABLED), "enforced": bool(options & GPLINK_ENFORCED), "dn": dn})
    return links if position == len(body) else None


def gpo_guid(value):
    """``{GUID}`` in upper case from a GPO container name; None when it is not a GUID in braces."""
    if isinstance(value, str) and re.fullmatch(r"\{[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\}", value.strip()):
        return value.strip().upper()
    return None


# ---- well-known SIDs -------------------------------------------------------------------------------------------------

WELL_KNOWN_SIDS = {
    "S-1-1-0": "Everyone", "S-1-3-0": "Creator Owner", "S-1-5-9": "Enterprise Domain Controllers", "S-1-5-10": "SELF",
    "S-1-5-11": "Authenticated Users", "S-1-5-18": "SYSTEM", "S-1-5-32-544": "Administrators", "S-1-5-32-545": "Users",
    "S-1-5-32-546": "Guests", "S-1-5-32-548": "Account Operators", "S-1-5-32-549": "Server Operators", "S-1-5-32-550": "Print Operators",
    "S-1-5-32-551": "Backup Operators", "S-1-5-32-554": "Pre-Windows 2000 Compatible Access",
}
DOMAIN_RIDS = {
    498: "Enterprise Read-only Domain Controllers", 500: "Administrator", 501: "Guest", 502: "krbtgt", 512: "Domain Admins", 513: "Domain Users",
    514: "Domain Guests", 515: "Domain Computers", 516: "Domain Controllers", 518: "Schema Admins", 519: "Enterprise Admins",
    520: "Group Policy Creator Owners", 521: "Read-only Domain Controllers",
}
# Groups that any domain member belongs to; granting rights to them is granting them to (almost) everyone.
BROAD_SIDS = {"S-1-1-0", "S-1-5-11", "S-1-5-32-545", "S-1-5-32-546"}
BROAD_RIDS = {501, 513, 514, 515}


def well_known(sid):
    """The name of a well-known SID or of a standard ``S-1-5-21-<domain>-<RID>`` account or group; None for any other SID."""
    text = sid_text(sid)
    if text is None:
        return None
    if text in WELL_KNOWN_SIDS:
        return WELL_KNOWN_SIDS[text]
    if text.startswith("S-1-5-21-"):
        rid = sid_rid(text)
        if rid in DOMAIN_RIDS and len(text.split("-")) >= 8:
            return DOMAIN_RIDS[rid]
    return None


def is_broad(sid):
    """True for a principal that stands for (nearly) every account: Everyone, Authenticated Users, Users, Guests, Domain Users/Guests/Computers, Guest."""
    text = sid_text(sid)
    if text is None:
        return False
    return text in BROAD_SIDS or (text.startswith("S-1-5-21-") and len(text.split("-")) >= 8 and sid_rid(text) in BROAD_RIDS)
