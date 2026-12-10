"""REP-17: what a report never contains and what an operator may ask it not to show.

* Credentials are never in a report. A value under a credential field name (``storage.SECRET_FIELDS``) is replaced by ``[redacted]`` in every report, whatever
  the options are. (Credentials are not part of a snapshot to begin with; this is the second line of defence.)
* Optional masking replaces IPv4 addresses, device names (host names) and account names by stable pseudonyms (``IP-001``, ``HOST-001``, ``USER-001``)
  everywhere in the data the report is built from: devices, findings, evidence text, comparison, plan and exceptions. The pseudonyms are numbered in a fixed
  order of the real values, so regenerating the report from the same audit gives the same pseudonyms; the mapping itself is never written to the report.
* Masking works on the values this audit knows (fields of the devices and connections) and on the shape of an IPv4 address. A name that appears only inside
  free text and is not a known field value is not found. The report says so, and says that the SHA-256 values refer to the unmasked audit.
"""
from __future__ import annotations

import copy
import ipaddress
import re

from .storage import SECRET_FIELDS

REDACTED = "[redacted]"
_IPV4 = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w])")
HOST_FIELDS = ("name", "hostname", "hostName", "dnsName", "fqdn", "netbiosName", "computerName")
USER_FIELDS = ("username", "userName", "user", "account", "accountName", "samAccountName", "login")
MIN_NAME = 3
LIMITATION = ("Niqoblash audit ma’lumotidagi maydonlar qiymati va IPv4 manzil shakli bo‘yicha ishlaydi; erkin matn ichida faqat shunday topilgan nomlar almashtiriladi. "
              "Hisobotni tashqariga berishdan oldin uni ko‘zdan kechiring. Niqoblangan hisobotdagi SHA-256 qiymatlari niqoblanmagan audit nusxasiga tegishli.")
_SECRET_KEYS = {item.lower() for item in SECRET_FIELDS}


def scrub(value):
    """A copy of ``value`` with every credential-named field replaced; the first line of defence of REP-17 (always applied)."""
    if isinstance(value, dict):
        return {key: REDACTED if str(key).lower() in _SECRET_KEYS and item not in (None, "", False) else scrub(item) for key, item in value.items()}
    if isinstance(value, list):
        return [scrub(item) for item in value]
    return value


def _walk_strings(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for item in value.values():
            yield from _walk_strings(item)
    elif isinstance(value, list):
        for item in value:
            yield from _walk_strings(item)


def _fields(value, names, guarded=()):
    """Values of the fields called ``names`` anywhere in ``value``. A field in ``guarded`` (``name``) counts only in a record that also has an address, i.e. a device or
    an asset: the ``name`` of a service, a product or a check is not a host name."""
    found = set()
    if isinstance(value, dict):
        for key, item in value.items():
            if key in names and isinstance(item, str) and (key not in guarded or "ip" in value):
                found.add(item.strip())
            else:
                found |= _fields(item, names, guarded)
    elif isinstance(value, list):
        for item in value:
            found |= _fields(item, names, guarded)
    return found


def _valid_ip(text):
    try:
        ipaddress.IPv4Address(text)
        return True
    except ValueError:
        return False


def known_values(*sources):
    """The IPv4 addresses, device names and account names found in the given data (the values masking replaces)."""
    addresses, hosts, users = set(), set(), set()
    for source in sources:
        for text in _walk_strings(source):
            addresses.update(match for match in _IPV4.findall(text) if _valid_ip(match))
        hosts |= _fields(source, HOST_FIELDS, guarded=("name",))
        users |= _fields(source, USER_FIELDS)
    hosts = {item for item in hosts if len(item) >= MIN_NAME and not _valid_ip(item) and item not in addresses}
    users = {item for item in users if len(item) >= MIN_NAME and item not in hosts and item not in addresses}
    return sorted(addresses, key=lambda item: tuple(int(part) for part in item.split("."))), sorted(hosts, key=str.lower), sorted(users, key=str.lower)


def _pattern(names):
    ordered = sorted(names, key=lambda item: (-len(item), item))
    return re.compile(r"(?<![\w.-])(?:" + "|".join(re.escape(item) for item in ordered) + r")(?![\w-])", re.IGNORECASE) if ordered else None


def apply(sources: dict, options: dict | None):
    """Mask every value in ``sources`` (``{name: data}``) as ``options`` ask, after scrubbing credential fields.

    Returns ``(masked_sources, summary)``; the summary lists what was switched on and how many distinct values were replaced (never the values)."""
    options = options if isinstance(options, dict) else {}
    result = {name: scrub(copy.deepcopy(value)) for name, value in sources.items()}
    wanted = {key: bool(options.get(key)) for key in ("ip", "hostname", "username")}
    summary = {"ip": wanted["ip"], "hostname": wanted["hostname"], "username": wanted["username"], "counts": {"ip": 0, "hostname": 0, "username": 0}, "credentials": "Hisobotda hisob ma’lumoti (parol, kalit, token) hech qachon bo‘lmaydi."}
    if not any(wanted.values()):
        return result, summary
    addresses, hosts, users = known_values(*result.values())
    maps = {"ip": {item: f"IP-{index:03d}" for index, item in enumerate(addresses, 1)} if wanted["ip"] else {},
            "hostname": {item.lower(): f"HOST-{index:03d}" for index, item in enumerate(hosts, 1)} if wanted["hostname"] else {},
            "username": {item.lower(): f"USER-{index:03d}" for index, item in enumerate(users, 1)} if wanted["username"] else {}}
    summary["counts"] = {key: len(value) for key, value in maps.items()}
    host_pattern, user_pattern = _pattern(hosts) if wanted["hostname"] else None, _pattern(users) if wanted["username"] else None

    def mask_text(text):
        if maps["ip"]:
            text = _IPV4.sub(lambda match: maps["ip"].get(match.group(0), "IP-xxx" if _valid_ip(match.group(0)) else match.group(0)), text)
        if host_pattern:
            text = host_pattern.sub(lambda match: maps["hostname"].get(match.group(0).lower(), match.group(0)), text)
        if user_pattern:
            text = user_pattern.sub(lambda match: maps["username"].get(match.group(0).lower(), match.group(0)), text)
        return text

    def mask(value):
        if isinstance(value, str):
            return mask_text(value)
        if isinstance(value, dict):
            return {key: mask(item) for key, item in value.items()}
        if isinstance(value, list):
            return [mask(item) for item in value]
        return value
    return {name: mask(value) for name, value in result.items()}, summary


def describe(summary) -> list:
    """Plain-language lines for the report's data-date/limitations part."""
    if not isinstance(summary, dict) or not any(summary.get(key) for key in ("ip", "hostname", "username")):
        return []
    labels = {"ip": "IP-manzillar", "hostname": "qurilma nomlari", "username": "foydalanuvchi nomlari"}
    on = [f"{labels[key]} ({summary['counts'][key]})" for key in ("ip", "hostname", "username") if summary.get(key)]
    return ["Niqoblangan hisobot: " + ", ".join(on) + " taxalluslar bilan almashtirilgan (IP-001, HOST-001, USER-001).", LIMITATION]
