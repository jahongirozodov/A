"""Evidence-safe parsing of one HTTP response head.

Only an allow-list of header values is kept. Cookies are reduced to a name and attribute
flags: the value is never stored. Authentication challenges keep only the scheme names and
the realm label. Nothing here follows a redirect or reads a body.
"""
from __future__ import annotations

import ipaddress
import re
from typing import Callable
from urllib.parse import urlsplit

CAPTURED_HEADERS = frozenset({
    "server", "content-type", "strict-transport-security", "x-content-type-options", "location",
    "x-frame-options", "content-security-policy", "content-security-policy-report-only", "referrer-policy",
    "permissions-policy", "cross-origin-opener-policy", "cross-origin-resource-policy",
    "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version", "x-generator",
    "access-control-allow-origin", "access-control-allow-credentials", "allow"})
# Value length kept per header. A value that is longer is cut and listed in ``truncatedHeaders``: a cut
# value is partial evidence and the controls never judge it as a whole.
_LONG_HEADERS = {"content-security-policy": 8192, "content-security-policy-report-only": 8192, "permissions-policy": 1024}
_TOKEN = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+")
_SCHEMES = ("basic", "digest", "bearer", "negotiate", "ntlm", "kerberos", "mutual", "oauth", "scram-sha-256", "scram-sha-1", "hoba")
_QUOTED = re.compile(r'"(?:[^"\\]|\\.)*"')
_REALM = re.compile(r'realm\s*=\s*"((?:[^"\\]|\\.)*)"', re.IGNORECASE)
_PRODUCT = re.compile(r"([A-Za-z][A-Za-z0-9._!#$%&'*+^`|~-]{0,63})(?:/([A-Za-z0-9._!#$%&'*+^`|~-]{1,64}))?")
_NUMERIC_VERSION = re.compile(r"[0-9]{1,6}(?:\.[0-9]{1,6}){0,3}")
MAX_HEADER_NAMES = 64
MAX_COOKIES = 20
REDIRECT_STATUSES = (301, 302, 303, 307, 308)
# Stored in place of a Location value that could not be reduced to a scheme, host and path.
INVALID_REDIRECT = "[noto‘g‘ri redirect; kuzatilmadi]"
_HOSTNAME = re.compile(r"[a-z0-9_](?:[a-z0-9_.-]{0,251}[a-z0-9_])?")


def clean(value: object, limit: int | None = 512) -> str:
    return "".join(c for c in str(value) if c.isprintable() or c == "\t").strip()[:limit]


def parse_cookie(value: str) -> dict:
    """Reduce one Set-Cookie line to its name and attribute flags. The value is dropped here."""
    parts = value.split(";")
    name, separator, _discarded = parts[0].partition("=")
    name = name.strip()
    if not separator or not _TOKEN.fullmatch(name):
        return {"name": None, "valid": False}
    attributes = {}
    for part in parts[1:]:
        key, _, setting = part.partition("=")
        attributes.setdefault(key.strip().lower(), setting.strip())
    same_site = attributes.get("samesite")
    if same_site is not None:
        same_site = same_site.lower() if same_site.lower() in {"lax", "strict", "none"} else "invalid"
    path = attributes.get("path")
    return {"name": name[:64], "valid": True, "secure": "secure" in attributes, "httpOnly": "httponly" in attributes,
            "sameSite": same_site, "hasDomain": "domain" in attributes,
            "path": clean(path, 64) if path is not None else None,
            "persistent": "max-age" in attributes or "expires" in attributes,
            "partitioned": "partitioned" in attributes}


def parse_challenge(value: str) -> dict:
    """Scheme names and the realm label of one WWW-Authenticate header; nonces and tokens are never kept."""
    stripped = _QUOTED.sub('""', value).lower()
    schemes = [scheme for scheme in _SCHEMES if re.search(r"(?:^|[\s,])" + re.escape(scheme) + r"(?=[\s,]|$)", stripped)]
    realm = _REALM.search(value)
    return {"schemes": schemes, "realm": clean(realm.group(1), 120) if realm else None}


def parse_banner(value: object, source: str = "server") -> list[dict]:
    """Product tokens and versions of a Server or X-Powered-By header. Unparseable text yields nothing."""
    if not isinstance(value, str) or not value.strip():
        return []
    text, products, index = value.strip(), [], 0
    while index < len(text) and len(products) < 8:
        char = text[index]
        if char.isspace() or char == ",":
            index += 1
        elif char == "(":
            depth, start = 1, index + 1
            index += 1
            while index < len(text) and depth:
                depth += (text[index] == "(") - (text[index] == ")")
                index += 1
            if depth:
                return []
            if products and products[-1]["comment"] is None:
                products[-1]["comment"] = clean(text[start:index - 1], 80) or None
        else:
            end = index
            while end < len(text) and not text[end].isspace() and text[end] not in ",(":
                end += 1
            match = _PRODUCT.fullmatch(text[index:end])
            if not match:
                return []
            version = match.group(2)
            products.append({"product": match.group(1), "version": version, "source": source,
                             "numeric": bool(version and _NUMERIC_VERSION.fullmatch(version)), "comment": None})
            index = end
    return products


def https_redirect_state(details: object) -> str:
    """Whether a response head redirects to an https address, judged only from evidence that is unambiguous.

    ``secure``: a redirect status with one complete Location whose scheme is https and which names a host.
    ``ambiguous``: a redirect status whose Location was given more than once, was cut, could not be reduced to
    a host, or is an https address without a host. Browsers refuse or choose among such answers, so the target
    is unknown and never counts as a secure redirect.
    ``other``: no redirect, no Location (or an empty one, which names no target), or a Location that is
    readable and is not https (relative or http).
    """
    if not isinstance(details, dict) or details.get("statusCode") not in REDIRECT_STATUSES:
        return "other"
    headers = details.get("headers")
    value = headers.get("location") if isinstance(headers, dict) else None
    if value is None:
        return "other"
    if "location" in (details.get("duplicateHeaders") or []) or "location" in (details.get("truncatedHeaders") or []):
        return "ambiguous"
    if not isinstance(value, str):
        return "ambiguous"
    if not value.strip():
        return "other"
    if value == INVALID_REDIRECT:
        return "ambiguous"
    try:
        parts = urlsplit(value.strip())
        host = parts.hostname
    except ValueError:
        return "ambiguous"
    if parts.scheme.lower() != "https":
        return "other"
    if not host:
        return "ambiguous"
    if _HOSTNAME.fullmatch(host):
        return "secure"
    try:
        ipaddress.ip_address(host)
        return "secure"
    except ValueError:
        return "ambiguous"


def parse_head(lines: list[str], location_filter: Callable[[str], str] | None = None) -> dict:
    """Header lines (without the status line) to allow-listed evidence."""
    headers, names, seen, duplicates, truncated = {}, [], {}, set(), set()
    cookies, challenges, cookie_count = [], [], 0
    for line in lines:
        if ":" not in line:
            continue
        raw_name, value = line.split(":", 1)
        name = raw_name.strip().lower()
        if not _TOKEN.fullmatch(name):
            continue
        if name not in seen and len(names) < MAX_HEADER_NAMES:
            names.append(name)
        seen[name] = seen.get(name, 0) + 1
        if name == "set-cookie":
            cookie_count += 1
            if len(cookies) < MAX_COOKIES:
                cookies.append(parse_cookie(value))
        elif name == "www-authenticate":
            if len(challenges) < 8:
                challenges.append(parse_challenge(value))
        elif name in CAPTURED_HEADERS:
            if name in headers:
                duplicates.add(name)
                continue
            full, limit = clean(value.strip(), None), _LONG_HEADERS.get(name, 512)
            if len(full) > limit:
                truncated.add(name)
            headers[name] = location_filter(value.strip()) if name == "location" and location_filter else full[:limit]
    return {"headers": headers, "headerNames": names, "duplicateHeaders": sorted(duplicates),
            "truncatedHeaders": sorted(truncated),
            "cookies": cookies, "cookieCount": cookie_count, "cookiesTruncated": cookie_count > len(cookies),
            "authChallenges": challenges}
