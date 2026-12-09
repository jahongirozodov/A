"""Bounded normalization of public NVD CVE and Microsoft CVRF metadata."""
from __future__ import annotations

from datetime import date, datetime, time as clock_time, timedelta, timezone
import re
import time
from urllib.parse import urlencode


_NVD_CVES = "https://services.nvd.nist.gov/rest/json/cves/2.0"
_MSRC_CVRF = "https://api.msrc.microsoft.com/cvrf/v3.0"
_CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,19}")
_DATE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")
_INSTANT = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}"
                      r"(?:\.[0-9]{1,3})?(?:Z|[+-][0-9]{2}:[0-9]{2})")
_UUID = re.compile(r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}")
_CPE = re.compile(r"cpe:2\.3(?::(?:[^\\:\s]|\\[^\s])+){11}")
_BUILD = re.compile(r"[0-9]{1,6}(?:\.[0-9]{1,6}){2,3}")
_MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")
_DOCUMENT = re.compile(rf"[0-9]{{4}}-(?:{'|'.join(_MONTHS)})")
_COMPARATORS = ("versionStartIncluding", "versionStartExcluding", "versionEndIncluding", "versionEndExcluding")
_KNOWN_AFFECTED = 3  # MSRC CVRF JSON enum corresponding to XML "Known Affected".
_VENDOR_FIX = 2
_MAX_NVD_PAGE_SIZE = 200
_MAX_NVD_PAGES = 20
_MAX_MSRC_DOCUMENTS = 12


def _object(value, label):
    if not isinstance(value, dict):
        raise ValueError(f"{label} obyekt bo‘lishi kerak.")
    return value


def _items(value, label, maximum, *, minimum=0):
    if not isinstance(value, list) or not minimum <= len(value) <= maximum:
        raise ValueError(f"{label} ro‘yxati yaroqsiz yoki chegaradan tashqarida.")
    return value


def _string(value, label, maximum):
    if not isinstance(value, str) or not value.strip() or len(value) > maximum or not value.isprintable():
        raise ValueError(f"{label} qiymati yaroqsiz.")
    return value


def _cve_id(value):
    if not isinstance(value, str) or _CVE.fullmatch(value) is None:
        raise ValueError("CVE identifikatori yaroqsiz.")
    return value


def _instant(value, *, end=False):
    if not isinstance(value, str) or not (_DATE.fullmatch(value) or _INSTANT.fullmatch(value)):
        raise ValueError("NVD uchun sana yoki UTC siljishi ko‘rsatilgan ISO vaqt kerak.")
    try:
        if _DATE.fullmatch(value):
            return datetime.combine(date.fromisoformat(value), clock_time(23, 59, 59, 999000) if end else clock_time(),
                                    timezone.utc)
        return datetime.fromisoformat(value).astimezone(timezone.utc)
    except (ValueError, OverflowError) as exc:
        raise ValueError("NVD sanasi yaroqsiz.") from exc


def _nvd_timestamp(value):
    return value.isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _nvd_match(value):
    match = _object(value, "NVD CPE sharti")
    if match.keys() - {"vulnerable", "criteria", "matchCriteriaId", *_COMPARATORS}:
        raise ValueError("NVD CPE sharti qo‘llanmaydigan maydonni o‘z ichiga oladi.")
    vulnerable = match.get("vulnerable")
    criteria = _string(match.get("criteria"), "NVD CPE identifikatori", 4096)
    if type(vulnerable) is not bool or _CPE.fullmatch(criteria) is None:
        raise ValueError("NVD CPE shartida identifikator yoki vulnerable qiymati yaroqsiz.")
    result = {"vulnerable": vulnerable, "criteria": criteria}
    if "matchCriteriaId" in match:
        identity = _string(match["matchCriteriaId"], "NVD shart identifikatori", 36)
        if _UUID.fullmatch(identity) is None:
            raise ValueError("NVD shart identifikatori UUID shaklida bo‘lishi kerak.")
        result["matchCriteriaId"] = identity
    for inclusive, exclusive in ((_COMPARATORS[0], _COMPARATORS[1]), (_COMPARATORS[2], _COMPARATORS[3])):
        if inclusive in match and exclusive in match:
            raise ValueError("NVD CPE shartida bitta chegara ikki marta berilgan.")
        for key in (inclusive, exclusive):
            if key in match:
                result[key] = _string(match[key], "NVD CPE versiya chegarasi", 128).strip()
    return result


def _nvd_rule(value, *, node=False):
    rule = _object(value, "NVD qo‘llanish sharti")
    branch = "cpeMatch" if node else "nodes"
    if rule.keys() - {"operator", "negate", branch}:
        raise ValueError("NVD qo‘llanish shartining shakli qo‘llanmaydi.")
    result = {}
    if node or "operator" in rule:
        if rule.get("operator") not in ("AND", "OR"):
            raise ValueError("NVD qo‘llanish shartida AND yoki OR operatori kerak.")
        result["operator"] = rule["operator"]
    if "negate" in rule:
        if type(rule["negate"]) is not bool:
            raise ValueError("NVD negate maydoni mantiqiy qiymat bo‘lishi kerak.")
        result["negate"] = rule["negate"]
    children = _items(rule.get(branch), "NVD qo‘llanish sharti elementlari", 2048 if node else 128, minimum=1)
    result[branch] = [_nvd_match(item) if node else _nvd_rule(item, node=True) for item in children]
    return result


def _nvd_page(document, offset, page_size):
    page = _object(document, "NVD javobi")
    if page.get("format") != "NVD_CVE" or page.get("version") != "2.0":
        raise ValueError("NVD CVE API 2.0 javobi kutilgan edi.")
    start, total, reported_size = page.get("startIndex"), page.get("totalResults"), page.get("resultsPerPage")
    if any(type(number) is not int or number < 0 for number in (start, total, reported_size)) or start != offset or start > total:
        raise ValueError("NVD sahifalash qiymatlari yaroqsiz.")
    rows = _items(page.get("vulnerabilities"), "NVD CVE sahifasi", page_size)
    if len(rows) != min(page_size, total - offset) or reported_size not in (len(rows), page_size):
        raise ValueError("NVD sahifasi to‘liq emas.")
    return total, rows


def gather_nvd(fetch_json, *, start=None, end=None, cve_id=None, api_key=None,
               page_size=100, max_pages=20, pause=time.sleep, pages_out=None):
    """Return complete NVD applicability records for one explicit interval or CVE ID.

    ``pages_out`` (a list) additionally receives every validated raw response page, so the CVSS metrics the
    applicability records leave out can be normalised from the very same answers (``score_feeds``).
    """
    if (type(page_size) is not int or not 1 <= page_size <= _MAX_NVD_PAGE_SIZE or
            type(max_pages) is not int or not 1 <= max_pages <= _MAX_NVD_PAGES):
        raise ValueError("NVD sahifa hajmi yoki soni ruxsat etilgan chegaradan tashqarida.")
    headers = {"Accept": "application/json"}
    if api_key is not None:
        if not isinstance(api_key, str) or re.fullmatch(r"[A-Za-z0-9_-]{1,256}", api_key) is None:
            raise ValueError("NVD API kaliti yaroqsiz.")
        headers["apiKey"] = api_key
    if cve_id is not None:
        if start is not None or end is not None:
            raise ValueError("NVD uchun CVE identifikatori yoki sana doirasidan birini tanlang.")
        parameters = {"cveId": _cve_id(cve_id)}
        page_size = 1
    else:
        after, before = _instant(start), _instant(end, end=True)
        if not timedelta(0) <= before - after <= timedelta(days=120):
            raise ValueError("NVD sana oralig‘i 120 kundan oshmasligi kerak.")
        parameters = {"lastModStartDate": _nvd_timestamp(after), "lastModEndDate": _nvd_timestamp(before)}

    records, seen = [], set()
    total = None
    for index in range(max_pages):
        offset = index * page_size
        if offset:
            pause(6.1)
        query = urlencode({**parameters, "startIndex": offset, "resultsPerPage": page_size})
        document = fetch_json(f"{_NVD_CVES}?{query}", headers=headers)
        reported_total, rows = _nvd_page(document, offset, page_size)
        if pages_out is not None:
            pages_out.append(document)
        if total is None:
            total = reported_total
            if total > (1 if cve_id is not None else page_size * max_pages):
                raise ValueError("NVD natijalari sahifa chegarasidan oshgan. Sana doirasini qisqartiring.")
        elif reported_total != total:
            raise ValueError("NVD natijalari sahifalar orasida o‘zgardi. So‘rovni qaytaring.")
        for row in rows:
            cve = _object(_object(row, "NVD CVE yozuvi").get("cve"), "NVD CVE")
            identity = _cve_id(cve.get("id"))
            if identity in seen or (cve_id is not None and identity != cve_id):
                raise ValueError("NVD CVE identifikatori takrorlangan yoki so‘rovga mos emas.")
            seen.add(identity)
            status = cve.get("vulnStatus", "")
            if not isinstance(status, str):
                raise ValueError("NVD CVE holati yaroqsiz.")
            if status.casefold() in {"reject", "rejected"}:
                continue
            configurations = _items(cve.get("configurations", []), "NVD konfiguratsiyalari", 64)
            if configurations:
                rules = [_nvd_rule(item) for item in configurations]
                expressions = len(rules) + sum(1 + len(node["cpeMatch"]) for rule in rules for node in rule["nodes"])
                if expressions > 4096:
                    raise ValueError("NVD CVE konfiguratsiyasidagi shartlar soni chegaradan oshgan.")
                records.append({"kind": "nvd", "id": identity, "configurations": rules})
        if offset + len(rows) == total:
            return records
    raise ValueError("NVD natijalari to‘liq olinmadi.")


def _document_id(value):
    if not isinstance(value, str) or _DOCUMENT.fullmatch(value) is None or value.startswith("0000"):
        raise ValueError("MSRC hujjat identifikatori YYYY-Mmm shaklida bo‘lishi kerak.")
    return value


def _document_ids(fetch_json, year, document_ids):
    if (year is None) == (document_ids is None):
        raise ValueError("MSRC uchun yil yoki hujjat identifikatorlarini ko‘rsating.")
    if year is not None:
        year = str(year)
        if re.fullmatch(r"[0-9]{4}", year) is None or year == "0000":
            raise ValueError("MSRC yili to‘rt xonali raqam bo‘lishi kerak.")
        listing = fetch_json(f"{_MSRC_CVRF}/updates/{year}", headers={"Accept": "application/json"})
        if isinstance(listing, dict):
            if listing.get("@odata.nextLink") or listing.get("odata.nextLink"):
                raise ValueError("MSRC yil bo‘yicha to‘liq hujjatlar ro‘yxatini qaytarmadi.")
            listing = listing.get("value")
        rows = _items(listing, "MSRC yil hujjatlari", _MAX_MSRC_DOCUMENTS)
        document_ids = [_object(row, "MSRC hujjat tavsifi").get("ID") for row in rows]
    elif isinstance(document_ids, str):
        document_ids = [document_ids]
    elif isinstance(document_ids, tuple):
        document_ids = list(document_ids)
    ids = [_document_id(value) for value in _items(document_ids, "MSRC hujjat identifikatorlari",
                                                   _MAX_MSRC_DOCUMENTS, minimum=1 if year is None else 0)]
    if len(set(ids)) != len(ids) or (year is not None and any(not item.startswith(f"{year}-") for item in ids)):
        raise ValueError("MSRC hujjat identifikatori takrorlangan yoki so‘ralgan yilga mos emas.")
    return sorted(ids, key=lambda item: (item[:4], _MONTHS.index(item[5:])))


def _msrc_products(document):
    tree = _object(document.get("ProductTree"), "MSRC mahsulotlar daraxti")
    products = {}
    for value in _items(tree.get("FullProductName"), "MSRC to‘liq mahsulot nomlari", 10000):
        item = _object(value, "MSRC mahsuloti")
        identifier = _string(item.get("ProductID"), "MSRC mahsulot identifikatori", 100).strip()
        name = _string(item.get("Value"), "MSRC to‘liq mahsulot nomi", 512).strip()
        if identifier in products and products[identifier] != name:
            raise ValueError("MSRC bir mahsulot identifikatoriga turli nomlar bergan.")
        products[identifier] = name
    return products


def _msrc_affected(vulnerability):
    affected = set()
    for value in _items(vulnerability.get("ProductStatuses", []), "MSRC mahsulot holatlari", 128):
        status = _object(value, "MSRC mahsulot holati")
        category = status.get("Type")
        known_affected = (type(category) is int and category == _KNOWN_AFFECTED) or category == "Known Affected"
        if known_affected:
            for product in _items(status.get("ProductID"), "MSRC ta’sirlangan mahsulotlar", 10000, minimum=1):
                affected.add(_string(product, "MSRC mahsulot identifikatori", 100).strip())
    if len(affected) > 500:
        raise ValueError("MSRC CVE yozuvidagi ta’sirlangan mahsulotlar chegaradan oshgan.")
    return affected


def _msrc_fixed_builds(vulnerability, affected):
    builds, uncertain = {}, set()
    for value in _items(vulnerability.get("Remediations", []), "MSRC tuzatishlari", 10000):
        remediation = _object(value, "MSRC tuzatishi")
        category = remediation.get("Type")
        build = remediation.get("FixedBuild")
        vendor_fix = (type(category) is int and category == _VENDOR_FIX) or category == "Vendor Fix"
        if not vendor_fix or build in (None, ""):
            continue
        for product in _items(remediation.get("ProductID", []), "MSRC tuzatish mahsulotlari", 10000):
            identifier = _string(product, "MSRC mahsulot identifikatori", 100).strip()
            if identifier not in affected:
                continue
            if not isinstance(build, str) or _BUILD.fullmatch(build) is None:
                uncertain.add(identifier)
                continue
            builds.setdefault(identifier, set()).add(build)
    return {identifier: next(iter(values)) for identifier, values in builds.items()
            if len(values) == 1 and identifier not in uncertain}


def _msrc_records(response, document_id):
    document = _object(response, "MSRC CVRF hujjati")
    products = _msrc_products(document)
    seen = set()
    for value in _items(document.get("Vulnerability"), "MSRC CVE yozuvlari", 10000):
        vulnerability = _object(value, "MSRC CVE yozuvi")
        raw_cve = vulnerability.get("CVE")
        if raw_cve in (None, "") or (isinstance(raw_cve, str) and re.fullmatch(r"ADV[0-9]{4,20}", raw_cve)):
            continue
        identity = _cve_id(raw_cve)
        if identity in seen:
            raise ValueError("MSRC hujjatida CVE identifikatori takrorlangan.")
        seen.add(identity)
        affected = _msrc_affected(vulnerability)
        if not affected:
            continue
        if affected - products.keys():
            raise ValueError("MSRC ta’sirlangan mahsulotining to‘liq nomi topilmadi.")
        builds = _msrc_fixed_builds(vulnerability, affected)
        items = []
        for identifier in sorted(affected):
            item = {"productId": identifier, "name": products[identifier]}
            if identifier in builds:
                item["fixedBuild"] = builds[identifier]
            items.append(item)
        yield {"kind": "msrc", "id": identity, "documentId": document_id, "products": items}


def gather_msrc(fetch_json, *, year=None, document_ids=None):
    """Collect Known Affected rows from selected official Microsoft CVRF documents."""
    records = []
    for identifier in _document_ids(fetch_json, year, document_ids):
        document = fetch_json(f"{_MSRC_CVRF}/cvrf/{identifier}", headers={"Accept": "application/json"})
        records.extend(_msrc_records(document, identifier))
    return records
