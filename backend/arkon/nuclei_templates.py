"""Reviewed Nuclei template catalogue and the safety gate every template must pass (VUL-08).

Third-party templates are code from outside. A template is accepted only when a named reviewer approved the exact
file hash, its tags are inside the reviewed ``allowedTags``, and the file itself is read-only in the strict sense
used here: HTTP only, ``GET``/``HEAD`` with a plain path under the target, no body, no raw request, no payload or
fuzzing, no redirect following, no out-of-band (interactsh) callback and no workflow, code, headless or
JavaScript. Whatever this reader cannot understand is refused. A package signature proves who issued the
catalogue, not that the templates are safe, so the same gate runs when the package is built, when it is installed
and again right before a template is handed to the scanner.
"""
from __future__ import annotations

from datetime import date, timedelta
import hashlib
import re

from . import simple_yaml
from .knowledge_scores import _source, day

CATALOGUE_FILE = "nuclei-catalogue.json"
TEMPLATE_PATH = re.compile(r"templates/[a-z0-9][a-z0-9._-]{0,63}\.yaml")
MAX_TEMPLATES = 500
MAX_TOTAL_BYTES = 8 * 1024 * 1024
FORBIDDEN_TAGS = frozenset({
    "intrusive", "dos", "fuzz", "fuzzing", "brute", "bruteforce", "brute-force", "exploit", "default-login", "default-logins",
    "oast", "interactsh", "headless", "code", "javascript", "workflow", "sqli", "xss", "lfi", "rfi", "ssrf", "rce", "ssti",
    "xxe", "injection"})
ALLOWED_VARIABLES = frozenset({"BaseURL", "RootURL", "Hostname", "Host", "Port"})
_ID = re.compile(r"[a-z0-9][a-z0-9_.-]{0,63}")
_TAG = re.compile(r"[a-z0-9][a-z0-9_.-]{0,31}")
_CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,19}")
_SHA = re.compile(r"[0-9a-f]{64}")
_VARIABLE = re.compile(r"\{\{\s*([^{}]*?)\s*\}\}")
_LEADING_VARIABLE = re.compile(r"\{\{(?:BaseURL|RootURL)\}\}")
_PATH_CHARACTERS = re.compile(r"[A-Za-z0-9._~/%?&=+,:@()*!-]*")
_KVAL_KEY = re.compile(r"[a-z][a-z0-9_-]{0,63}")
# Names of values that identify a session or a person: never captured into evidence (hard rule: no secret in evidence).
SENSITIVE_NAME = re.compile(r"cookie|token|passw|secret|auth|session|sessid|bearer|jwt|csrf|xsrf|credential|api[-_ ]?key|private|signature", re.IGNORECASE)
_HEADER_NAME = re.compile(r"[A-Za-z][A-Za-z0-9-]{0,40}")
_SEVERITIES = ("info", "low", "medium", "high", "critical", "unknown")
_TOP_LEVEL = {"id", "info", "http", "requests"}
_INFO_KEYS = {"name", "author", "severity", "description", "reference", "classification", "metadata", "tags", "remediation", "impact"}
_REQUEST_KEYS = {"id", "name", "method", "path", "headers", "matchers-condition", "matchers", "extractors", "stop-at-first-match"}
_MATCHER_KEYS = {"type", "part", "words", "regex", "status", "size", "condition", "negative", "name"}
_EXTRACTOR_KEYS = {"type", "part", "regex", "group", "kval", "name", "internal"}
_FORBIDDEN_HEADERS = frozenset({"authorization", "proxy-authorization", "cookie"})
_DANGEROUS_SECTIONS = {"workflows", "workflow", "code", "headless", "javascript", "dns", "tcp", "file", "ssl", "network", "websocket",
                       "whois", "flow", "variables", "constants", "self-contained", "signature", "digest", "http2"}
_DANGEROUS_REQUEST_KEYS = {"raw", "body", "payloads", "attack", "fuzzing", "unsafe", "redirects", "host-redirects", "max-redirects",
                           "req-condition", "race", "race_count", "threads", "pipeline", "cookie-reuse", "digest-username",
                           "digest-password", "skip-variables-check", "disable-cookie", "read-all", "stop-at-first-match-across"}


class TemplateRejected(ValueError):
    """A template or catalogue entry that must not be run."""


def _string_list(value, label, minimum, maximum, limit=512):
    if isinstance(value, str):
        value = [value]
    if not isinstance(value, list) or not minimum <= len(value) <= maximum:
        raise TemplateRejected(f"{label} ro‘yxati yaroqsiz.")
    for item in value:
        if not isinstance(item, str) or not 1 <= len(item) <= limit or any(ord(char) < 32 for char in item):
            raise TemplateRejected(f"{label} qiymati yaroqsiz.")
    return value


def _variables_only_allowed(text: str, label: str):
    for name in _VARIABLE.findall(text):
        if name not in ALLOWED_VARIABLES:
            raise TemplateRejected(f"{label}da ruxsat etilmagan o‘zgaruvchi: {{{{{name}}}}}.")
    if "{{" in _VARIABLE.sub("", text) or "}}" in _VARIABLE.sub("", text):
        raise TemplateRejected(f"{label}da yaroqsiz o‘zgaruvchi yozuvi.")


def _walk_strings(node, label):
    if isinstance(node, str):
        _variables_only_allowed(node, label)
    elif isinstance(node, list):
        for item in node:
            _walk_strings(item, label)
    elif isinstance(node, dict):
        for value in node.values():
            _walk_strings(value, label)


def normalise_tags(value) -> list[str]:
    raw = value.split(",") if isinstance(value, str) else value
    if not isinstance(raw, list):
        raise TemplateRejected("Shablon teglari yaroqsiz.")
    tags = []
    for item in raw:
        tag = item.strip().lower() if isinstance(item, str) else ""
        if not _TAG.fullmatch(tag):
            raise TemplateRejected("Shablon tegi yaroqsiz.")
        if tag not in tags:
            tags.append(tag)
    if not 1 <= len(tags) <= 32:
        raise TemplateRejected("Shablonda 1–32 ta teg bo‘lishi kerak.")
    return tags


def _matcher(raw, index):
    if not isinstance(raw, dict) or raw.keys() - _MATCHER_KEYS:
        raise TemplateRejected("Matcher qo‘llanmaydigan maydon yoki turni o‘z ichiga oladi.")
    kind = raw.get("type")
    if kind not in ("word", "status", "regex", "size"):
        raise TemplateRejected("Faqat word, status, regex va size matcherlari qo‘llanadi (dsl va boshqalar yo‘q).")
    if kind == "word":
        _string_list(raw.get("words"), "words", 1, 32)
    elif kind == "regex":
        _string_list(raw.get("regex"), "regex", 1, 16)
    elif kind == "status":
        statuses = raw.get("status")
        if not isinstance(statuses, list) or not 1 <= len(statuses) <= 16 or any(type(s) is not int or not 100 <= s <= 599 for s in statuses):
            raise TemplateRejected("status matcheri 100–599 oralig‘idagi sonlar ro‘yxati bo‘lishi kerak.")
    else:
        sizes = raw.get("size")
        if not isinstance(sizes, list) or not 1 <= len(sizes) <= 16 or any(type(s) is not int or not 0 <= s <= 10_000_000 for s in sizes):
            raise TemplateRejected("size matcheri sonlar ro‘yxati bo‘lishi kerak.")
    part = raw.get("part", "body")
    if not isinstance(part, str) or not re.fullmatch(r"[a-z_]{1,32}", part):
        raise TemplateRejected("Matcher qismi yaroqsiz.")
    if raw.get("condition", "or") not in ("and", "or") or "negative" in raw and type(raw["negative"]) is not bool:
        raise TemplateRejected("Matcher sharti yaroqsiz.")


def _extractor(raw):
    if not isinstance(raw, dict) or raw.keys() - _EXTRACTOR_KEYS or raw.get("type") not in ("regex", "kval"):
        raise TemplateRejected("Faqat regex va kval extractorlari qo‘llanadi.")
    if raw["type"] == "regex":
        for pattern in _string_list(raw.get("regex"), "extractor regex", 1, 8):
            if SENSITIVE_NAME.search(pattern):
                raise TemplateRejected("Extractor sessiya, token yoki maxfiy qiymatni yig‘masligi kerak.")
    else:
        for key in _string_list(raw.get("kval"), "kval", 1, 8, 128):
            if _KVAL_KEY.fullmatch(key) is None or SENSITIVE_NAME.search(key):
                raise TemplateRejected("kval kaliti yaroqsiz yoki sessiya (cookie, token, authorization) sarlavhasini yig‘adi.")


def _request(raw):
    if not isinstance(raw, dict):
        raise TemplateRejected("HTTP so‘rovi lug‘at bo‘lishi kerak.")
    for key in raw:
        if key in _DANGEROUS_REQUEST_KEYS:
            raise TemplateRejected(f"HTTP so‘rovida xavfli maydon: {key}.")
    if raw.keys() - _REQUEST_KEYS:
        raise TemplateRejected("HTTP so‘rovida qo‘llanmaydigan maydon bor.")
    method = raw.get("method", "GET")
    if method not in ("GET", "HEAD"):
        raise TemplateRejected("Faqat GET yoki HEAD so‘rovlari ruxsat etiladi.")
    paths = _string_list(raw.get("path"), "path", 1, 8, 256)
    for path in paths:
        _variables_only_allowed(path, "path")
        lead = _LEADING_VARIABLE.match(path)
        if lead is None:
            raise TemplateRejected("Yo‘l {{BaseURL}} yoki {{RootURL}} bilan boshlanishi kerak.")
        # The text right after the target variable decides which host the request goes to: ``{{BaseURL}}@other-host/x`` or
        # ``{{BaseURL}}:81/x`` or ``{{BaseURL}}.other.example/x`` would reach another address. Only a path (``/``) or a
        # query (``?``) may follow, checked on the raw text, and the rest is literal (no further variable).
        tail = path[lead.end():]
        if tail and tail[0] not in "/?":
            raise TemplateRejected("{{BaseURL}} dan keyin faqat ‘/’ yoki ‘?’ kelishi mumkin: host, port yoki foydalanuvchi qismini o‘zgartirish rad etiladi.")
        if "{{" in tail or "}}" in tail:
            raise TemplateRejected("Yo‘lning {{BaseURL}} dan keyingi qismida o‘zgaruvchi bo‘lishi mumkin emas.")
        if _PATH_CHARACTERS.fullmatch(tail) is None or ".." in tail or "%2e" in tail.lower() or "%00" in tail.lower() or "//" in tail:
            raise TemplateRejected("Yo‘lda ruxsat etilmagan belgi yoki yuqoriga chiqish (..) bor.")
    headers = raw.get("headers", {})
    if not isinstance(headers, dict) or len(headers) > 8:
        raise TemplateRejected("Sarlavhalar lug‘ati yaroqsiz.")
    for name, value in headers.items():
        if (not isinstance(name, str) or _HEADER_NAME.fullmatch(name) is None or name.lower() in _FORBIDDEN_HEADERS
                or not isinstance(value, str) or len(value) > 256 or any(ord(char) < 32 for char in value)):
            raise TemplateRejected("Shablon sarlavhasi ruxsat etilmagan yoki yaroqsiz.")
        _variables_only_allowed(value, "sarlavha")
    matchers = raw.get("matchers")
    if not isinstance(matchers, list) or not 1 <= len(matchers) <= 16:
        raise TemplateRejected("Kamida bitta (ko‘pi bilan 16 ta) matcher kerak.")
    for index, matcher in enumerate(matchers):
        _matcher(matcher, index)
    if raw.get("matchers-condition", "or") not in ("and", "or"):
        raise TemplateRejected("matchers-condition and yoki or bo‘lishi kerak.")
    extractors = raw.get("extractors", [])
    if not isinstance(extractors, list) or len(extractors) > 8:
        raise TemplateRejected("Extractorlar ro‘yxati yaroqsiz.")
    for extractor in extractors:
        _extractor(extractor)
    if "stop-at-first-match" in raw and type(raw["stop-at-first-match"]) is not bool:
        raise TemplateRejected("stop-at-first-match mantiqiy qiymat bo‘lishi kerak.")
    return method, len(paths)


def inspect_template(data: bytes) -> dict:
    """Read-only structural check of one template; returns what a reviewer needs to see, or raises TemplateRejected."""
    if not isinstance(data, bytes) or not 1 <= len(data) <= simple_yaml.MAX_BYTES:
        raise TemplateRejected("Shablon hajmi yaroqsiz.")
    try:
        document = simple_yaml.load(data)
    except simple_yaml.YamlError as exc:
        raise TemplateRejected("Shablon qo‘llab-quvvatlanadigan YAML qismiga mos emas: " + str(exc)) from exc
    if not isinstance(document, dict):
        raise TemplateRejected("Shablon lug‘at bo‘lishi kerak.")
    for key in document:
        if key in _DANGEROUS_SECTIONS or key not in _TOP_LEVEL:
            raise TemplateRejected(f"Shablonda ruxsat etilmagan bo‘lim: {key}. Workflow, code, headless, javascript va boshqa protokollar rad etiladi.")
    identifier = document.get("id")
    if not isinstance(identifier, str) or _ID.fullmatch(identifier) is None:
        raise TemplateRejected("Shablon identifikatori yaroqsiz.")
    info = document.get("info")
    if not isinstance(info, dict) or info.keys() - _INFO_KEYS or not isinstance(info.get("name"), str) or not info["name"].strip():
        raise TemplateRejected("Shablon info bo‘limi yaroqsiz.")
    severity = str(info.get("severity", "info")).lower()
    if severity not in _SEVERITIES:
        raise TemplateRejected("Shablon jiddiyligi yaroqsiz.")
    tags = normalise_tags(info.get("tags"))
    blocked = sorted(set(tags) & FORBIDDEN_TAGS)
    if blocked:
        raise TemplateRejected("Shablonda taqiqlangan teg: " + ", ".join(blocked) + ".")
    cves = []
    classification = info.get("classification", {})
    if not isinstance(classification, dict):
        raise TemplateRejected("Shablon classification bo‘limi yaroqsiz.")
    if "cve-id" in classification:
        for value in _string_list(classification["cve-id"] if not isinstance(classification["cve-id"], str)
                                  else [part.strip() for part in classification["cve-id"].split(",")], "cve-id", 1, 16, 32):
            if not _CVE.fullmatch(value.upper()):
                raise TemplateRejected("Shablondagi CVE identifikatori yaroqsiz.")
            cves.append(value.upper())
    http = document.get("http", document.get("requests"))
    if "http" in document and "requests" in document:
        raise TemplateRejected("Shablonda http va requests birga bo‘lishi mumkin emas.")
    if not isinstance(http, list) or not 1 <= len(http) <= 4:
        raise TemplateRejected("Shablonda 1–4 ta HTTP so‘rovi bo‘lishi kerak.")
    _walk_strings(document, "Shablon")
    methods, paths = set(), 0
    for request in http:
        method, count = _request(request)
        methods.add(method)
        paths += count
    return {"id": identifier, "name": info["name"].strip()[:200], "severity": severity, "tags": tags, "cve": sorted(set(cves)),
            "methods": sorted(methods), "requests": len(http), "paths": paths}


def _reviewer(value):
    if not isinstance(value, str) or not 2 <= len(value) <= 120 or value != value.strip() or not value.isprintable():
        raise TemplateRejected("Ko‘rib chiquvchi (reviewer) nomi yaroqsiz.")
    return value


def compile_catalogue(document: object, files: dict[str, bytes], manifest_hashes: dict[str, str]) -> "NucleiCatalogue":
    """Validate the catalogue file against the template files of the same package (all hash-pinned by the signed manifest)."""
    if (not isinstance(document, dict) or set(document) != {"schema", "source", "templates"} or document["schema"] != "1.0"):
        raise TemplateRejected("Nuclei katalogi maydonlari yaroqsiz.")
    try:
        source = _source(document["source"])
    except ValueError as exc:
        raise TemplateRejected(str(exc)) from exc
    rows = document["templates"]
    if not isinstance(rows, list) or not 1 <= len(rows) <= MAX_TEMPLATES:
        raise TemplateRejected("Nuclei katalogida 1–500 ta shablon bo‘lishi kerak.")
    catalogue = NucleiCatalogue(source)
    seen_files, total = set(), 0
    for row in rows:
        if (not isinstance(row, dict) or set(row) != {"id", "file", "sha256", "reviewer", "reviewedAt", "allowedTags"}):
            raise TemplateRejected("Nuclei katalog yozuvining maydonlari yaroqsiz.")
        identifier, name, digest = row["id"], row["file"], row["sha256"]
        if not isinstance(identifier, str) or _ID.fullmatch(identifier) is None or identifier in catalogue.templates:
            raise TemplateRejected("Nuclei katalogida shablon identifikatori yaroqsiz yoki takrorlangan.")
        if not isinstance(name, str) or TEMPLATE_PATH.fullmatch(name) is None or name in seen_files:
            raise TemplateRejected("Nuclei katalogida shablon fayli yo‘li yaroqsiz yoki takrorlangan.")
        seen_files.add(name)
        if not isinstance(digest, str) or _SHA.fullmatch(digest) is None:
            raise TemplateRejected("Nuclei katalogida SHA-256 yaroqsiz.")
        if name not in files or manifest_hashes.get(name) != digest or hashlib.sha256(files[name]).hexdigest() != digest:
            raise TemplateRejected("Shablon fayli xeshi katalog yoki imzolangan manifestdagi xeshga mos emas.")
        try:
            reviewed = day(row["reviewedAt"], "Ko‘rib chiqilgan sana")
        except ValueError as exc:
            raise TemplateRejected(str(exc)) from exc
        if reviewed > date.today() + timedelta(days=1):
            raise TemplateRejected("Ko‘rib chiqilgan sana kelajakda.")
        allowed = normalise_tags(row["allowedTags"])
        if len(allowed) > 16 or set(allowed) & FORBIDDEN_TAGS:
            raise TemplateRejected("Ruxsat etilgan teglar ro‘yxatida taqiqlangan teg bor yoki ro‘yxat juda uzun.")
        inspected = inspect_template(files[name])
        if inspected["id"] != identifier or name != f"templates/{identifier}.yaml":
            raise TemplateRejected("Shablon identifikatori katalog va fayl nomiga mos emas.")
        if not set(inspected["tags"]) <= set(allowed):
            raise TemplateRejected("Shablon teglari ko‘rib chiqilgan allowedTags ichida emas.")
        total += len(files[name])
        if total > MAX_TOTAL_BYTES:
            raise TemplateRejected("Shablonlar umumiy hajmi chegaradan oshdi.")
        catalogue.templates[identifier] = {"id": identifier, "file": name, "sha256": digest, "reviewer": _reviewer(row["reviewer"]),
                                           "reviewedAt": row["reviewedAt"], "allowedTags": allowed, "name": inspected["name"],
                                           "severity": inspected["severity"], "cve": inspected["cve"], "tags": inspected["tags"],
                                           "content": files[name]}
    return catalogue


class NucleiCatalogue:
    def __init__(self, source):
        self.source = source
        self.templates: dict[str, dict] = {}

    def listing(self) -> list[dict]:
        """Template metadata without file content, safe for status and evidence."""
        return [{key: value for key, value in row.items() if key != "content"} for row in self.templates.values()]

    def verified_templates(self) -> list[dict]:
        """Every template re-hashed and re-inspected right before use; a template that no longer passes is dropped."""
        usable = []
        for row in self.templates.values():
            try:
                if hashlib.sha256(row["content"]).hexdigest() != row["sha256"]:
                    continue
                inspect_template(row["content"])
            except TemplateRejected:
                continue
            usable.append(row)
        return usable
