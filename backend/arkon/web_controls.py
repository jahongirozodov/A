"""Internal web service controls WEB-01 … WEB-12, evaluated from evidence already read by network.inspect_host.

Nothing here opens a connection. Each control reads the response head (one HEAD request to
the service root), the TLS handshake or the protocol matrix that was observed for one open
port, states which response it was read from, and keeps the audit vocabulary: an unreadable,
ambiguous, truncated or unprobed answer is never a pass.
"""
from __future__ import annotations

import re

from . import network
from .network import check, clean_text, evidence, finding
from .tls_versions import LEGACY, verdict as tls_verdict
from .web_http import REDIRECT_STATUSES, https_redirect_state, parse_banner

_REDIRECTS = REDIRECT_STATUSES
_HTML = {"text/html", "application/xhtml+xml"}
_SESSION_COOKIE = re.compile(r"(?i)sess|(?:^|[-_.])sid(?:$|[-_.0-9])|auth|token|jwt|login|sso|remember")
# Well-known anti-forgery token cookies (Angular XSRF-TOKEN, Django csrftoken) are made to be read by page scripts,
# which echo the value in a request header, so a missing HttpOnly on them is not a weakness. A secret such as
# "_csrf" or a session cookie that merely mentions csrf is not exempt.
_SCRIPT_READABLE_COOKIE = re.compile(r"(?i)_?(?:x-?)?(?:xsrf|csrf)[-_]?token")
_MAX_AGE = re.compile(r"(?i)(?:^|;)\s*max-age\s*=\s*\"?([0-9]{1,12})\"?\s*(?:;|$)")
_REFERRER_SAFE = {"no-referrer", "same-origin", "strict-origin", "strict-origin-when-cross-origin", "origin", "origin-when-cross-origin"}
_TECHNOLOGY_HEADERS = ("x-powered-by", "x-aspnet-version", "x-aspnetmvc-version", "x-generator")
_MANAGEMENT_REALM = re.compile(r"(?i)admin|manage|router|gateway|configur|setup|console|controller|switch|firewall|camera|nvr|dvr|"
                               r"printer|\bups\b|idrac|\bilo\b|ipmi|bmc|vcenter|esxi|\bnas\b|storage|control panel")
_MANAGEMENT_PATH = re.compile(r"(?i)/(?:login|admin|manager|console|webui|cgi-bin/luci|setup|configuration)(?:[/.?]|$)")
# Product tokens used by embedded device consoles. A banner match is an indication, never proof.
_EMBEDDED_CONSOLES = {"goahead-webs", "allegro-software-rompager", "rompager", "mini_httpd", "uhttpd", "boa",
                      "mbedthis-appweb", "virata-emweb"}
_MANAGEMENT_PORTS = {5985: "WinRM HTTP", 5986: "WinRM HTTPS"}
_RULE_FIELDS = ("header", "applicable", "required", "outcome", "value", "reason")
_LEGACY_NAMES = {"SSLv2": "SSLv2", "SSLv3": "SSLv3", "TLSv1.0": "TLS 1.0", "TLSv1.1": "TLS 1.1"}
_KEY_ALGORITHMS = {"RSA", "EC", "DSA", "Ed25519", "Ed448"}
_WEAK_DIGESTS = {"md2", "md4", "md5", "sha1"}


def web_ports() -> set[int]:
    return set(network.HTTP_PORTS) | set(network.HTTPS_PORTS)


def _label(scheme: str, port: int) -> str:
    return f"{scheme.upper()}/{port}"


def _latest(service: dict, method: str) -> dict | None:
    found = [item for item in service.get("observations", []) if isinstance(item, dict) and item.get("method") == method]
    return found[-1] if found else None


def _skeleton(identifier: str, title: str, outcome: str, ip: str, port: int, source: dict | None, reason: str,
              details: dict | None = None) -> dict:
    """A check whose evidence is a derived analysis that names the evidence it was read from."""
    proof = None
    if source is not None:
        body = {"sourceMethod": source.get("method"), "sourceTarget": source.get("target"),
                "sourceEvidenceSha256": source.get("sha256"), **(details or {})}
        proof = evidence("web_response_analysis", f"{ip}:{port}", body)
    item = check(identifier, title, outcome, proof, reason)
    item["port"] = port
    return item


def _unreadable(device: dict, service: dict, scheme: str) -> str:
    port = service["port"]
    if scheme == "http":
        for item in device.get("checks", []):
            if item.get("id") == f"HTTP-{port}" and item.get("outcome") == "error":
                return "HTTP javobi olinmadi: " + clean_text(item.get("reason") or "xato", 160)
        return "HTTP so‘rovi yuborilmadi (audit to‘xtatilgan bo‘lishi mumkin)."
    tls = service.get("tls") or {}
    if tls.get("certificateObservationOnly"):
        return ("Sertifikat ishonchli deb topilmagani uchun HTTP so‘rovi yuborilmadi; sarlavhalar va cookie o‘qilmadi. "
                "Ichki CA ni audit kompyuteriga o‘rnating.")
    if tls.get("httpLimitation"):
        return "HTTPS javobi o‘qilmadi: " + clean_text(tls["httpLimitation"], 160)
    if tls.get("protocolError"):
        return "TLS qo‘l siqish bajarilmadi, shuning uchun HTTP so‘rovi yuborilmadi."
    return "HTTPS javobi olinmadi."


def _status_readable(status: int) -> bool:
    # 1xx is an interim answer (the final response is read past it); 101 is a protocol switch, not a page.
    return 200 <= status < 300 or status in _REDIRECTS or status in (401, 403)


def _rule(header: str, outcome: str, reason: str, *, applicable: bool = True, required: bool = True, value=None) -> dict:
    return {"header": header, "applicable": applicable, "required": required, "outcome": outcome,
            "value": clean_text(value, 200) if value is not None else None, "reason": reason}


def _csp_directives(value: str) -> dict[str, list[str]]:
    result = {}
    for part in value.split(";"):
        tokens = part.split()
        if tokens:
            result.setdefault(tokens[0].lower(), [token for token in tokens[1:]])
    return result


def _weak_csp(directives: dict[str, list[str]]) -> str | None:
    sources = directives.get("script-src", directives.get("default-src"))
    if sources is None:
        return "skript manbalarini cheklovchi script-src yoki default-src yo‘q"
    lowered = [source.lower() for source in sources]
    protected = any(source.startswith(("'nonce-", "'sha256-", "'sha384-", "'sha512-")) or source == "'strict-dynamic'" for source in lowered)
    if "'unsafe-eval'" in lowered:
        return "'unsafe-eval' ruxsat etilgan"
    if "'unsafe-inline'" in lowered and not protected:
        return "'unsafe-inline' ruxsat etilgan"
    if any(source in {"*", "data:", "http:", "https:"} for source in lowered):
        return "keng manba (*, data:, http:, https:) ruxsat etilgan"
    return None


def evaluate_headers(details: dict) -> list[dict]:
    """Contextual per-header rules for one response head. Pure function.

    A header that was given more than once or whose value exceeded the stored length is ambiguous or
    partial: its rule is ``not_checked``. Only a header read in full may pass or be a finding.
    """
    headers, status, scheme = details.get("headers", {}), details.get("statusCode", 0), details.get("scheme")
    duplicates, truncated = set(details.get("duplicateHeaders", [])), set(details.get("truncatedHeaders", []))
    content_type = str(headers.get("content-type", "")).split(";")[0].strip().lower()
    redirect = status in _REDIRECTS
    html = content_type in _HTML
    rules = []

    def unclear(*names):
        """Why the named headers cannot be judged, or None when each was read in full and given once."""
        if any(name in duplicates for name in names):
            return "Sarlavha bir necha marta berilgan; qiymat noaniq."
        if any(name in truncated for name in names):
            return "Sarlavha qiymati uzunlik chegarasidan oshdi, to‘liq o‘qilmadi."
        return None

    # HSTS applies to answers received over TLS only; browsers ignore it over cleartext HTTP.
    if scheme != "https":
        rules.append(_rule("strict-transport-security", "not_applicable", "HSTS faqat HTTPS javobida ma’noga ega.", applicable=False))
    elif (why := unclear("strict-transport-security")):
        rules.append(_rule("strict-transport-security", "not_checked", why))
    elif "strict-transport-security" not in headers:
        rules.append(_rule("strict-transport-security", "finding", "HTTPS javobida Strict-Transport-Security sarlavhasi yo‘q."))
    else:
        value = headers["strict-transport-security"]
        found = _MAX_AGE.search(value)
        if not found:
            rules.append(_rule("strict-transport-security", "finding", "max-age qiymati topilmadi yoki yaroqsiz.", value=value))
        elif int(found.group(1)) == 0:
            rules.append(_rule("strict-transport-security", "finding", "max-age=0: HSTS o‘chirilgan.", value=value))
        else:
            rules.append(_rule("strict-transport-security", "pass", f"HSTS yoqilgan, max-age={int(found.group(1))} soniya.", value=value))

    if redirect:
        for name in ("x-content-type-options", "clickjacking", "content-security-policy"):
            rules.append(_rule(name, "not_applicable", "Yo‘naltirish javobi sahifa sifatida ko‘rsatilmaydi.", applicable=False))
    else:
        if (why := unclear("x-content-type-options")):
            rules.append(_rule("x-content-type-options", "not_checked", why))
        elif "x-content-type-options" not in headers:
            rules.append(_rule("x-content-type-options", "finding", "X-Content-Type-Options sarlavhasi yo‘q."))
        elif headers["x-content-type-options"].split(",")[0].strip().lower() == "nosniff":
            # Browsers read the first listed value; a proxy that merged the header into "nosniff, nosniff" is still nosniff.
            rules.append(_rule("x-content-type-options", "pass", "nosniff yoqilgan.", value=headers["x-content-type-options"]))
        else:
            rules.append(_rule("x-content-type-options", "finding", "Qiymat nosniff emas.", value=headers["x-content-type-options"]))

        enforced = headers.get("content-security-policy")
        if not content_type or "content-type" in truncated or "content-type" in duplicates:
            # Whether the answer is a page decides if these two rules apply at all, so an unknown type is never "not applicable".
            context = _rule("clickjacking", "not_checked",
                            "Kontent turi bir necha marta berilgan; HTML sahifa ekani noma’lum." if "content-type" in duplicates
                            else "Kontent turi to‘liq o‘qilmadi; HTML sahifa ekani noma’lum." if "content-type" in truncated
                            else "Kontent turi e’lon qilinmagan; HTML sahifa ekani noma’lum.")
            rules.extend([context, {**context, "header": "content-security-policy"}])
        elif not html:
            for name in ("clickjacking", "content-security-policy"):
                rules.append(_rule(name, "not_applicable", f"Javob HTML emas ({clean_text(content_type, 60)}).", applicable=False))
        else:
            frame = headers.get("x-frame-options", "").strip().upper()
            directives = _csp_directives(enforced) if enforced else {}
            ancestors = directives.get("frame-ancestors")
            if (why := unclear("x-frame-options", "content-security-policy")):
                rules.append(_rule("clickjacking", "not_checked", why))
            elif frame in {"DENY", "SAMEORIGIN"}:
                rules.append(_rule("clickjacking", "pass", "X-Frame-Options himoyani ta’minlaydi.", value=frame))
            elif ancestors is not None and ancestors and "*" not in ancestors:
                rules.append(_rule("clickjacking", "pass", "CSP frame-ancestors himoyani ta’minlaydi.", value=" ".join(ancestors)))
            else:
                rules.append(_rule("clickjacking", "finding", "X-Frame-Options yoki cheklovchi CSP frame-ancestors yo‘q."))
            if (why := unclear("content-security-policy")):
                rules.append(_rule("content-security-policy", "not_checked", why))
            elif not enforced:
                only = "faqat hisobot rejimida (Report-Only), majburlanmaydi" if "content-security-policy-report-only" in headers else "sarlavha yo‘q"
                rules.append(_rule("content-security-policy", "finding", "Content-Security-Policy " + only + "."))
            elif (weak := _weak_csp(directives)) is not None:
                rules.append(_rule("content-security-policy", "finding", "CSP zaif: " + weak + ".", value=enforced))
            else:
                rules.append(_rule("content-security-policy", "pass", "CSP skript manbalarini cheklaydi.", value=enforced))

    referrer = headers.get("referrer-policy")
    rules.append(_rule("referrer-policy", "observed", "Tavsiya etiladigan sarlavha; majburiy emas." if referrer is None else (
        "Maxfiylikni saqlovchi qiymat." if referrer.strip().lower() in _REFERRER_SAFE else "Qiymat to‘liq manzilni boshqa saytlarga yuborishi mumkin."),
        required=False, value=referrer))
    permissions = headers.get("permissions-policy")
    rules.append(_rule("permissions-policy", "observed", "Tavsiya etiladigan sarlavha; majburiy emas." if permissions is None else "Sarlavha berilgan.",
                       required=False, value=permissions))
    return rules


def _aggregate(rules: list[dict]) -> str:
    required = [rule for rule in rules if rule["required"]]
    outcomes = {rule["outcome"] for rule in required}
    if "finding" in outcomes:
        return "finding"
    if "not_checked" in outcomes:
        return "not_checked"
    if "pass" in outcomes:
        return "pass"
    return "not_applicable"


def evaluate_cookies(details: dict) -> tuple[str, str, list[dict]]:
    """Cookie attributes of the Set-Cookie lines in one response head; values were never stored."""
    cookies, scheme = details.get("cookies") or [], details.get("scheme")
    if not details.get("cookieCount"):
        return "not_applicable", "Tekshirilgan HEAD javobida cookie o‘rnatilmadi. Boshqa sahifa yoki kirishdan keyingi cookie tekshirilmadi.", []
    rows, valid = [], 0
    for cookie in cookies:
        if not cookie.get("valid"):
            rows.append({"name": None, "issues": [], "ignored": "Set-Cookie satri yaroqsiz; brauzer uni rad etadi."})
            continue
        valid += 1
        name, issues = cookie["name"], []
        session = bool(_SESSION_COOKIE.search(name)) and not _SCRIPT_READABLE_COOKIE.fullmatch(name)
        if scheme == "https" and not cookie.get("secure"):
            issues.append("Secure atributi yo‘q")
        if session and not cookie.get("httpOnly"):
            issues.append("HttpOnly atributi yo‘q")
        if cookie.get("sameSite") == "none" and not cookie.get("secure"):
            issues.append("SameSite=None Secure atributisiz")
        if cookie.get("sameSite") == "invalid":
            issues.append("SameSite qiymati yaroqsiz")
        if name.startswith("__Host-") and not (cookie.get("secure") and cookie.get("path") == "/" and not cookie.get("hasDomain")):
            issues.append("__Host- old qo‘shimchasi talablari bajarilmagan")
        elif name.startswith("__Secure-") and not cookie.get("secure"):
            issues.append("__Secure- old qo‘shimchasi Secure talab qiladi")
        rows.append({"name": name, "sessionLike": session, "issues": issues, "sameSite": cookie.get("sameSite"),
                     "secure": bool(cookie.get("secure")), "httpOnly": bool(cookie.get("httpOnly"))})
    if not valid:
        return "not_checked", "Barcha Set-Cookie satrlari yaroqsiz; atributlarni baholab bo‘lmadi.", rows
    flagged = [row for row in rows if row["issues"]]
    if flagged:
        names = ", ".join(row["name"] for row in flagged[:5])
        return "finding", f"{len(flagged)} ta cookie xavfsizlik atributlariga ega emas: {names}.", rows
    if details.get("cookiesTruncated"):
        return "not_checked", f"Faqat dastlabki {len(cookies)} ta cookie tekshirildi; qolganlari baholanmadi.", rows
    return "pass", f"{valid} ta cookie kerakli atributlarga ega.", rows


def evaluate_configuration(details: dict) -> tuple[str, str, list[dict]]:
    headers, issues = details.get("headers", {}), []
    banner = parse_banner(headers.get("server"))
    if any(item["version"] for item in banner):
        issues.append({"kind": "version_disclosure", "header": "server", "reason": "Server sarlavhasi dastur versiyasini ochib beradi."})
    for name in _TECHNOLOGY_HEADERS:
        if name in headers:
            issues.append({"kind": "technology_disclosure", "header": name, "reason": f"{name} sarlavhasi ishlatilgan texnologiyani ochib beradi."})
    if headers.get("access-control-allow-origin") == "*" and str(headers.get("access-control-allow-credentials", "")).lower() == "true":
        issues.append({"kind": "cors_wildcard_credentials", "header": "access-control-allow-origin",
                       "reason": "CORS har qanday manbaga ruxsat berib, hisob ma’lumotlarini ham yoqqan."})
    if "trace" in {part.strip().lower() for part in str(headers.get("allow", "")).split(",")}:
        issues.append({"kind": "trace_enabled", "header": "allow", "reason": "TRACE usuli ruxsat etilgan."})
    if issues:
        return "finding", "Ortiqcha ma’lumot yoki xavfli sozlama belgisi: " + "; ".join(item["reason"] for item in issues), issues
    return "observed", ("Tekshirilgan sarlavhalarda ortiqcha ma’lumot yoki xavfli sozlama belgisi topilmadi. "
                        "Bu veb-xizmat konfiguratsiyasi to‘liq xavfsiz degani emas: faqat ildiz HEAD javobi o‘qildi."), []


def management_indicators(port: int, details: dict) -> list[dict]:
    headers, indicators = details.get("headers", {}), []
    if port in _MANAGEMENT_PORTS:
        indicators.append({"kind": "management_protocol_port", "value": _MANAGEMENT_PORTS[port]})
    for challenge in details.get("authChallenges", []):
        if challenge.get("realm") and _MANAGEMENT_REALM.search(challenge["realm"]):
            indicators.append({"kind": "authentication_realm", "value": challenge["realm"]})
    location = str(headers.get("location", ""))
    if location and _MANAGEMENT_PATH.search(location):
        indicators.append({"kind": "redirect_path", "value": clean_text(location, 200)})
    for product in parse_banner(headers.get("server")):
        if product["product"].lower() in _EMBEDDED_CONSOLES:
            indicators.append({"kind": "embedded_console_server", "value": product["product"]})
    return indicators


def banner_products(details: dict) -> list[dict]:
    """Products the response announced. A header whose value was cut or that was given more than once is skipped:
    a version cut in the middle is a wrong version, and the first of several values is a guess."""
    headers, skipped = details.get("headers", {}), set(details.get("truncatedHeaders", [])) | set(details.get("duplicateHeaders", []))
    products = []
    for name in ("server", "x-powered-by"):
        if name not in skipped:
            products += parse_banner(headers.get(name), name)
    for name in ("x-aspnet-version", "x-aspnetmvc-version"):
        value = headers.get(name)
        if name not in skipped and isinstance(value, str) and value.strip():
            version = value.strip()
            products.append({"product": "ASP.NET" if name == "x-aspnet-version" else "ASP.NET MVC", "version": version[:64],
                             "source": name, "numeric": bool(re.fullmatch(r"[0-9]{1,6}(?:\.[0-9]{1,6}){0,3}", version)), "comment": None})
    return products


def _http_checks(device: dict, service: dict, scheme: str, ip: str) -> tuple[list[dict], list[dict]]:
    port, checks, findings = service["port"], [], []
    label = _label(scheme, port)
    proof = _latest(service, "https_head" if scheme == "https" else "http_head")
    names = {"WEB-02": "Veb-server turi va versiyasi", "WEB-05": "HTTP xavfsizlik sarlavhalari", "WEB-07": "Boshqaruv interfeysi belgilari",
             "WEB-09": "Veb-xizmat konfiguratsiyasi", "WEB-12": "Cookie xavfsizlik atributlari"}
    if scheme == "http":
        names["WEB-06"] = "Himoyalanmagan HTTP"
    if proof is None or not isinstance(proof.get("details"), dict):
        reason = _unreadable(device, service, scheme)
        for identifier, title in names.items():
            item = check(identifier, f"{title} ({label})", "not_checked", None, reason)
            item["port"] = port
            checks.append(item)
        return checks, findings
    details = proof["details"]
    status = details["statusCode"]
    response = {"scheme": scheme, "port": port, "method": "HEAD", "path": "/", "statusCode": status,
                "contentType": clean_text(details.get("headers", {}).get("content-type", ""), 100) or None}

    # WEB-02: the product tokens the server announced about itself.
    products = banner_products(details)
    headers = details.get("headers", {})
    server = headers.get("server")
    if "server" in details.get("duplicateHeaders", []):
        outcome, reason = "not_checked", "Server sarlavhasi bir necha marta berilgan; qiymat noaniq."
    elif "server" in details.get("truncatedHeaders", []):
        outcome, reason = "not_checked", "Server sarlavhasi qiymati uzunlik chegarasidan oshdi, to‘liq o‘qilmadi; versiya baholanmadi."
    elif not products:
        outcome = "not_checked"
        reason = ("Server sarlavhasi tahlil qilinmadi." if server else
                  "Veb-server turi va versiyasi javobda e’lon qilinmagan; boshqa usul bilan tasdiqlanmadi.")
    elif any(item["version"] for item in products):
        outcome, reason = "observed", "Server e’lon qilgan mahsulot va versiya: " + ", ".join(
            f"{item['product']}/{item['version']}" if item["version"] else item["product"] for item in products[:4]) + \
            ". Bu faqat javob sarlavhasi; soxtalashtirilgan yoki yashirilgan bo‘lishi mumkin."
    else:
        outcome, reason = "observed", "Server mahsulot nomini e’lon qildi, versiyani ko‘rsatmadi."
    left_out = sorted(name for name in ("server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version")
                      if name in details.get("duplicateHeaders", []) or name in details.get("truncatedHeaders", []))
    if left_out and outcome == "observed":
        reason += " Noaniq sarlavhalar hisobga olinmadi: " + ", ".join(left_out) + "."
    checks.append(_skeleton("WEB-02", f"{names['WEB-02']} ({label})", outcome, ip, port, proof, reason,
                            {"response": response, "products": products, "basis": "response_header", "ambiguousHeaders": left_out}))

    # WEB-05: headers read from this exact response.
    if not _status_readable(status):
        checks.append(_skeleton("WEB-05", f"{names['WEB-05']} ({label})", "not_checked", ip, port, proof,
                                f"Ildiz sahifa {status} holatini qaytardi; bunday javobning sarlavhalari oddiy sahifani aks ettirmasligi mumkin.",
                                {"response": response, "rules": []}))
    else:
        rules = evaluate_headers(details)
        outcome = _aggregate(rules)
        failing = [rule["header"] for rule in rules if rule["required"] and rule["outcome"] == "finding"]
        reason = {"finding": "Yetishmayotgan yoki zaif sarlavhalar: " + ", ".join(failing) + ".",
                  "pass": "Shu javobga tatbiq etiladigan majburiy sarlavhalar mavjud.",
                  "not_checked": "Ba’zi sarlavhalar noaniq bo‘lgani uchun baholanmadi.",
                  "not_applicable": "Bu javob uchun majburiy sarlavha qoidalari tatbiq etilmaydi."}[outcome]
        reason += f" {label} ildiz HEAD javobi (holat {status}) tahlil qilindi."
        item = _skeleton("WEB-05", f"{names['WEB-05']} ({label})", outcome, ip, port, proof, reason,
                         {"response": response, "rules": [{key: rule[key] for key in _RULE_FIELDS} for rule in rules]})
        checks.append(item)
        if outcome == "finding":
            findings.append(finding(ip, port, "WEB-HEADERS", "HTTP xavfsizlik sarlavhalari yetishmaydi yoki zaif", "Past", item["evidence"],
                "Veb-server sozlamasiga yetishmayotgan sarlavhalarni qo‘shing: " + ", ".join(failing) +
                ". Avval sinov muhitida ilova ishlashini tekshiring."))
        hsts = next((rule for rule in rules if rule["header"] == "strict-transport-security" and rule["outcome"] == "pass"), None)
        found = _MAX_AGE.search(headers.get("strict-transport-security", "")) if hsts else None
        if found:
            seconds = int(found.group(1))
            measure = check("WEB-HSTS-MAX-AGE", f"HSTS amal qilish muddati ({label})", "observed", proof,
                            f"HSTS max-age {seconds} soniya ({seconds // 86400} kun).")
            measure.update(port=port, measurement={"value": seconds, "unit": "seconds"})
            checks.append(measure)

    # WEB-12: cookie attributes of the same response.
    outcome, reason, rows = evaluate_cookies(details)
    reason += f" ({label}, holat {status})"
    item = _skeleton("WEB-12", f"{names['WEB-12']} ({label})", outcome, ip, port, proof, reason,
                     {"response": response, "cookies": rows, "cookieValuesStored": False})
    checks.append(item)
    if outcome == "finding":
        sensitive = any(row["issues"] and row.get("sessionLike") and any(text.startswith(("Secure", "HttpOnly")) for text in row["issues"]) for row in rows)
        flagged = [row for row in rows if row["issues"]]
        findings.append(finding(ip, port, "WEB-COOKIE", "Cookie xavfsizlik atributlari yetishmaydi", "O‘rta" if sensitive else "Past", item["evidence"],
            "Cookie‘larga Secure (HTTPS da), HttpOnly (sessiya cookie‘lari uchun) va mos SameSite atributlarini qo‘shing: " +
            "; ".join(f"{row['name']} — {', '.join(row['issues'])}" for row in flagged[:5]) + "."))

    # WEB-09: disclosure and risky configuration visible in the same response.
    outcome, reason, issues = evaluate_configuration(details)
    item = _skeleton("WEB-09", f"{names['WEB-09']} ({label})", outcome, ip, port, proof, reason, {"response": response, "issues": issues})
    checks.append(item)
    if outcome == "finding":
        findings.append(finding(ip, port, "WEB-DISCLOSURE", "Veb-xizmat ortiqcha ma’lumot yoki xavfli sozlama belgisini ochdi", "Past", item["evidence"],
            "Versiya va texnologiya sarlavhalarini o‘chiring (masalan, ServerTokens Prod, server_tokens off, X-Powered-By ni olib tashlash)."))

    # WEB-07: indications that the page is a management interface; reachability from other networks is not assessed.
    indicators = management_indicators(port, details)
    if indicators:
        reason = ("Boshqaruv interfeysi belgilari: " + ", ".join(f"{item['kind']}={item['value']}" for item in indicators[:4]) +
                  ". Bu taxmin; interfeys boshqa tarmoqlardan ochiqligi tekshirilmagan, segmentatsiyani alohida baholang.")
    else:
        reason = ("Boshqaruv interfeysi belgilari topilmadi (faqat ildiz HEAD javobi tahlil qilindi). "
                  "Bu boshqaruv interfeysi yo‘qligini tasdiqlamaydi.")
    checks.append(_skeleton("WEB-07", f"{names['WEB-07']} ({label})", "observed", ip, port, proof, reason,
                            {"response": response, "indicators": indicators, "reachabilityAssessed": False}))

    # WEB-06: cleartext HTTP.
    if scheme == "http":
        challenges = [scheme_name for challenge in details.get("authChallenges", []) for scheme_name in challenge.get("schemes", [])]
        redirect = https_redirect_state(details)
        if redirect == "secure":
            checks.append(_skeleton("WEB-06", f"{names['WEB-06']} ({label})", "pass", ip, port, proof,
                "Ildiz HEAD so‘rovi HTTPS manziliga yo‘naltirildi; yo‘naltirishga ergashilmadi, manzil faqat dalil sifatida saqlandi. Boshqa yo‘llar tekshirilmadi.",
                {"response": response, "redirectTarget": headers.get("location"), "redirectFollowed": False}))
        elif redirect == "ambiguous":
            # A repeated, cut, empty or hostless Location has no single known target: neither a pass nor a proven cleartext answer.
            why = ("Location sarlavhasi bir necha marta berilgan" if "location" in details.get("duplicateHeaders", [])
                   else "Location sarlavhasi to‘liq o‘qilmadi" if "location" in details.get("truncatedHeaders", [])
                   else "Location sarlavhasi bo‘sh, manzilsiz yoki yaroqsiz")
            checks.append(_skeleton("WEB-06", f"{names['WEB-06']} ({label})", "not_checked", ip, port, proof,
                f"{why}; yo‘naltirish manzili noaniq, shuning uchun HTTPS ga o‘tkazilgani tasdiqlanmadi. Yo‘naltirishga ergashilmadi.",
                {"response": response, "redirectState": "ambiguous", "redirectFollowed": False}))
        else:
            basic = status == 401 and "basic" in challenges
            reason = ("Shifrlanmagan HTTP orqali Basic autentifikatsiya so‘ralmoqda: parol ochiq ko‘rinishda yuboriladi." if basic else
                      "Xizmat HTTPS ga yo‘naltirmasdan shifrlanmagan kanalda javob berdi.")
            item = _skeleton("WEB-06", f"{names['WEB-06']} ({label})", "finding", ip, port, proof, reason,
                             {"response": response, "authenticationSchemes": sorted(set(challenges)), "redirectFollowed": False})
            checks.append(item)
            if basic:
                findings.append(finding(ip, port, "WEB-HTTP-BASIC-AUTH", "Basic autentifikatsiya shifrlanmagan HTTP orqali so‘ralmoqda", "Yuqori", item["evidence"],
                    "Autentifikatsiyani faqat HTTPS orqali yoqing va HTTP so‘rovlarini HTTPS ga yo‘naltiring."))
    return checks, findings


def assess_certificate(details: dict, certificate: dict) -> dict:
    """Verdict on one TLS certificate that was read in full (``notAfter`` present, no metadata limitation).

    Shared by WEB-03 (web ports) and the camera certificate control, so one rule judges both. ``outcome`` is
    ``finding`` for a failed trust, name or period check or a weak key or signature, ``pass`` only when the
    certificate was trusted and both the key and the signature algorithm were read and are not weak, and
    ``not_checked`` otherwise. A value that could not be read is unknown, never "not weak".
    """
    problems, key, digest = [], certificate.get("publicKey"), certificate.get("signatureHash")
    if details.get("validationError"):
        problems.append({"validation": details["validationError"]})
    if certificate.get("expired") and details.get("validationError") != "validity_period":
        problems.append({"validation": "expired"})
    key_readable = (isinstance(key, dict) and key.get("algorithm") in _KEY_ALGORITHMS
                    and type(key.get("bits")) is int and key["bits"] > 0)
    # A hash name was read. ``None`` (EdDSA: no separate hash) counts only when the reader said so explicitly.
    flag = certificate.get("signatureReadable")
    signature_readable = flag is not False and (isinstance(digest, str) or (digest is None and flag is True and "signatureHash" in certificate))
    weak_key = key_readable and (key["algorithm"] == "DSA" or (key["algorithm"] == "RSA" and key["bits"] < 2048)
                                 or (key["algorithm"] == "EC" and key["bits"] < 224))
    weak_signature = signature_readable and digest in _WEAK_DIGESTS
    if weak_key:
        problems.append({"weakKey": key})
    if weak_signature:
        problems.append({"weakSignature": digest})
    unread = [name for name, readable in (("kaliti", key_readable), ("imzo algoritmi", signature_readable)) if not readable]
    if problems:
        parts = []
        if details.get("validationError") or certificate.get("expired"):
            parts.append("ishonch, nom yoki muddat tekshiruvidan o‘tmadi")
        if weak_key:
            parts.append(f"{key['algorithm']} kaliti {key['bits']} bit")
        if weak_signature:
            parts.append(f"imzo algoritmi {digest.upper()}")
        reason = "Sertifikat muammolari: " + "; ".join(parts) + "."
        if unread:
            reason += " Sertifikatning " + " va ".join(unread) + " o‘qilmadi; ular baholanmadi."
        outcome = "finding"
    elif details.get("verified") is True and key_readable and signature_readable:
        outcome, reason = "pass", "Sertifikat ishonchli zanjir, nom va muddat tekshiruvidan o‘tdi; kalit va imzo algoritmi zaif emas."
    elif details.get("verified") is not True:
        outcome, reason = "not_checked", "Sertifikatning ishonch holati aniqlanmadi."
    else:
        outcome, reason = "not_checked", "Sertifikatning " + " va ".join(unread) + " o‘qilmadi; uning mustahkamligi baholanmadi."
    return {"outcome": outcome, "reason": reason, "weakKey": weak_key, "weakSignature": weak_signature, "key": key, "digest": digest}


def _tls_checks(service: dict, ip: str) -> tuple[list[dict], list[dict]]:
    port, checks, findings = service["port"], [], []
    label = _label("https", port)
    tls_proof, matrix_proof = _latest(service, "tls_handshake"), _latest(service, "tls_version_matrix")

    # WEB-04: protocol version matrix.
    title = f"Eskirgan SSL/TLS versiyalari ({label})"
    if matrix_proof is None:
        item = check("WEB-04", title, "not_checked", None, "Protokol sinovi bajarilmadi (audit to‘xtatilgan bo‘lishi mumkin).")
        item["port"] = port
        checks.append(item)
    else:
        result = tls_verdict(matrix_proof["details"])
        item = check("WEB-04", title, result["outcome"], matrix_proof, result["reason"])
        item["port"] = port
        checks.append(item)
        if result["outcome"] == "finding":
            names = [_LEGACY_NAMES[name] for name in result["legacyAccepted"]]
            severe = any(name in {"SSLv2", "SSLv3"} for name in result["legacyAccepted"])
            findings.append(finding(ip, port, "WEB-TLS-LEGACY", "Server eskirgan SSL/TLS versiyalarini qabul qildi: " + ", ".join(names),
                "Yuqori" if severe else "O‘rta", matrix_proof,
                "Veb-server va balansirovchida faqat TLS 1.2 va TLS 1.3 ni qoldiring; " + ", ".join(names) + " ni o‘chiring."))

    # WEB-03: the certificate the server presented.
    title = f"Veb-xizmat TLS sertifikati ({label})"
    details = service.get("tls") if isinstance(service.get("tls"), dict) else None
    matrix_says_plain = matrix_proof is not None and tls_verdict(matrix_proof["details"])["outcome"] == "not_applicable"
    certificate = (details or {}).get("certificate") or {}
    if tls_proof is None or details is None:
        item = check("WEB-03", title, "not_checked", None, "TLS qo‘l siqishi bajarilmadi.")
    elif matrix_says_plain and not certificate:
        item = check("WEB-03", title, "not_applicable", tls_proof, "Port TLS bilan javob bermadi; sertifikat yo‘q.")
    elif not certificate:
        item = check("WEB-03", title, "not_checked", tls_proof, "Sertifikat olinmadi: " + clean_text(details.get("protocolError") or "TLS qo‘l siqish bajarilmadi", 160))
    elif "notAfter" not in certificate or certificate.get("metadataLimitation"):
        item = check("WEB-03", title, "not_checked", tls_proof, "Sertifikat metama’lumoti to‘liq o‘qilmadi; muddat va kalit baholanmadi.")
    else:
        verdict = assess_certificate(details, certificate)
        item = check("WEB-03", title, verdict["outcome"], tls_proof, verdict["reason"])
        weak_key, weak_signature, key, digest = verdict["weakKey"], verdict["weakSignature"], verdict["key"], verdict["digest"]
        if weak_key:
            findings.append(finding(ip, port, "WEB-CERT-WEAK-KEY", "Sertifikat kaliti yetarli darajada mustahkam emas", "O‘rta", tls_proof,
                "Kamida RSA 2048 bit yoki EC P-256 kalitli sertifikat chiqaring."))
        if weak_signature:
            findings.append(finding(ip, port, "WEB-CERT-WEAK-SIGNATURE", "Sertifikat zaif imzo algoritmi bilan imzolangan", "O‘rta", tls_proof,
                "SHA-256 yoki undan kuchli imzo algoritmi bilan yangi sertifikat chiqaring."))
        days = certificate.get("daysRemaining")
        if isinstance(days, int) and not isinstance(days, bool) and days >= 0 and not certificate.get("expired") and not certificate.get("notYetValid"):
            measure = check("WEB-CERT-EXPIRY", f"Sertifikat amal qilish muddati ({label})", "observed", tls_proof,
                            f"Sertifikat muddati tugashiga {days} kun qoldi.")
            measure.update(port=port, measurement={"value": days, "unit": "days"})
            checks.append(measure)
    item["port"] = port
    checks.append(item)
    return checks, findings


def _facts(device: dict, service: dict, scheme: str) -> dict:
    proof = _latest(service, "https_head" if scheme == "https" else "http_head")
    details = proof["details"] if proof and isinstance(proof.get("details"), dict) else None
    # ``confirmed`` means an HTTP response head was read. ``tlsConfirmed`` means the port answered with a real TLS
    # certificate; an https-scheme port that did neither is only a port number and proves nothing about its protocol.
    tls = service.get("tls") if isinstance(service.get("tls"), dict) else {}
    result = {"port": service["port"], "scheme": scheme, "confirmed": details is not None,
              "tlsConfirmed": scheme == "https" and (tls.get("verified") is True or bool(tls.get("certificate")))}
    if details:
        redirect = https_redirect_state(details)
        result.update({"statusCode": details.get("statusCode"), "redirectsToHttps": redirect == "secure",
                       "redirectAmbiguous": redirect == "ambiguous",
                       "authenticationRequested": details.get("statusCode") == 401 and bool(details.get("authChallenges")),
                       "products": [{"product": item["product"], "version": item["version"], "source": item["source"]}
                                    for item in banner_products(details)]})
    return result


def evaluate_web(device: dict, ports: list[int], attempted: list[int], refused: list[int], timed_out: list[int],
                 errors: list[dict] | None = None) -> tuple[list[dict], list[dict]]:
    """All web controls for one inspected host. Returns checks and findings to append to the device."""
    ip, checks, findings = device["ip"], [], []
    candidates = web_ports()
    requested = [port for port in ports if port in candidates]
    if not requested:
        return checks, findings
    services = [service for service in device.get("services", []) if service["port"] in candidates]
    plain = set(network.HTTPS_PORTS)
    summary = []
    for service in services:
        scheme = "https" if service["port"] in plain else "http"
        facts = _facts(device, service, scheme)
        summary.append(facts)
        item_checks, item_findings = _http_checks(device, service, scheme, ip)
        checks.extend(item_checks)
        findings.extend(item_findings)
        if scheme == "https":
            tls_checks, tls_findings = _tls_checks(service, ip)
            checks.extend(tls_checks)
            findings.extend(tls_findings)

    # WEB-01: what was identified, and what could not be.
    confirmed = [facts for facts in summary if facts["confirmed"]]
    tested = [port for port in requested if port in attempted]
    problems = [port for port in tested if port in timed_out or port in {entry.get("port") for entry in (errors or [])}]
    open_ports = [facts["port"] for facts in summary]
    body = {"requestedWebPorts": requested, "testedWebPorts": tested, "refusedPorts": [p for p in tested if p in refused],
            "timedOutPorts": [p for p in tested if p in timed_out], "services": summary, "portHintIsProof": False}
    if confirmed:
        outcome = "observed"
        reason = "Veb-xizmat aniqlandi: " + ", ".join(f"{_label(item['scheme'], item['port'])} (holat {item['statusCode']})" for item in confirmed) + "."
        unconfirmed = [item for item in summary if not item["confirmed"]]
        if unconfirmed:
            reason += " HTTP javobi o‘qilmagan ochiq portlar: " + ", ".join(str(item["port"]) for item in unconfirmed) + "."
        if len(tested) < len(requested):
            reason += f" Veb-portlarning {len(tested)}/{len(requested)} tasi tekshirildi; audit to‘xtatilgan bo‘lishi mumkin."
    elif open_ports:
        outcome = "not_checked"
        reason = "Veb-portlar ochiq (" + ", ".join(map(str, open_ports)) + "), ammo HTTP javobi o‘qilmadi; veb-xizmat tasdiqlanmadi."
    elif len(tested) < len(requested):
        outcome = "not_checked"
        reason = f"Veb-portlarning {len(tested)}/{len(requested)} tasi tekshirildi; audit to‘xtatilgan bo‘lishi mumkin."
    elif problems:
        outcome = "not_checked"
        reason = "Ba’zi veb-portlar javob bermadi yoki xato berdi: " + ", ".join(map(str, problems)) + "; ularda veb-xizmat yo‘qligi tasdiqlanmadi."
    else:
        outcome = "observed"
        reason = "Tekshirilgan veb-portlarda (" + ", ".join(map(str, tested)) + ") veb-xizmat topilmadi. Boshqa portlarda bo‘lishi mumkin."
    proof = evidence("web_service_discovery", ip, body)
    checks.insert(0, check("WEB-01", "Veb-xizmatni aniqlash", outcome, proof, reason))

    if services:
        # Policy-dependent controls: the audit stores the facts; the organization's policy is applied when results are read.
        complete = len(tested) == len(requested) and not problems
        facts_proof = evidence("web_policy_facts", ip, {"services": summary, "requestedWebPorts": requested,
                                                        "testedWebPorts": tested, "complete": complete})
        checks.append(check("WEB-10", "Veb-kirish siyosatiga muvofiqlik", "not_checked", facts_proof,
                            "Tashkilot siyosatida veb-kirish qoidalari (webAccess: allowedPorts yoki httpPolicy) belgilanmaguncha bu nazorat baholanmaydi."))
        checks.append(check("WEB-11", "Veb-dasturning qo‘llab-quvvatlanish holati", "not_checked", facts_proof,
                            "Qo‘llab-quvvatlanmaydigan dasturlar ro‘yxati (forbiddenSoftware) yoki ishlab chiqaruvchi muddatlari bazasi yo‘q; holat baholanmaydi."))
    return checks, findings
