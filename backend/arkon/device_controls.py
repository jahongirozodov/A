"""Shared pieces of the printer (PRN-*) and IT IoT (IOT-*) controls.

The controls judge only what the audit already stored for one device: the TCP, HTTP, TLS and web-analysis checks of
``network`` / ``web_controls`` and the standard-MIB SNMP checks of ``snmp_device_mibs``. Nothing here opens a connection
or asks a device anything. A derived check names the checks it was read from by SHA-256, the way the camera and web
controls do.

Rules shared by every control:

* A source is used only when exactly one check of its id exists and its evidence has the expected method. A missing,
  failed, duplicated or malformed source leaves the control ``not_checked`` (or the source's own ``permission_denied`` /
  ``unreachable`` / ``error``); it is never a pass.
* ``pass`` needs every input of the rule to be known and complete. What the audit could not look at is written into
  the text of the pass, not left for the reader to assume.
* A value a device reports about itself (model, firmware, state) is recorded as such; it is not proof of what is installed.
"""
from __future__ import annotations

from .camera_controls import single, unavailable, web_scheme
from .network import check, evidence, finding
from .web_controls import assess_certificate

DERIVED_METHOD = "device_control_analysis"
_STAGE_ERRORS = (TypeError, AttributeError, KeyError, ValueError, IndexError, ArithmeticError)


class Context:
    def __init__(self, ip: str, checks: list, titles: dict):
        self.ip, self.checks, self.titles = ip, checks, titles
        self.results: list[dict] = []
        self.findings: list[dict] = []

    def derive(self, identifier, outcome, reason, sources=(), details=None, title=None):
        title = title or self.titles[identifier]
        refs = []
        for item in sources:
            ref = {"checkId": item["id"], "sha256": (item.get("evidence") or {}).get("sha256")}
            if ref not in refs:
                refs.append(ref)
        if not refs:
            item = check(identifier, title, outcome, reason=reason)
        else:
            item = check(identifier, title, outcome, evidence(DERIVED_METHOD, self.ip, {"sources": refs, **(details or {})}), reason)
        item["port"] = 0
        self.results.append(item)
        return item

    def add_finding(self, code, title, severity, item, recommendation, port=0, confidence="confirmed"):
        record = finding(self.ip, port, code, title, severity, item["evidence"], recommendation, confidence)
        self.findings.append(record)
        return record

    def refused(self, identifier, what):
        return unavailable(self.checks, identifier, what)


def guarded(ctx: Context, step, identifiers, *args):
    """Run one control. Stored evidence of an unexpected shape (a damaged or tampered snapshot) leaves its controls without
    a verdict instead of stopping the device record; whatever the step had already added is dropped."""
    results, findings = len(ctx.results), len(ctx.findings)
    try:
        return step(ctx, *args)
    except _STAGE_ERRORS:
        del ctx.results[results:], ctx.findings[findings:]
        for identifier in identifiers:
            ctx.derive(identifier, "not_checked", "Saqlangan dalilning shakli kutilganidan farq qiladi; xulosa chiqarilmadi.")
        return None


# ---- TCP ports -------------------------------------------------------------------------------------------------------

def _int_list(value):
    return {port for port in value if type(port) is int} if isinstance(value, list) else set()


def tcp_state(checks, port: int):
    """("open", check), ("closed", check) or ("unknown", None) for one TCP port of the audit's port sweep.

    Open only from exactly one observed ``tcp_connect`` record of that port; closed only when the sweep summary lists the
    port as refused (an answer, unlike a timeout). A duplicated record, or a port both open and refused, is unknown."""
    rows = [item for item in checks if item.get("id") == f"TCP-{port}"]
    reach = single(checks, "NET-REACHABILITY")
    summary = (reach.get("evidence") or {}).get("details") if reach and isinstance(reach.get("evidence"), dict) else None
    proof_ok = (reach is not None and reach.get("outcome") == "observed" and isinstance(summary, dict)
                and reach["evidence"].get("method") == "tcp_connect_summary" and reach["evidence"].get("source") == "network")
    refused = _int_list(summary.get("refusedPorts")) if proof_ok else set()
    if len(rows) > 1:
        return "unknown", None
    if rows:
        proof = rows[0].get("evidence")
        details = proof.get("details") if isinstance(proof, dict) else None
        if (rows[0].get("outcome") == "observed" and isinstance(proof, dict) and proof.get("method") == "tcp_connect"
                and proof.get("source") == "network" and isinstance(details, dict) and details.get("port") == port
                and details.get("state") == "open" and port not in refused):
            return "open", rows[0]
        return "unknown", None
    if proof_ok and port in refused:
        return "closed", reach
    return "unknown", None


def open_ports(checks):
    """(sorted open ports, summary check) from the sweep summary, or None when it cannot be used."""
    reach = single(checks, "NET-REACHABILITY")
    proof = reach.get("evidence") if reach else None
    details = proof.get("details") if isinstance(proof, dict) else None
    if (reach is None or reach.get("outcome") != "observed" or not isinstance(details, dict)
            or proof.get("method") != "tcp_connect_summary" or proof.get("source") != "network"
            or not isinstance(details.get("openPorts"), list)):
        return None
    return sorted(_int_list(details["openPorts"])), reach, details


def legacy_ports(checks, protocols):
    """Judge the plain-text and old TCP channels of a device. ``protocols`` is ``((port, label, severity), ...)``.

    Returns (open rows [(port, label, severity)], closed ports, unknown texts, source checks)."""
    opened, closed, unknown, sources = [], [], [], []
    for port, label, severity in protocols:
        state, source = tcp_state(checks, port)
        if state == "open":
            opened.append((port, label, severity))
            sources.append(source)
        elif state == "closed":
            closed.append(port)
            if source not in sources:
                sources.append(source)
        else:
            unknown.append(f"TCP/{port} ({label}) holati aniqlanmadi (port tekshirilmagan, javobsiz yoki xato)")
    return opened, closed, unknown, sources


# ---- Web interface ---------------------------------------------------------------------------------------------------

def web_services(checks):
    """(services, WEB-01 check) with validated rows, or None. A row is {port, scheme, confirmed, statusCode, authenticationRequested}."""
    item = single(checks, "WEB-01")
    proof = item.get("evidence") if item else None
    details = proof.get("details") if isinstance(proof, dict) else None
    if (item is None or item.get("outcome") != "observed" or not isinstance(proof, dict) or proof.get("method") != "web_service_discovery"
            or proof.get("source") != "network" or not isinstance(details, dict) or not isinstance(details.get("services"), list)):
        return None
    rows = []
    for row in details["services"]:
        if (not isinstance(row, dict) or type(row.get("port")) is not int or row.get("scheme") not in {"http", "https"}
                or type(row.get("confirmed")) is not bool):
            return None
        rows.append(row)
    if len({row["port"] for row in rows}) != len(rows):
        return None
    return rows, item


def authentication_verdict(checks):
    """(outcome, reason, sources, details, severity) of what the web responses say about authentication.

    Only header-level facts are read: whether the root answered with an authentication challenge (401) and, for a cleartext
    port, whether it asked for Basic authentication (the password then travels unprotected). Nobody logs in, no password is
    tried, and the page behind the root is not read, so the control is a finding or an observation, never a pass."""
    found = web_services(checks)
    if found is None:
        outcome, reason = unavailable(checks, "WEB-01", "Veb-xizmat aniqlash natijasi")
        return outcome, reason, [], None, None
    services, discovery = found
    confirmed = [row for row in services if row["confirmed"]]
    if not confirmed:
        return ("not_checked", "Veb-xizmat javobi o‘qilmadi (port ochiq emas, HTTP javob olinmadi yoki so‘ralmadi); autentifikatsiya konfiguratsiyasi baholanmadi.",
                [discovery], {"ports": []}, None)
    ports = [{"port": row["port"], "scheme": row["scheme"], "statusCode": row.get("statusCode"),
              "authenticationRequested": row.get("authenticationRequested") is True} for row in confirmed]
    details = {"ports": ports, "loginAttempted": False, "passwordTested": False}
    basic, sources = [], [discovery]
    for item in checks:
        proof = item.get("evidence") if item.get("id") == "WEB-06" and item.get("outcome") == "finding" else None
        body = proof.get("details") if isinstance(proof, dict) and proof.get("method") == "web_response_analysis" else None
        response = body.get("response") if isinstance(body, dict) else None
        if (isinstance(body, dict) and isinstance(response, dict) and response.get("statusCode") == 401 and isinstance(body.get("authenticationSchemes"), list)
                and "basic" in body["authenticationSchemes"] and type(response.get("port")) is int):
            basic.append(response["port"])
            sources.append(item)
    if basic:
        where = ", ".join(str(port) for port in sorted(set(basic)))
        return ("finding", f"Shifrlanmagan HTTP portida (port {where}) Basic autentifikatsiya so‘ralmoqda: parol ochiq ko‘rinishda yuboriladi. Hech qanday parol sinalmadi.",
                sources, {**details, "basicOverHttpPorts": sorted(set(basic))}, "Yuqori")
    asked = [row for row in ports if row["authenticationRequested"]]
    if asked:
        where = ", ".join(f"{row['scheme'].upper()}/{row['port']}" for row in asked)
        return ("observed", f"Veb-xizmat ildiz sahifada autentifikatsiya talab qildi (HTTP 401): {where}. Parol siyosati, standart hisob va kirishdan keyingi sozlamalar tekshirilmadi.",
                sources, details, None)
    where = ", ".join(f"{row['scheme'].upper()}/{row['port']} (holat {row['statusCode']})" for row in ports)
    return ("observed", f"Veb-xizmatning ildiz sahifasi autentifikatsiya so‘ramadi: {where}. Bu faqat bosh sahifaning HEAD javobi: ichki sahifalar va kirish formasi tekshirilmadi, "
            "shu sababli autentifikatsiya sozlanmagan degan xulosa chiqarilmaydi.", sources, details, None)


def certificate_verdict(checks):
    """(outcome, reason, sources, details, severity) of the TLS certificates the audit judged on the device's web ports (WEB-03).

    A failed trust, name, period, key or signature check is a finding. ``pass`` only when at least one certificate passed and
    every WEB-03 result of the device is a pass; a certificate that was not judged, or a port recorded twice, leaves the
    control ``not_checked``. Only the web (HTTPS) ports are probed, which the text says."""
    rows = [item for item in checks if item.get("id") == "WEB-03"]
    if not rows:
        return ("not_checked", "TLS sertifikati baholanmadi: HTTPS portlari so‘rovda yo‘q, yopiq yoki ularda TLS qo‘l siqishi bajarilmadi.", [], None, None)
    ports = [item.get("port") for item in rows]
    verdicts = [{"port": item.get("port"), "outcome": item.get("outcome")} for item in rows]
    details = {"certificates": verdicts}
    failed = [item for item in rows if item.get("outcome") == "finding"]
    if failed:
        text = "; ".join(f"port {item.get('port')}: {item.get('reason') or 'sabab ko‘rsatilmagan'}" for item in failed)
        return "finding", "Sertifikat nazoratidan o‘tmadi. " + text, rows, details, "O‘rta"
    unjudged = [item for item in rows if item.get("outcome") not in {"pass", "not_applicable"}]
    if len(ports) != len(set(ports)):
        return "not_checked", "TLS sertifikati tekshiruvi (WEB-03) bir portga takroran yozilgan; dalil ishonchsiz.", rows, details, None
    if unjudged:
        names = ", ".join(f"port {item.get('port')} ({item.get('outcome')})" for item in unjudged)
        return "not_checked", f"Ba’zi portlarda sertifikat baholanmadi: {names}; shu sababli xulosa chiqarilmadi.", rows, details, None
    passed = [item for item in rows if item.get("outcome") == "pass"]
    if not passed:
        return ("not_applicable", "Tekshirilgan portlarda TLS xizmati yo‘q (port TLS bilan javob bermadi); sertifikat baholanmaydi. Shifrlanmagan boshqaruv alohida nazoratlarda baholanadi.",
                rows, details, None)
    return ("pass", f"{len(passed)} ta veb-port sertifikati ishonchli zanjir, nom va muddat tekshiruvidan o‘tdi; kalit va imzo algoritmi zaif emas. "
            "Faqat veb (HTTPS) portlarning sertifikati baholandi; boshqa TLS xizmatlari (masalan IPPS 631) tekshirilmadi.", passed, details, None)
