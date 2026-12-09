"""IT IoT controls IOT-01 ... IOT-10 judged from what the audit already stored for one device.

The only IT IoT class the standard MIBs describe is the UPS (UPS-MIB, RFC 1628): a device is an IT IoT device when it
declared a UPS identification group about itself and no printer table (``device_snmp.device_role``). A port, banner or
page title never decides it. Everything else (a smart sensor, a gateway, a badge reader) is out of reach of a standard
MIB and is judged only from offline configuration evidence.

Nothing here opens a connection. IOT-03 (firmware CVE candidates) is written by the engine from the signed offline
knowledge; IOT-08 and IOT-09 are the organization policy applied when a result is read (``device_policy_links``); IOT-10
needs the device's own settings, which no standard MIB shows, so live it says so and stays ``not_checked``.
"""
from __future__ import annotations

from .camera_controls import legacy_tls, single, web_interface_verdict
from .device_controls import Context, authentication_verdict, guarded, legacy_ports, open_ports
from .device_snmp import chassis, device_role, ups_values
from .network import PORT_HINTS

TITLES = {
    "IOT-01": "IT IoT qurilma turi va modeli", "IOT-02": "IT IoT firmware va dastur versiyasi", "IOT-04": "IT IoT ochiq xizmatlar",
    "IOT-05": "IT IoT boshqaruv interfeysi xavfsizligi", "IOT-06": "IT IoT eskirgan protokollar", "IOT-07": "IT IoT autentifikatsiya konfiguratsiyasi",
    "IOT-10": "IT IoT tashqi xizmatlar konfiguratsiyasi",
}
LEGACY_PORTS = ((23, "Telnet", "Yuqori"), (21, "FTP", "O‘rta"))
IOT_CLASSES = {"ups": "UPS (uzluksiz quvvat manbai)"}


def _identity(ctx: Context):
    ups, source = ups_values(ctx.checks), single(ctx.checks, "SNMP-UPS-IDENT")
    facts = chassis(ctx.checks)
    # The UPS identification is the device's own statement about the UPS; the ENTITY-MIB chassis (often the network card) is used only without it.
    if ups and ups.get("manufacturer") and ups.get("model"):
        vendor, model, sources = ups["manufacturer"], ups["model"], [source]
    else:
        vendor, model = (facts or {}).get("manufacturer"), (facts or {}).get("model")
        sources = [item for item in (source if ups else None, facts["entity"] if facts else None) if item is not None]
    kind = "ups"
    if vendor and model:
        ctx.derive("IOT-01", "observed", f"Qurilma o‘zini {IOT_CLASSES[kind]} deb e’lon qildi (UPS-MIB): {vendor} {model}. Bu qurilmaning o‘z ma’lumoti, mustaqil tasdiq emas.",
                   sources, {"deviceClass": kind, "manufacturer": vendor, "model": model, "deviceReported": True})
    else:
        ctx.derive("IOT-01", "not_checked", f"Qurilma o‘zini {IOT_CLASSES[kind]} deb e’lon qildi, ammo ishlab chiqaruvchi yoki modelni e’lon qilmadi.",
                   sources, {"deviceClass": kind, "manufacturer": vendor, "model": model, "deviceReported": True})


def _versions(ctx: Context):
    ups, source = ups_values(ctx.checks), single(ctx.checks, "SNMP-UPS-IDENT")
    facts = chassis(ctx.checks)
    software = (ups or {}).get("upsSoftwareVersion")
    agent = (ups or {}).get("agentSoftwareVersion")
    firmware = (facts or {}).get("firmware") or (facts or {}).get("software")
    sources = [item for item in (source if ups else None, facts["entity"] if facts and firmware else None) if item is not None]
    details = {"upsSoftwareVersion": software, "agentSoftwareVersion": agent, "entityFirmware": firmware, "deviceReported": True}
    if software or firmware:
        shown = ", ".join(part for part in (f"UPS dasturi {software}" if software else None, f"ENTITY firmware {firmware}" if firmware else None,
                                            f"tarmoq kartasi (agent) {agent}" if agent else None) if part)
        ctx.derive("IOT-02", "observed", f"Qurilma o‘zi e’lon qilgan versiyalar: {shown}. Bu qurilmaning o‘z ma’lumoti: yangilanishning o‘rnatilgani shu matndan aniqlanmaydi.",
                   sources, details)
    elif agent:
        ctx.derive("IOT-02", "not_checked", f"Faqat tarmoq kartasi (agent) versiyasi e’lon qilindi ({agent}); qurilmaning o‘z firmware/dastur versiyasi e’lon qilinmadi.",
                   [source] if source else [], details)
    else:
        ctx.derive("IOT-02", "not_checked", "Qurilma firmware va dastur versiyasini e’lon qilmadi (UPS-MIB va ENTITY-MIB qiymatlari bo‘sh).", [source] if source else [], details)


def _services(ctx: Context):
    got = open_ports(ctx.checks)
    if got is None:
        outcome, reason = ctx.refused("NET-REACHABILITY", "TCP port tekshiruvi")
        ctx.derive("IOT-04", outcome, reason + " Ochiq xizmatlar ro‘yxati tuzilmadi.")
        return
    ports, reach, details = got
    attempted = sorted({port for port in details["attemptedPorts"] if type(port) is int}) if isinstance(details.get("attemptedPorts"), list) else []
    unanswered = sorted({port for port in details["timedOutPorts"] if type(port) is int}) if isinstance(details.get("timedOutPorts"), list) else []
    rows = [{"port": port, "nameHint": PORT_HINTS.get(port, "TCP"), "protocolConfirmed": False} for port in ports]
    body = {"openPorts": rows, "attemptedPorts": attempted, "noAnswerPorts": unanswered, "portHintIsProof": False}
    note = " Port nomi faqat taxmin: protokol tasdiqlanmagan. Faqat so‘rovdagi TCP portlar tekshirildi; UDP xizmatlar va boshqa portlar tekshirilmadi."
    if ports:
        ctx.derive("IOT-04", "observed", f"Audit kompyuteridan {len(ports)} ta TCP port ochiq: {', '.join(map(str, ports))}." + note +
                   (f" Javob bermagan portlar: {', '.join(map(str, unanswered))}." if unanswered else ""), [reach], body)
    elif unanswered:
        ctx.derive("IOT-04", "not_checked", f"Ochiq TCP port kuzatilmadi, ammo ba’zi portlar javob bermadi ({', '.join(map(str, unanswered))}); ular yopiq deb hisoblanmadi." + note, [reach], body)
    else:
        ctx.derive("IOT-04", "observed", "So‘rovdagi TCP portlarning hech biri ochiq emas." + note, [reach], body)


def _management(ctx: Context):
    outcome, reason, sources, details, severity = web_interface_verdict(ctx.checks)
    item = ctx.derive("IOT-05", outcome, reason, sources, details)
    if outcome == "finding":
        ctx.add_finding("IOT-05", "IT IoT boshqaruv interfeysi xavfsizlik nazoratidan o‘tmadi", severity, item,
                        "Boshqaruvni faqat HTTPS orqali yoqing, HTTP ni o‘chiring yoki HTTPS ga yo‘naltiring, xavfsizlik sarlavhalari va cookie atributlarini sozlang.")


def _legacy(ctx: Context):
    opened, closed, unknown, sources = legacy_ports(ctx.checks, LEGACY_PORTS)
    tls_sources, tls_problems, tls_unknown, tls_passed = legacy_tls(ctx.checks)
    sources += tls_sources
    unknown += tls_unknown
    problems = [f"{label} (TCP/{port}) porti ochiq" for port, label, _severity in opened] + tls_problems
    details = {"problems": problems, "unknown": unknown, "closedPorts": sorted(closed), "webTlsPassed": tls_passed, "portOpenIsNotUse": True}
    if problems:
        item = ctx.derive("IOT-06", "finding", "Eskirgan yoki shifrlanmagan kanal kuzatildi: " + "; ".join(problems) + ". Port ochiqligi protokol ishlatilayotganini isbotlamaydi.", sources, details)
        for port, label, severity in opened:
            ctx.add_finding("IOT-06", f"IT IoT qurilmada {label} porti ochiq", severity, item,
                            f"{label} xizmatini o‘chiring yoki faqat boshqaruv tarmog‘idan SSH/HTTPS orqali ishlating. Port ochiqligi protokol ishlatilayotganini isbotlamaydi.", port=port)
    elif unknown:
        ctx.derive("IOT-06", "not_checked", "Eskirgan protokollar yo‘qligi tasdiqlanmadi: " + "; ".join(unknown) + ".", sources, details)
    else:
        tls = (f" Baholangan {tls_passed} ta veb-portda eskirgan TLS protokoli qabul qilinmadi." if tls_passed else " Veb-portlarda TLS versiyalari bu qurilma uchun baholanmadi.")
        ctx.derive("IOT-06", "pass", "Telnet (23) va FTP (21) TCP portlari yopiq (rad etildi)." + tls + " UDP xizmatlar, SNMPv1/v2c va boshqa eskirgan protokollar jonli tekshirilmadi.", sources, details)


def _authentication(ctx: Context):
    outcome, reason, sources, details, severity = authentication_verdict(ctx.checks)
    item = ctx.derive("IOT-07", outcome, reason, sources, details)
    if outcome == "finding":
        port = (details or {}).get("basicOverHttpPorts", [0])[0]
        ctx.add_finding("IOT-07", "IT IoT qurilma shifrlanmagan HTTP orqali Basic autentifikatsiya so‘ramoqda", severity, item,
                        "Autentifikatsiyani faqat HTTPS orqali yoqing va HTTP ni o‘chiring yoki HTTPS ga yo‘naltiring.", port=port)


def _external(ctx: Context):
    ctx.derive("IOT-10", "not_checked", "Tashqi (bulut, DDNS, P2P, masofaviy xizmat) sozlamalari standart MIBda ko‘rsatilmaydi va jonli o‘qilmaydi; qurilmaga kirilmaydi va "
               "tashqi manzillarga ulanilmaydi. Bu nazorat oflayn konfiguratsiya dalili (iot bo‘limi) bilan baholanadi.")


def iot_checks(ip: str, checks: list[dict], inventory: dict | None = None, category: str | None = None) -> tuple[list[dict], list[dict]]:
    """IOT-* checks and findings of one device from the checks already stored for it. ([], []) unless it declared itself an IT IoT device."""
    if device_role(checks) != "iot":
        return [], []
    ctx = Context(ip, checks, TITLES)
    guarded(ctx, _identity, ("IOT-01",))
    guarded(ctx, _versions, ("IOT-02",))
    guarded(ctx, _services, ("IOT-04",))
    guarded(ctx, _management, ("IOT-05",))
    guarded(ctx, _legacy, ("IOT-06",))
    guarded(ctx, _authentication, ("IOT-07",))
    guarded(ctx, _external, ("IOT-10",))
    return ctx.results, ctx.findings
