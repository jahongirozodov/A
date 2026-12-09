"""Printer / MFP controls PRN-01 ... PRN-13 judged from what the audit already stored for one device.

A device is a printer only when it declared itself one through the standard tables (hrDeviceTable type, Printer-MIB or
hrPrinterTable rows, see ``device_snmp``); a port, banner or page title never decides. Nothing here opens a connection,
sends a print job, a test page or any IPP/LPD/JetDirect data, or reads a document: the only inputs are the checks of the
TCP/HTTP/TLS observations and the read-only SNMPv3 standard-MIB reads.

PRN-04 (firmware CVE candidates) is written by the engine from the signed offline knowledge, PRN-09 and PRN-10 are the
organization policy applied when a result is read (``device_policy_links``), and the settings that no standard MIB shows
(document retention, authentication configuration, SNMP versions) come from offline configuration evidence
(``printer_configuration``); live, such a control says so and stays ``not_checked``.
"""
from __future__ import annotations

from .camera_controls import legacy_tls, single, web_scheme
from .device_controls import Context, authentication_verdict, certificate_verdict, guarded, legacy_ports, web_services
from .device_snmp import GET_METHOD, HR_STORAGE_FIXED_DISK, chassis, device_role, table, text, whole
from .inventory_identity import normalize_mac

TITLES = {
    "PRN-01": "Printer ishlab chiqaruvchisi va modeli", "PRN-02": "Printer IP va MAC manzili", "PRN-03": "Printer firmware versiyasi",
    "PRN-05": "Printerdagi eskirgan protokollar", "PRN-06": "Printer boshqaruv interfeysining ochiqligi", "PRN-07": "Printer SNMP xavfsizligi",
    "PRN-08": "Printer autentifikatsiya konfiguratsiyasi", "PRN-11": "Printer TLS sertifikati", "PRN-12": "Printerda hujjat saqlash xavfsizligi",
    "PRN-13": "Printer holati",
}
# (port, label, severity). Observing that a port is open does not show that the protocol is used.
LEGACY_PORTS = ((23, "Telnet", "Yuqori"), (21, "FTP", "O‘rta"), (515, "LPD (eski chop etish)", "Past"), (9100, "RAW/JetDirect (eski chop etish)", "Past"))
# Printer-MIB prtChannelType values of old channels -> (label, canonical port); prtChannelState 3 = printDataAccepted, 4 = noDataAccepted.
LEGACY_CHANNELS = {8: ("LPD (eski chop etish)", 515), 11: ("RAW/JetDirect (eski chop etish)", 9100), 13: ("FTP", 21), 14: ("TFTP", 69)}
CHANNEL_ACCEPTING, CHANNEL_NOT_ACCEPTING = 3, 4
_SEVERITY = {label: severity for _port, label, severity in LEGACY_PORTS} | {"TFTP": "O‘rta"}
_PRINTER_STATUS = {1: "boshqa", 2: "noma’lum", 3: "bo‘sh (idle)", 4: "chop etmoqda (printing)", 5: "isinmoqda (warmup)"}
_DEVICE_STATUS = {1: "noma’lum", 2: "ishlayapti (running)", 3: "ogohlantirish (warning)", 4: "sinov (testing)", 5: "ishlamayapti (down)"}
# hrPrinterDetectedErrorState bits (RFC 2790); bit 0 is the most significant bit of the first octet.
_ERROR_HARD = {1: "qog‘oz yo‘q", 3: "toner yo‘q", 4: "qopqoq ochiq", 5: "qog‘oz tiqilgan", 6: "oflayn", 7: "xizmat ko‘rsatish talab qilinadi",
               8: "kirish lotogi yo‘q", 9: "chiqish lotogi yo‘q", 10: "sarf materiali yo‘q", 12: "chiqish lotogi to‘lgan", 14: "profilaktika muddati o‘tgan"}
_ERROR_SOFT = {0: "qog‘oz kam", 2: "toner kam", 11: "chiqish lotogi to‘lishga yaqin", 13: "kirish lotogi bo‘sh"}
# prtAlertSeverityLevel: other(1), critical(3), warning(4), warningBinaryChangeEvent(5).
ALERT_CRITICAL = 3
# prtMarkerSuppliesClass: supplyThatIsConsumed(3) is empty at level 0; receptacleThatIsFilled(4) (waste) is full at level 0 (its level is the remaining space).
SUPPLY_CONSUMED, SUPPLY_RECEPTACLE = 3, 4
LOW_PERCENT = 10


def _sources(*items):
    return [item for item in items if item]


def _printer_names(checks):
    rows = table(checks, "SNMP-PRT-GENERAL", "prtGeneral", partial=True)
    return sorted({name for row in (rows.rows if rows else []) if (name := text(row.get("printerName")))})


def _identity(ctx: Context):
    facts = chassis(ctx.checks)
    if facts is None:
        entity = table(ctx.checks, "SNMP-ENTITY", "entPhysical")
        if entity is not None:
            outcome, reason = "not_checked", "ENTITY-MIB jadvalida yagona asosiy korpus (chassis) qatori yo‘q yoki ular bir nechta; ishlab chiqaruvchi va model aniqlanmadi."
        else:
            outcome, reason = ctx.refused("SNMP-ENTITY", "ENTITY-MIB jismoniy qurilma jadvali")
        names = _printer_names(ctx.checks)
        extra = f" Printer-MIB nomi: {', '.join(names)} (ishlab chiqaruvchi ko‘rsatilmagan)." if names else ""
        ctx.derive("PRN-01", outcome, reason + extra, details={"printerNames": names, "deviceReported": True} if names else None)
        ctx.derive("PRN-03", outcome, reason)
        return
    vendor, model = facts["manufacturer"], facts["model"]
    names = _printer_names(ctx.checks)
    if vendor and model:
        ctx.derive("PRN-01", "observed", f"Qurilma o‘zi e’lon qilgan ishlab chiqaruvchi va model: {vendor} {model}. Bu qurilmaning o‘z ma’lumoti, mustaqil tasdiq emas.",
                   [facts["entity"]], {"manufacturer": vendor, "model": model, "printerNames": names, "deviceReported": True})
    else:
        missing = " va ".join(name for name, value in (("ishlab chiqaruvchi", vendor), ("model", model)) if not value)
        ctx.derive("PRN-01", "not_checked", f"Qurilma {missing} ma’lumotini e’lon qilmadi.", [facts["entity"]],
                   {"manufacturer": vendor, "model": model, "printerNames": names, "deviceReported": True})
    firmware, software = facts["firmware"], facts["software"]
    if firmware or software:
        shown = firmware or software
        ctx.derive("PRN-03", "observed", f"Qurilma o‘zi e’lon qilgan {'firmware' if firmware else 'dastur'} versiyasi: {shown}. "
                   "Bu qurilmaning o‘z ma’lumoti: yangilanish o‘rnatilgani yoki tuzatmalar kiritilgani shu matndan aniqlanmaydi.",
                   [facts["entity"]], {"firmwareRevision": firmware, "softwareRevision": software, "deviceReported": True})
    else:
        ctx.derive("PRN-03", "not_checked", "Qurilma firmware va dastur versiyasini e’lon qilmadi (ENTITY-MIB qiymatlari bo‘sh).", [facts["entity"]])


def _address(ctx: Context):
    snmp, lan = single(ctx.checks, "SNMP-IP-MAC"), single(ctx.checks, "LAN-MAC")
    snmp_mac = lan_mac = None
    proof = snmp.get("evidence") if snmp else None
    body = proof.get("details") if isinstance(proof, dict) else None
    if (snmp is not None and snmp.get("outcome") == "observed" and isinstance(body, dict) and proof.get("method") == GET_METHOD
            and proof.get("source") == "network" and body.get("address") == ctx.ip):
        snmp_mac = normalize_mac(body.get("mac"))
    proof = lan.get("evidence") if lan else None
    body_lan = proof.get("details") if isinstance(proof, dict) else None
    if (lan is not None and lan.get("outcome") == "observed" and isinstance(body_lan, dict) and proof.get("method") == "os_neighbor_table"
            and proof.get("source") == "local_os"):
        lan_mac = normalize_mac(body_lan.get("mac"))
    sources = _sources(snmp if snmp_mac else None, lan if lan_mac else None)
    details = {"ip": ctx.ip, "snmpMac": snmp_mac, "neighborTableMac": lan_mac, "deviceReported": snmp_mac is not None}
    if snmp_mac and lan_mac and snmp_mac == lan_mac:
        ctx.derive("PRN-02", "observed", f"Audit manzili {ctx.ip}, MAC {snmp_mac}: qurilmaning o‘z IF-MIB javobi va audit kompyuterining qo‘shnilar jadvali bir xil MAC ni ko‘rsatdi.",
                   sources, {**details, "consistent": True})
    elif snmp_mac and lan_mac:
        ctx.derive("PRN-02", "tentative", f"Audit manzili {ctx.ip}: qurilma o‘zi {snmp_mac} deb e’lon qildi, audit kompyuterining qo‘shnilar jadvali esa {lan_mac} ni ko‘rsatdi. "
                   "Bunga sabab manzilning boshqa qurilma orqali (marshrutizator, proksi) yetib borishi bo‘lishi mumkin; qurilma shaxsi tasdiqlanmadi.",
                   sources, {**details, "consistent": False})
    elif snmp_mac:
        ctx.derive("PRN-02", "observed", f"Audit manzili {ctx.ip}, qurilma o‘zi e’lon qilgan MAC {snmp_mac} (IF-MIB). Qo‘shnilar jadvalidagi MAC bilan solishtirilmadi "
                   "(manzil boshqa tarmoq segmentida bo‘lishi mumkin).", sources, details)
    elif lan_mac:
        ctx.derive("PRN-02", "observed", f"Audit manzili {ctx.ip}, MAC {lan_mac}: faqat audit kompyuterining qo‘shnilar jadvalidan olindi; qurilma o‘zi MAC ni e’lon qilmadi.", sources, details)
    else:
        outcome = "permission_denied" if snmp is not None and snmp.get("outcome") == "permission_denied" else "not_checked"
        ctx.derive("PRN-02", outcome, f"Audit manzili {ctx.ip}; MAC aniqlanmadi (qurilma IF-MIB orqali yaroqli MAC bermadi va qo‘shnilar jadvalida yozuv yo‘q).",
                   details=details)


def _protocol_findings(ctx: Context, item, problems):
    for label, row in problems.items():
        ctx.add_finding("PRN-05", f"Printerda eskirgan protokol: {label}", row["severity"], item,
                        f"{label} xizmatini kerak bo‘lmasa o‘chiring yoki faqat chop etish serveridan kirishga cheklang (firewall/ACL); xavfsiz muqobil IPPS yoki SSH/HTTPS. "
                        "Port ochiqligi protokol ishlatilayotganini isbotlamaydi.", port=row["port"])


def _legacy(ctx: Context):
    opened, closed, unknown, sources = legacy_ports(ctx.checks, LEGACY_PORTS)
    problems = {label: {"port": port, "severity": severity, "basis": [f"TCP/{port} porti ochiq"]} for port, label, severity in opened}
    declared = []
    channels = table(ctx.checks, "SNMP-PRT-CHANNELS", "prtChannels")
    if channels is not None:
        sources.append(channels.check)
        for row in channels.rows:
            kind, state = whole(row.get("type"), 1, 999), whole(row.get("state"), 1, 99)
            if kind not in LEGACY_CHANNELS:
                continue
            label, port = LEGACY_CHANNELS[kind]
            declared.append({"channelType": kind, "state": state})
            if state == CHANNEL_ACCEPTING:
                entry = problems.setdefault(label, {"port": port, "severity": _SEVERITY[label], "basis": []})
                entry["basis"].append("printerning o‘zi e’lon qilgan kanal ma’lumot qabul qiladi (Printer-MIB)")
            elif state != CHANNEL_NOT_ACCEPTING:
                unknown.append(f"{label} kanali e’lon qilingan, ammo uning holati aniq emas")
    else:
        # Missing, denied, truncated or duplicated: a channel on a non-standard port cannot be excluded, so a pass is impossible.
        unknown.append("printerning o‘zi e’lon qilgan kanallar jadvali (Printer-MIB) o‘qilmadi, to‘liq emas yoki ishonchsiz")
    tls_sources, tls_problems, tls_unknown, tls_passed = legacy_tls(ctx.checks)
    sources += tls_sources
    texts = [f"{label}: {', '.join(row['basis'])}" for label, row in problems.items()] + tls_problems
    unknown += tls_unknown
    details = {"problems": texts, "unknown": unknown, "closedPorts": sorted(closed), "deviceDeclaredLegacyChannels": declared, "webTlsPassed": tls_passed,
               "portOpenIsNotUse": True}
    if texts:
        item = ctx.derive("PRN-05", "finding", "Eskirgan yoki shifrlanmagan kanal kuzatildi: " + "; ".join(texts) + ". Port ochiqligi protokol ishlatilayotganini isbotlamaydi.", sources, details)
        _protocol_findings(ctx, item, problems)
    elif unknown:
        ctx.derive("PRN-05", "not_checked", "Eskirgan protokollar yo‘qligi tasdiqlanmadi: " + "; ".join(unknown) + ".", sources, details)
    else:
        tls = (f" Baholangan {tls_passed} ta veb-portda eskirgan TLS protokoli qabul qilinmadi." if tls_passed else " Veb-portlarda TLS versiyalari bu qurilma uchun baholanmadi.")
        channel = " Printer e’lon qilgan kanallar orasida ma’lumot qabul qiluvchi eski kanal yo‘q."
        ctx.derive("PRN-05", "pass", "Telnet (23), FTP (21), LPD (515) va RAW/JetDirect (9100) TCP portlari yopiq (rad etildi)." + channel + tls +
                   " UDP xizmatlari (masalan TFTP), SNMPv1/v2c va SMBv1 jonli tekshirilmadi.", sources, details)


def _management(ctx: Context):
    rows = [item for item in ctx.checks if item.get("id") == "WEB-07" and item.get("outcome") == "observed"]
    ports = {}
    for item in rows:
        proof = item.get("evidence")
        body = proof.get("details") if isinstance(proof, dict) and proof.get("method") == "web_response_analysis" else None
        scheme = web_scheme(item)
        port = item.get("port")
        if isinstance(body, dict) and scheme and type(port) is int and port not in ports:
            ports[port] = (scheme, item, body.get("indicators") if isinstance(body.get("indicators"), list) else [])
    if not ports:
        found = web_services(ctx.checks)
        if found is None:
            outcome, reason = ctx.refused("WEB-01", "Veb-xizmat aniqlash natijasi")
            ctx.derive("PRN-06", outcome, reason + " Boshqaruv interfeysi baholanmadi.")
        else:
            ctx.derive("PRN-06", "not_checked", "Veb-xizmatning HTTP javobi o‘qilmadi (port ochiq emas, so‘ralmadi yoki javob olinmadi); boshqaruv interfeysi baholanmadi.", [found[1]])
        return
    plain = []
    sources = [item for _scheme, item, _indicators in ports.values()]
    for port, (scheme, item, _indicators) in sorted(ports.items()):
        if scheme != "http":
            continue
        for other in ctx.checks:
            if other.get("id") == "WEB-06" and other.get("port") == port and other.get("outcome") == "finding":
                plain.append(port)
                sources.append(other)
    listed = [{"port": port, "scheme": scheme, "managementIndicators": [row.get("kind") for row in indicators if isinstance(row, dict)][:6]}
              for port, (scheme, _item, indicators) in sorted(ports.items())]
    details = {"webPorts": listed, "cleartextPorts": plain, "reachableFromOtherNetworksAssessed": False}
    where = ", ".join(f"{row['scheme'].upper()}/{row['port']}" for row in listed)
    if plain:
        item = ctx.derive("PRN-06", "finding", f"Printerning veb-interfeysi shifrlanmagan HTTP orqali ochiq: port {', '.join(map(str, plain))} (HTTPS ga yo‘naltirilmaydi). "
                          "Boshqaruv sahifasiga kirish ma’lumoti ochiq kanalda yuborilishi mumkin.", sources, details)
        ctx.add_finding("PRN-06", "Printer boshqaruv interfeysi shifrlanmagan HTTP orqali ochiq", "O‘rta", item,
                        "Boshqaruvni faqat HTTPS orqali yoqing, HTTP ni o‘chiring yoki HTTPS ga yo‘naltiring va veb-interfeysni faqat boshqaruv tarmog‘idan ochiq qoldiring.", port=plain[0])
    else:
        ctx.derive("PRN-06", "observed", f"Printer veb-interfeysi audit kompyuteridan ochiq ({where}); qurilma printer sifatida e’lon qilgan, shu sababli bu xizmat odatda uning boshqaruv sahifasi. "
                   "Interfeysning boshqa tarmoqlardan ochiqligi baholanmagan: segmentatsiya siyosati (PRN-09) alohida baholanadi, shu sababli muvofiqlik xulosasi yo‘q.", sources, details)


def _snmp(ctx: Context):
    system = single(ctx.checks, "SNMP-SYSTEM")
    proof = system.get("evidence") if system else None
    body = proof.get("details") if isinstance(proof, dict) else None
    usable = (system is not None and system.get("outcome") == "observed" and isinstance(body, dict) and proof.get("method") == GET_METHOD
              and proof.get("source") == "network" and body.get("securityLevel") == "authPriv")
    if not usable:
        outcome, reason = ctx.refused("SNMP-SYSTEM", "SNMPv3 tizim ma’lumoti")
        ctx.derive("PRN-07", outcome, reason + " SNMP xavfsizligi baholanmadi.")
        return
    auth, priv = text(body.get("authProtocol"), 16), text(body.get("privProtocol"), 16)
    weak = auth in {"SHA", "SHA1"}
    note = " Autentifikatsiya algoritmi SHA-1: kuchliroq SHA-2 mavjudligi tekshirilmadi." if weak else ""
    ctx.derive("PRN-07", "observed", f"Qurilma SNMPv3 authPriv so‘roviga javob berdi (autentifikatsiya {auth or 'noma’lum'}, shifrlash {priv or 'noma’lum'}) va faqat o‘qish ruxsati berdi.{note} "
               "SNMPv1/v2c yoqilganligi tekshirilmaydi (community qiymati yuborilmaydi va taxmin qilinmaydi), yozish ruxsati sinalmaydi; shu sababli SNMP xavfsizligi bo‘yicha muvofiqlik xulosasi yo‘q. "
               "SNMP versiyalari oflayn konfiguratsiya dalili (printer bo‘limi) bilan baholanadi.", [system],
               {"securityLevel": "authPriv", "authProtocol": auth, "privProtocol": priv, "snmpV1V2cTested": False, "writeAccessTested": False})


def _authentication(ctx: Context):
    outcome, reason, sources, details, severity = authentication_verdict(ctx.checks)
    item = ctx.derive("PRN-08", outcome, reason, sources, details)
    if outcome == "finding":
        port = (details or {}).get("basicOverHttpPorts", [0])[0]
        ctx.add_finding("PRN-08", "Printer shifrlanmagan HTTP orqali Basic autentifikatsiya so‘ramoqda", severity, item,
                        "Autentifikatsiyani faqat HTTPS orqali yoqing va HTTP ni o‘chiring yoki HTTPS ga yo‘naltiring.", port=port)


def _certificate(ctx: Context):
    outcome, reason, sources, details, severity = certificate_verdict(ctx.checks)
    item = ctx.derive("PRN-11", outcome, reason, sources, details)
    if outcome == "finding":
        ctx.add_finding("PRN-11", "Printer TLS sertifikati nazoratdan o‘tmadi", severity, item,
                        "Ishonchli (ichki yoki tashqi) CA tomonidan chiqarilgan, muddati o‘tmagan, mustahkam kalit va imzoli sertifikatni o‘rnating.")


def _documents(ctx: Context):
    storage = table(ctx.checks, "SNMP-HR-STORAGE", "hrStorage", partial=True)
    limit = (" Hujjatlarning saqlanishi, saqlash muddati va diskning shifrlanishi standart MIBda yo‘q: ular oflayn konfiguratsiya dalili (printer bo‘limi) bilan baholanadi. "
             "Hujjat va ish tarkibi hech qachon o‘qilmaydi.")
    if storage is None:
        outcome, reason = ctx.refused("SNMP-HR-STORAGE", "Printer xotira turlari jadvali")
        ctx.derive("PRN-12", outcome, reason + limit)
        return
    fixed = [row for row in storage.rows if row.get("type") == HR_STORAGE_FIXED_DISK]
    details = {"fixedDisks": len(fixed), "storageRows": len(storage.rows), "complete": storage.complete, "settingsRead": False}
    if fixed:
        ctx.derive("PRN-12", "observed", f"Printer {len(fixed)} ta qattiq disk (fixed disk) e’lon qildi: yakunlangan ish va hujjatlar diskda qolishi mumkin." + limit, [storage.check], details)
    elif storage.complete:
        ctx.derive("PRN-12", "observed", "Printer xotira jadvalida qattiq disk e’lon qilmadi (faqat operativ yoki flesh xotira); ishlar xotirada saqlanishi mumkinligi istisno qilinmaydi." + limit,
                   [storage.check], details)
    else:
        ctx.derive("PRN-12", "not_checked", "Xotira jadvali to‘liq o‘qilmadi va qattiq disk ko‘rinmadi; disk yo‘qligi aniqlanmadi." + limit, [storage.check], details)


def _bits(hex_text, table_of_names):
    try:
        data = bytes.fromhex(hex_text) if isinstance(hex_text, str) and len(hex_text) % 2 == 0 and len(hex_text) <= 8 else None
    except ValueError:
        data = None
    if data is None:
        return None
    return [name for bit, name in table_of_names.items() if bit // 8 < len(data) and data[bit // 8] & (0x80 >> (bit % 8))]


def _supplies(ctx: Context):
    """(exhausted, low, level unknown, capacity unknown, readable, complete, source) of the supply and waste rows.

    A row is judged only when both its level and a positive capacity are known: without the capacity a level above zero
    says nothing about "low" or "full", so such a row counts as unknown and never lets PRN-13 pass.
    RFC 3805: ``prtMarkerSuppliesLevel`` is the amount left in a consumed supply but the REMAINING SPACE in a receptacle, so a
    waste container is full at 0 and nearly full when little space is left.
    """
    supplies = table(ctx.checks, "SNMP-PRT-SUPPLIES", "prtSupplies", partial=True)
    if supplies is None:
        return [], [], 0, 0, False, False, None
    exhausted, low, level_unknown, capacity_unknown = [], [], 0, 0
    for row in supplies.rows:
        kind, level, maximum = whole(row.get("class"), 1, 99), whole(row.get("level"), -3, 2_147_483_647), whole(row.get("maxCapacity"), -3, 2_147_483_647)
        name = text(row.get("description"), 60) or "sarf materiali"
        if kind not in {SUPPLY_CONSUMED, SUPPLY_RECEPTACLE} or level is None or level < 0:
            level_unknown += 1  # other(-1), unknown(-2) and "some remaining" (-3) carry no level
        elif level == 0:
            exhausted.append(f"{name} tugagan" if kind == SUPPLY_CONSUMED else f"{name} to‘lgan (bo‘sh joy qolmagan)")
        elif maximum is None or maximum <= 0:
            capacity_unknown += 1  # other(-1), unknown(-2), unlimited or zero capacity: "low" and "nearly full" cannot be judged
        elif level * 100 < maximum * LOW_PERCENT:
            low.append(f"{name} kam ({level * 100 // maximum}%)" if kind == SUPPLY_CONSUMED
                       else f"{name} to‘lishga yaqin (bo‘sh joy {level * 100 // maximum}%)")
    return exhausted, low, level_unknown, capacity_unknown, True, supplies.complete, supplies.check


def _state(ctx: Context):
    printers = table(ctx.checks, "SNMP-HR-PRINTER", "hrPrinters", partial=True)
    if printers is None:
        outcome, reason = ctx.refused("SNMP-HR-PRINTER", "HOST-RESOURCES printer holati")
        ctx.derive("PRN-13", outcome, reason + " Printer holati baholanmadi.")
        return
    devices = table(ctx.checks, "SNMP-HR-DEVICES", "hrDevices", partial=True)
    alerts = table(ctx.checks, "SNMP-PRT-ALERTS", "prtAlerts", partial=True)
    sources = _sources(printers.check, devices.check if devices else None, alerts.check if alerts else None)
    hard, soft, unknown, rows = [], [], [], []
    status_by_index = {row.get("hrDeviceIndex"): whole(row.get("status"), 1, 5) for row in (devices.rows if devices else [])}
    clean_state = True
    for row in printers.rows:
        index = whole(row.get("hrDeviceIndex"), 1, 2_147_483_647)
        status, device_status = whole(row.get("status"), 1, 5), status_by_index.get(index)
        conditions_hard, conditions_soft = _bits(row.get("errorState"), _ERROR_HARD), _bits(row.get("errorState"), _ERROR_SOFT)
        rows.append({"hrDeviceIndex": index, "printerStatus": _PRINTER_STATUS.get(status), "deviceStatus": _DEVICE_STATUS.get(device_status),
                     "errorConditions": (conditions_hard or []) + (conditions_soft or [])})
        if index is None or status is None or conditions_hard is None:
            unknown.append("printer holati qatori to‘liq o‘qilmadi")
            clean_state = False
            continue
        if device_status == 5:
            hard.append("qurilma ishlamayapti (down)")
        elif device_status == 3:
            hard.append("qurilma ogohlantirish holatida (warning)")
        elif device_status != 2:
            unknown.append("qurilma holati (hrDeviceStatus) o‘qilmadi yoki aniq emas")
            clean_state = False
        if status in {1, 2}:
            unknown.append("printer holati (hrPrinterStatus) aniq emas")
            clean_state = False
        hard += conditions_hard or []
        soft += conditions_soft or []
    if not printers.rows:
        unknown.append("printer holati jadvali bo‘sh")
        clean_state = False
    critical = warnings = 0
    for row in (alerts.rows if alerts else []):
        severity = whole(row.get("severity"), 1, 99)
        if severity == ALERT_CRITICAL:
            critical += 1
        elif severity is None:
            unknown.append("ogohlantirish qatori to‘liq o‘qilmadi")
        else:
            warnings += 1
    if critical:
        hard.append(f"{critical} ta jiddiy (critical) ogohlantirish faol")
    if warnings:
        soft.append(f"{warnings} ta ogohlantirish faol")
    exhausted, low, supply_unknown, capacity_unknown, supplies_read, supplies_complete, supply_source = _supplies(ctx)
    hard += exhausted
    soft += low
    if supply_source is not None:
        sources.append(supply_source)
    alerts_complete = alerts is not None and alerts.complete
    details = {"printers": rows, "alerts": {"critical": critical, "other": warnings, "complete": alerts_complete},
               "supplies": {"read": supplies_read, "complete": supplies_complete, "unreadableLevels": supply_unknown, "unknownCapacity": capacity_unknown,
                            "exhausted": len(exhausted), "low": len(low)},
               "deviceReported": True}
    if hard:
        item = ctx.derive("PRN-13", "finding", "Printer o‘zi quyidagi holatlarni e’lon qildi: " + "; ".join(sorted(set(hard))) + ". Bu qurilmaning o‘z ma’lumoti.", sources, details)
        ctx.add_finding("PRN-13", "Printer xato yoki ishlamaslik holatini e’lon qildi", "Past", item,
                        "Printerning holatini, qog‘oz va sarf materiallarini tekshiring; xizmat ko‘rsatish talab qilinsa, mas’ul xodimga murojaat qiling.")
    elif (clean_state and alerts_complete and devices is not None and devices.complete and printers.complete and not soft
          and supplies_read and supplies_complete and not supply_unknown and not capacity_unknown):
        ctx.derive("PRN-13", "pass", "Printer o‘zi e’lon qilgan holat: ishlayapti, xato belgisi va faol ogohlantirish yo‘q, sarf materiallari yetarli. "
                   "Bu qurilmaning o‘z ma’lumoti; test sahifa chop etilmadi.", sources, details)
    else:
        if not (supplies_read and supplies_complete):
            unknown.append("sarf materiallari jadvali to‘liq o‘qilmadi")
        else:
            if supply_unknown:
                unknown.append(f"{supply_unknown} ta sarf materiali darajasi noma’lum")
            if capacity_unknown:
                unknown.append(f"{capacity_unknown} ta sarf materiali sig‘imi noma’lum (kamligi yoki to‘lganligi baholanmadi)")
        why = "; ".join(sorted(set(unknown + soft))) or "ba’zi jadvallar to‘liq o‘qilmadi (holat, qurilma yoki ogohlantirishlar)"
        ctx.derive("PRN-13", "observed", f"Printer holati o‘qildi, ammo to‘liq yoki aniq emas: {why}. Muvofiqlik xulosasi yo‘q.", sources, details)


def printer_checks(ip: str, checks: list[dict], inventory: dict | None = None, category: str | None = None) -> tuple[list[dict], list[dict]]:
    """PRN-* checks and findings of one device from the checks already stored for it. ([], []) unless it declared itself a printer."""
    if device_role(checks) != "printer":
        return [], []
    ctx = Context(ip, checks, TITLES)
    guarded(ctx, _identity, ("PRN-01", "PRN-03"))
    guarded(ctx, _address, ("PRN-02",))
    guarded(ctx, _legacy, ("PRN-05",))
    guarded(ctx, _management, ("PRN-06",))
    guarded(ctx, _snmp, ("PRN-07",))
    guarded(ctx, _authentication, ("PRN-08",))
    guarded(ctx, _certificate, ("PRN-11",))
    guarded(ctx, _documents, ("PRN-12",))
    guarded(ctx, _state, ("PRN-13",))
    return ctx.results, ctx.findings
