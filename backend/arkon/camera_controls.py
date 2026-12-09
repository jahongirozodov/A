"""Camera and recorder controls (CAM-01 ... CAM-23) judged from the read-only ONVIF evidence of one device.

Nothing here opens a connection. Every control reads checks the audit already stored for the device (the ONVIF
reads of ``onvif_extended``, the TCP/TLS/web observations of ``network``) and writes a derived ``CAM-*`` check
that names the evidence it was read from by SHA-256, the same way the web controls do.

Rules shared by all controls:

* A source is used only when exactly one check of that id exists, it was *observed*, and its evidence has the
  expected method and operation. A missing, failed, duplicated or malformed source gives ``not_checked`` (or the
  source's own ``permission_denied`` / ``unreachable`` / ``error`` / ``not_applicable``), never a pass.
* ``pass`` needs every input of the rule to be known and complete. A truncated list, a value that could not be
  read or a read that failed leaves the control without a verdict.
* A device-reported value (model, firmware, time, accounts) is what the device says about itself. It is recorded
  as such and is not proof of what is installed.
* Facts the standard ONVIF operations do not expose (disk health, security log forwarding, configuration backup
  state) are reported as ``not_checked`` with the reason; they are taken from offline evidence instead
  (``camera_configuration``) and never guessed or read with an operation that would return secrets.
"""
from __future__ import annotations

from datetime import datetime, timezone

from .camera_identity import classify
from .network import check, evidence, finding
from .onvif_services import parse_time
from .web_controls import assess_certificate

SOURCE_METHOD = "onvif_https_read_only"
DERIVED_METHOD = "camera_control_analysis"
TIME_TOLERANCE_SECONDS = 300
RECORDING_STALE_SECONDS = 900
# A name that vendors ship as a factory account. Seeing one is a pointer for the administrator, not a verdict.
FACTORY_NAMES = frozenset({"admin", "administrator", "root", "user", "guest", "default", "operator", "supervisor",
                           "service", "888888", "666666", "12345"})
# check id -> ONVIF operation whose response it stores
ONVIF_READS = {
    "ONVIF-DEVICE": "GetDeviceInformation", "ONVIF-TIME": "GetSystemDateAndTime", "ONVIF-PROTOCOLS": "GetNetworkProtocols",
    "ONVIF-NTP": "GetNTP", "ONVIF-CAPABILITIES": "GetCapabilities", "ONVIF-SERVICES": "GetServices",
    "ONVIF-USERS": "GetUsers", "ONVIF-DDNS": "GetDynamicDNS", "ONVIF-VIDEO-SOURCES": "GetVideoSources",
    "ONVIF-PROFILES": "GetProfiles", "ONVIF-STREAMS": "GetStreamUri", "ONVIF-RECORDING-SUMMARY": "GetRecordingSummary",
    "ONVIF-RECORDINGS": "GetRecordings", "ONVIF-RECORDING-JOBS": "GetRecordingJobs", "ONVIF-RECEIVERS": "GetReceivers",
}
TITLES = {
    "CAM-01": "IP kamerani aniqlash", "CAM-02": "NVR/DVR qurilmasini aniqlash", "CAM-03": "Ishlab chiqaruvchi va model",
    "CAM-06": "Eskirgan boshqaruv protokollari", "CAM-07": "Video uzatish himoyasi", "CAM-09": "NVR kanallari holati",
    "CAM-11": "Boshqaruv interfeysi xavfsizligi", "CAM-13": "Standart hisoblar konfiguratsiyasi (parol sinalmaydi)",
    "CAM-14": "Kamera/NVR TLS sertifikati", "CAM-15": "Vaqt sinxronizatsiyasi", "CAM-16": "Xavfsizlik jurnallari",
    "CAM-17": "Tashqi bulut/P2P xizmatlari", "CAM-18": "NVR disklari holati", "CAM-19": "Video yozuv holati",
    "CAM-20": "Yozuvlarni saqlash muddati", "CAM-22": "Foydalanuvchi huquqlari", "CAM-23": "Konfiguratsiya zaxirasi holati",
}
# UserLevel values of the ONVIF schema; any other text is not a level the device can be judged by.
ONVIF_LEVELS = frozenset({"administrator", "operator", "user", "anonymous", "extended"})
# Recordings older than this, or a span longer than the largest retention limit a policy can state, are not plausible.
EARLIEST_RECORDING = datetime(2000, 1, 1, tzinfo=timezone.utc)
MAX_RETENTION_SPAN_SECONDS = 3650 * 86400
_FAILED = {"permission_denied", "unreachable", "error", "not_applicable"}


def single(checks, identifier):
    found = [item for item in checks if item.get("id") == identifier]
    return found[0] if len(found) == 1 else None


def read(checks, identifier, operation=None):
    """(response, check) of exactly one observed ONVIF read of ``operation``; None otherwise."""
    operation = operation or ONVIF_READS[identifier]
    item = single(checks, identifier)
    proof = item.get("evidence") if item else None
    if (item is None or item.get("outcome") != "observed" or not isinstance(proof, dict)
            or proof.get("method") != SOURCE_METHOD or proof.get("source") != "network"):
        return None
    details = proof.get("details")
    if (not isinstance(details, dict) or details.get("operation") != operation or details.get("tlsVerified") is not True
            or not isinstance(details.get("response"), dict)):
        return None
    return details["response"], item


def pair_rows(items, item_key, rows, row_key):
    """([state rows named after each item's token], consistent) for items read one by one (receivers, recording jobs).

    ``consistent`` is false when two items share a token, when two state rows name the same token, or when a state
    row names a token no item has. A repeated token cannot be told apart, so the response is malformed and must
    never be complete; an item with no state row at all is unread (an empty list), not "fine".
    """
    grouped = {}
    for row in rows:
        grouped.setdefault(row.get(row_key), []).append(row)
    tokens = [item.get(item_key) for item in items]
    consistent = (len(set(tokens)) == len(tokens) and all(len(found) == 1 for found in grouped.values()) and set(grouped) <= set(tokens))
    return [grouped.get(token, []) for token in tokens], consistent


def unavailable(checks, identifier, what):
    """Outcome and reason of a control whose source read is absent, failed or unusable."""
    rows = [item for item in checks if item.get("id") == identifier]
    if len(rows) > 1:
        return "not_checked", f"{what}: dalil takrorlangan, ishonchli xulosa chiqarilmadi."
    if rows and rows[0].get("outcome") in _FAILED:
        return rows[0]["outcome"], f"{what} o‘qilmadi: {rows[0].get('reason') or 'sabab ko‘rsatilmagan'}"
    if rows and rows[0].get("outcome") == "not_checked":
        return "not_checked", f"{what} o‘qilmadi: {rows[0].get('reason') or 'sabab ko‘rsatilmagan'}"
    if rows:
        return "not_checked", f"{what} dalili yaroqsiz yoki to‘liq emas; xulosa chiqarilmadi."
    return "not_checked", f"{what} so‘ralmadi (qurilma xizmatni e’lon qilmadi yoki o‘qish cheklangan)."


class _Context:
    def __init__(self, ip, port, checks):
        self.ip, self.port, self.checks = ip, port, checks
        self.results: list[dict] = []
        self.findings: list[dict] = []
        self.onvif = {}
        self.items = {}
        for identifier, operation in ONVIF_READS.items():
            got = read(checks, identifier, operation)
            if got:
                self.onvif[operation], self.items[identifier] = got

    def derive(self, identifier, outcome, reason, sources=(), details=None, measurement=None, title=None):
        title = title or TITLES[identifier]
        refs = []
        for item in sources:
            ref = {"checkId": item["id"], "sha256": (item.get("evidence") or {}).get("sha256")}
            if ref not in refs:
                refs.append(ref)
        if not refs:
            item = check(identifier, title, outcome, reason=reason)
        else:
            proof = evidence(DERIVED_METHOD, f"{self.ip}:{self.port}", {"sources": refs, **(details or {})})
            item = check(identifier, title, outcome, proof, reason)
        item["port"] = self.port
        if measurement is not None:
            item["measurement"] = measurement
        self.results.append(item)
        return item

    def add_finding(self, code, title, severity, item, recommendation, confidence="confirmed"):
        record = finding(self.ip, self.port, code, title, severity, item["evidence"], recommendation, confidence)
        self.findings.append(record)
        return record

    def refused(self, identifier, what):
        outcome, reason = unavailable(self.checks, identifier, what)
        return outcome, reason


def _names(items):
    return [item for item in items if item]


def _identity(ctx: _Context):
    info = ctx.items.get("ONVIF-DEVICE")
    if info is None:
        outcome, reason = ctx.refused("ONVIF-DEVICE", "ONVIF qurilma ma’lumoti")
        for identifier in ("CAM-01", "CAM-02", "CAM-03"):
            ctx.derive(identifier, outcome, reason)
        return None
    role = classify(ctx.onvif)
    sources = _names([info, ctx.items.get("ONVIF-SERVICES"), ctx.items.get("ONVIF-CAPABILITIES"),
                      ctx.items.get("ONVIF-VIDEO-SOURCES"), ctx.items.get("ONVIF-RECEIVERS")])
    facts = {"role": role["role"], "certainty": role["certainty"], "basis": role["basis"], "videoSources": role["videoSources"],
             "services": role["services"], "deviceReported": True}
    other = {"camera": "NVR/DVR", "nvr": "kamera"}
    if role["role"] == "camera":
        ctx.derive("CAM-01", "observed", "Qurilma o‘zi e’lon qilgan xizmat va video manba ma’lumotiga ko‘ra IP kamera: " + role["basis"][0] + ".", sources, facts)
        ctx.derive("CAM-02", "not_applicable", "Qurilma kamera sifatida aniqlandi; NVR/DVR belgisi topilmadi.", sources, facts)
    elif role["role"] == "nvr":
        outcome = "observed" if role["certainty"] == "observed" else "tentative"
        suffix = "" if outcome == "observed" else " Bu faqat qurilma o‘zi e’lon qilgan nomga tayanadi, tuzilma dalili yo‘q."
        ctx.derive("CAM-01", "not_applicable", f"Qurilma yozuv qurilmasi (NVR/DVR) sifatida aniqlandi, {other['nvr']} emas.", sources, facts)
        ctx.derive("CAM-02", outcome, "Qurilma NVR/DVR sifatida aniqlandi: " + "; ".join(role["basis"]) + "." + suffix, sources, facts)
    else:
        reason = role["basis"][0] + " Tur noaniq qoldirildi; port yoki banner bo‘yicha taxmin qilinmadi."
        ctx.derive("CAM-01", "not_checked", reason, sources, facts)
        ctx.derive("CAM-02", "not_checked", reason, sources, facts)
    response = ctx.onvif["GetDeviceInformation"]
    vendor, model = response.get("Manufacturer"), response.get("Model")
    if vendor and model:
        ctx.derive("CAM-03", "observed", f"Qurilma o‘zi e’lon qilgan ishlab chiqaruvchi va model: {vendor} {model}. Bu qurilmaning o‘z ma’lumoti, mustaqil tasdiq emas.",
                   [info], {"manufacturer": vendor, "model": model, "hardwareId": response.get("HardwareId") or None, "deviceReported": True})
    else:
        missing = [name for name, value in (("ishlab chiqaruvchi", vendor), ("model", model)) if not value]
        ctx.derive("CAM-03", "not_checked", "Qurilma " + " va ".join(missing) + " ma’lumotini e’lon qilmadi.", [info])
    return role


def legacy_tls(checks):
    """(sources, problems, unknown, passed) of the TLS protocol matrices (WEB-04) stored for the web ports of a device.

    A port that accepts SSL/TLS 1.0/1.1 is a problem, a passed matrix is counted, and a matrix that was not judged
    (not_checked, error, unreachable, permission_denied or an unknown outcome) or that is written twice for one
    port leaves the question unknown. Shared by the camera, printer and IT IoT legacy-protocol controls."""
    sources, problems, unknown, passed, ports = [], [], [], 0, []
    for item in checks:
        if item.get("id") != "WEB-04":
            continue
        outcome, port = item.get("outcome"), item.get("port")
        ports.append(port)
        if outcome == "finding":
            sources.append(item)
            problems.append(f"veb-portda eskirgan TLS/SSL protokoli qabul qilinadi (WEB-04, port {port})")
        elif outcome == "pass":
            sources.append(item)
            passed += 1
        elif outcome != "not_applicable":
            sources.append(item)
            unknown.append(f"veb-portda (port {port}) eskirgan TLS versiyalari baholanmadi (WEB-04: {outcome})")
    if len(ports) != len(set(ports)):
        unknown.append("veb-port TLS tekshiruvi (WEB-04) bir portga takroran yozilgan; dalil ishonchsiz")
    return sources, problems, unknown, passed


def _legacy_protocols(ctx: _Context):
    problems, unknown, sources = [], [], []
    protocols = ctx.items.get("ONVIF-PROTOCOLS")
    if protocols is not None:
        sources.append(protocols)
        data = ctx.onvif["GetNetworkProtocols"]
        http = [row for row in data["protocols"] if str(row.get("name", "")).upper() == "HTTP"]
        if any(row.get("enabled") is True for row in http):
            problems.append("ONVIF HTTP xizmati yoqilgan (shifrlanmagan boshqaruv kanali)")
        elif data.get("truncated"):
            unknown.append("ONVIF protokollar ro‘yxati chegaradan uzun, kesilgan (HTTP xizmati holati aniqlanmadi)")
        elif len(http) != 1:
            # A list without an HTTP row (an empty one, or one with only RTSP/HTTPS) does not say HTTP is off.
            unknown.append("ONVIF protokollar ro‘yxatida HTTP xizmati yo‘q yoki takrorlangan, shuning uchun uning holati aniq o‘qilmadi")
        elif http[0].get("enabledReadable") is not True or http[0].get("enabled") is not False:
            unknown.append("ONVIF HTTP xizmatining Enabled qiymati yo‘q yoki o‘qilmadi")
    else:
        unknown.append("ONVIF tarmoq protokollari o‘qilmadi")
    reach = single(ctx.checks, "NET-REACHABILITY")
    reach_details = (reach.get("evidence") or {}).get("details") if reach else None
    refused = set(reach_details.get("refusedPorts", [])) if isinstance(reach_details, dict) and isinstance(reach_details.get("refusedPorts"), list) else set()
    legacy_open = []
    for port, label, severity in ((23, "Telnet", "Yuqori"), (21, "FTP", "O‘rta")):
        row = single(ctx.checks, f"LEGACY-{port}")
        if row is not None and row.get("outcome") == "observed":
            sources.append(row)
            problems.append(f"{label} (TCP/{port}) porti ochiq")
            legacy_open.append((port, label, severity))
        elif port in refused:
            sources.append(reach)
        else:
            unknown.append(f"TCP/{port} ({label}) holati aniqlanmadi (port tekshirilmagan, javobsiz yoki xato)")
    tls_sources, tls_problems, tls_unknown, tls_passed = legacy_tls(ctx.checks)
    sources += tls_sources
    problems += tls_problems
    unknown += tls_unknown
    details = {"problems": problems, "unknown": unknown, "webTlsPassed": tls_passed}
    if problems:
        item = ctx.derive("CAM-06", "finding", "Eskirgan yoki shifrlanmagan boshqaruv kanali kuzatildi: " + "; ".join(problems) + ".", sources, details)
        for port, label, severity in legacy_open:
            record = finding(ctx.ip, port, "CAM-06", f"{label} boshqaruv porti ochiq", severity, item["evidence"],
                             f"{label} xizmatini o‘chiring yoki faqat boshqaruv tarmog‘idan SSH/HTTPS orqali ishlating. Port ochiqligi protokol ishlatilayotganini yoki parol ochiq ketayotganini isbotlamaydi.")
            ctx.findings.append(record)
    elif unknown:
        ctx.derive("CAM-06", "not_checked", "Eskirgan protokollar yo‘qligi tasdiqlanmadi: " + "; ".join(unknown) + ".", sources, details)
    else:
        tls = (f" Baholangan {tls_passed} ta veb-portda eskirgan TLS protokoli qabul qilinmadi."
               if tls_passed else " Veb-portlarda TLS versiyalari bu qurilma uchun baholanmadi.")
        ctx.derive("CAM-06", "pass", "ONVIF HTTP o‘chiq deb ko‘rsatildi, Telnet (23) va FTP (21) portlari yopiq (rad etildi)." + tls + " Boshqa portlar va protokollar tekshirilmagan.",
                   sources, details)


def _stream_protection(ctx: _Context):
    streams, profiles = ctx.items.get("ONVIF-STREAMS"), ctx.items.get("ONVIF-PROFILES")
    if streams is None and profiles is None:
        outcome, reason = ctx.refused("ONVIF-STREAMS", "Oqim manzillari")
        ctx.derive("CAM-07", outcome, reason)
        return
    problems, unknown, notes, sources = [], [], [], _names([streams, profiles])
    if streams is not None:
        data = ctx.onvif["GetStreamUri"]
        for stream in data["streams"]:
            if not stream.get("readable"):
                unknown.append("oqim manzili o‘qilmadi yoki qo‘llanmaydigan sxema")
                continue
            if stream["userInfoPresent"]:
                problems.append("oqim manzilida hisob ma’lumoti bor (manzil saqlanmadi)")
            if stream["scheme"] in {"rtsp", "http"}:
                problems.append(f"{stream['scheme']}:// oqim manzili shifrlanmagan")
            if not stream["hostIsAudited"]:
                notes.append("oqim boshqa xostga ishora qiladi (unga ulanilmadi)")
        if data.get("failed") or data.get("truncated") or data.get("unreadableProfileTokens"):
            unknown.append("barcha profillar uchun oqim manzili olinmadi")
        elif not data["streams"] or len(data["streams"]) != data["requested"]:
            # Every requested profile must have exactly one answer row; a shorter or empty list is damaged evidence.
            unknown.append("oqim manzillari ro‘yxati so‘ralgan profillar soniga mos kelmaydi")
    else:
        unknown.append("oqim manzillari o‘qilmadi")
    if profiles is not None:
        profile_data = ctx.onvif["GetProfiles"]
        for row in profile_data["profiles"]:
            multicast = row["multicast"]
            if multicast["autoStart"]:
                problems.append("multicast avtomatik boshlanadi (video guruhga autentifikatsiyasiz yuboriladi)")
            elif multicast["configured"] and not multicast["autoStartReadable"]:
                unknown.append("multicast AutoStart qiymati o‘qilmadi")
        if profile_data.get("truncated") or profile_data.get("profileCount") != len(profile_data["profiles"]):
            unknown.append("profillar ro‘yxati to‘liq o‘qilmadi")
    else:
        unknown.append("media profillari o‘qilmadi")
    problems = sorted(set(problems))
    details = {"problems": problems, "unknown": sorted(set(unknown)), "notes": sorted(set(notes))}
    caution = " Qurilma shifrlangan muqobilni (rtsps) ham taklif qilishi mumkin; bu so‘rov faqat taklif qilingan manzilni ko‘rsatadi. Oqim ochilmadi."
    if problems:
        item = ctx.derive("CAM-07", "finding", "Himoyalanmagan video uzatish konfiguratsiyasi: " + "; ".join(problems) + "." + caution, sources, details)
        severity = "Yuqori" if any("hisob ma’lumoti" in problem for problem in problems) else "Past"
        ctx.add_finding("CAM-07", "Video uzatish konfiguratsiyasi himoyalanmagan", severity, item,
                        "Shifrlangan oqim (RTSPS/HTTPS) va autentifikatsiyani yoqing, manzilda hisob ma’lumotini saqlamang, kerak bo‘lmasa multicastni o‘chiring.")
    elif unknown:
        ctx.derive("CAM-07", "not_checked", "Video uzatish himoyasi to‘liq baholanmadi: " + "; ".join(sorted(set(unknown))) + ".", sources, details)
    else:
        other = " Oqim manzili audit qamroviga kirmagan xostga ishora qiladi; unga ulanilmadi va u baholanmadi." if notes else ""
        ctx.derive("CAM-07", "pass", "Barcha so‘ralgan profillar shifrlangan oqim manzili taklif qildi, multicast avtomatik boshlanmaydi. "
                   "Bu faqat qurilma taklif qilgan manzil: oddiy (shifrlanmagan) RTSP so‘rovi ham qabul qilinishi mumkin, u tekshirilmadi va oqim ochilmadi." + other, sources, details)


def _channels(ctx: _Context, role):
    receivers = ctx.items.get("ONVIF-RECEIVERS")
    if receivers is None:
        if role and role["role"] == "camera":
            ctx.derive("CAM-09", "not_applicable", "Qurilma kamera sifatida aniqlandi; NVR kanallari yo‘q.")
        else:
            outcome, reason = ctx.refused("ONVIF-RECEIVERS", "ONVIF qabul qilgichlar")
            ctx.derive("CAM-09", outcome, reason)
        return
    data = ctx.onvif["GetReceivers"]
    matched, consistent = pair_rows(data["receivers"], "token", data.get("states", []), "receiverToken")
    counts = {"connected": 0, "notconnected": 0, "connecting": 0, "unknown": 0, "unread": 0}
    unused = 0
    for receiver, found in zip(data["receivers"], matched):
        seen = {str(row.get("state") or "").lower() for row in found}
        # A repeated token cannot be told apart: it is "unknown", except that a NotConnected answer is still a NotConnected answer.
        state = None if not found else "notconnected" if "notconnected" in seen else next(iter(seen)) if len(found) == 1 else "unknown"
        if state == "notconnected" and str(receiver.get("mode") or "").lower() == "neverconnect":
            unused += 1  # configured never to connect: the expected state of an unused channel, not a fault
            continue
        counts[state if state in counts and state != "unread" else ("unread" if state is None else "unknown")] += 1
    total = data["receiverCount"]
    complete = (not data["truncated"] and not data.get("statesTruncated") and not data.get("statesFailed") and counts["unread"] == 0
                and consistent and total == len(data["receivers"]))
    details = {"channels": total, "states": counts, "neverConnectNotConnected": unused, "complete": complete, "tokensConsistent": consistent}
    if counts["notconnected"]:
        item = ctx.derive("CAM-09", "finding", f"{total} kanaldan {counts['notconnected']} tasi NVR tomonidan aloqasiz (NotConnected) deb ko‘rsatildi.", [receivers], details)
        ctx.add_finding("CAM-09", "NVR kanallarining bir qismi aloqasiz", "O‘rta", item,
                        "Aloqasiz kanalning kamerasini, tarmoq yo‘lini va NVR dagi hisob ma’lumotini tekshiring. Holat NVR o‘zi bergan qiymat.")
    elif total and counts["connected"] and counts["connected"] + unused == total and complete:
        spare = f" {unused} ta kanal ulanmaydigan (NeverConnect) rejimda va hisobga olinmadi." if unused else ""
        ctx.derive("CAM-09", "pass", f"NVR ulanishi kerak bo‘lgan {counts['connected']} kanalning hammasini ulangan (Connected) deb ko‘rsatdi.{spare}", [receivers], details)
    else:
        why = ("kanal sozlanmagan" if not total else "kanal belgilari takrorlangan yoki holat qatorlari kanallarga mos kelmaydi" if not consistent
               else "kanallar holati to‘liq yoki aniq o‘qilmadi (Connecting/Unknown yoki o‘qilmagan)")
        ctx.derive("CAM-09", "observed", f"NVR {total} ta kanal haqida ma’lumot berdi; {why}, shuning uchun muvofiqlik xulosasi yo‘q.", [receivers], details)


WEB_PURPOSE = {"WEB-05": "xavfsizlik sarlavhalari", "WEB-06": "shifrlanmagan kanal", "WEB-09": "veb-xizmat konfiguratsiyasi", "WEB-12": "cookie atributlari"}


def _web_scheme(item):
    """``http`` or ``https`` as the web analysis recorded it in the evidence of ``item``; None when it is not recorded."""
    proof = item.get("evidence")
    details = proof.get("details") if isinstance(proof, dict) else None
    response = details.get("response") if isinstance(details, dict) else None
    scheme = response.get("scheme") if isinstance(response, dict) else None
    return scheme if scheme in {"http", "https"} else None


web_scheme = _web_scheme  # shared with the printer and IT IoT controls


def web_port_complete(rows):
    """True when one web port was judged by every check that applies to it and all of them passed.

    WEB-05, WEB-09 and WEB-12 are expected for every port. WEB-06 (cleartext channel) exists only for an HTTP port,
    so an HTTP port needs it and an HTTPS port must not carry it. A port whose scheme is not recorded is not complete.
    """
    ids = [item["id"] for item in rows]
    schemes = {_web_scheme(item) for item in rows}
    if len(schemes) != 1 or None in schemes or len(ids) != len(set(ids)):
        return False
    needed = {"WEB-05", "WEB-09", "WEB-12"} | ({"WEB-06"} if schemes == {"http"} else set())
    verdicts = {item["id"]: item.get("outcome") for item in rows}
    allowed = {"WEB-05": {"pass", "not_applicable"}, "WEB-09": {"pass", "not_applicable"}, "WEB-12": {"pass", "not_applicable"}, "WEB-06": {"pass"}}
    return set(ids) == needed and all(verdicts[name] in allowed[name] for name in needed)


def web_interface_verdict(checks):
    """(outcome, reason, sources, details, severity) of the web management interface of a device, from its WEB-05/06/09/12 checks.

    ``severity`` is set only for a ``finding``. Shared by the camera (CAM-11) and IT IoT (IOT-05) controls."""
    relevant = [item for item in checks if item.get("id") in WEB_PURPOSE]
    if not relevant:
        return ("not_checked", "Veb boshqaruv interfeysi (HTTP/HTTPS port) bo‘yicha tekshiruv natijasi yo‘q; port ochiq kuzatilmagan yoki veb javob o‘qilmagan.",
                [], None, None)
    states = [item.get("outcome") for item in relevant]
    bad = [item for item in relevant if item.get("outcome") == "finding"]
    details = {"checks": [{"id": item["id"], "port": item.get("port"), "outcome": item.get("outcome")} for item in relevant]}
    ports = {}
    for item in relevant:
        ports.setdefault(item.get("port"), []).append(item)
    if bad:
        names = sorted({f"{item['id']} (port {item.get('port')})" for item in bad})
        return ("finding", "Veb boshqaruv interfeysi xavfsizlik tekshiruvidan o‘tmadi: " + ", ".join(names) + ".", relevant, details,
                "O‘rta" if any(i["id"] == "WEB-06" for i in bad) else "Past")
    if "pass" in states and all(type(port) is int for port in ports) and all(web_port_complete(rows) for rows in ports.values()):
        # The text names only what was really judged: an HTTPS-only device has no cleartext-channel check at all.
        judged = sorted({item["id"] for item in relevant})
        missing = sorted(set(WEB_PURPOSE) - set(judged))
        listed = ", ".join(f"{name} ({WEB_PURPOSE[name]})" for name in judged)
        port_text = ", ".join(str(port) for port in sorted(ports))
        text = f"Veb boshqaruv interfeysining {listed} tekshiruvlari muvofiq (port {port_text})."
        if missing:
            text += " Baholanmagan: " + ", ".join(f"{name} ({WEB_PURPOSE[name]})" for name in missing) + " (bu turdagi port kuzatilmadi)."
        text += " Faqat ildiz sahifaning HEAD javobi tahlil qilindi; kirish va parol siyosati tekshirilmadi."
        return "pass", text, relevant, {**details, "judged": judged, "notEvaluated": missing}, None
    return ("observed", "Veb boshqaruv interfeysi kuzatildi, ammo ba’zi tekshiruvlar baholanmadi yoki har bir port uchun kerakli tekshiruvlar to‘liq emas; to‘liq muvofiqlik xulosasi yo‘q.",
            relevant, details, None)


def _web_interface(ctx: _Context):
    outcome, reason, relevant, details, severity = web_interface_verdict(ctx.checks)
    item = ctx.derive("CAM-11", outcome, reason, relevant, details)
    if outcome == "finding":
        ctx.add_finding("CAM-11", "Boshqaruv interfeysi xavfsizlik nazoratidan o‘tmadi", severity, item,
                        "Boshqaruvni faqat HTTPS orqali va ajratilgan boshqaruv tarmog‘idan oching; xavfsizlik sarlavhalari va cookie atributlarini sozlang.")


def _default_accounts(ctx: _Context):
    users = ctx.items.get("ONVIF-USERS")
    if users is None:
        outcome, reason = ctx.refused("ONVIF-USERS", "ONVIF foydalanuvchi hisoblari")
        ctx.derive("CAM-13", outcome, reason)
        return
    data = ctx.onvif["GetUsers"]
    names = sorted({row["name"] for row in data["users"] if row["name"].lower() in FACTORY_NAMES})
    note = " Parol sinalmadi va sinalmaydi; bu faqat hisob nomi bo‘yicha taxmin."
    details = {"userCount": data["userCount"], "factoryLikeNames": names, "truncated": data["truncated"], "passwordTested": False}
    if names:
        ctx.derive("CAM-13", "tentative", "Zavod hisobini eslatuvchi nom(lar) mavjud: " + ", ".join(names) + ". Standart parol saqlanayotgani tasdiqlanmadi." + note, [users], details)
    elif data["truncated"]:
        ctx.derive("CAM-13", "not_checked", f"Hisoblar ro‘yxati chegaradan uzun, kesilgan: {data['userCount']} tadan faqat {len(data['users'])} tasining nomi o‘qildi, shuning uchun zavod hisobi yo‘qligi aniqlanmadi." + note, [users], details)
    else:
        ctx.derive("CAM-13", "observed", f"{data['userCount']} ta hisob nomi o‘qildi, zavod hisobini eslatuvchi nom topilmadi. Standart parol yo‘qligi bu bilan tasdiqlanmaydi." + note, [users], details)


def _certificate(ctx: _Context):
    row = single(ctx.checks, "ONVIF-TLS")
    proof = row.get("evidence") if row else None
    tls = proof.get("details") if isinstance(proof, dict) and proof.get("method") == "onvif_tls_certificate" else None
    sources, verdicts = [], []
    if row is not None and row.get("outcome") == "observed" and isinstance(tls, dict) and tls.get("verified") is True:
        certificate = tls.get("certificate") if isinstance(tls.get("certificate"), dict) else {}
        if certificate.get("notAfter"):
            verdicts.append(("ONVIF endpoint", assess_certificate({"verified": True}, certificate)))
            sources.append(row)
    for item in ctx.checks:
        if item.get("id") == "WEB-03" and item.get("outcome") in {"pass", "finding"}:
            verdicts.append((f"veb port {item.get('port')}", {"outcome": item["outcome"], "reason": item.get("reason") or ""}))
            sources.append(item)
    if not verdicts:
        outcome, reason = ctx.refused("ONVIF-TLS" if single(ctx.checks, "ONVIF-TLS") else "ONVIF-DEVICE", "ONVIF TLS sertifikati")
        ctx.derive("CAM-14", outcome, reason + " Veb portlarda baholangan sertifikat ham yo‘q.")
        return
    details = {"certificates": [{"scope": scope, "outcome": verdict["outcome"]} for scope, verdict in verdicts]}
    failed = [(scope, verdict) for scope, verdict in verdicts if verdict["outcome"] == "finding"]
    if failed:
        text = "; ".join(f"{scope}: {verdict['reason']}" for scope, verdict in failed)
        item = ctx.derive("CAM-14", "finding", "Sertifikat nazoratidan o‘tmadi. " + text, sources, details)
        ctx.add_finding("CAM-14", "Kamera/NVR TLS sertifikati nazoratdan o‘tmadi", "O‘rta", item,
                        "Ishonchli CA tomonidan chiqarilgan, muddati o‘tmagan, mustahkam kalit va imzoli sertifikatni o‘rnating.")
    elif all(verdict["outcome"] == "pass" for _scope, verdict in verdicts):
        ctx.derive("CAM-14", "pass", f"{len(verdicts)} ta sertifikat ishonchli zanjir, nom va muddat tekshiruvidan o‘tdi; kalit va imzo algoritmi zaif emas.", sources, details)
    else:
        ctx.derive("CAM-14", "not_checked", "Sertifikat mustahkamligi to‘liq baholanmadi: " + "; ".join(f"{scope}: {verdict['reason']}" for scope, verdict in verdicts if verdict["outcome"] != "pass"), sources, details)


def _time(ctx: _Context):
    clock, ntp = ctx.items.get("ONVIF-TIME"), ctx.items.get("ONVIF-NTP")
    if clock is None:
        outcome, reason = ctx.refused("ONVIF-TIME", "ONVIF tizim vaqti")
        ctx.derive("CAM-15", outcome, reason)
        return
    time_data = ctx.onvif["GetSystemDateAndTime"]
    sources = _names([clock, ntp])
    difference = time_data.get("differenceFromAuditHostSeconds")
    kind = str(time_data.get("DateTimeType") or "")
    servers = [row for row in ctx.onvif["GetNTP"]["servers"] if row.get("value")] if ntp else None
    ntp_configured = None if ntp is None else bool(servers) or bool(ctx.onvif["GetNTP"]["fromDHCP"])
    details = {"dateTimeType": kind or None, "differenceFromAuditHostSeconds": difference, "ntpConfigured": ntp_configured,
               "ntpServers": len(servers) if servers is not None else None, "serversContacted": False, "toleranceSeconds": TIME_TOLERANCE_SECONDS}
    if type(difference) is int and abs(difference) > TIME_TOLERANCE_SECONDS:
        ctx.derive("CAM-15", "finding", f"Qurilma vaqti audit kompyuteridan {abs(difference)} soniyaga farq qiladi (chegara {TIME_TOLERANCE_SECONDS} s). Qaysi soat to‘g‘ri ekani bu kuzatuvdan aniqlanmaydi.", sources, details)
    elif kind.lower() == "manual" and ntp_configured is False:
        item = ctx.derive("CAM-15", "finding", "Qurilma vaqti qo‘lda o‘rnatilgan va NTP serveri sozlanmagan: soat vaqt o‘tishi bilan siljiydi.", sources, details)
        ctx.add_finding("CAM-15", "Qurilma vaqti NTP bilan sinxronlanmagan", "Past", item,
                        "NTP serverini sozlang va qurilma vaqt manbasini NTP ga o‘tkazing. Video yozuv vaqti tergov uchun ishonchli bo‘lishi kerak.")
    elif kind.upper() == "NTP" and ntp_configured and type(difference) is int:
        source = ("NTP serveri sozlangan" if servers else "NTP serveri DHCP orqali olinadi (qurilma server nomini ko‘rsatmadi)")
        ctx.derive("CAM-15", "pass", f"Vaqt manbai NTP, {source}, qurilma vaqti audit kompyuteridan {abs(difference)} soniyaga farq qiladi. Server bilan aloqa tekshirilmadi.", sources, details)
    else:
        ctx.derive("CAM-15", "observed", "Vaqt sozlamasi o‘qildi, ammo NTP manbai, serveri yoki vaqt farqi to‘liq aniqlanmadi; muvofiqlik xulosasi yo‘q.", sources, details)


def _external(ctx: _Context):
    ddns = ctx.items.get("ONVIF-DDNS")
    if ddns is None:
        outcome, reason = ctx.refused("ONVIF-DDNS", "ONVIF dinamik DNS")
        ctx.derive("CAM-17", outcome, reason + " Bulut/P2P sozlamasi ONVIF standartida ochilmaydi.")
        return
    data = ctx.onvif["GetDynamicDNS"]
    kind = str(data.get("type") or "")
    foreign = []
    streams = ctx.onvif.get("GetStreamUri")
    if streams:
        foreign = sorted({row["host"] for row in streams["streams"] if row.get("readable") and not row.get("hostIsAudited")})
    details = {"dynamicDnsType": kind or None, "dynamicDnsName": data.get("name") or None, "externalStreamHosts": foreign, "cloudP2pSettingRead": False}
    limitation = " Vendor bulut/P2P sozlamalari ONVIF orqali o‘qilmaydi; ularni oflayn konfiguratsiya dalili bilan baholang."
    if kind.lower() in {"clientupdates", "serverupdates"}:
        item = ctx.derive("CAM-17", "finding", f"Dinamik DNS yoqilgan ({kind}): qurilma tashqi nom xizmati bilan ishlashga sozlangan." + limitation, [ddns], details)
        ctx.add_finding("CAM-17", "Dinamik DNS yoqilgan", "Past", item,
                        "Qurilmaga tashqaridan ulanish kerak bo‘lmasa dinamik DNS ni o‘chiring; kerak bo‘lsa kirishni VPN yoki ajratilgan shlyuz orqali cheklang.")
    else:
        ctx.derive("CAM-17", "observed", "Dinamik DNS yoqilmagan deb ko‘rsatildi." + limitation + " Shu sababli tashqi xizmatlar yo‘q degan xulosa chiqarilmaydi.", [ddns], details)


def _job_state(found):
    """The state of one recording job from the state rows named after its token.

    ``active`` only when exactly one row was read, it holds a non-empty state and every state it reports (the job's
    own and those of its sources) is Active. An empty, blank, unknown or conflicting value is ``unconfirmed``; a job
    that was not asked or whose read failed is ``unread``.
    """
    if not found:
        return "unread"
    if len(found) != 1:
        return "unconfirmed" if not any(row.get("error") for row in found) else "error"
    row = found[0]
    if row.get("error"):
        return "error"
    own = row.get("state")
    nested = row.get("states") if isinstance(row.get("states"), list) else []
    own = own.strip().lower() if isinstance(own, str) else ""
    if own == "idle":
        return "idle"
    if own != "active":
        return "unconfirmed"
    # Source states of an Active job (a source may legitimately be idle): anything but Active leaves the job unconfirmed.
    return "active" if all(isinstance(value, str) and value.strip().lower() == "active" for value in nested) else "unconfirmed"


def _recording(ctx: _Context):
    jobs = ctx.items.get("ONVIF-RECORDING-JOBS")
    if jobs is None:
        outcome, reason = ctx.refused("ONVIF-RECORDING-JOBS", "ONVIF yozuv topshiriqlari")
        ctx.derive("CAM-19", outcome, reason)
        return
    data = ctx.onvif["GetRecordingJobs"]
    summary = ctx.items.get("ONVIF-RECORDING-SUMMARY")
    matched, consistent = pair_rows(data["jobs"], "token", data.get("states", []), "jobToken")
    verdicts = [_job_state(found) for found in matched]
    errors = verdicts.count("error")
    # Idle is what the job's own state says, or how it is configured; a job idle both ways is counted once.
    idle = sum(1 for row, verdict in zip(data["jobs"], verdicts) if verdict != "error" and (verdict == "idle" or str(row.get("mode", "")).lower() == "idle"))
    unread = verdicts.count("unread")
    unconfirmed = verdicts.count("unconfirmed")
    active = [row for row in data["jobs"] if str(row.get("mode", "")).lower() == "active"]
    confirmed = sum(1 for row, verdict in zip(data["jobs"], verdicts) if verdict == "active" and str(row.get("mode", "")).lower() == "active")
    complete = (not data["truncated"] and not data.get("statesTruncated") and not data.get("statesFailed") and not unread and not unconfirmed
                and consistent and data["jobCount"] == len(data["jobs"]))
    lag = None
    fresh_known = False
    if summary is not None:
        latest = parse_time(ctx.onvif["GetRecordingSummary"].get("dataUntil") or "")
        device_now = parse_time((ctx.onvif.get("GetSystemDateAndTime") or {}).get("UTCDateTime") or "")
        if latest and device_now:
            lag = (datetime.fromisoformat(device_now) - datetime.fromisoformat(latest)).total_seconds()
            fresh_known = lag >= -TIME_TOLERANCE_SECONDS
    details = {"jobs": data["jobCount"], "active": len(active), "confirmedActive": confirmed, "idle": idle, "errorStates": errors, "statesUnread": unread,
               "statesUnconfirmed": unconfirmed, "tokensConsistent": consistent,
               "latestDataLagSeconds": round(lag) if lag is not None and fresh_known else None, "staleSeconds": RECORDING_STALE_SECONDS, "complete": complete}
    sources = _names([jobs, summary, ctx.items.get("ONVIF-TIME")])
    if errors or idle:
        text = []
        if errors:
            text.append(f"{errors} ta topshiriq xato holatida")
        if idle:
            text.append(f"{idle} ta topshiriq faol emas (Idle)")
        item = ctx.derive("CAM-19", "finding", "Video yozuv topshiriqlari muammoli: " + ", ".join(text) + ".", sources, details)
        ctx.add_finding("CAM-19", "Video yozuv topshirig‘i ishlamayapti", "O‘rta", item,
                        "Yozuv topshirig‘ini, saqlash xotirasini va kamera ulanishini tekshiring.")
    elif lag is not None and fresh_known and active and lag > RECORDING_STALE_SECONDS:
        item = ctx.derive("CAM-19", "finding", f"Yozuv topshirig‘i faol deyiladi, ammo oxirgi yozuv qurilma vaqti bo‘yicha {round(lag / 60)} daqiqa oldin tugagan. "
                          "Harakat bo‘yicha yozadigan topshiriqda bu me’yor bo‘lishi mumkin; shu sababli topilma taxminiy.", sources, details)
        ctx.add_finding("CAM-19", "Yozuv topshirig‘i faol, lekin yangi yozuv yo‘q", "O‘rta", item,
                        "Yozuv xotirasi to‘lmaganini va kamera oqimi kelayotganini tekshiring. Topshiriq harakat bo‘yicha yozsa, bu me’yoriy holat bo‘lishi mumkin.", "suspected")
    elif confirmed and complete and confirmed == data["jobCount"] and lag is not None and fresh_known:
        ctx.derive("CAM-19", "pass", f"Barcha {confirmed} yozuv topshirig‘i sozlamada ham, holatida ham faol (Active), oxirgi yozuv qurilma vaqtidan {round(max(lag, 0))} soniya oldin.", sources, details)
    else:
        why = ("yozuv topshirig‘i yo‘q" if not data["jobCount"]
               else "topshiriq belgilari takrorlangan yoki holat qatorlari topshiriqlarga mos kelmaydi" if not consistent
               else "topshiriq holati o‘qilmadi yoki aniq faol (Active) deb ko‘rsatilmadi" if unread or unconfirmed
               else "yangi yozuv yoki topshiriq holatlari to‘liq tasdiqlanmadi")
        ctx.derive("CAM-19", "observed", f"Yozuv holati yozib olindi, ammo {why}; muvofiqlik xulosasi yo‘q. Boshqa (vendor) usulda yozish tekshirilmagan.", sources, details)


def _retention(ctx: _Context):
    summary = ctx.items.get("ONVIF-RECORDING-SUMMARY")
    if summary is None:
        outcome, reason = ctx.refused("ONVIF-RECORDING-SUMMARY", "ONVIF yozuvlar xulosasi")
        ctx.derive("CAM-20", outcome, reason)
        return
    data = ctx.onvif["GetRecordingSummary"]
    first, last = parse_time(data.get("dataFrom") or ""), parse_time(data.get("dataUntil") or "")
    count = data.get("numberRecordings")
    recordings = ctx.items.get("ONVIF-RECORDINGS")
    configured = None
    capacity_based = False
    if recordings is not None:
        rows = ctx.onvif["GetRecordings"]["recordings"]
        known = [row["maxRetentionSeconds"] for row in rows if row.get("maxRetentionReadable")]
        capacity_based = any(value == 0 for value in known)
        limited = [value for value in known if value > 0]
        configured = min(limited) if limited and len(known) == len(rows) and not capacity_based else None
    details = {"dataFrom": first, "dataUntil": last, "numberRecordings": count,
               "configuredMaxRetentionSeconds": configured, "capacityBasedRecordingPresent": capacity_based,
               "note": "span between the oldest and the newest stored data; continuity is not verified"}
    clock = ctx.items.get("ONVIF-TIME")
    sources = _names([summary, recordings, clock])
    if not first or not last or datetime.fromisoformat(last) < datetime.fromisoformat(first):
        ctx.derive("CAM-20", "not_checked", "Yozuvlar xulosasida eng eski va eng yangi yozuv vaqti yo‘q yoki yaroqsiz; amaldagi saqlash muddati aniqlanmadi.", sources, details)
        return
    if type(count) is not int or count < 0:
        ctx.derive("CAM-20", "not_checked", "Yozuvlar xulosasida yozuvlar soni o‘qilmadi yoki yaroqsiz; vaqt oralig‘i saqlangan yozuv deb hisoblanmadi va saqlash muddati aniqlanmadi.", sources, details)
        return
    if count == 0:
        ctx.derive("CAM-20", "observed", "Qurilma saqlangan yozuv yo‘q (0 ta) deb ko‘rsatdi; saqlash muddati o‘lchanmadi va siyosat bilan solishtirilmaydi.", sources, details)
        return
    # The comparison moment is the device's own clock when it was read, otherwise the audit host's clock.
    device_now = parse_time((ctx.onvif.get("GetSystemDateAndTime") or {}).get("UTCDateTime") or "")
    now = datetime.fromisoformat(device_now) if device_now else datetime.now(timezone.utc)
    oldest, newest = datetime.fromisoformat(first), datetime.fromisoformat(last)
    seconds = int((newest - oldest).total_seconds())
    if oldest < EARLIEST_RECORDING or (newest - now).total_seconds() > TIME_TOLERANCE_SECONDS or seconds > MAX_RETENTION_SPAN_SECONDS:
        ctx.derive("CAM-20", "not_checked", "Yozuvlar xulosasidagi vaqtlar ishonchsiz (2000-yildan oldin, qurilma vaqtidan keyin yoki 3650 kundan uzun oraliq); "
                   "saqlash muddati o‘lchanmadi.", sources, details)
        return
    text = f"Saqlangan yozuvlar oralig‘i {seconds // 86400} kun {seconds % 86400 // 3600} soat (eng eskisidan eng yangisigacha). Uzluksizlik tekshirilmadi."
    ctx.derive("CAM-20", "observed", text + " Tashkilot siyosatida kamida saqlash muddati belgilansa, baholanadi.", sources, details,
               measurement={"value": seconds, "unit": "seconds"})


def _accounts(ctx: _Context):
    users = ctx.items.get("ONVIF-USERS")
    if users is None:
        outcome, reason = ctx.refused("ONVIF-USERS", "ONVIF foydalanuvchi hisoblari")
        ctx.derive("CAM-22", outcome, reason)
        return
    data = ctx.onvif["GetUsers"]
    rows = data["users"]
    levels, unreadable, names = {}, 0, []
    for row in rows:
        level = row["level"].strip().lower()
        levels[row["level"] or "unknown"] = levels.get(row["level"] or "unknown", 0) + 1
        name = row["name"].strip().lower()
        names.append(name)
        if not name or level not in ONVIF_LEVELS:
            unreadable += 1
    admins = sum(count for level, count in levels.items() if level.strip().lower() == "administrator")
    anonymous = sum(count for level, count in levels.items() if level.strip().lower() == "anonymous")
    duplicated = len(set(names)) != len(names)
    details = {"userCount": data["userCount"], "levels": levels, "administrators": admins, "truncated": data["truncated"],
               "unreadableRows": unreadable, "duplicatedNames": duplicated}
    if data["truncated"]:
        ctx.derive("CAM-22", "not_checked", "Hisoblar ro‘yxati chegaradan uzun, kesilgan: huquqlar to‘liq baholanmadi.", [users], details)
    elif anonymous:
        item = ctx.derive("CAM-22", "finding", f"{anonymous} ta hisob Anonymous darajasida: autentifikatsiyasiz kirish sozlangan bo‘lishi mumkin.", [users], details)
        ctx.add_finding("CAM-22", "Anonymous huquqli hisob mavjud", "O‘rta", item,
                        "Anonymous kirishni o‘chiring yoki uning huquqlarini ko‘rishdan ham kamaytiring.")
    elif not rows or data["userCount"] != len(rows) or unreadable or duplicated:
        # The administrator count is a number only when every listed account is read in full: an empty list, a blank or
        # unknown level, a nameless or repeated account would all give a count that is lower than the truth.
        why = ("qurilma hisoblar ro‘yxatini bo‘sh qaytardi" if not rows
               else f"{unreadable} ta hisobning nomi yoki darajasi o‘qilmadi yoki ONVIF darajalaridan biri emas" if unreadable
               else "hisob nomlari takrorlangan" if duplicated else "hisoblar soni ro‘yxat bilan mos kelmaydi")
        ctx.derive("CAM-22", "not_checked", f"Administrator hisoblari soni aniqlanmadi: {why}. Shu sababli huquqlar baholanmadi.", [users], details)
    else:
        ctx.derive("CAM-22", "observed", f"{data['userCount']} ta hisob, shundan {admins} tasi administrator. Ruxsat etilgan eng ko‘p administrator soni tashkilot siyosatida belgilansa, baholanadi.",
                   [users], details, measurement={"value": admins, "unit": "accounts"})


def _not_exposed(ctx: _Context, role):
    ctx.derive("CAM-16", "not_checked", "ONVIF standartida xavfsizlik jurnalini yuborish (syslog) sozlamasini o‘qiydigan amal yo‘q. Jurnal holati oflayn konfiguratsiya dalili (camera/recorder bo‘limi) bilan baholanadi.")
    ctx.derive("CAM-23", "not_checked", "Konfiguratsiya zaxirasi holati ONVIF orqali o‘qilmadi: standart zaxira amali butun konfiguratsiyani (parollar bilan) qaytaradi va bajarilmaydi. Oflayn konfiguratsiya dalili kerak.")
    if role and role["role"] == "nvr":
        ctx.derive("CAM-18", "not_checked", "ONVIF disklarning holatini (SMART, massiv) ochmaydi; yozuv qurilmasi diskini baholash uchun oflayn konfiguratsiya dalili (recorder bo‘limi) kerak.")


def _guarded(ctx: _Context, step, identifiers, *args):
    """Run one control. Stored evidence of an unexpected shape (a tampered or damaged snapshot) leaves its controls
    without a verdict instead of stopping the device record; whatever the step had already added is dropped."""
    results, findings = len(ctx.results), len(ctx.findings)
    try:
        return step(ctx, *args)
    except (TypeError, AttributeError, KeyError, ValueError, IndexError, ArithmeticError):
        del ctx.results[results:], ctx.findings[findings:]
        for identifier in identifiers:
            ctx.derive(identifier, "not_checked", "Saqlangan ONVIF dalilining shakli kutilganidan farq qiladi; xulosa chiqarilmadi.")
        return None


def role_of(checks):
    """Camera/recorder classification from the verified ONVIF reads stored in ``checks`` (see ``camera_identity``)."""
    reads = {}
    for identifier, operation in ONVIF_READS.items():
        got = read(checks, identifier, operation)
        if got:
            reads[operation] = got[0]
    return classify(reads) if "GetDeviceInformation" in reads else None


def applicable(checks, inventory=None, category=None):
    """Camera controls apply to a device the audit read through ONVIF or whose inventory says it is a camera."""
    return (any(str(item.get("id", "")).startswith("ONVIF-") for item in checks)
            or (inventory or {}).get("category") == "camera" or category == "camera")


def camera_checks(ip: str, checks: list[dict], inventory: dict | None = None, category: str | None = None) -> tuple[list[dict], list[dict]]:
    """CAM-* checks and findings of one device from the checks already stored for it. ([], []) for other devices."""
    if not applicable(checks, inventory, category):
        return [], []
    port = (inventory or {}).get("onvifEndpoint", {}).get("port")
    if type(port) is not int or not 1 <= port <= 65535:
        port = 0
    ctx = _Context(ip, port, checks)
    role = _guarded(ctx, _identity, ("CAM-01", "CAM-02", "CAM-03"))
    _guarded(ctx, _legacy_protocols, ("CAM-06",))
    _guarded(ctx, _stream_protection, ("CAM-07",))
    _guarded(ctx, _channels, ("CAM-09",), role)
    _guarded(ctx, _web_interface, ("CAM-11",))
    _guarded(ctx, _default_accounts, ("CAM-13",))
    _guarded(ctx, _certificate, ("CAM-14",))
    _guarded(ctx, _time, ("CAM-15",))
    _guarded(ctx, _external, ("CAM-17",))
    _guarded(ctx, _recording, ("CAM-19",))
    _guarded(ctx, _retention, ("CAM-20",))
    _guarded(ctx, _accounts, ("CAM-22",))
    _guarded(ctx, _not_exposed, ("CAM-16", "CAM-23"), role)
    return ctx.results, ctx.findings
