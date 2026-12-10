"""VUL-20: internal web services in one view: the WEB-* check results and Nuclei candidates next to the vulnerability records.

The view is derived from an audit snapshot and adds nothing to it: every row names the device, the port, what the audit
identified there, how its WEB-* checks ended, and which vulnerability records (findings and candidates) belong to it.
It also says plainly what an audit of this kind does not cover, so a short list of rows is not read as a clean bill.
Nothing here probes anything; web services outside the audit's scope are never added.
"""
from __future__ import annotations

from .vuln_records import device_asset, is_web_code

MAX_SERVICES = 500
MAX_CHECKS_PER_SERVICE = 24
OUTCOME_GROUPS = {"pass": "pass", "compliant": "pass", "passed": "pass", "finding": "finding", "failed": "finding", "observed": "observed",
                  "tentative": "observed", "not_applicable": "notApplicable"}
ALWAYS_NOT_COVERED = (
    "Veb-ilovalarning ichki mantiqi (login, sessiya, buyurtma va to‘lov jarayonlari, API biznes-qoidalari) sinalmaydi: faqat o‘qish so‘rovlari yuboriladi.",
    "Autentifikatsiyadan keyingi sahifalar va forma maydonlari ko‘rilmaydi; parol yoki kirish taxmin qilinmaydi.",
    "SQL/XSS in’ektsiya, fayl yuklash, brute-force va boshqa buzuvchi sinovlar qilinmaydi; bu ARKON auditi veb-ilova pentestining o‘rnini bosmaydi.",
    "Nuclei shablonining javobda belgi topmagani xavfsizlik isboti emas: u faqat ko‘rib chiqilgan shablonlar bo‘yicha natija.",
)


def _is_web(service) -> bool:
    return isinstance(service, dict) and isinstance(service.get("port"), int) and (
        service.get("name") in {"HTTP", "HTTPS"} or str(service.get("name", "")).startswith("TLS (HTTP") or bool(service.get("url")))


def _group(outcome) -> str:
    return OUTCOME_GROUPS.get(str(outcome or "").lower(), "notChecked")


def web_services(snapshot: dict, records: list[dict]) -> dict:
    """The internal web services of an audit snapshot with their WEB-* results and vulnerability records, plus what is not covered."""
    if not isinstance(snapshot, dict):
        return {"services": [], "total": 0, "notCovered": list(ALWAYS_NOT_COVERED)}
    by_device: dict = {}
    for record in records:
        by_device.setdefault(record.get("deviceId"), []).append(record)
    rows, unplaced, unreadable, nuclei_missing, truncated = [], [], 0, 0, False
    for device in snapshot.get("devices") or []:
        if not isinstance(device, dict):
            continue
        web = {service["port"]: service for service in device.get("services") or [] if _is_web(service)}
        checks = [item for item in device.get("checks") or [] if isinstance(item, dict) and str(item.get("id", "")).startswith("WEB-")]
        for item in checks:
            if isinstance(item.get("port"), int) and item["port"] not in web:
                web[item["port"]] = {"port": item["port"], "name": "Veb-xizmat"}
        device_records = by_device.get(device.get("id"), [])
        for record in device_records:
            for port in (record.get("webService") or {}).get("ports", []):
                web.setdefault(port, {"port": port, "name": "Veb-xizmat"})
        if not web:
            continue
        nuclei = [item for item in device.get("checks") or [] if isinstance(item, dict) and item.get("id") == "NUCLEI-SCAN"]
        if not any(_group(item.get("outcome")) == "observed" for item in nuclei):
            nuclei_missing += 1
        for port in sorted(web):
            if len(rows) >= MAX_SERVICES:
                truncated = True
                break
            service = web[port]
            listed = [item for item in checks if item.get("port") == port]
            groups = {"pass": 0, "finding": 0, "observed": 0, "notApplicable": 0, "notChecked": 0}
            for item in listed:
                groups[_group(item.get("outcome", item.get("status")))] += 1
            if listed and groups["notChecked"] == len(listed):
                unreadable += 1
            tied = [record for record in device_records if port in (record.get("webService") or {}).get("ports", [])]
            scheme = "https" if service.get("name") == "HTTPS" or str(service.get("url", "")).startswith("https:") or service.get("tls") else "http"
            rows.append({
                "deviceId": device.get("id"), "assetId": device_asset(device), "ip": device.get("ip"), "device": device.get("name") or device.get("ip"),
                "port": port, "scheme": scheme, "name": service.get("name"), "url": service.get("url"),
                "identified": service.get("protocolConfirmed") is True or bool(service.get("url")),
                "checks": groups, "checkList": [{"id": item.get("id"), "title": item.get("title"), "outcome": item.get("outcome", item.get("status")),
                                                  "reason": item.get("reason") or None} for item in listed[:MAX_CHECKS_PER_SERVICE]],
                "records": [{"id": record["id"], "issueId": record["issueId"], "kind": record["kind"], "severity": record["severity"],
                             "confidence": record["confidence"]["level"], "confidenceLabel": record["confidence"]["label"]} for record in tied],
                "findings": sum(1 for record in tied if record["kind"] == "finding"),
                "candidates": sum(1 for record in tied if record["kind"] == "candidate"),
                "confirmed": sum(1 for record in tied if record["confidence"]["level"] == "confirmed")})
        unplaced.extend({"id": record["id"], "deviceId": device.get("id"), "ip": device.get("ip"), "issueId": record["issueId"], "severity": record["severity"],
                         "confidence": record["confidence"]["level"]}
                        for record in device_records if record.get("webService") and not record["webService"]["ports"])
    notes = list(ALWAYS_NOT_COVERED)
    if snapshot.get("source") == "import":
        notes.insert(0, "Bu import qilingan natija: veb-xizmatlarni ARKON o‘zi tekshirmagan; qatorlar fayldagi da’volarga tayanadi.")
    if unreadable:
        notes.append(f"{unreadable} ta veb-xizmatning javobi o‘qilmadi yoki to‘liq emas; ularning WEB-* tekshiruvlari «tekshirilmadi» deb qoldi.")
    if nuclei_missing:
        notes.append(f"{nuclei_missing} ta veb-xizmatli qurilmada Nuclei shablon tekshiruvi bajarilmagan yoki tugallanmagan (o‘chiq, V2 ruxsati/tasdig‘i yo‘q yoki xato); "
                     "shu sababli shablon natijalari to‘liq emas.")
    if unplaced:
        notes.append(f"{len(unplaced)} ta yozuvning veb-xizmat porti dalilda ko‘rsatilmagan; ular qurilma bo‘yicha alohida ro‘yxatda, aniq portga bog‘lanmagan.")
    if truncated:
        notes.append(f"Ro‘yxat {MAX_SERVICES} qatorga cheklandi; qolgan veb-xizmatlar ko‘rsatilmagan.")
    return {"services": rows, "total": len(rows), "withFindings": sum(1 for row in rows if row["findings"]),
            "withCandidates": sum(1 for row in rows if row["candidates"]), "unplaced": unplaced[:200], "notCovered": notes,
            "note": "Bu ko‘rinish audit snapshotidan olinadi va yangi ma’lumot qo‘shmaydi."}
