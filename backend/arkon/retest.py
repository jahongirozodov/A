"""VUL-17: retest of one finding. Re-run only what produced it, against that device, and judge the fresh evidence.

``plan_for`` says which stages (network probe of one port, credentialed read, offline CVE match, reviewed template) and
which ports a record's sources need; a record whose sources ARKON cannot re-check is not retested at all. ``evaluate``
compares a fresh, non-persisted audit of that one device with the record:

* ``present``       the fresh evidence shows the finding (or the CVE candidate) again;
* ``closed``        every source has fresh, valid ``pass`` evidence from the check that produced it (or, for a version match, the
                    product was read again with another version and the match is gone), and the device identity is verified;
* ``insufficient``  anything else: a check that was not run, was refused, failed, timed out, was cut off or has no valid
                    SHA-256; a different or unverified device; a template that matched nothing (absence is no proof).

Only ``closed`` may close a finding. Nothing here weakens that: unknown, truncated, invalid and duplicated evidence is
``insufficient``. The original snapshot is never touched; the outcome is recorded in the finding workflow.
"""
from __future__ import annotations

import hashlib
import json

from .inventory_identity import normalize_mac
from .vuln_confidence import valid_hash
from .vuln_records import build_records

OUTCOMES = {"closed": "Yopildi: yangi dalil topilmani rad etdi", "present": "Topilma yana tasdiqlandi",
            "insufficient": "Dalil yetarli emas: topilma ochiq qoldi"}
NETWORK_PREFIXES = ("WEB-", "NET-", "TLS-", "HTTP-", "SSH-", "TCP-")
CREDENTIAL_PREFIXES = ("WIN-", "LNX-", "AD-", "CAM-", "PRN-", "IOT-")
INVENTORY_KINDS = {"linux-package", "operating-system", "windows-software", "camera-firmware", "printer-firmware", "iot-firmware"}
PASS = {"pass", "compliant", "passed"}
MAX_EVIDENCE = 12


def _finding_of(snapshot, item_id):
    for finding in snapshot.get("findings") or []:
        if isinstance(finding, dict) and finding.get("id") == item_id:
            return finding
    for device in snapshot.get("devices") or []:
        for finding in (device.get("findings") or []) if isinstance(device, dict) else []:
            if isinstance(finding, dict) and finding.get("id") == item_id:
                return finding
    return None


def device_of(snapshot, record):
    for device in snapshot.get("devices") or []:
        if isinstance(device, dict) and device.get("id") == record.get("deviceId"):
            return device
    return None


def plan_for(record: dict, snapshot: dict) -> dict:
    """The stages and ports needed to re-check every source of a record, or ``{"unsupported": reason}``."""
    stages, ports, notes = set(), [], []
    for source in record.get("sources") or []:
        if source.get("type") == "finding":
            found = _finding_of(snapshot, source.get("itemId")) or {}
            code, port = str(source.get("checkId") or "").upper(), found.get("port")
            if code.startswith(CREDENTIAL_PREFIXES):
                stages.add("authenticated")
            elif code.startswith(NETWORK_PREFIXES) or (isinstance(port, int) and port > 0 and not code.startswith(CREDENTIAL_PREFIXES)):
                if not isinstance(port, int) or port <= 0:
                    return {"unsupported": f"{code} topilmasi uchun tekshirilgan port dalilda ko‘rsatilmagan; qayta tekshirishni to‘g‘ri bajarib bo‘lmaydi."}
                stages.add("network")
                ports.append(port)
            else:
                name = f"{code} topilmasini" if code else "Bu topilmani"
                return {"unsupported": f"{name} yaratgan tekshiruvni alohida qayta ishga tushirish hozircha mumkin emas; yangi audit o‘tkazing."}
        else:
            kind = next((str(item.get("evidenceKind")) for item in snapshot_candidates(snapshot, record) if item.get("id") == source.get("itemId")), "")
            if source.get("rule") in {"R-V2-SAFE-CHECK", "R-TEMPLATE"} or kind == "nuclei-template":
                stages.update({"network", "nuclei"})
                web = (record.get("webService") or {}).get("ports") or []
                if not web:
                    return {"unsupported": "Shablon moslashgan veb-xizmat porti dalilda ko‘rsatilmagan; qayta tekshirib bo‘lmaydi."}
                ports.extend(web)
            elif kind == "web-banner":
                web = (record.get("webService") or {}).get("ports") or []
                if not web:
                    return {"unsupported": "Banner o‘qilgan veb-xizmat porti dalilda ko‘rsatilmagan; qayta tekshirib bo‘lmaydi."}
                stages.update({"network", "knowledge"})
                ports.extend(web)
            elif kind in INVENTORY_KINDS:
                stages.update({"authenticated", "knowledge"})
            else:
                return {"unsupported": "Bu CVE nomzodining manbasini alohida qayta tekshirib bo‘lmaydi; yangi audit o‘tkazing."}
    if not stages:
        return {"unsupported": "Qayta tekshiriladigan manba topilmadi."}
    ports = list(dict.fromkeys(ports))[:8]
    if "network" in stages and not ports:
        return {"unsupported": "Tekshirilgan port aniqlanmadi."}
    return {"stages": sorted(stages), "ports": ports, "needsCredentials": "authenticated" in stages, "needsV2": "nuclei" in stages,
            "needsKnowledge": "knowledge" in stages,
            "text": "Faqat shu qurilmadagi shu topilmani yaratgan tekshiruvlar qayta bajariladi: " + ", ".join(
                {"network": "tarmoq (port " + ", ".join(map(str, ports)) + ")" if ports else "tarmoq", "authenticated": "hisob bilan o‘qish", "knowledge": "oflayn CVE solishtirish",
                 "nuclei": "ko‘rib chiqilgan shablon (V2)"}[stage] for stage in sorted(stages)) + "."}


def snapshot_candidates(snapshot, record):
    device = device_of(snapshot, record) or {}
    return [item for item in (device.get("advisories") or []) if isinstance(item, dict)]


def identity(before: dict | None, fresh: dict | None) -> dict:
    """Whether the fresh evidence comes from the same device: observed MACs must agree; with none on either side the IP is the identity (as in the inventory)."""
    one, two = normalize_mac((before or {}).get("mac")), normalize_mac((fresh or {}).get("mac"))
    if one and two:
        state, text = ("mac_match", "MAC manzili avvalgi audit bilan mos keldi.") if one == two else (
            "different_device", "Shu IP manzilda boshqa MAC manzilli qurilma javob berdi; bu boshqa qurilma bo‘lishi mumkin, natija topilmani yopmaydi.")
    elif one and not two:
        state, text = "mac_unverified", "Avvalgi auditda qurilmaning MAC manzili qayd etilgan, hozir uni tasdiqlab bo‘lmadi; qurilma bir xilligi isbotlanmadi."
    elif two:
        state, text = "ip_only", "Avvalgi auditda qurilma faqat IP manzil bilan aniqlangan edi, hozir MAC manzili ko‘rindi; bir xillik faqat IP bo‘yicha qabul qilindi va MAC bilan tasdiqlanmadi."
    else:
        state, text = "ip_only", "Avvalgi auditda ham qurilma faqat IP manzil bilan aniqlangan; bir xillik IP bo‘yicha qabul qilindi."
    return {"state": state, "verified": state in {"mac_match", "ip_only"}, "text": text, "macBefore": one, "macNow": two}


def _valid(proof) -> bool:
    details = proof.get("details") if isinstance(proof, dict) else None
    cut = isinstance(details, dict) and any(details.get(key) is True for key in ("truncated", "evidenceTruncated", "outputTruncated"))
    return isinstance(proof, dict) and valid_hash(proof.get("sha256")) and not cut


def _producers(device: dict, finding: dict) -> set:
    ids, sha = set(), (finding.get("evidence") or {}).get("sha256") if isinstance(finding.get("evidence"), dict) else None
    code = str(finding.get("checkId") or "").upper()
    for item in device.get("checks") or []:
        if not isinstance(item, dict):
            continue
        proof = item.get("evidence")
        if str(item.get("id", "")).upper() == code or (valid_hash(sha) and isinstance(proof, dict) and proof.get("sha256") == sha):
            ids.add(item.get("id"))
    return ids


def _brief(item) -> dict:
    proof = item.get("evidence")
    return {"id": item.get("id"), "outcome": item.get("outcome", item.get("status")), "port": item.get("port"),
            "evidenceSha256": proof.get("sha256") if isinstance(proof, dict) and valid_hash(proof.get("sha256")) else None, "reason": item.get("reason") or None}


def _finding_source(source, before_device, before_snapshot, fresh_device):
    original = _finding_of(before_snapshot, source.get("itemId")) or {}
    code, port = str(original.get("checkId") or source.get("checkId") or "").upper(), original.get("port") or 0
    again = [f for f in fresh_device.get("findings") or [] if isinstance(f, dict) and str(f.get("checkId") or "").upper() == code and (f.get("port") or 0) == port]
    if again:
        proof = again[0].get("evidence")
        if _valid(proof):
            return {"state": "present", "reason": "Qayta tekshiruvda xuddi shu topilma yana aniqlandi.", "checks": [], "evidence": [proof]}
        return {"state": "insufficient", "reason": "Topilma qaytdi, ammo dalili yaroqli SHA-256 bilan saqlanmagan.", "checks": [], "evidence": []}
    producers = _producers(before_device or {}, original)
    if not producers:
        return {"state": "insufficient", "reason": "Topilmani yaratgan tekshiruvni avvalgi audit yozuvidan aniqlab bo‘lmadi; yo‘qligi tuzatilgan degani emas.", "checks": [], "evidence": []}
    rows = [item for item in fresh_device.get("checks") or [] if isinstance(item, dict) and item.get("id") in producers
            and (port <= 0 or item.get("port") in (None, port))]
    missing = producers - {item.get("id") for item in rows}
    if missing or not rows:
        return {"state": "insufficient", "reason": "Topilmani yaratgan tekshiruv (" + ", ".join(sorted(map(str, producers))) + ") qayta bajarilmadi.", "checks": [_brief(i) for i in rows], "evidence": []}
    # QA-15 / rule 3: the same check (and port) answering twice is duplicated evidence; two passes never add up to a closure.
    repeated = sorted({str(item.get("id")) for item in rows if sum(1 for other in rows if other.get("id") == item.get("id") and other.get("port") == item.get("port")) > 1})
    if repeated:
        return {"state": "insufficient", "reason": "Tekshiruv natijasi takror yozilgan (" + ", ".join(repeated) + "); takroriy dalil topilmani yopmaydi.",
                "checks": [_brief(i) for i in rows], "evidence": []}
    bad = [item for item in rows if str(item.get("outcome", item.get("status"))).lower() not in PASS or not _valid(item.get("evidence"))]
    if bad:
        first = bad[0]
        why = first.get("reason") or f"natija «{first.get('outcome', first.get('status'))}»"
        return {"state": "insufficient", "reason": f"{first.get('id')} tekshiruvi pass dalilini bermadi: {why}.", "checks": [_brief(i) for i in rows], "evidence": []}
    return {"state": "closed", "reason": "Topilmani yaratgan tekshiruv qayta bajarildi va yangi, yaroqli pass dalili oldi.", "checks": [_brief(i) for i in rows],
            "evidence": [item["evidence"] for item in rows]}


# The fresh check that re-reads the products of one candidate kind and says, per product, whether the signed base could compare it.
# Only these kinds can be closed by a version change; every other kind (Windows programs, camera, printer and IoT firmware,
# templates) stays open until a new audit and a person judge it.
VERSION_CHECKS = {"linux-package": "KNOWLEDGE-MATCH", "operating-system": "KNOWLEDGE-MATCH", "web-banner": "WEB-08"}


def _candidate_kind(source, before, before_device) -> str:
    for pool in ((before_device or {}).get("advisories"), (before or {}).get("advisories")):
        for item in pool if isinstance(pool, list) else []:
            if isinstance(item, dict) and item.get("id") == source.get("itemId"):
                return str(item.get("evidenceKind") or "")
    return ""


def _insufficient(reason, check_=None):
    return {"state": "insufficient", "reason": reason, "checks": [_brief(check_)] if check_ else [], "evidence": []}


def _candidate_source(source, fresh_records, fresh_device, record, kind=""):
    same = [r for r in fresh_records if r["issue"] == record["issue"] and r.get("instance", "") == record.get("instance", "")]
    template = source.get("rule") in {"R-V2-SAFE-CHECK", "R-TEMPLATE"}
    for item in same:
        for fresh in item["sources"]:
            if fresh["type"] == "candidate" and (fresh.get("templateId") is not None) == template and _valid({"sha256": fresh.get("evidenceSha256")}):
                found = next((c for c in fresh_device.get("advisories") or [] if isinstance(c, dict) and c.get("id") == fresh.get("itemId")), {})
                return {"state": "present", "reason": "Qayta tekshiruvda xuddi shu CVE nomzodi yana topildi.", "checks": [], "evidence": [found["evidence"]] if isinstance(found.get("evidence"), dict) else []}
    if template:
        return _insufficient("Shablon bu safar belgini topmadi; bu xavfsizlik isboti emas (shablon faqat o‘z belgisini qidiradi).")
    check_id = VERSION_CHECKS.get(kind)
    if check_id is None:
        return _insufficient("Bu turdagi nomzodni (dastur, kamera yoki printer firmware’i va boshqalar) versiya o‘zgarishi bilan yopib bo‘lmaydi; yangi audit o‘tkazing va dalilni qo‘lda ko‘rib chiqing.")
    reads = [item for item in fresh_device.get("checks") or [] if isinstance(item, dict) and item.get("id") == check_id and item.get("outcome") == "observed"]
    if len(reads) != 1 or not _valid(reads[0].get("evidence")):
        return _insufficient("Mahsulot va versiya qayta o‘qilmadi, takror yozilgan yoki dalili yaroqsiz; nomzodning yo‘qligi tuzatilgan degani emas.")
    check_ = reads[0]
    details = check_["evidence"].get("details") if isinstance(check_["evidence"].get("details"), dict) else {}
    if details.get("productsTruncated") is True or details.get("candidatesTruncated") is True:
        return _insufficient("Qayta o‘qilgan mahsulotlar yoki nomzodlar ro‘yxati kesilgan; to‘liq bo‘lmagan dalil bilan nomzod yopilmaydi.", check_)
    product = str(source.get("product") or "").casefold()
    rows = details.get("products") if isinstance(details.get("products"), list) else []
    seen = [row for row in rows if isinstance(row, dict) and str(row.get("product") or "").casefold() == product and row.get("kind") == kind]
    undecided = any(isinstance(row, dict) and str(row.get("observedProduct") or "").casefold() == product for row in details.get("ambiguousMatches") or [])
    if not seen:
        return _insufficient("Mahsulot qayta o‘qilgan ro‘yxatda yo‘q: o‘chirilgani yoki o‘qilmagani aniq emas, tuzatilgan deb hisoblanmadi.", check_)
    if any(str(row.get("version")) == str(source.get("version")) for row in seen):
        return _insufficient("Versiya o‘zgarmagan, ammo nomzod endi topilmadi: baza o‘zgargan bo‘lishi mumkin, shuning uchun tuzatilgan deb hisoblanmadi.", check_)
    if undecided or not all(row.get("checked") is True for row in seen):
        return _insufficient("Mahsulot qayta o‘qildi, lekin imzolangan baza uni aniq solishtira olmadi (noaniq bog‘lanish, qo‘llab-quvvatlanmaydigan versiya yoki bazada qoida yo‘q); nomzod yopilmadi.", check_)
    return {"state": "closed", "reason": f"Mahsulot qayta o‘qildi va baza uni solishtirdi: versiya o‘zgargan ({seen[0].get('version')}) va nomzod endi mos kelmaydi.", "checks": [_brief(check_)], "evidence": [check_["evidence"]]}


def source_result(source, record, before, before_device, fresh_records, fresh_device) -> dict:
    """What fresh evidence says about one source of a record (shared by retests and the cross-audit history)."""
    if source.get("type") == "finding":
        return _finding_source(source, before_device, before, fresh_device)
    return _candidate_source(source, fresh_records, fresh_device, record, _candidate_kind(source, before, before_device))


def evaluate(record: dict, before: dict, fresh: dict) -> dict:
    """Judge a fresh single-device audit against a record. ``before`` is the original snapshot; ``fresh`` the retest's own snapshot."""
    before_device, fresh_device = device_of(before, record), (fresh.get("devices") or [None])[0]
    if not isinstance(fresh_device, dict):
        return {"outcome": "insufficient", "reason": "Qayta tekshiruv qurilma natijasini bermadi.", "sources": [], "evidence": [], "identity": identity(before_device, None)}
    who = identity(before_device, fresh_device)
    fresh_records = build_records(fresh)
    sources = []
    for source in record.get("sources") or []:
        result = source_result(source, record, before, before_device, fresh_records, fresh_device)
        sources.append({"type": source.get("type"), "itemId": source.get("itemId"), **{key: result[key] for key in ("state", "reason", "checks")},
                        "evidenceSha256": [item["sha256"] for item in result["evidence"] if isinstance(item, dict) and valid_hash(item.get("sha256"))]})
        sources[-1]["_evidence"] = result["evidence"]
    states = {item["state"] for item in sources}
    if "present" in states:
        outcome = "present"
    elif states == {"closed"} and who["verified"]:
        outcome = "closed"
    else:
        outcome = "insufficient"
    reason = {"present": "Yangi dalil topilma hali ham mavjudligini ko‘rsatdi.",
              "closed": "Har bir manba uchun yangi, yaroqli dalil topilmani rad etdi va qurilma bir xilligi tasdiqlandi.",
              "insufficient": next((item["reason"] for item in sources if item["state"] != "closed"), who["text"] if not who["verified"] else "Dalil yetarli emas.")}[outcome]
    if outcome == "insufficient" and states == {"closed"} and not who["verified"]:
        reason = who["text"]
    evidence = []
    for item in sources:
        for proof in item.pop("_evidence"):
            if isinstance(proof, dict) and len(evidence) < MAX_EVIDENCE and proof not in evidence:
                evidence.append(proof)
    return {"outcome": outcome, "label": OUTCOMES[outcome], "reason": reason, "sources": sources, "evidence": evidence, "identity": who}


def seal(entry: dict) -> dict:
    """The retest entry with its own SHA-256 (over everything else), so the stored record can be checked later."""
    body = {key: value for key, value in entry.items() if key != "sha256"}
    return {**body, "sha256": hashlib.sha256(json.dumps(body, sort_keys=True, ensure_ascii=False).encode()).hexdigest()}
