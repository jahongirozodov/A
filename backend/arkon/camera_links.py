"""CAM-08, CAM-10 and CAM-12: relations between the devices of one audit, derived when a snapshot is read.

The links come only from what a recorder itself reported through ONVIF (its receivers and their states) and
from the addresses the audit probed. A receiver source that is not a literal IP of an audited device is never
resolved or contacted; it is counted as outside this audit. No link is inferred from names, ports or banners,
and an absent link is "not known", never "not connected". Like the organization policy, the result is computed
on the copy ``analysis.enrich`` makes, so the stored snapshot is never changed.
"""
from __future__ import annotations

from .camera_controls import pair_rows, read, role_of, single
from .network import check, evidence, finding

LINK_METHOD = "camera_link_analysis"
TITLES = {"CAM-08": "Kamera va NVR bog‘lanishi", "CAM-10": "Aloqasi uzilgan kameralar",
          "CAM-12": "Segmentatsiya siyosatiga muvofiqlik"}


def _has(device, identifier):
    return any(item.get("id") == identifier for item in device.get("checks", []))


def _add(snapshot, device, item, findings=()):
    device.setdefault("checks", []).append(item)
    for record in findings:
        record.update(deviceId=device.get("id"), device=device.get("name"), outcome="finding")
        device.setdefault("findings", []).append(record)
        snapshot.setdefault("findings", []).append(record)


def _derived(device, identifier, outcome, reason, sources, details):
    refs = [{"checkId": item["id"], "sha256": (item.get("evidence") or {}).get("sha256")} for item in sources]
    proof = evidence(LINK_METHOD, device["ip"], {"sources": refs, **details})
    return check(identifier, TITLES[identifier], outcome, proof, reason)


def _receivers(devices):
    """[(recorder device, [link rows], source check, incomplete)] for every device whose receivers were read.

    A row carries a state only when exactly one state row named its token and no other receiver shares that token;
    a repeated token cannot say which receiver (and so which camera) a state belongs to, so its state stays unknown
    and the list is incomplete. A NeverConnect receiver that is NotConnected is how an unused channel is meant to look.
    """
    found = []
    for device in devices:
        got = read(device.get("checks", []), "ONVIF-RECEIVERS")
        if got is None or not isinstance(device.get("ip"), str):
            continue
        data, source = got
        try:
            receivers = list(data.get("receivers", []))
            matched, consistent = pair_rows(receivers, "token", data.get("states", []), "receiverToken")
            tokens = [row.get("token") for row in receivers]
            rows = []
            for row, found_states in zip(receivers, matched):
                host = row["source"].get("host") if isinstance(row.get("source"), dict) and row["source"].get("readable") else None
                unique = tokens.count(row.get("token")) == 1 and len(found_states) == 1
                state = str(found_states[0].get("state") or "").lower() if unique else None
                if state == "notconnected" and str(row.get("mode") or "").lower() == "neverconnect":
                    state = "unused"
                rows.append({"token": row.get("token"), "host": host, "state": state})
        except (TypeError, AttributeError, KeyError, ValueError, IndexError):
            continue  # receivers of an unexpected shape are not used
        found.append((device, rows, source, bool(data.get("truncated") or data.get("statesTruncated") or data.get("statesFailed") or not consistent)))
    return found


def _recorder_link_checks(snapshot, by_ip, recorders):
    for device, rows, source, incomplete in recorders:
        if _has(device, "CAM-08"):
            continue
        audited = sorted({row["host"] for row in rows if row["host"] in by_ip and row["host"] != device["ip"]})
        outside = sum(1 for row in rows if row["host"] is not None and row["host"] not in by_ip)
        unreadable = sum(1 for row in rows if row["host"] is None)
        itself = sum(1 for row in rows if row["host"] == device["ip"])
        reason = (f"NVR {len(rows)} ta kanal manbasini e’lon qildi: {len(audited)} ta shu auditdagi boshqa qurilma manzili, {outside} ta audit tashqarisidagi manzil "
                  f"(ularga ulanilmadi), {itself} ta o‘zining manzili, {unreadable} ta o‘qilmagan manba." + (" Ro‘yxat yoki holatlar to‘liq o‘qilmadi." if incomplete else ""))
        details = {"channels": len(rows), "linkedAuditedAddresses": audited, "outsideAudit": outside, "selfReferences": itself, "unreadableSources": unreadable,
                   "complete": not incomplete}
        _add(snapshot, device, _derived(device, "CAM-08", "observed", reason, [source], details))


def _camera_checks(snapshot, devices, by_ip, recorders):
    links = {}
    for recorder, rows, source, _incomplete in recorders:
        for row in rows:
            if row["host"] in by_ip and row["host"] != recorder["ip"]:
                links.setdefault(row["host"], []).append((recorder, row, source))
    for device in devices:
        if not isinstance(device.get("ip"), str):
            continue
        role = role_of(device.get("checks", []))
        linked = links.get(device["ip"], [])
        is_camera = bool(linked) or (role is not None and role["role"] == "camera")
        if not is_camera:
            continue
        if not _has(device, "CAM-08"):
            if linked:
                where = ", ".join(sorted({recorder["ip"] for recorder, _row, _source in linked}))
                _add(snapshot, device, _derived(device, "CAM-08", "observed", f"Kamera NVR ({where}) qabul qilgichi manbasi sifatida e’lon qilingan.",
                                                [source for _recorder, _row, source in linked],
                                                {"recorders": sorted({recorder["ip"] for recorder, _row, _source in linked}), "channels": [row["token"] for _r, row, _s in linked]}))
            elif recorders:
                _add(snapshot, device, check("CAM-08", TITLES["CAM-08"], "not_checked",
                     reason="Auditdagi NVR qabul qilgichlari bu kamerani manba sifatida ko‘rsatmadi; u boshqa usulda (vendor protokoli) ulangan bo‘lishi mumkin, shuning uchun bog‘lanish yo‘q deb hisoblanmadi."))
            else:
                _add(snapshot, device, check("CAM-08", TITLES["CAM-08"], "not_checked",
                     reason="Bu auditda qabul qilgichlari ONVIF orqali o‘qilgan NVR yo‘q; kamera va NVR bog‘lanishi aniqlanmadi."))
        if linked and not _has(device, "CAM-10"):
            _camera_state(snapshot, device, linked)


def _camera_state(snapshot, device, linked):
    states = {row["state"] for _recorder, row, _source in linked}
    if states == {"unused"}:
        _add(snapshot, device, check("CAM-10", TITLES["CAM-10"], "not_checked",
             reason="NVR bu kamera uchun qabul qilgichni ulanmaydigan (NeverConnect) rejimga qo‘ygan; aloqa holati baholanmadi va nosozlik deb hisoblanmadi."))
        return
    states -= {"unused"}
    responsive = device.get("responsive") is True and device.get("status") != "unreachable"
    sources = [source for _recorder, _row, source in linked]
    details = {"recorderStates": sorted(state or "unread" for state in states), "auditReachable": responsive,
               "recorders": sorted({recorder["ip"] for recorder, _row, _source in linked})}
    if "notconnected" in states:
        if not responsive:
            reason = "NVR bu kameradan oqim ololmayapti (NotConnected) va audit kompyuteri ham kameraga ulana olmadi."
            item = _derived(device, "CAM-10", "finding", reason, sources, details)
            record = finding(device["ip"], 0, "CAM-10", "Kamera aloqasi uzilgan: NVR ham, audit ham unga ulana olmadi", "O‘rta", item["evidence"],
                             "Kamera quvvati, kabel/PoE port va tarmoq yo‘lini tekshiring.")
        else:
            reason = ("NVR bu kameradan oqim ololmayapti (NotConnected), lekin kamera audit kompyuteriga javob bermoqda: sabab NVR bilan kamera orasidagi hisob, "
                      "port yoki marshrutda bo‘lishi mumkin. Bu bir tomonlama kuzatuv.")
            item = _derived(device, "CAM-10", "finding", reason, sources, details)
            record = finding(device["ip"], 0, "CAM-10", "NVR kameradan oqim ololmayapti, kamera esa javob beryapti", "Past", item["evidence"],
                             "NVR dagi kamera hisob ma’lumoti, oqim porti va NVR dan kameragacha bo‘lgan yo‘lni tekshiring.", "tentative")
        _add(snapshot, device, item, [record])
    elif states == {"connected"} and responsive:
        _add(snapshot, device, _derived(device, "CAM-10", "pass", "NVR kamerani ulangan (Connected) deb ko‘rsatdi va kamera audit kompyuteriga ham javob berdi.", sources, details))
    elif states == {"connected"}:
        _add(snapshot, device, _derived(device, "CAM-10", "observed",
             "NVR kamerani ulangan deb ko‘rsatdi, ammo audit kompyuteri unga ulana olmadi (boshqa tarmoq segmenti yoki cheklov bo‘lishi mumkin); nosozlik xulosasi chiqarilmadi.", sources, details))
    else:
        _add(snapshot, device, check("CAM-10", TITLES["CAM-10"], "not_checked", reason="NVR kamera holatini aniq (Connected/NotConnected) bermadi yoki holat o‘qilmadi; aloqa holati baholanmadi."))


def _segmentation(snapshot, devices):
    for device in devices:
        if _has(device, "CAM-12") or not isinstance(device.get("ip"), str):
            continue
        role = role_of(device.get("checks", []))
        if role is None and device.get("category") != "camera":
            continue
        source = single(device.get("checks", []), "NET-09")
        if source is None:
            continue
        related = [item.get("id") for item in device.get("findings", []) if item.get("checkId") == "NET-09"]
        outcome = source.get("outcome") if source.get("outcome") in {"pass", "finding", "observed", "not_applicable", "not_checked"} else "not_checked"
        reason = "Segmentatsiya siyosati bo‘yicha (NET-09) shu qurilma uchun natija: " + (source.get("reason") or "sabab ko‘rsatilmagan")
        details = {"policyCriterion": source.get("policyCriterion"), "relatedFindingIds": related, "netOutcome": source.get("outcome")}
        if outcome == "not_checked" and not isinstance(source.get("evidence"), dict):
            _add(snapshot, device, check("CAM-12", TITLES["CAM-12"], "not_checked", reason=reason))
        else:
            _add(snapshot, device, _derived(device, "CAM-12", outcome, reason, [source], details))


def apply_camera_links(snapshot):
    if snapshot.get("source") != "network" or snapshot.get("demo"):
        return
    devices = [device for device in snapshot.get("devices", []) if isinstance(device, dict)]
    by_ip = {device["ip"]: device for device in devices if isinstance(device.get("ip"), str)}
    recorders = _receivers(devices)
    # Stored evidence of an unexpected shape stops one stage, never the whole snapshot; what is not added is simply absent.
    for stage, arguments in ((_recorder_link_checks, (snapshot, by_ip, recorders)), (_camera_checks, (snapshot, devices, by_ip, recorders)),
                             (_segmentation, (snapshot, devices))):
        try:
            stage(*arguments)
        except (TypeError, AttributeError, KeyError, ValueError, IndexError):
            continue
