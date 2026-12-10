"""VUL-18: the history of one vulnerability on one device across audits: first seen, last seen, closed, reopened.

The history is derived from the stored audit snapshots and the finding workflows; it keeps nothing of its own and invents
nothing. A record is the same record in every audit when its device identity and normalised issue key are the same.

* Presence is any audit (live, import, offline configuration) that holds the record.
* Absence is only judged by a live audit that ended (``TERMINAL``: complete, stopped, failed, interrupted) and covered the device. It *closes* the record only when the fresh evidence passes
  the same test a retest uses (the check that produced the finding now passes with valid evidence; a version match is gone
  because the product was read again with another version). Otherwise the record is ``not_seen``: no proof of a fix.
* A retest that closed the finding adds a ``closed`` event; a later audit that holds the record again is a ``reopened`` event.
* Sample (fixture) audits and neighbour-table captures are never part of the history.
* An operator's «soxta topilma» mark is shown with the audit it was made in; it is not applied to later audits by itself.
"""
from __future__ import annotations

from .retest import source_result
from .vuln_records import apply_workflow, build_records, device_asset, severity_rank

MAX_ITEMS = 500
TERMINAL = {"complete", "stopped", "failed", "interrupted"}
TEXT = {"first_seen": "Birinchi marta aniqlandi.", "seen": "Yana aniqlandi.", "seen_again": "Dalil yo‘qolgan davrdan keyin yana aniqlandi.",
        "reopened": "Yopilganidan keyin qayta aniqlandi (qayta ochildi).", "closed": "Yangi dalil bilan yopildi.", "not_seen": "Bu auditda topilmadi, lekin tuzatilgani isbotlanmadi.",
        "retest": "Qayta tekshirildi."}


def _usable(run) -> bool:
    ident = str(run.get("auditId") or "") if isinstance(run, dict) else ""
    return (isinstance(run, dict) and not run.get("demo") and run.get("source") != "demo" and run.get("source") != "neighbor_cache"
            and not ident.startswith("neighbor-") and isinstance(run.get("devices"), list))


def _origin(run) -> str:
    if run.get("source") == "import":
        return "offline_config" if isinstance(run.get("provenance"), dict) and str(run["provenance"].get("format", "")).startswith("arkon-") else "import"
    return "live"


def _records(run) -> list:
    stored = run.get("vulnerabilities") if isinstance(run.get("vulnerabilities"), list) else build_records(run)
    return apply_workflow(stored, run.get("findingWorkflow"))


def build_history(runs, *, asset_id: str | None = None, cve: str | None = None) -> dict:
    ordered = sorted((run for run in runs if _usable(run)), key=lambda run: (str(run.get("startedAt") or ""), str(run.get("auditId"))))
    issue = "cve:" + cve.strip().upper() if cve else None
    tracks: dict[str, dict] = {}
    for run in ordered:
        records = {record["id"]: record for record in _records(run) if (not asset_id or record["assetId"] == asset_id) and (not issue or record["issue"] == issue)}
        origin = _origin(run)
        devices = {device_asset(device): device for device in run["devices"] if isinstance(device, dict)}
        at = run.get("finishedAt") or run.get("startedAt")
        for ident, record in records.items():
            track = tracks.setdefault(ident, {"events": [], "waiting": False, "last": None, "marks": []})
            workflow = record.get("workflow") or {}
            track["events"].append({"type": "present", "auditId": run["auditId"], "at": at, "origin": origin, "confidence": record["confidence"]["level"],
                                    "confidenceLabel": record["confidence"]["label"], "severity": record["severity"], "workflowStatus": workflow.get("status"),
                                    "fingerprint": record["evidenceFingerprint"]})
            track["waiting"], track["last"] = True, (record, run)
            for retest in workflow.get("retests") or []:
                track["events"].append({"type": "retest", "auditId": run["auditId"], "at": retest.get("at"), "origin": origin, "outcome": retest.get("outcome"),
                                        "by": retest.get("by"), "retestId": retest.get("id"), "reason": retest.get("reason"),
                                        "proof": [item for source in retest.get("sources", []) for item in source.get("checks", [])] if retest.get("outcome") == "closed" else None})
            mark = workflow.get("falsePositive") if workflow.get("status") == "false_positive" else None
            if isinstance(mark, dict):
                track["marks"].append({**mark, "auditId": run["auditId"], "fingerprint": record["evidenceFingerprint"]})
        if origin != "live" or run.get("resultStatus") not in TERMINAL:
            continue
        for ident, track in tracks.items():
            if ident in records or not track["waiting"] or track["last"][0]["assetId"] not in devices:
                continue
            previous, earlier = track["last"]
            if asset_id and previous["assetId"] != asset_id:
                continue
            device = devices[previous["assetId"]]
            fresh_records = build_records({**run, "devices": [device], "findings": device.get("findings", []), "advisories": []})
            before_device = next((d for d in earlier["devices"] if isinstance(d, dict) and d.get("id") == previous.get("deviceId")), None)
            results = [source_result(source, previous, earlier, before_device, fresh_records, device) for source in previous["sources"]]
            if results and all(item["state"] == "closed" for item in results):
                track["events"].append({"type": "closed_by_audit", "auditId": run["auditId"], "at": at, "origin": origin,
                                        "proof": [check for item in results for check in item["checks"]]})
                track["waiting"] = False
            else:
                why = next((item["reason"] for item in results if item["state"] != "closed"), "Dalil yetarli emas.")
                track["events"].append({"type": "not_seen", "auditId": run["auditId"], "at": at, "origin": origin, "reason": why})
    items = []
    for ident, track in tracks.items():
        record, run = track["last"]
        events, state, shown = sorted(track["events"], key=lambda event: str(event.get("at") or "")), None, []
        for event in events:
            kind = event["type"]
            if kind == "present":
                kind = ("first_seen" if state is None else "reopened" if state == "closed" else "seen_again" if state == "not_seen" else "seen")
                state = "reopened" if kind == "reopened" else "open"
            elif kind in {"closed_by_audit"}:
                if state == "closed":
                    continue
                kind, state = "closed", "closed"
            elif kind == "not_seen":
                if state in {"closed", None}:
                    continue
                state = "not_seen"
            elif kind == "retest" and event.get("outcome") == "closed" and state in {"open", "reopened", "not_seen"}:
                shown.append({**event, "type": "retest", "text": TEXT["retest"]})
                kind, state = "closed", "closed"
                event = {**event, "closedBy": "retest"}
            shown.append({**{key: value for key, value in event.items() if key != "fingerprint"}, "type": kind, "text": TEXT.get(kind, "")})
        present = [event for event in events if event["type"] == "present"]
        first, last = present[0], present[-1]
        last_closed = next((event for event in reversed(shown) if event["type"] == "closed"), None)
        closed = last_closed if state == "closed" else None
        latest_mark = track["marks"][-1] if track["marks"] else None
        items.append({"id": ident, "assetId": record["assetId"], "ip": record.get("ip"), "device": record.get("device"), "issue": record["issue"], "issueId": record["issueId"],
                      "title": record["title"], "severity": record["severity"], "state": state, "seenCount": len(present),
                      "reopenedCount": sum(1 for event in shown if event["type"] == "reopened"),
                      "firstSeen": {"auditId": first["auditId"], "at": first["at"], "origin": first["origin"]},
                      "lastSeen": {"auditId": last["auditId"], "at": last["at"], "origin": last["origin"]},
                      "closed": ({"auditId": closed["auditId"], "at": closed["at"], "by": closed.get("by")} if closed else None),
                      "lastClosed": ({"auditId": last_closed["auditId"], "at": last_closed["at"], "by": last_closed.get("by")} if last_closed else None),
                      "falsePositive": ({**{key: latest_mark[key] for key in ("reason", "by", "at", "auditId")},
                                         "sameEvidenceAsLatest": latest_mark["fingerprint"] == last["fingerprint"],
                                         "appliedToLatest": latest_mark["auditId"] == last["auditId"]} if latest_mark else None),
                      "events": shown[-200:], "confidence": record["confidence"]["level"], "confidenceLabel": record["confidence"]["label"]})
    items.sort(key=lambda item: (severity_rank(item["severity"]), item["issueId"] or "", item["id"]))
    return {"items": items[:MAX_ITEMS], "total": len(items), "truncated": len(items) > MAX_ITEMS, "audits": len(ordered),
            "excluded": {"demo": sum(1 for run in runs if isinstance(run, dict) and (run.get("demo") or run.get("source") == "demo"))},
            "note": "Tarix saqlangan audit yozuvlaridan olinadi. Topilmaslik yopilganni bildirmaydi: yopish uchun yangi, yaroqli dalil kerak."}
