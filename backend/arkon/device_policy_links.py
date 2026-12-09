"""PRN-09, PRN-10, IOT-08 and IOT-09: the organization policy results of NET-09, NET-07 and NET-01, read for a printer or an IT IoT device.

The policy (approved inventory, service allowlist, segmentation) is applied by ``network_policy`` when a snapshot is
read, so the result of these controls exists only then, on the copy ``analysis.enrich`` makes; the stored snapshot is
never changed. Nothing here judges anything by itself: it names the NET-* check it was taken from by SHA-256, repeats its
outcome and reason, and lists the findings that check already opened (no second finding is created). A device is a
printer or an IT IoT device only when it declared itself one through the standard MIBs; a device without a NET-* result
for the control (it did not answer, or the audit was stopped) gets no result for it rather than an invented one.
"""
from __future__ import annotations

from .camera_controls import single
from .device_snmp import device_role
from .network import check, evidence

LINK_METHOD = "device_policy_link"
TITLES = {"PRN-09": "Printer segmentatsiya talablariga moslik", "PRN-10": "Printerdagi ortiqcha xizmatlar",
          "IOT-08": "IT IoT segmentatsiyasi", "IOT-09": "IT IoT qurilmaning tasdiqlangan inventarda borligi"}
# (target control, NET-* source control) per role.
LINKS = {"printer": (("PRN-09", "NET-09"), ("PRN-10", "NET-07")), "iot": (("IOT-08", "NET-09"), ("IOT-09", "NET-01"))}
_OUTCOMES = {"pass", "finding", "observed", "not_applicable", "not_checked"}
_NAMES = {"NET-01": "tasdiqlangan inventar", "NET-07": "ruxsat etilgan xizmatlar ro‘yxati", "NET-09": "segmentatsiya siyosati"}


def _has(device, identifier):
    return any(item.get("id") == identifier for item in device.get("checks", []))


def _mirror(snapshot, device, target, source_id):
    source = single(device.get("checks", []), source_id)
    if source is None or _has(device, target):
        return
    related = [item.get("id") for item in device.get("findings", []) if item.get("checkId") == source_id]
    outcome = source.get("outcome") if source.get("outcome") in _OUTCOMES else "not_checked"
    reason = f"Tashkilot siyosati ({_NAMES[source_id]}, {source_id}) bo‘yicha shu qurilma uchun natija: " + (source.get("reason") or "sabab ko‘rsatilmagan")
    if outcome == "not_checked" and not isinstance(source.get("evidence"), dict):
        device.setdefault("checks", []).append(check(target, TITLES[target], "not_checked", reason=reason))
        return
    refs = [{"checkId": source["id"], "sha256": (source.get("evidence") or {}).get("sha256")}]
    details = {"sources": refs, "policyCriterion": source.get("policyCriterion"), "relatedFindingIds": related, "netOutcome": source.get("outcome"),
               "deviceDeclaredRole": True}
    item = check(target, TITLES[target], outcome, evidence(LINK_METHOD, device["ip"], details), reason)
    item["port"] = 0
    device.setdefault("checks", []).append(item)


def apply_device_links(snapshot):
    if snapshot.get("source") != "network" or snapshot.get("demo"):
        return
    for device in snapshot.get("devices", []):
        if not isinstance(device, dict) or not isinstance(device.get("ip"), str) or not isinstance(device.get("checks"), list):
            continue
        try:
            role = device_role(device["checks"])
            for target, source_id in LINKS.get(role, ()):
                _mirror(snapshot, device, target, source_id)
        except (TypeError, AttributeError, KeyError, ValueError, IndexError):
            continue  # stored evidence of an unexpected shape is skipped, never trusted
