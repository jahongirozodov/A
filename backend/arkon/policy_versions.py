"""SET-09: versions of the organisation's security policy.

Every save of the policy (the Settings form, the JSON document, a built-in baseline, the restore of an old version) produces one immutable version
record: its number, author, time, the reason the administrator gave, the SHA-256 of the whole policy, what changed against the previous version and the
complete policy itself. The records sit next to the policy (they are not part of any audit snapshot) and are kept for as long as the database lives;
nothing here deletes or rewrites one.

An audit stores the policy it was judged with (``policy``) and, since this module, a short ``policyUsed`` block (number, SHA-256, name), so a report can
say which version applied and a reader can fetch that version again. A policy saved before versions were recorded has no record for its number:
it is listed as ``legacy`` with the content it has now, and no author or time is invented for it.

The policy holds no credentials (those live only in the vault); ``assert_no_secrets`` refuses a policy that carries a secret-looking key, because a
version record is kept forever and shown in the Settings page.
"""
from __future__ import annotations

import hashlib
import json
from copy import deepcopy

SECTION_LABELS = {
    "name": "Siyosat nomi", "notes": "Izoh", "remediationDays": "Tuzatish muddatlari", "platformThresholds": "Platforma mezonlari",
    "webAccess": "Veb-kirish qoidalari", "forbiddenSoftware": "Veb-server dasturlarining taqiqlangan ro‘yxati", "approvedInventory": "Tasdiqlangan qurilmalar",
    "serviceAllowlist": "Ruxsat etilgan xizmatlar (TCP)", "segmentation": "Segmentatsiya zonalari va qoidalari", "windowsPolicy": "Windows siyosati",
    "linuxPolicy": "Linux siyosati", "adPolicy": "Active Directory siyosati", "riskSettings": "Xavf dvigateli sozlamalari",
    "softwareLists": "Dasturlar ro‘yxatlari (ruxsat etilgan, taqiqlangan, maxsus)", "assetCriticality": "Aktivlar muhimligi (siyosatda)",
    "allowedServices": "Ruxsat etilgan xizmatlar (eski ro‘yxat)", "exclusions": "Istisnolar (eski ro‘yxat)", "riskVersion": "Xavf algoritmi",
}
MAX_CHANGES = 200
MAX_LISTED = 50
MAX_TEXT = 300
REASON_RANGE = (5, 500)
# The names the vault treats as secrets (``storage.SECRET_FIELDS``), compared whole: a parameter such as ``passwordMinLength`` is not a secret.
_SECRET_KEYS = {"password", "privatekey", "privatekeypassword", "privatekeypassphrase", "authkey", "privkey", "authpassword", "privpassword", "community", "token",
                "clientkey", "clientkeypassword", "secret", "apikey", "passphrase"}


def canonical(value) -> bytes:
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def policy_sha256(policy) -> str:
    return hashlib.sha256(canonical(policy)).hexdigest()


def clean_reason(value, *, required=False):
    """The change reason as one line of plain text, ``None`` when it is absent and not required."""
    text = " ".join(value.split()) if isinstance(value, str) else ""
    if not text:
        if required:
            raise ValueError(f"O‘zgarish sababini kiriting ({REASON_RANGE[0]}–{REASON_RANGE[1]} belgi).")
        return None
    if not REASON_RANGE[0] <= len(text) <= REASON_RANGE[1] or not text.isprintable():
        raise ValueError(f"O‘zgarish sababi {REASON_RANGE[0]}–{REASON_RANGE[1]} belgilik oddiy matn bo‘lishi kerak.")
    return text


def assert_no_secrets(value, path="policy"):
    if isinstance(value, dict):
        for key, item in value.items():
            if str(key).casefold().replace("_", "").replace("-", "") in _SECRET_KEYS:
                raise ValueError("Siyosatga parol, kalit yoki token yozib bo‘lmaydi: hisob ma’lumotlari faqat shifrlangan omborda saqlanadi.")
            assert_no_secrets(item, f"{path}.{key}")
    elif isinstance(value, list):
        for item in value:
            assert_no_secrets(item, path)


def _shown(value):
    if isinstance(value, (dict, list)):
        value = json.dumps(value, ensure_ascii=False, sort_keys=True)
    if isinstance(value, str):
        return value if len(value) <= MAX_TEXT else value[:MAX_TEXT - 1] + "…"
    return value


def _item_text(item):
    return _shown(item)


def _list_change(path, before, after):
    old = {canonical(item): item for item in before}
    new = {canonical(item): item for item in after}
    added = [item for key, item in new.items() if key not in old]
    removed = [item for key, item in old.items() if key not in new]
    if not added and not removed:
        if before != after:  # the same members in another order
            return {"path": path, "change": "changed", "before": f"{len(before)} ta yozuv", "after": f"{len(after)} ta yozuv (tartibi o‘zgargan)"}
        return None
    return {"path": path, "change": "changed", "addedCount": len(added), "removedCount": len(removed),
            "added": [_item_text(item) for item in added[:MAX_LISTED]], "removed": [_item_text(item) for item in removed[:MAX_LISTED]]}


def _blank(value):
    return isinstance(value, (list, dict)) and not value


def _walk(path, before, after, out):
    if isinstance(before, dict) and isinstance(after, dict):
        for key in sorted(set(before) | set(after), key=str):
            if key in before and key in after:
                _walk(f"{path}.{key}" if path else str(key), before[key], after[key], out)
            elif key in after:
                if not _blank(after[key]):  # an empty list or object appears when the validation normalises a policy: it adds no rule, so it is no change
                    out.append({"path": f"{path}.{key}" if path else str(key), "change": "added", "before": None, "after": _shown(after[key])})
            elif not _blank(before[key]):
                out.append({"path": f"{path}.{key}" if path else str(key), "change": "removed", "before": _shown(before[key]), "after": None})
        return
    if before == after:
        return
    if isinstance(before, list) and isinstance(after, list):
        entry = _list_change(path, before, after)
        if entry:
            out.append(entry)
        return
    out.append({"path": path, "change": "changed", "before": _shown(before), "after": _shown(after)})


def diff_policies(before, after) -> list[dict]:
    """The changes from ``before`` to ``after`` as a list of ``{path, section, sectionLabel, change, ...}``, the policy number itself excluded."""
    old = {key: value for key, value in before.items() if key != "version"} if isinstance(before, dict) else {}
    new = {key: value for key, value in after.items() if key != "version"} if isinstance(after, dict) else {}
    rows: list[dict] = []
    _walk("", old, new, rows)
    for row in rows:
        section = row["path"].split(".", 1)[0]
        row["section"], row["sectionLabel"] = section, SECTION_LABELS.get(section, section)
    return rows


def make_record(policy, previous, *, version, by, at, reason=None, source=None) -> dict:
    """The version record of ``policy`` (already carrying ``version``) saved after ``previous`` (a policy or None)."""
    assert_no_secrets(policy)
    changes = diff_policies(previous, policy) if isinstance(previous, dict) else []
    return {"version": version, "at": at, "by": str(by)[:128], "reason": reason, "sha256": policy_sha256(policy), "name": str(policy.get("name", ""))[:200],
            "previousVersion": previous.get("version") if isinstance(previous, dict) else None, "source": source or {"type": "manual"},
            "changeCount": len(changes), "changes": changes[:MAX_CHANGES], "changesCut": len(changes) > MAX_CHANGES, "policy": deepcopy(policy)}


def summary(record) -> dict:
    keys = ("version", "at", "by", "reason", "sha256", "name", "previousVersion", "source", "changeCount", "legacy")
    result = {key: record.get(key) for key in keys if key in record}
    source = result.get("source")
    if isinstance(source, dict) and source.get("type") == "section" and isinstance(source.get("section"), str):
        result["source"] = {**source, "sectionLabel": SECTION_LABELS.get(source["section"], source["section"])}  # the list shows a name, not the stored key
    return result


def legacy_record(policy, kind="legacy") -> dict:
    """A record for a policy that has none: the content is real, the author and time are unknown and left empty.

    ``kind`` is ``legacy`` (saved before versions were recorded) or ``default`` (the built-in policy nobody has saved yet).
    """
    return {"version": policy.get("version", 1), "at": None, "by": None, "reason": None, "sha256": policy_sha256(policy), "name": str(policy.get("name", ""))[:200],
            "previousVersion": None, "source": {"type": kind}, "changeCount": 0, "changes": [], "changesCut": False, "legacy": kind == "legacy", "policy": deepcopy(policy)}


def used_block(policy) -> dict:
    """What an audit records about the policy it was judged with."""
    return {"version": policy.get("version", 1), "sha256": policy_sha256(policy), "name": str(policy.get("name", ""))[:200]}


def compare(old, new) -> dict:
    """The changes between two version records (either order), with both ends named."""
    changes = diff_policies(old.get("policy"), new.get("policy"))
    return {"from": summary(old), "to": summary(new), "changeCount": len(changes), "changes": changes[:MAX_CHANGES], "changesCut": len(changes) > MAX_CHANGES}
