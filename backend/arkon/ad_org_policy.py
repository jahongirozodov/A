"""Organisation Active Directory policy applied to measured directory facts each time an audit result is saved (TZ section 7: AD-002, AD-003, AD-006,
AD-011 ... AD-018, AD-021, AD-023, AD-024).

The audit stores what the directory contains and leaves every organisation-dependent judgement open: the controls are ``observed``.
The policy is applied here, on the copy ``analysis.enrich`` makes (at every checkpoint the engine saves and when a result is imported; a stored
result is not judged again when the policy changes later). The engine's live snapshot is never modified and the saved result records the policy
version used, so the same evidence can be judged again under another version. With no ``adPolicy`` the audit only reports what it saw: group membership, trusts, delegation and inactivity are
never called excessive or compliant for want of a rule.

``adPolicy`` fields (every field is optional):

* ``minDomainLevel`` / ``minForestLevel`` (AD-002): lowest accepted functional level (0 ... 10, as ``domainFunctionality`` numbers it).
* ``approvedDomainControllers`` (AD-003): DNS or short names of the domain controllers the organisation operates. A controller not on the list is a finding.
* ``approvedTrusts`` (AD-006): partner domain names (or NetBIOS names) the organisation approved. An external, forest or realm trust not on the list is a finding.
* ``approvedPrivileged`` (AD-011 ... AD-015, AD-021, AD-024): accounts (``name``, ``DOMAIN\\name`` or SID) approved to hold privileged groups.
  ``DOMAIN\\name`` matches only the audited domain (its NetBIOS name, from AD-001); a bare ``name`` matches any account of that name.
  Keys: ``domainAdmins``, ``enterpriseAdmins``, ``schemaAdmins``, ``builtin`` (Administrators, the operator groups and Group Policy Creator
  Owners) and ``any`` (used for a group whose own key has no list, and the only list for DnsAdmins, Key Admins and Enterprise Key Admins). A key that is present with an empty list approves nobody.
* ``approvedDelegates`` (AD-023, AD-024): accounts or groups approved to hold delegated rights on organisational units.
* ``inactiveUserDays`` / ``inactiveComputerDays`` (AD-016, AD-017): one of 30, 45, 60, 90, 120, 180, 270, 365, 730 (the thresholds the stored counts support).
* ``inactiveAdminDays`` (AD-018): 30 ... 3650.
* ``maxPrivilegedAccounts`` (AD-011): the most accounts that may hold privileged groups.
* ``maxPasswordAgeDays`` / ``minPasswordAgeDays`` (AD-028, AD-031): the longest and the shortest accepted password age in days ("never expires" is outside the longest).
* ``lockoutDurationMinutes`` (AD-030, AD-031): the shortest accepted lockout; a lockout only an administrator can lift satisfies it.
* ``krbtgtMaxAgeDays`` (AD-035): the oldest accepted ``krbtgt`` password. ``lmCompatibilityMin`` (AD-036): the lowest accepted ``LmCompatibilityLevel`` (0 ... 5).
* ``lapsCoverageMinPercent`` (AD-040): the lowest share of active Windows computers whose LAPS expiry attribute is visible.
* ``requiredGpos`` (AD-042): names of the Group Policy objects the organisation requires (linked and enabled); what a GPO declares is judged only from an offline import.

The password length, history and lockout-threshold criteria (AD-025, AD-027, AD-029, AD-031) are the ``platformThresholds`` ``adPasswordLengthMin``,
``adPasswordHistoryMin`` and ``adLockoutThresholdMax``; all of them are applied in ``ad_security_policy``.
"""
from __future__ import annotations

from . import ad_security_policy as security
from .ad_controls import DERIVED_METHOD
from .ad_directory import EDGES, PRIVILEGED
from .windows_policy import _criterion, _intact, _listed, _record

_LISTS = {"approvedDomainControllers": 200, "approvedTrusts": 200, "approvedDelegates": 500, **security.LISTS}
_GROUP_KEYS = ("domainAdmins", "enterpriseAdmins", "schemaAdmins", "builtin", "any")
_NUMBERS = {"minDomainLevel": (0, 10), "minForestLevel": (0, 10), "inactiveAdminDays": (30, 3650), "maxPrivilegedAccounts": (1, 10000), **security.NUMBERS}
_EDGE_FIELDS = ("inactiveUserDays", "inactiveComputerDays")
_FIELDS = set(_LISTS) | set(_NUMBERS) | set(_EDGE_FIELDS) | {"approvedPrivileged"}
_LABELS = {"approvedDomainControllers": "AD: tasdiqlangan domen kontrollerlari", "approvedTrusts": "AD: tasdiqlangan trustlar", "approvedDelegates": "AD: OU huquqi delegatsiya qilingan tasdiqlangan hisoblar",
           "minDomainLevel": "Domen funksional darajasi kamida", "minForestLevel": "Forest funksional darajasi kamida", "inactiveAdminDays": "Faol bo‘lmagan administrator (kun)",
           "maxPrivilegedAccounts": "Imtiyozli hisoblar soni ko‘pi bilan", "inactiveUserDays": "Faol bo‘lmagan foydalanuvchi (kun)", "inactiveComputerDays": "Faol bo‘lmagan kompyuter (kun)",
           "approvedPrivileged": "AD: imtiyozli guruhlarda tasdiqlangan hisoblar", **security.LABELS}
_GROUP_OF = {"domainAdmins": "domainAdmins", "enterpriseAdmins": "enterpriseAdmins", "schemaAdmins": "schemaAdmins"}
_BUILTIN = frozenset({"administrators", "accountOperators", "serverOperators", "printOperators", "backupOperators", "groupPolicyCreatorOwners"})
_KEY_OF = {item[1]: item[0] for item in PRIVILEGED}  # group label -> key
_MAX_ENTRY = 256


def _entry_ok(entry):
    return isinstance(entry, str) and bool(entry.strip()) and len(entry) <= _MAX_ENTRY and entry.isprintable()


def _check_list(name, entries, limit):
    if not isinstance(entries, list) or len(entries) > limit:
        raise ValueError(f"«{_LABELS[name]}» ro‘yxat bo‘lishi kerak (ko‘pi bilan {limit} ta).")
    if any(not _entry_ok(entry) for entry in entries):
        raise ValueError(f"«{_LABELS[name]}» ro‘yxatidagi yozuv bo‘sh yoki yaroqsiz: har biri {_MAX_ENTRY} belgigacha oddiy matn bo‘lsin.")
    if len({entry.strip().casefold() for entry in entries}) != len(entries):
        raise ValueError(f"«{_LABELS[name]}» ro‘yxatida takroriy yozuv bor.")


def validate_ad_policy(value):
    if not isinstance(value, dict):
        raise ValueError("Active Directory siyosati JSON obyekti bo‘lishi kerak.")
    if set(value) - _FIELDS:
        raise ValueError("Active Directory siyosatida noma’lum maydon bor.")
    for name, limit in _LISTS.items():
        if value.get(name) is not None:
            _check_list(name, value[name], limit)
    approved = value.get("approvedPrivileged")
    if approved is not None:
        if not isinstance(approved, dict) or set(approved) - set(_GROUP_KEYS):
            raise ValueError(f"«{_LABELS['approvedPrivileged']}» obyekt bo‘lishi va faqat {', '.join(_GROUP_KEYS)} kalitlarini o‘z ichiga olishi kerak.")
        for key, entries in approved.items():
            if entries is not None:
                _check_list("approvedPrivileged", entries, 500)
    for name, (lower, upper) in _NUMBERS.items():
        number = value.get(name)
        if number is not None and (type(number) is not int or not lower <= number <= upper):
            raise ValueError(f"«{_LABELS[name]}» {lower}–{upper} oralig‘idagi butun son bo‘lishi kerak.")
    for name in _EDGE_FIELDS:
        number = value.get(name)
        if number is not None and number not in EDGES:
            raise ValueError(f"«{_LABELS[name]}» quyidagi qiymatlardan biri bo‘lishi kerak: {', '.join(str(edge) for edge in EDGES)}.")


def _usable(value):
    """The stored policy when it has the right shape and at least one rule; a damaged policy is skipped, never trusted."""
    if not isinstance(value, dict) or not value:
        return None
    try:
        validate_ad_policy(value)
    except (ValueError, TypeError):
        return None
    return value if any(value.get(name) is not None for name in _FIELDS) else None


def _control(device, identifier):
    same = [item for item in device.get("checks", []) if item.get("id") == identifier]
    if len(same) != 1 or same[0].get("outcome") != "observed":
        return None
    proof = same[0].get("evidence")
    details = proof.get("details") if isinstance(proof, dict) else None
    if (not isinstance(proof, dict) or proof.get("method") != DERIVED_METHOD or not isinstance(details, dict) or details.get("control") != identifier
            or not isinstance(details.get("sources"), list) or not _intact(proof)):
        return None
    return same[0]


def _names(entries):
    return {entry.strip().casefold() for entry in entries}


def _netbios(device):
    """The NetBIOS name of the audited domain (from AD-001, when that control is intact), so that ``DOMAIN\\name`` entries can be matched; None when unknown."""
    control = _control(device, "AD-001")
    value = control["evidence"]["details"].get("netbios") if control else None
    return value.strip().casefold() if isinstance(value, str) and value.strip() else None


def _identities(record, netbios=None):
    """Every spelling by which an approved list may name the account: its name, ``DOMAIN\\name`` (only for the audited domain) and its SID."""
    sam, sid = record.get("sam"), record.get("sid")
    values = set()
    if isinstance(sam, str) and sam.strip():
        values.add(sam.strip().casefold())
        if netbios:
            values.add(f"{netbios}\\{sam.strip().casefold()}")
    if isinstance(sid, str):
        values.add(sid.strip().casefold())
    return values


def _allowed(approved, group_key):
    """(list, key) that approves members of ``group_key``: its own list, else the ``builtin`` list for built-in groups, else ``any``; (None, None) when no list applies."""
    own = group_key if group_key in _GROUP_OF else ("builtin" if group_key in _BUILTIN else "any")
    for key in (own, "any"):
        entries = approved.get(key)
        if entries is not None:
            return _names(entries), key
    return None, None


def _label_key(item):
    return item.get("key")


def _unread(details):
    """Labels of the privileged groups a control did not cover: read incompletely (``unreadGroups``) or living in the forest root domain and so not readable
    through a child domain's controller (``notReadableHere``). While this is not empty a control that depends on every privileged group is never a pass."""
    labels = []
    for name in ("unreadGroups", "notReadableHere"):
        part = details.get(name)
        if isinstance(part, list):
            labels += [str(item) for item in part]
        elif part:
            labels.append("?")  # a value of the wrong shape is a group list that cannot be trusted to be empty
    return labels


# ---- AD-002, AD-003, AD-006 --------------------------------------------------------------------------------------------

def _levels(snapshot, device, policy, rules):
    control = _control(device, "AD-002")
    limits = {name: rules[name] for name in ("minDomainLevel", "minForestLevel") if rules.get(name) is not None}
    if control is None or not limits:
        return
    levels = control["evidence"]["details"].get("levels")
    if not isinstance(levels, dict) or type(levels.get("domain")) is not int or type(levels.get("forest")) is not int:
        return
    from .ad_values import level_name
    bad = []
    if "minDomainLevel" in limits and levels["domain"] < limits["minDomainLevel"]:
        bad.append(f"domen darajasi {level_name(levels['domain'])} ({levels['domain']}), kamida {level_name(limits['minDomainLevel'])} ({limits['minDomainLevel']}) kerak")
    if "minForestLevel" in limits and levels["forest"] < limits["minForestLevel"]:
        bad.append(f"forest darajasi {level_name(levels['forest'])} ({levels['forest']}), kamida {level_name(limits['minForestLevel'])} ({limits['minForestLevel']}) kerak")
    criterion = _criterion(policy, limits)
    if bad:
        _record(snapshot, device, control, "finding", "Funksional daraja tashkilot mezoniga mos kelmadi: " + "; ".join(bad) + ".", criterion, "AD-POLICY-LEVEL",
                "Funksional daraja tashkilot mezonidan past", "O‘rta", "Barcha kontrollerlar yangilangach funksional darajani ko‘tarish rejasini tuzing. Audit darajani o‘zgartirmaydi.")
    else:
        _record(snapshot, device, control, "pass", "Domen va forest funksional darajasi tashkilotning minimal darajasidan past emas.", criterion)


def _controllers(snapshot, device, policy, rules):
    control = _control(device, "AD-003")
    approved = rules.get("approvedDomainControllers")
    if control is None or approved is None:
        return
    details = control["evidence"]["details"]
    rows = details.get("dcs")
    if not rows or not isinstance(rows, list) or details.get("count") != len(rows) or any(not isinstance(row, dict) or not isinstance(row.get("name"), str) for row in rows):
        return  # a directory always has a domain controller: an empty list is a list that was not read, never "all approved"
    names = _names(approved)
    unlisted = [row["name"] for row in rows if row["name"].casefold() not in names and row["name"].split(".")[0].casefold() not in names]
    absent = [entry for entry in approved if not any(entry.strip().casefold() in {row["name"].casefold(), row["name"].split(".")[0].casefold()} for row in rows)]
    criterion = _criterion(policy, {"approvedDomainControllers": list(approved)})
    note = f" Tasdiqlangan ro‘yxatda bor, lekin katalogda ko‘rinmagan: {_listed(absent, 4)}." if absent else ""
    if unlisted:
        _record(snapshot, device, control, "finding", f"{len(unlisted)} ta domen kontrolleri tashkilotning tasdiqlangan ro‘yxatida yo‘q: {_listed(unlisted)}.{note}", criterion, "AD-POLICY-DC-UNAPPROVED",
                "Tasdiqlanmagan domen kontrolleri", "Yuqori", f"Kontroller ({_listed(unlisted)}) tasdiqlangan ro‘yxatda yo‘q. Uning qonuniyligini tekshiring: ro‘yxatni yangilang yoki ruxsatsiz kontrollerni olib tashlash choralarini ko‘ring.")
    else:
        _record(snapshot, device, control, "pass", f"Barcha {len(rows)} ta domen kontrolleri tasdiqlangan ro‘yxatda.{note}", criterion)


def _trusts(snapshot, device, policy, rules):
    control = _control(device, "AD-006")
    approved = rules.get("approvedTrusts")
    if control is None or approved is None:
        return
    details = control["evidence"]["details"]
    rows = details.get("trusts")
    if not isinstance(rows, list) or details.get("count") != len(rows) or any(not isinstance(row, dict) or not isinstance(row.get("partner"), str) for row in rows):
        return
    names = _names(approved)
    judged = [row for row in rows if row.get("class") != "within_forest" and row.get("directionCode") != 0]
    unlisted = [row["partner"] for row in judged if row["partner"].casefold() not in names and str(row.get("flat") or "").casefold() not in names]
    criterion = _criterion(policy, {"approvedTrusts": list(approved)})
    if unlisted:
        _record(snapshot, device, control, "finding", f"{len(unlisted)} ta trust tashkilotning tasdiqlangan ro‘yxatida yo‘q: {_listed(unlisted)}.", criterion, "AD-POLICY-TRUST-UNAPPROVED",
                "Tasdiqlanmagan domenlararo trust", "Yuqori", f"Trust ({_listed(unlisted)}) tasdiqlanmagan. Kerak bo‘lsa ro‘yxatga qo‘shing, aks holda trustni olib tashlash haqida qaror qiling. Audit trustni o‘zgartirmaydi.")
    else:
        _record(snapshot, device, control, "pass", (f"Forest ichidagi trustlardan tashqari {len(judged)} ta trustning hammasi tasdiqlangan ro‘yxatda." if judged
                                                     else "Forest ichidagi trustlardan tashqari trust yo‘q."), criterion)


# ---- privileged accounts -----------------------------------------------------------------------------------------------

def _unapproved(approved, records, netbios=None):
    """(unapproved account texts, accounts not compared because no list applies, compared count) for ``records`` (public principal records)."""
    bad, skipped, compared = [], [], 0
    for record in records:
        memberships = record.get("groups") or []
        verdicts = []
        for membership in memberships:
            entries, key = _allowed(approved, _label_key(membership))
            verdicts.append(None if entries is None else bool(_identities(record, netbios) & entries))
        if not verdicts or any(item is None for item in verdicts):
            skipped.append(record.get("sam") or "?")
            continue
        compared += 1
        if not all(verdicts):
            bad.append(f"{record.get('sam') or '?'} ({', '.join(item['label'] for item, ok in zip(memberships, verdicts) if not ok)})")
    return bad, skipped, compared


def _group_control(snapshot, device, policy, rules, identifier, group_key):
    control = _control(device, identifier)
    approved = rules.get("approvedPrivileged")
    if control is None or approved is None or _allowed(approved, group_key)[0] is None:
        return
    details = control["evidence"]["details"]
    members = details.get("members")
    if not isinstance(members, list) or details.get("memberCount") != len(members):
        return
    if not members and group_key == "domainAdmins":
        return  # the built-in Administrator is always in Domain Admins: zero accounts means the members were not visible, not "all approved"
    bad, _skipped, compared = _unapproved(approved, members, _netbios(device))
    entries, key = _allowed(approved, group_key)
    criterion = _criterion(policy, {"approvedPrivileged": {key: sorted(entries)}})
    label = details.get("group") or group_key
    unproven = not members and details.get("membershipProven") is not True
    if not bad and (details.get("sectionComplete") is not True or unproven):
        # The group itself came back, but the read of the privileged groups was not complete, or an empty answer was not backed by members that this same
        # read returned for a group that always has some: that is an unread directory, not an empty group. Never a pass.
        why = ("a’zolik o‘qilishi boshqa guruhlar (Domain Admins, Administrators) a’zolari bilan tasdiqlanmadi, bo‘sh javob guruhning bo‘shligini isbotlamaydi" if unproven
               else "imtiyozli guruhlar bo‘limi to‘liq o‘qilmadi")
        _record(snapshot, device, control, "observed", f"{label} guruhida tasdiqlangan ro‘yxatdan tashqari a’zo ko‘rinmadi, lekin {why}; o‘tdi deb belgilanmadi.", criterion)
    elif bad:
        _record(snapshot, device, control, "finding", f"{label} guruhida {len(bad)} ta hisob tashkilotning tasdiqlangan ro‘yxatida yo‘q: {_listed(bad)}.", criterion, "AD-POLICY-ADMIN-UNAPPROVED",
                f"{label} guruhida tasdiqlanmagan a’zo", "Yuqori", f"A’zolarni ({_listed(bad)}) tekshiring: kerak bo‘lsa tasdiqlangan ro‘yxatga qo‘shing, aks holda guruhdan chiqarish haqida qaror qiling. Audit a’zolikni o‘zgartirmaydi.")
    else:
        _record(snapshot, device, control, "pass", (f"{label} guruhidagi barcha {compared} ta a’zo (bilvosita a’zolar ham) tasdiqlangan ro‘yxatda." if compared
                                                     else f"{label} guruhi to‘liq o‘qildi va bo‘sh: tasdiqlangan ro‘yxatdan tashqari a’zo yo‘q."), criterion)


def _excess(snapshot, device, policy, rules):
    control = _control(device, "AD-011")
    approved, maximum = rules.get("approvedPrivileged"), rules.get("maxPrivilegedAccounts")
    if control is None or (approved is None and maximum is None):
        return
    details = control["evidence"]["details"]
    principals = details.get("principals")
    if not principals or not isinstance(principals, list) or details.get("principalCount") != len(principals) or not isinstance(details.get("enabledUsers"), int):
        return  # no accounts at all: no verdict, never "all approved"
    unread = _unread(details)
    bad, skipped, compared = _unapproved(approved, principals, _netbios(device)) if approved is not None else ([], [], 0)
    over = details["principalCount"] - maximum if maximum is not None and details["principalCount"] > maximum else 0
    criterion = _criterion(policy, {key: value for key, value in (("approvedPrivileged", approved), ("maxPrivilegedAccounts", maximum)) if value is not None})
    if bad or over:
        text = (f"{len(bad)} ta hisob imtiyozli guruhda tashkilotning tasdiqlangan ro‘yxatida yo‘q: {_listed(bad)}. " if bad else "")
        text += f"Imtiyozli hisoblar soni {details['principalCount']} ta, ruxsat etilgan chegara {maximum}. " if over else ""
        text += f"Ba’zi guruhlar o‘qilmagani yoki bu DC orqali o‘qib bo‘lmagani uchun ro‘yxat to‘liq emas ({_listed(unread, 4)}). " if unread else ""
        _record(snapshot, device, control, "finding", text.strip(), criterion, "AD-POLICY-EXCESS-ADMIN", "Ortiqcha administrator huquqlari", "Yuqori",
                "Imtiyozli guruhlardagi a’zolarni tekshiring: kerak bo‘lmaganlarini chiqarish yoki tasdiqlangan ro‘yxatga rasman kiritish haqida qaror qiling. Audit a’zolikni o‘zgartirmaydi.")
    elif unread:
        _record(snapshot, device, control, "observed", f"Tasdiqlangan ro‘yxat yoki chegara bo‘yicha buzilish o‘qilgan guruhlarda topilmadi, lekin ba’zi imtiyozli guruhlar o‘qilmadi yoki "
                f"bu DC orqali o‘qib bo‘lmaydi ({_listed(unread, 4)}); o‘tdi deb belgilanmadi.", criterion)
    elif approved is not None and skipped:
        _record(snapshot, device, control, "observed", f"Tasdiqlangan ro‘yxat faqat ba’zi guruhlar uchun berilgan: {len(skipped)} ta hisob solishtirilmadi ({_listed(skipped, 4)}). O‘tdi deb belgilanmadi.", criterion)
    else:
        text = f"Barcha {details['principalCount']} ta imtiyozli hisob tasdiqlangan ro‘yxatda" if approved is not None else f"Imtiyozli hisoblar soni {details['principalCount']} ta, chegaradan oshmaydi"
        _record(snapshot, device, control, "pass", text + (f"; soni chegaradan ({maximum}) oshmaydi." if approved is not None and maximum is not None else "."), criterion)


def _indirect(snapshot, device, policy, rules):
    control = _control(device, "AD-015")
    approved = rules.get("approvedPrivileged")
    details = control["evidence"]["details"] if control else None
    if control is None or approved is None or details.get("complete") is not True:
        return
    chains = details.get("chains")
    if not isinstance(chains, list) or details.get("chainCount") != len(chains):
        return
    bad, skipped, netbios = [], [], _netbios(device)
    for item in chains:
        entries, _key = _allowed(approved, _KEY_OF.get(item.get("group")))
        if entries is None:
            skipped.append(item.get("account") or "?")
        elif not (_identities({"sam": item.get("account"), "sid": item.get("sid")}, netbios) & entries) and item.get("account") not in bad:
            bad.append(item.get("account") or "?")
    criterion = _criterion(policy, {"approvedPrivileged": approved})
    unread = _unread(details)
    if bad:
        _record(snapshot, device, control, "finding", f"{len(bad)} ta hisob ichma-ich guruhlar orqali imtiyozli guruhga kirgan va tasdiqlangan ro‘yxatda yo‘q: {_listed(bad)}."
                + (f" Ba’zi guruhlar o‘qilmagani yoki bu DC orqali o‘qib bo‘lmagani uchun zanjirlar ro‘yxati to‘liq emas ({_listed(unread, 4)})." if unread else ""), criterion,
                "AD-POLICY-INDIRECT-ADMIN", "Tasdiqlanmagan bilvosita administrator huquqi", "Yuqori",
                f"Hisoblar ({_listed(bad)}) qaysi guruh zanjiri orqali imtiyoz olganini ko‘rib chiqing; zanjirni uzish yoki hisobni tasdiqlangan ro‘yxatga kiritish haqida qaror qiling.")
    elif unread:
        _record(snapshot, device, control, "observed", f"Tasdiqlanmagan bilvosita hisob topilmadi, lekin ba’zi imtiyozli guruhlar o‘qilmadi yoki bu DC orqali o‘qib bo‘lmaydi ({_listed(unread, 4)}): "
                "ularning ichma-ich a’zolari ko‘rinmaydi. O‘tdi deb belgilanmadi.", criterion)
    elif skipped:
        _record(snapshot, device, control, "observed", f"Tasdiqlangan ro‘yxat ba’zi guruhlar uchun berilmagan: {len(set(skipped))} ta hisob solishtirilmadi. O‘tdi deb belgilanmadi.", criterion)
    else:
        _record(snapshot, device, control, "pass", ("Bilvosita a’zo bo‘lgan barcha hisoblar tasdiqlangan ro‘yxatda." if chains else "Bilvosita (ichma-ich) a’zolik topilmadi."), criterion)


def _service_accounts(snapshot, device, policy, rules):
    control = _control(device, "AD-021")
    approved = rules.get("approvedPrivileged")
    if control is None or approved is None:
        return
    details = control["evidence"]["details"]
    rows = details.get("privileged")
    unread = _unread(details)
    if not isinstance(rows, list) or details.get("privilegedCount") != len(rows) or (not rows and not unread):
        return  # nothing to compare (the control itself says why it was not a pass)
    bad, skipped, _compared = _unapproved(approved, rows, _netbios(device))
    criterion = _criterion(policy, {"approvedPrivileged": approved})
    if not bad and not skipped and unread:
        _record(snapshot, device, control, "observed", f"Tasdiqlanmagan imtiyozli xizmat hisobi topilmadi, lekin ba’zi imtiyozli guruhlar o‘qilmadi yoki bu DC orqali o‘qib bo‘lmaydi ({_listed(unread, 4)}); o‘tdi deb belgilanmadi.", criterion)
    elif bad:
        _record(snapshot, device, control, "finding", f"{len(bad)} ta xizmat hisobi imtiyozli guruhda va tasdiqlangan ro‘yxatda yo‘q: {_listed(bad)}.", criterion, "AD-POLICY-SERVICE-ADMIN",
                "Ortiqcha vakolatli xizmat hisobi", "Yuqori", f"Xizmat hisoblari ({_listed(bad)}) imtiyozli guruhdan chiqarilishi yoki kamroq huquqli hisob/gMSA bilan almashtirilishi mumkinligini tekshiring. Audit hisobni o‘zgartirmaydi.")
    elif skipped:
        _record(snapshot, device, control, "observed", f"{len(skipped)} ta imtiyozli xizmat hisobi uchun tegishli tasdiqlangan ro‘yxat berilmagan; o‘tdi deb belgilanmadi.", criterion)
    else:
        _record(snapshot, device, control, "pass", f"Imtiyozli guruhlardagi barcha {len(rows)} ta xizmat hisobi tasdiqlangan ro‘yxatda.", criterion)


# ---- inactivity ------------------------------------------------------------------------------------------------------

def _inactive_counts(snapshot, device, policy, rules, identifier, field, noun, code, title, severity):
    control = _control(device, identifier)
    days = rules.get(field)
    if control is None or days is None:
        return
    details = control["evidence"]["details"]
    aged = details.get("agedAtLeast")
    if not isinstance(aged, dict) or not isinstance(aged.get(str(days)), int) or not isinstance(details.get("unknown"), int) or not isinstance(details.get("enabled"), int):
        return
    count = aged[str(days)]
    candidates = [f"{row['sam']} ({row['days']} kun{', hech kirmagan' if row.get('never') else ''})" for row in details.get("oldest", [])
                  if isinstance(row, dict) and isinstance(row.get("days"), int) and row["days"] >= days]
    criterion = _criterion(policy, {field: days})
    if count:
        text = f"{count} ta faol {noun} hisobi {days} kundan ortiq tizimga kirmagan: {_listed(candidates, 6)}."
        if details["unknown"]:
            text += f" Yana {details['unknown']} ta hisobning faolligi noma’lum."
        _record(snapshot, device, control, "finding", text, criterion, code, title, severity,
                f"Hisoblarni tekshiring: kerak bo‘lmasa o‘chirib qo‘yish yoki o‘chirish haqida qaror qiling. lastLogonTimestamp 14 kungacha kechikadi. Audit hisobni o‘zgartirmaydi.")
    elif details["unknown"]:
        _record(snapshot, device, control, "observed", f"{days} kundan ortiq kirmagan faol {noun} hisobi topilmadi, lekin {details['unknown']} ta hisobning faolligi noma’lum. O‘tdi deb belgilanmadi.", criterion)
    elif not details["enabled"]:
        _record(snapshot, device, control, "observed", f"Faol {noun} hisobi topilmadi (hammasi o‘chirilgan yoki o‘qilmagan): tekshiriladigan hisob yo‘q. O‘tdi deb belgilanmadi.", criterion)
    else:
        _record(snapshot, device, control, "pass", f"Barcha {details['enabled']} ta faol {noun} hisobi oxirgi {days} kun ichida ishlatilgan.", criterion)


def _users(snapshot, device, policy, rules):
    _inactive_counts(snapshot, device, policy, rules, "AD-016", "inactiveUserDays", "foydalanuvchi", "AD-POLICY-INACTIVE-USERS", "Uzoq vaqt ishlatilmagan faol foydalanuvchi hisoblari", "O‘rta")


def _computers(snapshot, device, policy, rules):
    _inactive_counts(snapshot, device, policy, rules, "AD-017", "inactiveComputerDays", "kompyuter", "AD-POLICY-INACTIVE-COMPUTERS", "Uzoq vaqt ishlatilmagan faol kompyuter hisoblari", "Past")


def _admins(snapshot, device, policy, rules):
    control = _control(device, "AD-018")
    days = rules.get("inactiveAdminDays")
    if control is None or days is None:
        return
    details = control["evidence"]["details"]
    rows = details.get("admins")
    if not isinstance(rows, list) or details.get("enabledAdmins") != len(rows) or not isinstance(details.get("unknownActivity"), int):
        return
    unread = _unread(details)
    old = [row for row in rows if isinstance(row.get("days"), int) and row["days"] >= days]
    criterion = _criterion(policy, {"inactiveAdminDays": days})
    if old:
        _record(snapshot, device, control, "finding", f"{len(old)} ta faol imtiyozli hisob {days} kundan beri tizimga kirmagan: "
                + _listed([f"{row['sam']} ({row['days']} kun, {', '.join(row.get('groups', [])[:2])})" for row in sorted(old, key=lambda row: -row["days"])]) + ".", criterion,
                "AD-POLICY-INACTIVE-ADMINS", "Uzoq vaqt ishlatilmagan imtiyozli hisob", "Yuqori",
                "Imtiyozli hisobni o‘chirib qo‘yish yoki imtiyozli guruhdan chiqarish haqida qaror qiling: ishlatilmayotgan administrator hisobi hujumchi uchun qulay nishon. Audit hisobni o‘zgartirmaydi.")
    elif details["unknownActivity"]:
        _record(snapshot, device, control, "observed", f"{days} kundan beri kirmagan imtiyozli hisob topilmadi, lekin {details['unknownActivity']} tasining oxirgi kirish vaqti noma’lum. O‘tdi deb belgilanmadi.", criterion)
    elif unread:
        _record(snapshot, device, control, "observed", f"{days} kundan beri kirmagan imtiyozli hisob topilmadi, lekin ba’zi imtiyozli guruhlar o‘qilmadi yoki bu DC orqali o‘qib bo‘lmaydi ({_listed(unread, 4)}); o‘tdi deb belgilanmadi.", criterion)
    elif not rows:
        _record(snapshot, device, control, "observed", "Faol imtiyozli foydalanuvchi topilmadi: bunday bo‘lmaydi, a’zolar ko‘rinmayotgan bo‘lishi mumkin. O‘tdi deb belgilanmadi.", criterion)
    else:
        _record(snapshot, device, control, "pass", f"Barcha {len(rows)} ta faol imtiyozli foydalanuvchi oxirgi {days} kun ichida tizimga kirgan.", criterion)


# ---- delegation and the approved list ---------------------------------------------------------------------------------

def _delegation(snapshot, device, policy, rules):
    control = _control(device, "AD-023")
    approved = rules.get("approvedDelegates")
    if control is None or approved is None:
        return
    details = control["evidence"]["details"]
    rows = details.get("delegations")
    if not isinstance(rows, list) or details.get("delegationCount") != len(rows):
        return
    names = _names(approved)
    bad = [f"{row.get('name') or row.get('sid')} → {row.get('ou')}" for row in rows if not ({str(row.get('name') or '').casefold(), str(row.get('sid') or '').casefold()} & names)]
    criterion = _criterion(policy, {"approvedDelegates": list(approved)})
    if bad:
        _record(snapshot, device, control, "finding", f"{len(bad)} ta delegatsiya tasdiqlangan ro‘yxatda yo‘q: {_listed(bad)}.", criterion, "AD-POLICY-DELEGATE-UNAPPROVED",
                "Tasdiqlanmagan OU delegatsiyasi", "Yuqori", "Delegatsiyani tekshiring: kerak bo‘lsa tasdiqlangan ro‘yxatga kiriting, aks holda ruxsatni olib tashlash haqida qaror qiling. Audit ruxsatni o‘zgartirmaydi.")
    else:
        _record(snapshot, device, control, "pass", f"Barcha {len(rows)} ta OU delegatsiyasi tasdiqlangan ro‘yxatdagi hisoblarga berilgan.", criterion)


def _authorities(snapshot, device, policy, rules):
    control = _control(device, "AD-024")
    approved, delegates = rules.get("approvedPrivileged"), rules.get("approvedDelegates")
    if control is None or (approved is None and delegates is None):
        return
    details = control["evidence"]["details"]
    principals = details.get("principals")
    if not isinstance(principals, list) or details.get("principalCount") != len(principals):
        return
    bad, skipped, compared = _unapproved(approved, principals, _netbios(device)) if approved is not None else ([], [item.get("sam") or "?" for item in principals], 0)
    unapproved_delegates, delegates_compared = [], False
    if delegates is not None and details.get("delegationRead") and isinstance(details.get("delegates"), list) and details.get("delegationCount") == len(details["delegates"]):
        names = _names(delegates)
        delegates_compared = True
        unapproved_delegates = [f"{row.get('name') or row.get('sid')} → {row.get('ou')}" for row in details["delegates"]
                                if not ({str(row.get('name') or row.get('sid') or '').casefold(), str(row.get('sid') or '').casefold()} & names)]
    criterion = _criterion(policy, {key: value for key, value in (("approvedPrivileged", approved), ("approvedDelegates", delegates)) if value is not None})
    # The delegate list is compared whenever the policy has one; a delegation that was not read (denied, truncated, damaged) can not be
    # called compliant. Without a delegate list the delegation part is simply not part of the comparison.
    delegate_ok = delegates_compared if delegates is not None else not details.get("delegationRead")
    unread = _unread(details)
    unread_groups = bool(unread)
    if bad or unapproved_delegates:
        parts = []
        if bad:
            parts.append(f"{len(bad)} ta imtiyozli hisob: {_listed(bad)}")
        if unapproved_delegates:
            parts.append(f"{len(unapproved_delegates)} ta OU delegatsiyasi: {_listed(unapproved_delegates)}")
        _record(snapshot, device, control, "finding", "Tashkilotning tasdiqlangan vakolatlar ro‘yxatiga mos kelmaydi: " + "; ".join(parts) + ".", criterion, "AD-POLICY-UNAPPROVED-AUTHORITY",
                "Tasdiqlangan vakolatlar ro‘yxatiga nomuvofiq hisob yoki delegatsiya", "Yuqori",
                "Nomuvofiq hisob yoki delegatsiyalarni tekshiring: tasdiqlangan ro‘yxatni yangilang yoki ortiqcha huquqlarni olib tashlash haqida qaror qiling. Audit hech narsani o‘zgartirmaydi.")
    elif principals and not skipped and compared == len(principals) and delegate_ok and not unread_groups:
        _record(snapshot, device, control, "pass", f"Barcha {compared} ta imtiyozli hisob" + (" va barcha OU delegatsiyalari" if delegates_compared else "")
                + " tashkilotning tasdiqlangan ro‘yxatida.", criterion)
    else:
        why = []
        if approved is None:
            why.append("imtiyozli guruhlar uchun ro‘yxat berilmagan")
        elif skipped:
            why.append(f"{len(skipped)} ta hisob uchun tegishli ro‘yxat yo‘q")
        if delegates is not None and not delegates_compared:
            why.append("OU delegatsiyalari o‘qilmadi yoki to‘liq emas, shu sababli tasdiqlangan delegatlar ro‘yxati solishtirilmadi")
        elif delegates is None and details.get("delegationRead"):
            why.append("OU delegatsiyalari uchun ro‘yxat berilmagan")
        if unread_groups:
            why.append(f"o‘qilmagan yoki bu DC orqali o‘qib bo‘lmaydigan guruhlar bor: {_listed(unread, 4)}")
        if not principals:
            why.append("imtiyozli hisob topilmadi")
        _record(snapshot, device, control, "observed", f"Tasdiqlangan ro‘yxat bilan taqqoslash to‘liq emas ({'; '.join(why)}); o‘tdi deb belgilanmadi. "
                f"Taqqoslangan hisoblar: {compared}/{len(principals)}.", criterion)


_STEPS = ((_levels, ("AD-002",)), (_controllers, ("AD-003",)), (_trusts, ("AD-006",)), (_excess, ("AD-011",)), (_indirect, ("AD-015",)), (_users, ("AD-016",)),
          (_computers, ("AD-017",)), (_admins, ("AD-018",)), (_service_accounts, ("AD-021",)), (_delegation, ("AD-023",)), (_authorities, ("AD-024",)))
_GROUP_STEPS = (("AD-012", "domainAdmins"), ("AD-013", "enterpriseAdmins"), ("AD-014", "schemaAdmins"))
_STEP_ERRORS = (TypeError, AttributeError, KeyError, ValueError, IndexError, ArithmeticError)


def _safely(snapshot, device, identifiers, step, *arguments):
    """One policy step. Derived evidence of an unexpected shape (a damaged or tampered snapshot whose hash was recomputed) must not stop the result from being
    read: the controls of the step then have no verdict (``not_checked``) and any finding the step had already added is taken back."""
    counts = (len(snapshot["findings"]) if isinstance(snapshot.get("findings"), list) else 0, len(device["findings"]) if isinstance(device.get("findings"), list) else 0)
    try:
        step(*arguments)
    except _STEP_ERRORS:
        if isinstance(snapshot.get("findings"), list):
            del snapshot["findings"][counts[0]:]
        if isinstance(device.get("findings"), list):
            del device["findings"][counts[1]:]
        for identifier in identifiers:
            for item in [item for item in device.get("checks", []) if isinstance(item, dict) and item.get("id") == identifier]:
                item.update(status="not_checked", outcome="not_checked", reason="Saqlangan dalilning shakli kutilganidan farq qiladi; tashkilot siyosati bilan solishtirilmadi.")
                item.pop("policyCriterion", None)


def apply_ad_policy(snapshot, policy):
    if snapshot.get("demo") or snapshot.get("source") != "network":
        return
    rules = _usable(policy.get("adPolicy"))
    found = security.limits(policy)  # the platform thresholds that also judge the password policy (AD-025, AD-027, AD-029, AD-031)
    if rules is None and not found:
        return
    for device in snapshot.get("devices", []):
        if rules is not None:
            for step, identifiers in _STEPS:
                _safely(snapshot, device, identifiers, step, snapshot, device, policy, rules)
            for identifier, key in _GROUP_STEPS:
                _safely(snapshot, device, (identifier,), _group_control, snapshot, device, policy, rules, identifier, key)
        for step, identifiers in security.STEPS:
            _safely(snapshot, device, identifiers, step, snapshot, device, policy, rules or {}, found)
