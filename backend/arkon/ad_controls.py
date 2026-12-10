"""AD-001 ... AD-044 judged from the directory evidence already stored for one domain controller (TZ sections 7 and 8).

``ad_directory`` reads the directory through one verified, read-only LDAPS connection and stores raw ``AD-DIR-*`` checks. This module opens
no connection and asks nothing: it reads those checks (and, for AD-005, AD-009 and AD-010, the Windows checks of the same device) and
writes one derived check per control. A derived check names the raw checks it was read from by SHA-256, the way the Windows, Linux and
camera controls do.

Rules shared by every control:

* A source is used only when exactly one check of its id exists, its evidence has the directory method and it is complete. A missing,
  denied, truncated, damaged or duplicated source leaves the control ``not_checked`` (or the source's own ``permission_denied`` /
  ``error``); it is never a pass. A violation found in a truncated list is still a finding and says that the list is incomplete.
* Membership of a privileged group is not a finding by itself. Without an organisation-approved list the control is ``observed`` and
  shows who is in the group, directly and through nested groups; ``ad_org_policy`` applies the list (and the thresholds) each time the audit result is saved (``analysis.enrich``).
* Account facts (last logon, account flags) come from attributes the directory replicates lazily: ``lastLogonTimestamp`` lags by up to
  14 days, so inactivity below 30 days is never judged.
* Numbers shown to the administrator are counted from what was read; nothing is estimated.
"""
from __future__ import annotations

from collections import namedtuple
from datetime import date, datetime, timezone
import re

from . import ad_values as v
from .ad_directory import EDGES, METHOD as RAW_METHOD, NEVER_EMPTY, PRIVILEGED, SECTION_IDS, membership_proven
from . import ad_directory_controls, ad_host_controls, ad_password_controls
from .camera_controls import single, unavailable
from .network import check, evidence, finding

DERIVED_METHOD = "ad_control_analysis"
DEFAULT_INACTIVE_DAYS = 90
STALE_REPLICATION_HOURS = 24
LISTED = 8
TITLES = {
    "AD-001": "Domen nomi va infratuzilmasi", "AD-002": "Forest va domen funksional darajalari", "AD-003": "Domen kontrollerlari ro‘yxati",
    "AD-004": "FSMO rollari", "AD-005": "Kontroller operatsion tizimi va versiyasi", "AD-006": "Domenlararo ishonch munosabatlari",
    "AD-007": "Replikatsiya holati", "AD-008": "DNS konfiguratsiyasi", "AD-009": "Vaqt sinxronizatsiyasi",
    "AD-010": "Kontrollerlarning xavfsizlik yangilanishlari", "AD-011": "Ortiqcha administrator huquqlari", "AD-012": "Domain Admins guruhi a’zolari",
    "AD-013": "Enterprise Admins guruhi a’zolari", "AD-014": "Schema Admins guruhi a’zolari", "AD-015": "Bilvosita olingan administrator huquqlari",
    "AD-016": "Faol bo‘lmagan foydalanuvchilar", "AD-017": "Faol bo‘lmagan kompyuter hisoblari", "AD-018": "Faol bo‘lmagan administratorlar",
    "AD-019": "Muddati cheklanmagan parollar", "AD-020": "Siyosatga zid hisob sozlamalari", "AD-021": "Ortiqcha vakolatli xizmat hisoblari",
    "AD-022": "Takrorlangan yoki eskirgan hisoblar", "AD-023": "Delegatsiya qilingan huquqlar", "AD-024": "Tasdiqlangan vakolatlar ro‘yxatiga nomuvofiqlik",
}
TITLES = dict(sorted({**TITLES, **ad_password_controls.TITLES, **ad_host_controls.TITLES, **ad_directory_controls.TITLES}.items()))
CONTROL_IDS = tuple(TITLES)
RAW_IDS = frozenset(SECTION_IDS)
ROLE_LABELS = {"pdc": "PDC emulator", "rid": "RID master", "infrastructure": "Infrastructure master", "naming": "Domain naming master", "schema": "Schema master"}
DIRECTIONS = {0: "o‘chirilgan", 1: "kiruvchi", 2: "chiquvchi", 3: "ikki tomonlama"}
Section = namedtuple("Section", "details item")


def listed(values, limit=LISTED):
    values = [str(value) for value in values]
    return ", ".join(values[:limit]) + (f" va yana {len(values) - limit} ta" if len(values) > limit else "")


class Context:
    def __init__(self, ip: str, checks: list, knowledge, today: date):
        self.ip, self.checks, self.knowledge, self.today = ip, checks, knowledge, today
        self.moment = datetime(today.year, today.month, today.day, 12, tzinfo=timezone.utc)
        self.results: list[dict] = []
        self.findings: list[dict] = []

    def derive(self, identifier, outcome, reason, sources=(), details=None):
        refs = []
        for item in sources:
            ref = {"checkId": item["id"], "sha256": (item.get("evidence") or {}).get("sha256")}
            if ref["sha256"] and ref not in refs:
                refs.append(ref)
        if not refs:
            item = check(identifier, TITLES[identifier], outcome, reason=reason)
        else:
            item = check(identifier, TITLES[identifier], outcome,
                         evidence(DERIVED_METHOD, self.ip, {"control": identifier, "sources": refs, **(details or {})}), reason)
        item["port"] = 0
        self.results.append(item)
        return item

    def add_finding(self, identifier, title, severity, item, recommendation, confidence="confirmed"):
        record = finding(self.ip, 0, identifier, title, severity, item["evidence"], recommendation, confidence)
        self.findings.append(record)
        return record

    def section(self, identifier):
        """The stored section of one raw check (details, check); None unless exactly one directory check of that id has well-formed evidence."""
        item = single(self.checks, identifier)
        proof = item.get("evidence") if item else None
        details = proof.get("details") if isinstance(proof, dict) else None
        if (item is None or not isinstance(proof, dict) or proof.get("method") != RAW_METHOD or proof.get("source") != "network"
                or not isinstance(details, dict) or details.get("section") != identifier or type(details.get("complete")) is not bool):
            return None
        return Section(details, item)

    def complete(self, identifier):
        """The section when it was read completely (outcome observed, nothing truncated); None otherwise."""
        found = self.section(identifier)
        return found if found is not None and found.item.get("outcome") == "observed" and found.details["complete"] else None

    def unusable(self, control, identifier, what):
        outcome, reason = unavailable(self.checks, identifier, what)
        item = single(self.checks, identifier)
        return self.derive(control, outcome, reason, [item] if item and item.get("evidence") else [])

    def result(self, identifier):
        """The derived result already produced for ``identifier`` in this run; None unless there is exactly one."""
        found = [item for item in self.results if item.get("id") == identifier]
        return found[0] if len(found) == 1 else None

    def held(self, *identifiers):
        """True when the stored raw check or the derived result of one of ``identifiers`` already carries a finding.

        A cause that is already recorded there is not written a second time as a finding of another control (the result then names the other check)."""
        for identifier in identifiers:
            item = self.result(identifier) or single(self.checks, identifier)
            if item is not None and item.get("outcome") == "finding":
                return True
        return False


# ---- helpers over the stored sections --------------------------------------------------------------------------------

def _build(version):
    found = re.fullmatch(r"\s*([0-9]{1,2})\.([0-9]{1,2}) \(([0-9]{1,6})\)\s*", version) if isinstance(version, str) else None
    return f"{found.group(1)}.{found.group(2)}.{found.group(3)}" if found else None


def _enabled(uac):
    return type(uac) is int and not uac & v.ACCOUNTDISABLE


def _dc_table(ctx):
    """(rows, mismatches, sources, complete) merging the DC computer accounts with the directory service agents; None without the DC accounts."""
    accounts = ctx.complete("AD-DIR-DCS")
    if accounts is None:
        return None
    sites = ctx.complete("AD-DIR-SITES")
    agents = {v.dn_key(item["computer"]): item for item in sites.details["dsas"] if item.get("computer") and v.dn_key(item["computer"])} if sites else {}
    rows, seen = [], set()
    for dc in accounts.details["dcs"]:
        key = v.dn_key(dc["dn"])
        agent = agents.get(key)
        seen.add(key)
        days = v.age_days(v.parse_iso(dc.get("lastLogon")), ctx.moment) if dc.get("lastLogon") else None
        rows.append({"name": dc.get("dns") or dc["sam"].rstrip("$"), "sam": dc["sam"], "dn": dc["dn"], "os": dc.get("os"), "osVersion": dc.get("osVersion"),
                     "rodc": dc["rodc"], "disabled": dc["disabled"], "site": agent["site"] if agent else None, "gc": agent["gc"] if agent else None,
                     "agent": agent is not None if sites else None, "lastLogonDays": days})
    mismatches = []
    if sites:
        mismatches += [f"{row['name']}: kompyuter hisobi bor, lekin saytlarda nTDSDSA yozuvi yo‘q (tozalanmagan DC obyekti bo‘lishi mumkin)" for row in rows if row["agent"] is False]
        mismatches += [f"{agent.get('dns') or agent['server']}: nTDSDSA yozuvi bor, lekin domen kontrolleri hisobi topilmadi" for key, agent in agents.items() if key not in seen]
        mismatches += [f"{item.get('dns') or item['server']}: serverReference yo‘q, DC hisobiga bog‘lab bo‘lmadi" for item in sites.details["dsas"] if not item.get("computer")]
    sources = [accounts.item] + ([sites.item] if sites else [])
    return rows, mismatches, sources, sites is not None


def _groups(ctx):
    """(Section, {key: group}) of the privileged-group section when complete; None otherwise."""
    found = ctx.complete("AD-DIR-PRIVILEGED")
    return (found, {item["key"]: item for item in found.details["groups"]}) if found else None


def _principals(groups, keys=None):
    """{identity: record} of the accounts that hold the listed groups (every group when ``keys`` is None), nested membership included."""
    result = {}
    for key, group in groups.items():
        if keys is not None and key not in keys or not group.get("applicable") or not group.get("found"):
            continue
        for member in group["members"]:
            if member["kind"] == "group":
                continue
            identity = member.get("sid") or member.get("dn") or member.get("sam")
            record = result.setdefault(identity, {"sam": member.get("sam"), "sid": member.get("sid"), "kind": member["kind"], "uac": member.get("uac"),
                                                  "days": member.get("days"), "never": member.get("never"), "service": member.get("service"), "groups": []})
            direct = len(member["path"]) == 1
            chain = [member.get("sam") or "?"] + list(reversed(member["path"]))
            record["groups"].append({"key": key, "label": group["label"], "direct": direct, "chain": chain})
    return result


def _public(record):
    return {"sam": record["sam"], "sid": record["sid"], "kind": record["kind"], "enabled": _enabled(record["uac"]) if record["uac"] is not None else None,
            "service": bool(record["service"]), "days": record["days"], "groups": [{"key": item["key"], "label": item["label"], "direct": item["direct"], "chain": item["chain"]} for item in record["groups"]]}


def _broad_members(groups, keys=None):
    """{sid: {"sam", "groups"}} of the members (accounts and nested groups) that stand for nearly every account, in the listed privileged groups."""
    result = {}
    for key, group in groups.items():
        if keys is not None and key not in keys or not group.get("applicable") or not group.get("found"):
            continue
        for member in group["members"]:
            sid = member.get("sid")
            if sid and v.is_broad(sid):
                record = result.setdefault(sid, {"sam": member.get("sam") or sid, "groups": []})
                if group["label"] not in record["groups"]:
                    record["groups"].append(group["label"])
    return result


def _open_groups(groups):
    """Labels of the applicable privileged groups that were not read completely, a supplementary group the directory did not return included.

    No control passes on the strength of groups it did not read: such a group keeps the control at ``observed`` (and out of the policy comparison)."""
    return [item["label"] for item in groups.values() if item.get("applicable") and not item["complete"]]


def _remote_groups(groups):
    """Labels of the groups that live in the forest root domain and so are not readable through this (child) domain's controller."""
    return [item["label"] for item in groups.values() if not item.get("applicable")]


def _unread_groups(groups):
    """Labels of every privileged group this result does not cover: read incompletely here, or living in the forest root domain and so not readable through this
    (child) domain's controller. A control that depends on the whole set of privileged groups never passes while this list is not empty."""
    return _open_groups(groups) + _remote_groups(groups)


def _open_note(open_groups, remote=()):
    note = f" To‘liq o‘qilmagan guruhlar (ularsiz «o‘tdi» berilmaydi): {listed(open_groups)}." if open_groups else ""
    if remote:
        note += (f" Forest ildiz domenida bo‘lgani uchun bu DC orqali o‘qilmaydigan guruhlar: {listed(remote)}. Ular ildiz domen kontrolleri audit qilinganda alohida o‘qiladi; "
                 "shu sababli bu natija ularni qamramaydi va «o‘tdi» berilmaydi.")
    return note


def _incomplete_note(*parts):
    return " ".join(f"{name} to‘liq o‘qilmadi." for name, section in parts if section is None)


# ---- AD-001 ... AD-004 -----------------------------------------------------------------------------------------------

def infrastructure(ctx):
    root, domain = ctx.complete("AD-DIR-ROOT"), ctx.complete("AD-DIR-DOMAIN")
    if root is None:
        return ctx.unusable("AD-001", "AD-DIR-ROOT", "Katalog xizmati metama’lumoti")
    if domain is None:
        return ctx.unusable("AD-001", "AD-DIR-DOMAIN", "Domen obyekti")
    partitions, sites, accounts = ctx.complete("AD-DIR-PARTITIONS"), ctx.complete("AD-DIR-SITES"), ctx.complete("AD-DIR-DCS")
    name = domain.details["dnsName"]
    forest_root = v.dn_domain(root.details["rootDomainNamingContext"]) if root.details.get("rootDomainNamingContext") else None
    netbios = next((item["netbios"] for item in partitions.details["domains"] if item["nc"] and v.dn_key(item["nc"]) == v.dn_key(domain.details["dn"])), None) if partitions else None
    details = {"domain": name, "netbios": netbios, "domainSid": domain.details["sid"], "forestRoot": forest_root, "isForestRoot": forest_root == name if forest_root else None,
               "forestDomains": [item["dnsRoot"] for item in partitions.details["domains"]] if partitions else None,
               "sites": sites.details["sites"] if sites else None, "dcCount": len(accounts.details["dcs"]) if accounts else None,
               "rodcCount": sum(1 for item in accounts.details["dcs"] if item["rodc"]) if accounts else None,
               "gcCount": sum(1 for item in sites.details["dsas"] if item["gc"]) if sites else None, "answeredBy": root.details.get("dnsHostName")}
    sources = [root.item, domain.item] + [item.item for item in (partitions, sites, accounts) if item]
    text = f"Domen {name}" + (f" (NetBIOS: {netbios})" if netbios else "") + (f"; forest ildizi {forest_root}" if forest_root else "") + "."
    if details["dcCount"] is not None:
        text += f" {details['dcCount']} ta domen kontrolleri" + (f" (shundan {details['rodcCount']} tasi faqat o‘qiydigan)" if details["rodcCount"] else "")
        text += f", {details['gcCount']} ta global katalog" if details["gcCount"] is not None else ""
        text += "."
    if details["sites"] is not None:
        text += f" Saytlar: {listed(details['sites'])}."
    if details["forestDomains"] is not None and len(details["forestDomains"]) > 1:
        text += f" Forestdagi domenlar: {listed(details['forestDomains'])}."
    unread = _incomplete_note(("Forest domenlari", partitions), ("Saytlar", sites), ("DC hisoblari", accounts))
    return ctx.derive("AD-001", "observed", text + (" " + unread if unread else "") + " Faqat shu DC ko‘rgan katalog ma’lumoti.", sources, details)


def functional_levels(ctx):
    root = ctx.complete("AD-DIR-ROOT")
    if root is None:
        return ctx.unusable("AD-002", "AD-DIR-ROOT", "Katalog xizmati metama’lumoti")
    d = root.details
    levels = {"domain": d.get("domainFunctionality"), "forest": d.get("forestFunctionality"), "domainController": d.get("domainControllerFunctionality")}
    if type(levels["domain"]) is not int or type(levels["forest"]) is not int:
        return ctx.derive("AD-002", "not_checked", "RootDSE da domen yoki forest funksional darajasi yo‘q yoki yaroqsiz.", [root.item], {"levels": levels})
    details = {"levels": levels, "names": {key: v.level_name(value) for key, value in levels.items() if type(value) is int}, "policyApplied": False}
    text = (f"Domen funksional darajasi: {details['names']['domain']} ({levels['domain']}); forest: {details['names']['forest']} ({levels['forest']})."
            + (f" Javob bergan DC darajasi: {details['names']['domainController']} ({levels['domainController']})." if type(levels["domainController"]) is int else "")
            + " Tashkilotning minimal darajasi (Sozlamalar › Siyosat › Active Directory) berilmaguncha daraja baholanmaydi.")
    return ctx.derive("AD-002", "observed", text, [root.item], details)


def domain_controllers(ctx):
    table = _dc_table(ctx)
    if table is None:
        return ctx.unusable("AD-003", "AD-DIR-DCS", "Domen kontroller hisoblari")
    rows, mismatches, sources, with_sites = table
    details = {"dcs": rows[:100], "count": len(rows), "rodcCount": sum(1 for row in rows if row["rodc"]), "gcCount": sum(1 for row in rows if row["gc"]) if with_sites else None,
               "sitesRead": with_sites, "mismatches": mismatches[:20], "policyApplied": False}
    text = f"{len(rows)} ta domen kontrolleri: {listed([row['name'] for row in rows])}."
    if not with_sites:
        text += " Saytlar va global katalog holati o‘qilmadi."
    if mismatches:
        text += " Nomuvofiqlik: " + "; ".join(mismatches[:3]) + "."
        return ctx.derive("AD-003", "tentative", text + " Bu tozalanmagan yoki buzilgan DC obyekti belgisi bo‘lishi mumkin; qo‘lda tasdiqlang.", sources, details)
    if not rows:
        return ctx.derive("AD-003", "not_checked", "Domen kontroller hisobi topilmadi (so‘rov bo‘sh natija qaytardi); bu domenda DC yo‘qligini bildirmaydi.", sources, details)
    return ctx.derive("AD-003", "observed", text + " Tashkilotning tasdiqlangan DC ro‘yxati (Sozlamalar › Siyosat) berilmaguncha ro‘yxat baholanmaydi.", sources, details)


def fsmo_roles(ctx):
    roles = ctx.complete("AD-DIR-FSMO")
    if roles is None:
        return ctx.unusable("AD-004", "AD-DIR-FSMO", "FSMO rollari egalari")
    sites = ctx.complete("AD-DIR-SITES")
    agents = {v.dn_key(item["ntds"]): item for item in sites.details["dsas"]} if sites else {}
    rows, orphans = [], []
    for role, owner in roles.details["roles"].items():
        agent = agents.get(v.dn_key(owner)) if sites else None
        row = {"role": role, "label": ROLE_LABELS[role], "ownerNtds": owner, "server": agent["dns"] or agent["server"] if agent else None,
               "site": agent["site"] if agent else None, "known": agent is not None if sites else None}
        rows.append(row)
        if sites and agent is None:
            orphans.append(ROLE_LABELS[role])
    holders = sorted({row["server"] for row in rows if row["server"]})
    details = {"roles": rows, "holders": holders, "sitesRead": sites is not None}
    sources = [roles.item] + ([sites.item] if sites else [])
    if orphans:
        item = ctx.derive("AD-004", "finding", "FSMO roli mavjud bo‘lmagan DCga ko‘rsatadi: " + ", ".join(orphans) + ". Rol egasi saytlar ro‘yxatidagi hech bir katalog nusxasiga mos kelmadi "
                          "(DC olib tashlangan yoki metama’lumot tozalanmagan).", sources, details)
        ctx.add_finding("AD-004", "FSMO roli mavjud bo‘lmagan domen kontrolleriga biriktirilgan", "Yuqori", item,
                        "Rolni mavjud DCga ko‘chirish (yoki, DC qaytmasa, egallash) va eski DC metama’lumotini tozalash haqida qaror qiling. Audit rollarni o‘zgartirmaydi.")
        return item
    where = ("; ".join(f"{row['label']}: {row['server']}" for row in rows) if sites else "; ".join(f"{row['label']}: {v.dn_rdn(row['ownerNtds'], 1)[1] if v.dn_rdn(row['ownerNtds'], 1) else '?'}" for row in rows))
    if not sites:
        return ctx.derive("AD-004", "observed", f"FSMO rollari egalari o‘qildi ({where}), lekin saytlar ro‘yxati to‘liq o‘qilmagani uchun egalarning mavjudligi tasdiqlanmadi.", sources, details)
    accounts = ctx.complete("AD-DIR-DCS")
    note = " Barcha 5 rol bitta DCda." if len(holders) == 1 and accounts and len(accounts.details["dcs"]) > 1 else ""
    return ctx.derive("AD-004", "pass", f"Barcha 5 FSMO roli mavjud domen kontrollerlarida: {where}.{note} Rollarning ishlashi (javob berishi) alohida tekshirilmadi.", sources, details)


# ---- AD-005 ... AD-010 -----------------------------------------------------------------------------------------------

def _lookup(ctx, name, *args):
    function = getattr(ctx.knowledge, name, None)
    if function is None:
        return None, ("not_checked", "Faol imzolangan oflayn bilim bazasi (Windows yozuvlari) mavjud emas; qo‘llab-quvvatlash holati baholanmadi.")
    try:
        return function(*args), None
    except Exception:
        return None, ("error", "Bilim bazasini tekshirishda xato; holat tasdiqlanmadi.")


def operating_systems(ctx):
    table = _dc_table(ctx)
    if table is None:
        return ctx.unusable("AD-005", "AD-DIR-DCS", "Domen kontroller hisoblari")
    rows, _mismatches, sources, _sites = table
    if not rows:
        return ctx.derive("AD-005", "not_checked", "Domen kontroller hisobi topilmadi; operatsion tizim baholanmadi.", sources)
    result, expired, unknown, supported = [], [], [], []
    for row in rows:
        caption, build = row["os"], _build(row["osVersion"])
        entry = {"name": row["name"], "os": caption, "version": row["osVersion"], "build": build, "status": "unknown"}
        if caption and build:
            record, failure = _lookup(ctx, "windows_lifecycle_for", build, caption)
            if record:
                end = date.fromisoformat(record["endOfSupport"])
                entry.update(product=record["product"], endOfSupport=record["endOfSupport"], recordSource=record["source"],
                             knowledgeSequence=record.get("knowledgeSequence"), knowledgeSha256=record.get("knowledgeSha256"))
                entry["status"] = "expired" if ctx.today > end else "supported"
        {"expired": expired, "supported": supported}.get(entry["status"], unknown).append(entry)
        result.append(entry)
    details = {"dcs": result, "evaluatedOn": ctx.today.isoformat()}
    shown = listed([f"{item['name']}: {item['os'] or 'noma’lum OT'}" for item in result], 6)
    if expired:
        item = ctx.derive("AD-005", "finding", f"{len(expired)} ta domen kontrollerining operatsion tizimi ishlab chiqaruvchi qo‘llab-quvvatlashidan chiqqan (imzolangan baza): "
                          + listed([f"{entry['name']} — {entry['product']} ({entry['endOfSupport']})" for entry in expired]) + ".", sources, details)
        ctx.add_finding("AD-005", "Domen kontrolleri qo‘llab-quvvatlanmaydigan Windows Serverda ishlaydi", "Yuqori", item,
                        "Kontrollerni qo‘llab-quvvatlanadigan Windows Server versiyasiga o‘tkazish rejasini tuzing. Audit hech narsani o‘zgartirmaydi.")
        return item
    if unknown:
        return ctx.derive("AD-005", "observed", f"Domen kontrollerlari: {shown}. {len(unknown)} tasi uchun qo‘llab-quvvatlash muddati aniqlanmadi (OT nomi yoki build yo‘q, "
                          "imzolangan bazada yozuv yo‘q yoki baza mavjud emas), shu sababli o‘tdi deb belgilanmadi.", sources, details)
    return ctx.derive("AD-005", "pass", f"Barcha {len(result)} ta domen kontrollerining operatsion tizimi imzolangan baza bo‘yicha qo‘llab-quvvatlash muddati ichida: {shown}. "
                      "Bu yangilanishlar o‘rnatilganini bildirmaydi (AD-010).", sources, details)


def _trust_class(row):
    attributes = row.get("attributes") or 0
    if row["type"] == 3:
        return "realm"
    if attributes & v.TRUST_FOREST_TRANSITIVE:
        return "forest"
    if attributes & v.TRUST_WITHIN_FOREST:
        return "within_forest"
    return "external"


def trusts(ctx):
    found = ctx.complete("AD-DIR-TRUSTS")
    if found is None:
        return ctx.unusable("AD-006", "AD-DIR-TRUSTS", "Domen trust obyektlari")
    rows = []
    for row in found.details["trusts"]:
        if row["attributes"] is None:
            return ctx.derive("AD-006", "not_checked", f"«{row['partner']}» trustining trustAttributes qiymati yaroqsiz; trust baholanmadi.", [found.item])
        kind, attributes = _trust_class(row), row["attributes"]
        # SID filtering protects the domain that lets the partner's accounts in: a trust this domain has with the partner as trusted domain
        # (direction "kiruvchi", 1) brings no foreign SIDs here, so the flag is not applicable to it.
        filtered = bool(attributes & v.TRUST_QUARANTINED_DOMAIN) if kind == "external" and row["direction"] in (2, 3) else None
        rows.append({"partner": row["partner"], "flat": row.get("flat"), "direction": DIRECTIONS.get(row["direction"]), "directionCode": row["direction"], "type": row["type"],
                     "class": kind, "attributes": attributes, "sidFiltering": filtered,
                     "selectiveAuthentication": bool(attributes & v.TRUST_CROSS_ORGANIZATION), "changed": row.get("changed")})
    details = {"trusts": rows, "count": len(rows), "policyApplied": False}
    weak = [row for row in rows if row["class"] == "external" and row["sidFiltering"] is False and row["directionCode"] in (2, 3)]
    legacy = [row for row in rows if row["type"] == 1 and row["directionCode"] != 0]
    if weak or legacy:
        names = [row["partner"] for row in weak]
        text = (f"{len(weak)} ta tashqi trustda SID filtrlash (karantin) yoqilmagan: {listed(names)}. Bunda ishonilgan domen SID tarixi orqali ortiqcha huquq bera oladi. " if weak else "")
        text += (f"{len(legacy)} ta eski (NT turidagi) trust bor: {listed([row['partner'] for row in legacy])}. " if legacy else "")
        item = ctx.derive("AD-006", "finding", text.strip(), [found.item], details)
        ctx.add_finding("AD-006", "Domenlararo trustda SID filtrlash o‘chirilgan yoki eski turdagi trust bor", "Yuqori" if weak else "O‘rta", item,
                        "Trust kerak bo‘lsa SID filtrlashni yoqish (netdom trust ... /quarantine) va selektiv autentifikatsiyani ko‘rib chiqing; kerak bo‘lmasa trustni olib tashlang. "
                        "Audit trust sozlamasini o‘zgartirmaydi.")
        return item
    if not rows:
        return ctx.derive("AD-006", "pass", "Bu domenda trust obyekti yo‘q (CN=System konteyneri o‘qildi; shu hisob va shu DC ko‘rgan trustedDomain yozuvlari bo‘yicha).", [found.item], details)
    text = "; ".join(f"{row['partner']} ({row['class']}, {row['direction']})" for row in rows[:LISTED])
    return ctx.derive("AD-006", "observed", f"{len(rows)} ta trust: {text}. Tashkilotning tasdiqlangan trustlar ro‘yxati (Sozlamalar › Siyosat) berilmaguncha trust tasdiqlangan deb baholanmaydi. "
                      "Forest trustlarida SID filtrlash holati trustAttributes dan aniq o‘qilmaydi; faqat kiruvchi (bu domen ishonilgan tomon) trustda SID filtrlash bu domen uchun qo‘llanilmaydi.", [found.item], details)


def replication(ctx):
    found = ctx.section("AD-DIR-REPLICATION")
    if found is None:
        return ctx.unusable("AD-007", "AD-DIR-REPLICATION", "Replikatsiya holati")
    neighbors = found.details.get("neighbors")
    if not isinstance(neighbors, list):
        return ctx.unusable("AD-007", "AD-DIR-REPLICATION", "Replikatsiya holati")
    contexts = found.details.get("contexts")
    sites = ctx.complete("AD-DIR-SITES")
    rows, failing, stale, unknown = [], [], [], []
    for item in neighbors:
        last = v.parse_iso(item.get("lastSuccess")) if item.get("lastSuccess") else None
        hours = round((ctx.moment - last).total_seconds() / 3600, 1) if last else None
        row = {"context": item["context"], "nc": item["nc"], "source": item["source"], "result": item["result"], "failures": item["failures"], "hoursSinceSuccess": hours}
        rows.append(row)
        label = f"{item['context']} ← {v.dn_rdn(item['source'], 1)[1] if item.get('source') and v.dn_rdn(item['source'], 1) else item.get('address') or '?'}"
        if item["failures"] > 0 or item["result"] != 0:
            failing.append(f"{label} (xato kodi {item['result']}, ketma-ket {item['failures']} marta)")
        elif hours is None:
            unknown.append(label)
        elif hours > STALE_REPLICATION_HOURS:
            stale.append(f"{label} ({hours:.0f} soat)")
    details = {"neighbors": rows[:100], "count": len(rows), "staleAfterHours": STALE_REPLICATION_HOURS, "complete": found.details["complete"]}
    sources = [found.item] + ([sites.item] if sites else [])
    if failing or stale:
        text = (f"{len(failing)} ta kiruvchi replikatsiya aloqasida xato: {listed(failing)}. " if failing else "")
        text += (f"{len(stale)} ta aloqada oxirgi muvaffaqiyatli replikatsiya {STALE_REPLICATION_HOURS} soatdan eski: {listed(stale)}. " if stale else "")
        if not found.details["complete"]:
            text += "Replikatsiya holati to‘liq o‘qilmadi, boshqa nosoz aloqalar bo‘lishi mumkin. "
        item = ctx.derive("AD-007", "finding", text.strip(), sources, details)
        ctx.add_finding("AD-007", "Active Directory replikatsiyasida xato yoki kechikish", "Yuqori", item,
                        "Replikatsiya xatosi sababini (DNS, tarmoq, vaqt, hisob ruxsati) aniqlang; murakkab holatda `repadmin /showrepl` natijasi bilan solishtiring. "
                        "Audit replikatsiyani o‘zgartirmaydi.")
        return item
    if not found.details["complete"]:
        return ctx.unusable("AD-007", "AD-DIR-REPLICATION", "Replikatsiya holati")
    if not rows:
        count = len(sites.details["dsas"]) if sites else None
        if count == 1:
            return ctx.derive("AD-007", "not_applicable", "Domenda bitta katalog nusxasi bor: replikatsiya sheriklari yo‘q, shu sababli holat baholanmaydi.", sources, details)
        return ctx.derive("AD-007", "not_checked", "Server kiruvchi replikatsiya sheriklarini qaytarmadi (DC nusxalari bir nechta bo‘lishi mumkin); atribut ruxsat yoki DC versiyasi sababli yo‘q bo‘lishi mumkin. "
                          "Holat tasdiqlanmadi.", sources, details)
    silent = [name for name, number in contexts.items() if number == 0] if isinstance(contexts, dict) else None
    details["silentContexts"] = silent
    if silent is None or silent:
        names = {"domain": "domen", "configuration": "konfiguratsiya", "schema": "sxema"}
        return ctx.derive("AD-007", "observed", f"{len(rows)} ta kiruvchi aloqada xato yo‘q, lekin " + ("nomlar konteksti bo‘yicha sheriklar ro‘yxati yo‘q" if silent is None else
                          f"{', '.join(names.get(name, name) for name in silent)} nomlar konteksti uchun server sheriklar qaytarmadi (shu kontekst bo‘yicha holat noma’lum)")
                          + "; o‘tdi deb belgilanmadi.", sources, details)
    if unknown:
        return ctx.derive("AD-007", "observed", f"{len(rows)} ta kiruvchi aloqada xato yo‘q, lekin {len(unknown)} tasining oxirgi muvaffaqiyatli vaqti noma’lum; o‘tdi deb belgilanmadi.", sources, details)
    return ctx.derive("AD-007", "pass", f"Shu DC ning {len(rows)} ta kiruvchi replikatsiya aloqasida xato yo‘q, oxirgi muvaffaqiyatli replikatsiya {STALE_REPLICATION_HOURS} soat ichida. "
                      "Faqat shu DC ning kiruvchi holati; boshqa DClar va chiquvchi aloqalar tekshirilmadi.", sources, details)


def dns_zones(ctx):
    found = ctx.complete("AD-DIR-DNS")
    if found is None:
        return ctx.unusable("AD-008", "AD-DIR-DNS", "AD-integratsiyalangan DNS zonalari")
    zones = found.details["zones"]
    details = {"zones": zones[:100], "count": len(zones)}
    open_zones = [zone["name"] for zone in zones if zone["update"] == "nonsecure_and_secure"]
    unknown = [zone["name"] for zone in zones if zone["update"] is None]
    if open_zones:
        item = ctx.derive("AD-008", "finding", f"{len(open_zones)} ta DNS zonasi xavfsiz bo‘lmagan dinamik yangilashni qabul qiladi: {listed(open_zones)}. "
                          "Autentifikatsiyasiz mijoz zonaga yozuv qo‘sha yoki o‘zgartira oladi.", [found.item], details)
        ctx.add_finding("AD-008", "DNS zonasida xavfsiz bo‘lmagan dinamik yangilash yoqilgan", "Yuqori", item,
                        "Zona xususiyatlarida dinamik yangilashni «Faqat xavfsiz» rejimiga o‘tkazish haqida qaror qiling. Audit zonani o‘zgartirmaydi.")
        return item
    if unknown:
        return ctx.derive("AD-008", "observed", f"{len(zones)} ta zona o‘qildi, lekin {len(unknown)} tasining dinamik yangilash rejimi o‘qilmadi ({listed(unknown)}); o‘tdi deb belgilanmadi.", [found.item], details)
    return ctx.derive("AD-008", "pass", f"{len(zones)} ta AD-integratsiyalangan DNS zonasining hammasi dinamik yangilashni faqat xavfsiz rejimda qabul qiladi yoki uni o‘chirib qo‘ygan. "
                      "DNS serverning o‘zi (forwarder, scavenging, rekursiya) va AD-integratsiyalanmagan zonalar tekshirilmadi.", [found.item], details)


def _windows_relay(ctx, control, source_id, what, finding_title, severity, advice):
    source = single(ctx.checks, source_id)
    if source is None or not isinstance(source.get("evidence"), dict):
        return ctx.derive(control, "not_checked", f"{what} bu qurilma uchun o‘qilmadi: Windows tekshiruvi ({source_id}) mavjud emas. LDAP katalogi orqali bu ma’lumot olinmaydi; "
                          "domen kontrolleriga WinRM hisobi ham biriktiring.")
    outcome = source.get("outcome")
    if outcome not in {"pass", "finding", "observed", "permission_denied", "error", "not_checked"}:
        return ctx.derive(control, "not_checked", f"{what}: Windows nazorati ({source_id}) natijasi {outcome}; xulosa chiqarilmadi.", [source])
    details = {"relayedFrom": source_id, "relayedOutcome": outcome}
    reason = f"{what} shu qurilmaning Windows tekshiruvi ({source_id}) natijasidan olindi: {source.get('reason') or 'sabab ko‘rsatilmagan'}"
    item = ctx.derive(control, outcome, reason, [source], details)
    if outcome == "finding":
        ctx.add_finding(control, finding_title, severity, item, advice)
    return item


def time_sync(ctx):
    fsmo, root = ctx.complete("AD-DIR-FSMO"), ctx.complete("AD-DIR-ROOT")
    item = _windows_relay(ctx, "AD-009", "WIN-31", "Vaqt sinxronizatsiyasi", "Domen kontrolleri vaqt sinxronizatsiyasi buzilgan", "O‘rta",
                          "Kontrollerning vaqt manbasini (PDC emulator uchun tashqi, boshqalar uchun domen ierarxiyasi) sozlang. Audit sozlamani o‘zgartirmaydi.")
    holder = v.dn_rdn(fsmo.details["roles"]["pdc"], 1) if fsmo else None  # CN=NTDS Settings,CN=<server>,...
    host = root.details.get("dnsHostName") if root else None
    if item["outcome"] == "pass" and holder and isinstance(host, str) and host.split(".")[0].casefold() == holder[1].casefold() and "NT5DS" in (item.get("reason") or ""):
        item["outcome"] = item["status"] = "observed"
        item["reason"] += (" Bu DC PDC emulator va domen ierarxiyasidan (NT5DS) sinxronlanmoqda: PDC emulator tashqi, ishonchli vaqt manbasidan "
                           "sinxronlanishi kerak; o‘tdi deb belgilanmadi.")
    return item


def security_updates(ctx):
    return _windows_relay(ctx, "AD-010", "WIN-03", "Xavfsizlik yangilanishlari", "Domen kontrollerida xavfsizlik yangilanishlari yetishmaydi", "Yuqori",
                          "Yetishmayotgan yangilanishlarni sinovdan o‘tkazib o‘rnatish rejasini tuzing. Audit hech narsani o‘rnatmaydi.")


# ---- AD-011 ... AD-015, AD-018, AD-021, AD-024 -----------------------------------------------------------------------

GROUP_CONTROLS = {"AD-012": "domainAdmins", "AD-013": "enterpriseAdmins", "AD-014": "schemaAdmins"}
BUILTIN_KEYS = ("administrators", "accountOperators", "serverOperators", "printOperators", "backupOperators", "groupPolicyCreatorOwners")


def _group_state(ctx, control, key):
    """(group, section) of a privileged group ready for judgement; the derived result when it cannot be (group, section are then None)."""
    found = ctx.section("AD-DIR-PRIVILEGED")
    if found is None:
        return ctx.unusable(control, "AD-DIR-PRIVILEGED", "Imtiyozli guruhlar a’zoligi"), None
    group = next((item for item in found.details["groups"] if item["key"] == key), None)
    if group is None:
        return ctx.derive(control, "not_checked", "Guruh o‘qish rejasida yo‘q.", [found.item]), None
    if not group.get("applicable"):
        return ctx.derive(control, "not_checked", f"{group['label']}: {group.get('reason')}", [found.item]), None
    if not group["complete"]:
        outcome = group.get("outcome") if group.get("outcome") in {"permission_denied", "error"} else "not_checked"
        return ctx.derive(control, outcome, f"{group['label']} guruhi a’zoligi to‘liq o‘qilmadi: {group.get('reason') or 'ro‘yxat chegaraga yetdi yoki ruxsat yetarli emas'}", [found.item]), None
    if not group["members"] and (key in NEVER_EMPTY or not membership_proven(found.details["groups"])):
        # The rule is repeated here on the stored groups: evidence that says "complete, no members" for a group that always has members, or for any
        # group in a read that never showed a membership at all, is an answer that was not read, not an empty group.
        return ctx.derive(control, "not_checked", f"{group['label']} guruhidan birorta a’zo qaytmadi va a’zolik o‘qilishi boshqa guruhlar (Domain Admins, Administrators) a’zolari bilan "
                          "tasdiqlanmagan. Bo‘sh javob guruhning bo‘shligini isbotlamaydi: hisob a’zolikni ko‘rmayotgan bo‘lishi mumkin.", [found.item]), None
    return group, found


def _members_text(records, limit=LISTED):
    return listed([f"{item['sam']}" + ("" if all(g['direct'] for g in item['groups']) else " (bilvosita)") for item in records], limit)


def privileged_group(ctx, control):
    key = GROUP_CONTROLS[control]
    group, found = _group_state(ctx, control, key)
    if found is None:
        return group
    records = _principals({key: group})
    accounts = list(records.values())
    broad = list(_broad_members({key: group}).values())
    details = {"group": group["label"], "groupSid": group["sid"], "groupDn": group["dn"], "members": [_public(item) for item in accounts[:200]], "memberCount": len(accounts),
               "directCount": sum(1 for item in accounts if any(g["direct"] for g in item["groups"])), "nestedGroups": group["nested"], "cycle": group["cycle"],
               "sectionComplete": found.details["complete"], "membershipProven": membership_proven(found.details["groups"]), "policyApplied": False}
    details["indirectCount"] = len(accounts) - details["directCount"]
    if broad:
        item = ctx.derive(control, "finding", f"{group['label']} guruhiga hamma yoki deyarli hamma hisobni qamrab oluvchi guruh yoki hisob kiritilgan: {listed([b['sam'] for b in broad])}. "
                          "Bu guruhning huquqlari butun domenga berilganini bildiradi.", [found.item], details)
        ctx.add_finding(control, f"{group['label']} guruhida keng qamrovli a’zo bor", "Kritik", item,
                        "Keng qamrovli guruh yoki hisobni darhol guruhdan chiqarish haqida qaror qiling. Audit a’zolikni o‘zgartirmaydi.")
        return item
    text = (f"{group['label']} guruhida {len(accounts)} ta hisob bor (to‘g‘ridan-to‘g‘ri: {details['directCount']}, bilvosita: {details['indirectCount']}): "
            + (_members_text(accounts) if accounts else "bo‘sh") + ".")
    if group["cycle"]:
        text += " Ichma-ich guruhlarda takrorlanuvchi (sikl) a’zolik topildi."
    return ctx.derive(control, "observed", text + " Tashkilotning tasdiqlangan ro‘yxati (Sozlamalar › Siyosat) berilmaguncha a’zolik ortiqcha deb baholanmaydi.", [found.item], details)


def excess_administrators(ctx):
    found = ctx.section("AD-DIR-PRIVILEGED")
    if found is None:
        return ctx.unusable("AD-011", "AD-DIR-PRIVILEGED", "Imtiyozli guruhlar a’zoligi")
    groups = {item["key"]: item for item in found.details["groups"]}
    ready = [item for item in groups.values() if item.get("applicable") and item["complete"]]
    missing = [item["label"] for item in groups.values() if item.get("applicable") and not item["complete"]]
    records = _principals(groups)
    broad = list(_broad_members(groups).values())
    users = ctx.complete("AD-DIR-USERS")
    members = {record["sam"].casefold() for record in records.values() if record.get("sam")}
    orphans = None
    remote = _remote_groups(groups)
    if not missing and not remote and users and users.details["adminCount"]["count"] == len(users.details["adminCount"]["samples"]):
        # An adminCount=1 account that is in no group read here may be in a group that was not read (a forest root group): it is no "leftover" then.
        orphans = sorted(item["sam"] for item in users.details["adminCount"]["samples"] if item["sam"].casefold() not in members)
    per_group = [{"key": item["key"], "label": item["label"], "count": len({(m.get('sid') or m.get('dn')) for m in item["members"] if m["kind"] != "group"}), "complete": item["complete"]}
                 for item in groups.values() if item.get("applicable")]
    enabled = [item for item in records.values() if item["kind"] == "user" and _enabled(item["uac"])]
    details = {"groups": per_group, "principalCount": len(records), "enabledUsers": len(enabled), "indirectOnly": sum(1 for item in records.values() if not any(g["direct"] for g in item["groups"])),
               "principals": [_public(item) for item in list(records.values())[:200]], "orphanedAdminCount": orphans[:50] if orphans is not None else None,
               "orphanedAdminCountTotal": len(orphans) if orphans is not None else None, "unreadGroups": missing, "notReadableHere": remote,
               "policyApplied": False}
    sources = [found.item] + ([users.item] if users and orphans is not None else [])
    if not ready:
        return ctx.derive("AD-011", "not_checked", "Imtiyozli guruhlarning birortasi to‘liq o‘qilmadi; imtiyozli hisoblar baholanmadi.", [found.item], details)
    if not records:
        return ctx.derive("AD-011", "not_checked", "Imtiyozli guruhlarda birorta hisob topilmadi. Bunday bo‘lmaydi (kamida Administrator hisobi bor), shu sababli a’zolar ko‘rinmayotgan "
                          "bo‘lishi mumkin; imtiyozli hisoblar baholanmadi.", [found.item], details)
    if broad:
        item = ctx.derive("AD-011", "finding", f"Imtiyozli guruh(lar)ga keng qamrovli guruh yoki hisob kiritilgan: {listed([b['sam'] + ' (' + ', '.join(b['groups']) + ')' for b in broad])}.", sources, details)
        ctx.add_finding("AD-011", "Imtiyozli guruhda keng qamrovli a’zo bor", "Kritik", item,
                        "Keng qamrovli guruh yoki hisobni imtiyozli guruhdan chiqarish haqida qaror qiling. Audit a’zolikni o‘zgartirmaydi.")
        return item
    text = (f"{len(records)} ta hisob imtiyozli guruhlarga a’zo ({len(enabled)} tasi faol foydalanuvchi, {details['indirectOnly']} tasi faqat ichma-ich guruh orqali)."
            + (f" adminCount=1 belgisi bor, lekin hech bir imtiyozli guruhda ko‘rinmaydigan {len(orphans)} ta hisob (qoldiq nomzodi): {listed(orphans)}." if orphans else "")
            + _open_note(missing, remote)
            + " Tashkilotning tasdiqlangan ro‘yxati va chegarasi (Sozlamalar › Siyosat) berilmaguncha a’zolik ortiqcha deb baholanmaydi.")
    return ctx.derive("AD-011", "observed", text, sources, details)


def nested_chains(ctx):
    found = ctx.section("AD-DIR-PRIVILEGED")
    if found is None:
        return ctx.unusable("AD-015", "AD-DIR-PRIVILEGED", "Imtiyozli guruhlar a’zoligi")
    groups = {item["key"]: item for item in found.details["groups"]}
    chains, seen = [], set()
    for key, group in groups.items():
        if not group.get("applicable") or not group.get("found"):
            continue
        for member in group["members"]:
            if len(member["path"]) < 2 or member["kind"] == "group":
                continue
            chain = [member.get("sam") or "?"] + list(reversed(member["path"]))
            marker = (member.get("sid") or member.get("sam"), tuple(chain))
            if marker not in seen:
                seen.add(marker)
                chains.append({"account": member.get("sam"), "sid": member.get("sid"), "group": group["label"], "depth": len(member["path"]), "chain": chain,
                               "enabled": _enabled(member["uac"]) if member["uac"] is not None else None})
    chains.sort(key=lambda item: (-item["depth"], item["group"], item["account"] or ""))
    complete = found.details["complete"]
    open_groups, remote = _open_groups(groups), _remote_groups(groups)
    details = {"chains": chains[:200], "chainCount": len(chains), "accounts": len({item["account"] for item in chains}), "complete": complete, "policyApplied": False,
               "cycles": [item["label"] for item in groups.values() if item.get("cycle")], "unreadGroups": open_groups, "notReadableHere": remote}
    if not complete and not chains:
        return ctx.unusable("AD-015", "AD-DIR-PRIVILEGED", "Imtiyozli guruhlar a’zoligi")
    text = ((f"{len(chains)} ta bilvosita a’zolik zanjiri topildi ({details['accounts']} ta hisob; eng uzunlari birinchi): " + "; ".join(" → ".join(item["chain"]) for item in chains[:4])
             + (f" va yana {len(chains) - 4} ta" if len(chains) > 4 else "") + ".") if chains else "Ichma-ich guruhlar orqali imtiyozli guruhga kirgan hisob topilmadi.")
    if details["cycles"]:
        text += f" Takrorlanuvchi (sikl) a’zolik: {listed(details['cycles'])}."
    if not complete:
        text += " Ba’zi guruhlar to‘liq o‘qilmadi: ro‘yxat to‘liq emas."
    text += _open_note(open_groups if complete else [], remote)
    return ctx.derive("AD-015", "observed", text + " Bilvosita a’zolik o‘zi xato emas: u tashkilotning tasdiqlangan ro‘yxati (Sozlamalar › Siyosat) bilan solishtiriladi.", [found.item], details)


def inactive_admins(ctx):
    found = ctx.section("AD-DIR-PRIVILEGED")
    if found is None:
        return ctx.unusable("AD-018", "AD-DIR-PRIVILEGED", "Imtiyozli guruhlar a’zoligi")
    groups = {item["key"]: item for item in found.details["groups"]}
    if not found.details["complete"]:
        return ctx.unusable("AD-018", "AD-DIR-PRIVILEGED", "Imtiyozli guruhlar a’zoligi")
    users = [item for item in _principals(groups).values() if item["kind"] == "user" and _enabled(item["uac"])]
    known = [item for item in users if item["days"] is not None]
    rows = [{"sam": item["sam"], "sid": item["sid"], "days": item["days"], "never": bool(item["never"]), "groups": [g["label"] for g in item["groups"]][:4]} for item in users[:300]]
    open_groups, remote = _open_groups(groups), _remote_groups(groups)
    details = {"admins": rows, "enabledAdmins": len(users), "unknownActivity": len(users) - len(known), "thresholdDays": DEFAULT_INACTIVE_DAYS, "policyApplied": False,
               "unreadGroups": open_groups, "notReadableHere": remote}
    old = sorted([item for item in known if item["days"] >= DEFAULT_INACTIVE_DAYS], key=lambda item: -item["days"])
    text = (f"Faol imtiyozli foydalanuvchilar: {len(users)} ta; shundan {len(old)} tasi {DEFAULT_INACTIVE_DAYS} kundan beri kirmagan"
            + (f" ({listed([item['sam'] + ' — ' + str(item['days']) + ' kun' for item in old], 5)})" if old else "") + "."
            + (f" {details['unknownActivity']} tasining oxirgi kirish vaqti noma’lum." if details["unknownActivity"] else "") + _open_note(open_groups, remote)
            + " Faol bo‘lmaslik muddati (Sozlamalar › Siyosat) berilmaguncha hisoblar baholanmaydi. lastLogonTimestamp 14 kungacha kechikadi.")
    return ctx.derive("AD-018", "observed", text, [found.item], details)


def service_accounts(ctx):
    found = ctx.section("AD-DIR-PRIVILEGED")
    users = ctx.complete("AD-DIR-USERS")
    if found is None or not found.details["complete"]:
        return ctx.unusable("AD-021", "AD-DIR-PRIVILEGED", "Imtiyozli guruhlar a’zoligi")
    if users is None:
        return ctx.unusable("AD-021", "AD-DIR-USERS", "Foydalanuvchi hisoblari")
    groups = {item["key"]: item for item in found.details["groups"]}
    records = [item for item in _principals(groups).values() if item["kind"] == "user" and item["service"] and _enabled(item["uac"])]
    flags = users.details["flags"]
    open_groups, remote = _open_groups(groups), _remote_groups(groups)
    details = {"serviceAccounts": users.details["service"], "privileged": [_public(item) for item in records[:100]], "privilegedCount": len(records), "unreadGroups": open_groups,
               "notReadableHere": remote,
               "withNeverExpiringPassword": flags["pwdNeverExpires"]["service"], "withUnconstrainedDelegation": flags["unconstrainedDelegation"]["service"],
               "withoutPreauthentication": flags["noPreauth"]["service"], "policyApplied": False}
    sources = [found.item, users.item]
    if not records and (open_groups or remote or not users.details["enabled"]):
        return ctx.derive("AD-021", "observed", "Imtiyozli guruhlarda xizmat hisobi (SPN bor foydalanuvchi) topilmadi, lekin " + (
            "faol foydalanuvchi hisobi yo‘q" if not users.details["enabled"] else "ba’zi imtiyozli guruhlar o‘qilmadi yoki bu DC orqali o‘qib bo‘lmaydi") + "; o‘tdi deb belgilanmadi."
                          + _open_note(open_groups, remote), sources, details)
    if not records:
        return ctx.derive("AD-021", "pass", f"Faol hisoblar orasida xizmat hisobi (SPN bor foydalanuvchi) {users.details['service']} ta; ularning birortasi imtiyozli guruhning a’zosi emas "
                          "(ichma-ich guruhlar hisobga olingan). Boshqariladigan xizmat hisoblari (gMSA) bu ro‘yxatga kirmaydi.", sources, details)
    text = (f"{len(records)} ta xizmat hisobi (SPN bor) imtiyozli guruhlarga a’zo: "
            + listed([item["sam"] + " (" + ", ".join(g["label"] for g in item["groups"]) + ")" for item in records]) + ". "
            "Bunday hisob parolini Kerberos so‘rovi orqali tashqaridan tanlab olish mumkin (kerberoasting). Tashkilotning tasdiqlangan ro‘yxati (Sozlamalar › Siyosat) berilmaguncha "
            "a’zolik ortiqcha deb baholanmaydi." + _open_note(open_groups, remote))
    return ctx.derive("AD-021", "observed", text, sources, details)


def approval_inputs(ctx):
    """AD-024: what the organisation's approved lists are compared with. Judged by the policy; with no list it stays an observation."""
    found = ctx.section("AD-DIR-PRIVILEGED")
    if found is None or not found.details["complete"]:
        return ctx.unusable("AD-024", "AD-DIR-PRIVILEGED", "Imtiyozli guruhlar a’zoligi")
    delegation = ctx.complete("AD-DIR-DELEGATION")
    groups = {item["key"]: item for item in found.details["groups"]}
    records = _principals(groups)
    if not records:
        return ctx.derive("AD-024", "not_checked", "Imtiyozli guruhlarda birorta hisob topilmadi. Bunday bo‘lmaydi (kamida Administrator hisobi bor), shu sababli a’zolar ko‘rinmayotgan "
                          "bo‘lishi mumkin; tasdiqlangan ro‘yxat bilan solishtirib bo‘lmaydi.", [found.item])
    details = {"principals": [_public(item) for item in list(records.values())[:300]], "principalCount": len(records), "unreadGroups": _open_groups(groups),
               "notReadableHere": _remote_groups(groups),
               "delegates": _named_delegations(delegation)[:200] if delegation else None, "delegationCount": delegation.details["delegationCount"] if delegation else None,
               "delegationRead": delegation is not None, "policyApplied": False}
    text = (f"{len(records)} ta imtiyozli hisob" + (f" va {delegation.details['delegationCount']} ta OU delegatsiyasi" if delegation else "")
            + " tashkilotning tasdiqlangan ro‘yxati bilan solishtirish uchun saqlandi. Ro‘yxat (Sozlamalar › Siyosat › Active Directory) kiritilmagani uchun taqqoslanmadi: "
            "a’zolikning o‘zi nomuvofiqlik emas."
            + ("" if delegation else " OU delegatsiyasi o‘qilmagani uchun faqat guruh a’zoligi solishtiriladi.") + _open_note(details["unreadGroups"], details["notReadableHere"]))
    return ctx.derive("AD-024", "observed", text, [found.item] + ([delegation.item] if delegation else []), details)


# ---- AD-016, AD-017, AD-019, AD-020, AD-022, AD-023 ------------------------------------------------------------------

def _no_accounts(ctx, control, found, what):
    """The derived result for a list of accounts that is empty: a directory always has accounts, so this is a list that was not read."""
    return ctx.derive(control, "not_checked", f"{what} ro‘yxati bo‘sh qaytdi (jami {found.details.get('total', 0)} ta). Katalogda doim hisoblar bo‘ladi, shu sababli bu «hisob yo‘q» degani emas: "
                      "hisob ularni ko‘rmayotgan bo‘lishi mumkin. Baholanmadi.", [found.item])


def _inactive(ctx, control, identifier, what, noun):
    found = ctx.complete(identifier)
    if found is None:
        return ctx.unusable(control, identifier, what)
    d = found.details
    if d["total"] < 1:
        return _no_accounts(ctx, control, found, what)
    count = d["agedAtLeast"][str(DEFAULT_INACTIVE_DAYS)]
    details = {"enabled": d["enabled"], "disabled": d["disabled"], "unknown": d["unknown"], "neverLoggedOn": d["neverLoggedOn"], "agedAtLeast": d["agedAtLeast"], "edges": d["edges"],
               "oldest": d["oldest"], "thresholdDays": DEFAULT_INACTIVE_DAYS, "policyApplied": False}
    text = (f"{d['enabled']} ta faol {noun} hisobidan {count} tasi oxirgi {DEFAULT_INACTIVE_DAYS} kunda tizimga kirmagan ({d['neverLoggedOn']} tasi hech kirmagan), {d['disabled']} tasi o‘chirilgan."
            + (f" {d['unknown']} ta hisobning faolligi noma’lum." if d["unknown"] else "")
            + " Faol bo‘lmaslik muddati (Sozlamalar › Siyosat) berilmaguncha hisoblar baholanmaydi; lastLogonTimestamp 14 kungacha kechikadi.")
    return ctx.derive(control, "observed", text, [found.item], details)


def inactive_users(ctx):
    return _inactive(ctx, "AD-016", "AD-DIR-USERS", "Foydalanuvchi hisoblari", "foydalanuvchi")


def inactive_computers(ctx):
    return _inactive(ctx, "AD-017", "AD-DIR-COMPUTERS", "Kompyuter hisoblari", "kompyuter")


def password_never_expires(ctx):
    users, groups = ctx.complete("AD-DIR-USERS"), ctx.complete("AD-DIR-PRIVILEGED")
    partial = ctx.section("AD-DIR-USERS")
    source = users or (partial if partial and partial.details.get("flags") else None)
    if source is None:
        return ctx.unusable("AD-019", "AD-DIR-USERS", "Foydalanuvchi hisoblari")
    entry = source.details["flags"]["pwdNeverExpires"]
    privileged = []
    if groups:
        privileged = [item for item in _principals({entry_["key"]: entry_ for entry_ in groups.details["groups"]}).values()
                      if item["kind"] == "user" and type(item["uac"]) is int and _enabled(item["uac"]) and item["uac"] & v.DONT_EXPIRE_PASSWORD]
    details = {"count": entry["count"], "serviceAccounts": entry["service"], "regularAccounts": entry["count"] - entry["service"], "samples": entry["samples"], "privileged": [_public(item) for item in privileged[:50]],
               "privilegedCount": len(privileged) if groups else None, "enabledUsers": source.details["enabled"], "complete": users is not None}
    sources = [source.item] + ([groups.item] if groups else [])
    if entry["count"]:
        severity = "Yuqori" if privileged else "O‘rta"
        text = (f"{entry['count']} ta faol foydalanuvchining paroli muddati cheklanmagan (DONT_EXPIRE_PASSWORD): oddiy hisob {details['regularAccounts']}, xizmat hisobi (SPN) {entry['service']}"
                + (f", shundan imtiyozli: {listed([item['sam'] for item in privileged])}" if privileged else "") + f". Namuna: {listed([item['sam'] for item in entry['samples']])}.")
        if users is None:
            text += " Foydalanuvchilar ro‘yxati to‘liq o‘qilmadi: haqiqiy son ko‘proq bo‘lishi mumkin."
        item = ctx.derive("AD-019", "finding", text, sources, details)
        ctx.add_finding("AD-019", "Parolining amal qilish muddati cheklanmagan hisoblar bor", severity, item,
                        "Parol muddatini yoqish yoki xizmat hisobini boshqariladigan xizmat hisobi (gMSA) bilan almashtirish haqida qaror qiling. Istisno kerak bo‘lsa xavfni rasman qabul qilish jarayonidan foydalaning. "
                        "Audit hisobni o‘zgartirmaydi.")
        return item
    if users is None:
        return ctx.unusable("AD-019", "AD-DIR-USERS", "Foydalanuvchi hisoblari")
    if users.details["total"] < 1:
        return _no_accounts(ctx, "AD-019", users, "Foydalanuvchi hisoblari")
    if not users.details["enabled"]:
        return ctx.derive("AD-019", "observed", f"Faol foydalanuvchi hisobi topilmadi ({users.details['total']} ta hisobning hammasi o‘chirilgan yoki noma’lum); o‘tdi deb belgilanmadi.", sources, details)
    unknown = users.details["unknown"]
    if unknown:
        return ctx.derive("AD-019", "observed", f"{users.details['enabled']} ta faol hisobda muddati cheklanmagan parol topilmadi, lekin {unknown} ta hisobning bayroqlari yoki faolligi noma’lum; o‘tdi deb belgilanmadi.", sources, details)
    return ctx.derive("AD-019", "pass", f"{users.details['enabled']} ta faol foydalanuvchining hech birida parol muddatini cheklamaslik bayrog‘i yo‘q.", sources, details)


_FLAG_TEXT = {"pwdNotRequired": ("parol talab qilinmaydi (PASSWD_NOTREQD)", "Yuqori"), "reversibleEncryption": ("parol qaytariladigan shifrda saqlanadi", "Yuqori"),
              "desOnly": ("faqat zaif DES Kerberos kaliti", "O‘rta"), "noPreauth": ("Kerberos oldindan autentifikatsiya talab qilinmaydi (AS-REP roasting)", "O‘rta"),
              "unconstrainedDelegation": ("cheklanmagan Kerberos delegatsiyasi (DC dan tashqari)", "Yuqori")}


def account_settings(ctx):
    users, computers = ctx.complete("AD-DIR-USERS"), ctx.complete("AD-DIR-COMPUTERS")
    partial = [ctx.section(name) for name in ("AD-DIR-USERS", "AD-DIR-COMPUTERS")]
    usable = [section for section in partial if section is not None and section.details.get("flags")]
    if not usable:
        return ctx.unusable("AD-020", "AD-DIR-USERS", "Foydalanuvchi hisoblari")
    dcs = ctx.complete("AD-DIR-DCS")
    found, counts, notes, samples, unchecked = [], {}, [], {}, []
    # Delegation to a domain controller service is compared with the controllers' names while the accounts are read (every account, not a
    # sample). It is only a complete check when the controllers were read completely and no account listed more targets than were kept.
    for scope, section in zip(("foydalanuvchi", "kompyuter"), partial):
        if section is None or not section.details.get("flags"):
            continue
        for name, (label, _severity) in _FLAG_TEXT.items():
            entry = section.details["flags"][name]
            counts[name] = counts.get(name, 0) + entry["count"]
            if entry["count"]:
                found.append(f"{entry['count']} ta {scope}: {label}")
                samples.setdefault(name, []).extend(item["sam"] for item in entry["samples"][:5])
        constrained, to_dc = section.details["flags"]["constrainedDelegation"], section.details["flags"]["constrainedToDc"]
        if section.details.get("dcHostsKnown") is not True or section.details.get("targetsTruncated") != 0:
            unchecked.append(scope)
        if to_dc["count"]:
            counts["constrainedToDc"] = counts.get("constrainedToDc", 0) + to_dc["count"]
            found.append(f"{to_dc['count']} ta {scope}: cheklangan delegatsiya domen kontrolleri xizmatiga ruxsat beradi")
            samples.setdefault("constrainedToDc", []).extend(item["sam"] for item in to_dc["samples"][:5])
        notes.append(f"{scope}: cheklangan delegatsiya {constrained['count']}, protokol o‘tkazish {section.details['flags']['protocolTransition']['count']}, RBCD {section.details['flags']['rbcd']['count']}")
    details = {"counts": counts, "samples": samples, "observations": notes, "usersComplete": users is not None, "computersComplete": computers is not None,
               "rbcdUnreadable": sum(section.details["rbcdUnreadable"] for section in usable), "dcDelegationNotFullyChecked": unchecked}
    sources = [section.item for section in usable] + ([dcs.item] if dcs else [])
    if found:
        severity = "Yuqori" if any(counts.get(name) for name in ("pwdNotRequired", "reversibleEncryption", "unconstrainedDelegation", "constrainedToDc")) else "O‘rta"
        text = "Siyosatga zid hisob sozlamalari: " + "; ".join(found) + f". Namuna: {listed(sum(samples.values(), [])[:8])}."
        if users is None or computers is None:
            text += " Ba’zi ro‘yxatlar to‘liq o‘qilmadi: haqiqiy son ko‘proq bo‘lishi mumkin."
        if unchecked:
            text += " Cheklangan delegatsiyaning domen kontrolleri xizmatiga qaratilganligi to‘liq tekshirilmadi: shu bandning haqiqiy soni ko‘proq bo‘lishi mumkin."
        item = ctx.derive("AD-020", "finding", text, sources, details)
        ctx.add_finding("AD-020", "Hisob sozlamalari xavfsizlik siyosatiga zid", severity, item,
                        "Har bir hisobni tekshiring: kerak bo‘lmasa bayroqni o‘chirish yoki delegatsiyani cheklash (faqat kerakli xizmatlarga) haqida qaror qiling. Audit hisobni o‘zgartirmaydi.")
        return item
    if users is None or computers is None:
        return ctx.unusable("AD-020", "AD-DIR-USERS" if users is None else "AD-DIR-COMPUTERS", "Hisoblar ro‘yxati")
    empty = [section for section in (users, computers) if section.details["total"] < 1]
    if empty:
        return _no_accounts(ctx, "AD-020", empty[0], "Hisoblar")
    if not users.details["enabled"] or not computers.details["enabled"]:
        return ctx.derive("AD-020", "observed", "Xavfli hisob bayroqlari topilmadi, lekin faol " + ("foydalanuvchi" if not users.details["enabled"] else "kompyuter")
                          + " hisobi yo‘q (hammasi o‘chirilgan yoki noma’lum); o‘tdi deb belgilanmadi.", sources, details)
    if any(section.details["unknown"] for section in usable):
        return ctx.derive("AD-020", "observed", "Xavfli hisob bayroqlari topilmadi, lekin ba’zi hisoblarning bayroqlari noma’lum; o‘tdi deb belgilanmadi. " + "; ".join(notes) + ".", sources, details)
    if unchecked:
        return ctx.derive("AD-020", "observed", "Xavfli hisob bayroqlari topilmadi, lekin cheklangan delegatsiyaning domen kontrolleri xizmatiga qaratilganligi to‘liq tekshirilmadi "
                          f"({', '.join(unchecked)}: kontrollerlar ro‘yxati to‘liq o‘qilmagan yoki hisobning delegatsiya manzillari ro‘yxati qisqartirilgan); o‘tdi deb belgilanmadi. " + "; ".join(notes) + ".", sources, details)
    return ctx.derive("AD-020", "pass", "Faol hisoblarda parol talab qilinmasligi, qaytariladigan shifr, DES-only, oldindan autentifikatsiyasiz Kerberos va cheklanmagan delegatsiya yo‘q. "
                      + "; ".join(notes) + ". Cheklangan delegatsiya domen kontrolleri xizmatiga qaratilmagan (barcha hisoblar kontroller nomlari bilan solishtirildi); "
                      "cheklangan delegatsiya, protokol o‘tkazish va RBCD ning o‘zi faqat kuzatuv sifatida qayd etildi.", sources, details)


def duplicates_and_stale(ctx):
    users, computers = ctx.complete("AD-DIR-USERS"), ctx.complete("AD-DIR-COMPUTERS")
    if users is None:
        return ctx.unusable("AD-022", "AD-DIR-USERS", "Foydalanuvchi hisoblari")
    if computers is None:
        return ctx.unusable("AD-022", "AD-DIR-COMPUTERS", "Kompyuter hisoblari")
    for section, what in ((users, "Foydalanuvchi hisoblari"), (computers, "Kompyuter hisoblari")):
        if section.details["total"] < 1:
            return _no_accounts(ctx, "AD-022", section, what)
    duplicates = [{"scope": scope, **item} for scope, section in (("user", users), ("computer", computers)) for item in section.details["duplicates"]]
    never = {"users": users.details["neverAgedAtLeast"][str(DEFAULT_INACTIVE_DAYS)], "computers": computers.details["neverAgedAtLeast"][str(DEFAULT_INACTIVE_DAYS)]}
    capped = bool(users.details.get("duplicatesCapped")) or bool(computers.details.get("duplicatesCapped"))
    details = {"duplicates": duplicates[:60], "duplicateGroups": len(duplicates), "neverUsedAtLeastDays": DEFAULT_INACTIVE_DAYS, "neverUsed": never,
               "compared": ["displayName", "employeeID", "dNSHostName"], "duplicateTrackingCapped": capped}
    sources = [users.item, computers.item]
    cap_note = " Takrorlanishni kuzatish chegarasiga yetildi: undan keyingi nomlar solishtirilmadi, takror hisoblar bundan ko‘p bo‘lishi mumkin." if capped else ""
    if duplicates or never["users"] or never["computers"]:
        parts = []
        if duplicates:
            parts.append(f"{len(duplicates)} guruh takrorlangan nomzod: " + listed([f"{item['key']} «{item['value']}» — {', '.join(item['accounts'][:3])}" for item in duplicates], 4))
        if never["users"] or never["computers"]:
            parts.append(f"{DEFAULT_INACTIVE_DAYS} kundan oldin yaratilib, hech qachon kirilmagan hisoblar: foydalanuvchi {never['users']}, kompyuter {never['computers']}")
        return ctx.derive("AD-022", "tentative", "; ".join(parts) + ". Takrorlanish faqat ko‘rsatilgan maydonlar mosligi bo‘yicha aniqlandi: bu nomzod, qo‘lda tasdiqlash kerak (ikki haqiqiy odam bir xil nomli bo‘lishi mumkin)." + cap_note,
                          sources, details)
    unknown = users.details["unknown"] + computers.details["unknown"]
    if unknown:
        return ctx.derive("AD-022", "observed", f"Takrorlangan nomzod topilmadi, lekin {unknown} ta hisobning faolligi yoki bayroqlari noma’lum; o‘tdi deb belgilanmadi." + cap_note, sources, details)
    if capped:
        return ctx.derive("AD-022", "observed", "Takrorlangan nomzod topilmadi, lekin takrorlanishni kuzatish chegarasiga yetildi: keyingi nomlar solishtirilmadi; o‘tdi deb belgilanmadi.", sources, details)
    if not users.details["enabled"] or not computers.details["enabled"]:
        return ctx.derive("AD-022", "observed", "Takrorlangan nomzod topilmadi, lekin faol " + ("foydalanuvchi" if not users.details["enabled"] else "kompyuter")
                          + " hisobi yo‘q (hammasi o‘chirilgan yoki noma’lum); o‘tdi deb belgilanmadi.", sources, details)
    return ctx.derive("AD-022", "pass", "Faol foydalanuvchilarda ko‘rinadigan nom va xodim raqami, kompyuterlarda DNS nomi takrorlanmaydi; hech qachon kirilmagan eski hisob yo‘q. "
                      "Faqat shu maydonlar solishtirildi: boshqa mezonlar bo‘yicha takror hisoblar bo‘lishi mumkin.", sources, details)


def _named_delegations(found):
    """The stored OU delegations with the trustee's name beside its SID (a copy: the stored evidence is never modified)."""
    return [{**row, "name": found.details["trustees"].get(row["sid"]) or row["sid"]} for row in found.details["delegations"]]


def delegation(ctx):
    found = ctx.section("AD-DIR-DELEGATION")
    if found is None or not found.details["complete"] or found.item.get("outcome") != "observed":
        return ctx.unusable("AD-023", "AD-DIR-DELEGATION", "OU delegatsiyasi (DACL)")
    d = found.details
    if d["ous"] < 1:
        return ctx.derive("AD-023", "not_checked", "OU ro‘yxati bo‘sh qaytdi. Domenda doim kamida «Domain Controllers» OU bo‘ladi, shu sababli bu «OU yo‘q» degani emas; delegatsiya baholanmadi.", [found.item])
    rows = _named_delegations(found)
    details = {"ous": d["ous"], "delegationCount": d["delegationCount"], "delegations": rows[:200], "policyApplied": False,
               "scope": "Faqat OU obyektlarining aniq (meros bo‘lmagan) ruxsat beruvchi yozuvlari; rad etuvchi yozuvlar va boshqa konteynerlar o‘qilmadi."}
    broad = [row for row in rows if row["broad"]]
    if broad:
        item = ctx.derive("AD-023", "finding", f"{len(broad)} ta OU da keng qamrovli guruhga (Authenticated Users, Domain Users va shu kabi) yozish huquqi berilgan: "
                          + listed([f"{row['name']} → {v.dn_rdn(row['ou'])[1] if v.dn_rdn(row['ou']) else row['ou']} ({', '.join(row['rights'][:2])})" for row in broad]) + ".", [found.item], details)
        ctx.add_finding("AD-023", "OU da keng qamrovli guruhga yozish huquqi delegatsiya qilingan", "Yuqori", item,
                        "Bu ruxsatni olib tashlash va faqat kerakli xodimlar guruhiga delegatsiya qilish haqida qaror qiling. Audit ruxsatlarni o‘zgartirmaydi.")
        return item
    if not rows:
        return ctx.derive("AD-023", "pass", f"{d['ous']} ta OU ning hech birida standart bo‘lmagan, aniq berilgan yozish huquqi yo‘q. Meros bo‘lgan, rad etuvchi va OU bo‘lmagan konteynerlardagi ruxsatlar tekshirilmadi.", [found.item], details)
    text = (f"{len(rows)} ta delegatsiya (OU, vakil, huquq): "
            + listed([f"{row['name']} → {v.dn_rdn(row['ou'])[1] if v.dn_rdn(row['ou']) else row['ou']} ({', '.join(row['rights'][:2])})" for row in rows], 5)
            + ". Delegatsiya o‘zi xato emas: u tashkilotning tasdiqlangan ro‘yxati (Sozlamalar › Siyosat) bilan solishtiriladi.")
    return ctx.derive("AD-023", "observed", text, [found.item], details)


STEPS = (
    (infrastructure, ("AD-001",)), (functional_levels, ("AD-002",)), (domain_controllers, ("AD-003",)), (fsmo_roles, ("AD-004",)),
    (operating_systems, ("AD-005",)), (trusts, ("AD-006",)), (replication, ("AD-007",)), (dns_zones, ("AD-008",)), (time_sync, ("AD-009",)),
    (security_updates, ("AD-010",)), (excess_administrators, ("AD-011",)),
    *[((lambda ctx, control=control: privileged_group(ctx, control)), (control,)) for control in GROUP_CONTROLS],
    (nested_chains, ("AD-015",)), (inactive_users, ("AD-016",)), (inactive_computers, ("AD-017",)), (inactive_admins, ("AD-018",)),
    (password_never_expires, ("AD-019",)), (account_settings, ("AD-020",)), (service_accounts, ("AD-021",)), (duplicates_and_stale, ("AD-022",)),
    (delegation, ("AD-023",)), (approval_inputs, ("AD-024",)),
    # AD-025 ... AD-044 (TZ section 8): read the same stored sections (and, for the controller's own settings, its Windows checks); AD-020 is judged above, so they can name it.
    *ad_password_controls.STEPS, *ad_host_controls.STEPS, *ad_directory_controls.STEPS,
)
_STAGE_ERRORS = (TypeError, AttributeError, KeyError, ValueError, IndexError, ArithmeticError)


def _guarded(ctx, step, identifiers):
    """One control. Stored evidence of an unexpected shape (a damaged or tampered snapshot) leaves its control without a verdict."""
    results, findings = len(ctx.results), len(ctx.findings)
    try:
        step(ctx)
    except _STAGE_ERRORS:
        del ctx.results[results:], ctx.findings[findings:]
        for identifier in identifiers:
            ctx.derive(identifier, "not_checked", "Saqlangan dalilning shakli kutilganidan farq qiladi; xulosa chiqarilmadi.")


def ad_checks(ip: str, checks: list, knowledge=None, today: date | None = None):
    """(derived AD-001 ... AD-024 checks, findings) of a device the AD collector reached; ([], []) for any other device.

    The controls are produced when the LDAPS bind was answered (observed) or refused (permission_denied). A refused bind gives every control
    ``permission_denied``; a bind that was never attempted for the directory (``AD-ADVANCED``) gives ``not_checked``."""
    connect = single(checks, "AD-CONNECT")
    if connect is None or connect.get("outcome") not in {"observed", "permission_denied"} or any(item.get("id") in CONTROL_IDS for item in checks):
        return [], []
    ctx = Context(ip, checks, knowledge, today or datetime.now(timezone.utc).date())
    if connect["outcome"] == "permission_denied":
        for identifier in CONTROL_IDS:
            ctx.derive(identifier, "permission_denied", f"LDAPS hisobi rad etildi yoki ruxsat yetarli emas: {connect.get('reason') or 'sabab ko‘rsatilmagan'}")
        return ctx.results, ctx.findings
    opted_out = single(checks, "AD-ADVANCED")
    if opted_out is not None and not any(item.get("id") in RAW_IDS for item in checks):
        for identifier in CONTROL_IDS:
            ctx.derive(identifier, "not_checked", opted_out.get("reason") or "Katalogni o‘qish o‘chirib qo‘yilgan.")
        return ctx.results, ctx.findings
    for step, identifiers in STEPS:
        _guarded(ctx, step, identifiers)
    return ctx.results, ctx.findings


def _number(value):
    return value if type(value) is int and value >= 0 else None


def _text(value):
    return value if isinstance(value, str) and value.strip() else None


def ad_summary(checks: list):
    """Counts read from the stored directory sections for the Active Directory panel.

    A number (or name) is None when its section was not read completely, is damaged, or lacks the field: unknown stays unknown and nothing
    is estimated. A damaged section only blanks its own fields; this function never raises, so a summary can not discard the controls."""
    if not any(item.get("id") in RAW_IDS for item in checks):
        return None
    ctx = Context("", checks, None, datetime.now(timezone.utc).date())

    def read(function):
        try:
            return function()
        except _STAGE_ERRORS:
            return None

    def detail(identifier, function):
        found = ctx.complete(identifier)
        return read(lambda: function(found.details)) if found else None

    def privileged_part(function):
        found = ctx.complete("AD-DIR-PRIVILEGED")
        if not found:
            return None
        return read(lambda: function([item for item in found.details["groups"] if isinstance(item, dict)]))

    def principal_count(groups):
        if any(item.get("applicable") is not True for item in groups):
            return None  # a forest root group was not readable through this (child) domain's controller: a count of the others would understate the figure
        return len(_principals({item["key"]: item for item in groups}))

    def group_row(item):
        members = {(m.get("sid") or m.get("dn")) for m in item["members"] if m["kind"] != "group"}
        return {"label": _text(item.get("label")) or "—", "members": len(members), "complete": item["complete"] is True}

    return {"domain": detail("AD-DIR-DOMAIN", lambda d: _text(d.get("dnsName"))),
            "forestRoot": detail("AD-DIR-ROOT", lambda d: v.dn_domain(d["rootDomainNamingContext"]) if _text(d.get("rootDomainNamingContext")) else None),
            "domainControllers": detail("AD-DIR-DCS", lambda d: len(d["dcs"]) if isinstance(d.get("dcs"), list) else None),
            "sites": detail("AD-DIR-SITES", lambda d: len(d["sites"]) if isinstance(d.get("sites"), list) else None),
            "trusts": detail("AD-DIR-TRUSTS", lambda d: _number(d.get("count"))),
            "users": detail("AD-DIR-USERS", lambda d: _number(d.get("total"))), "enabledUsers": detail("AD-DIR-USERS", lambda d: _number(d.get("enabled"))),
            "computers": detail("AD-DIR-COMPUTERS", lambda d: _number(d.get("total"))), "groups": detail("AD-DIR-GROUPS", lambda d: _number(d.get("total"))),
            "serviceAccounts": detail("AD-DIR-USERS", lambda d: _number(d.get("service"))),
            "privilegedAccounts": privileged_part(principal_count),
            "privilegedGroups": privileged_part(lambda groups: [group_row(item) for item in groups if item.get("applicable")])}
