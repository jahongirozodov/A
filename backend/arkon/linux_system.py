"""LNX-01 ... LNX-05, LNX-15 and LNX-19: distribution, kernel, packages, security updates, CVE candidates, mandatory access control, time."""
from __future__ import annotations

import re

from .linux_read import Context, keyvalues, listed, parse_os_release, sections, single

# os-release ID -> support class. MVP: Ubuntu, Debian, RHEL, Rocky Linux, AlmaLinux. Later: Oracle Linux and SUSE. Anything else: generic checks only.
MVP_IDS = {"ubuntu": "Ubuntu", "debian": "Debian", "rhel": "Red Hat Enterprise Linux", "rocky": "Rocky Linux", "almalinux": "AlmaLinux"}
LATER_IDS = {"ol": "Oracle Linux", "sles": "SUSE Linux Enterprise", "sled": "SUSE Linux Enterprise", "opensuse-leap": "openSUSE", "opensuse-tumbleweed": "openSUSE", "opensuse": "openSUSE"}
# Distributions whose fix thresholds the signed package may carry (distribution_fixes.RPM_DISTRIBUTIONS and Debian/Ubuntu).
FIX_IDS = frozenset({"debian", "ubuntu", "rhel", "rocky", "almalinux", "centos", "ol", "fedora", "amzn"})
_THRESHOLDS = {"debian_fixed_threshold", "ubuntu_fixed_threshold", "rpm_fixed_threshold"}
_BELOW = {"debian_package_version", "ubuntu_package_version", "rpm_package_version"}
_SECURITY_PACKAGES = {
    "openssh-server": "SSH serveri", "openssh-clients": "SSH mijozi", "auditd": "audit", "audit": "audit", "fail2ban": "fail2ban",
    "ufw": "ufw", "firewalld": "firewalld", "nftables": "nftables", "iptables": "iptables", "apparmor": "AppArmor",
    "selinux-policy": "SELinux", "policycoreutils": "SELinux", "cryptsetup": "LUKS", "aide": "AIDE", "rkhunter": "rkhunter",
    "clamav": "ClamAV", "unattended-upgrades": "avtomatik yangilash", "dnf-automatic": "avtomatik yangilash",
    "chrony": "chrony", "ntp": "ntp", "docker.io": "Docker", "docker-ce": "Docker", "podman": "Podman", "restic": "restic",
    "borgbackup": "borg", "rsnapshot": "rsnapshot", "duplicity": "duplicity", "bacula-fd": "Bacula", "bareos-filedaemon": "Bareos",
    "veeam": "Veeam", "wazuh-agent": "Wazuh", "falco": "Falco", "osquery": "osquery",
}
_KERNEL = re.compile(r"Linux ([0-9]+\.[0-9]+(?:\.[0-9]+)?(?:[-+~.][A-Za-z0-9.+~_-]{0,100})?) ([A-Za-z0-9_]{2,20})(?: ([A-Za-z/]{3,20}))?")
_MAX_PACKAGE_ROWS = 50000


def distribution_class(release_id):
    if release_id in MVP_IDS:
        return "mvp"
    return "later" if release_id in LATER_IDS else "generic"


def release_of(ctx: Context):
    """(os-release fields, LIN-OS source) from one complete, unambiguous answer, else (None, source)."""
    source = ctx.source("LIN-OS")
    fields = parse_os_release(source.text) if source.ok else None
    if fields is not None and not (fields.get("ID") or fields.get("PRETTY_NAME") or fields.get("NAME")):
        fields = None
    return fields, source


# ---- LNX-01 ----------------------------------------------------------------------------------------------------------

def distribution(ctx: Context):
    fields, source = release_of(ctx)
    if not source.ok:
        return ctx.blocked("LNX-01", [("LIN-OS", "Distributiv ma’lumoti (os-release)")])
    if fields is None:
        return ctx.derive("LNX-01", "not_checked", "os-release o‘qildi, lekin nomi va versiyasi bir ma’noli o‘qib bo‘lmadi (takroriy yoki yaroqsiz qator); distributiv aniqlanmadi.", [source])
    release_id = (fields.get("ID") or "").casefold()
    name = fields.get("PRETTY_NAME") or fields.get("NAME") or release_id
    version = fields.get("VERSION_ID") or ""
    support = distribution_class(release_id)
    details = {"id": release_id, "name": name, "versionId": version, "codename": fields.get("VERSION_CODENAME", ""), "idLike": fields.get("ID_LIKE", ""),
               "supportClass": support}
    shown = f"{name} ({release_id or 'ID yo‘q'}{' ' + version if version else ''})"
    if support == "mvp":
        reason = f"Distributiv: {shown}. Bu MVP qo‘llab-quvvatlanadigan distributiv."
    elif support == "later":
        reason = f"Distributiv: {shown}. Bu distributiv keyingi kengaytirish rejasida: faqat umumiy tekshiruvlar ishonchli, distributivga xos natijalar tasdiqlanmagan."
    else:
        reason = f"Distributiv: {shown}. Bu distributiv MVP ro‘yxatida (Ubuntu, Debian, RHEL, Rocky Linux, AlmaLinux) yo‘q: faqat umumiy tekshiruvlar qo‘llab-quvvatlanadi."
    if not version:
        reason += " Versiya raqami e’lon qilinmagan (masalan, doimiy yangilanadigan distributiv)."
    reason += " Qo‘llab-quvvatlash muddati bu nazoratda baholanmaydi."
    return ctx.derive("LNX-01", "observed", reason, [source], details)


# ---- LNX-02 ----------------------------------------------------------------------------------------------------------

def kernel(ctx: Context):
    source = ctx.source("LIN-KERNEL")
    if not source.ok:
        return ctx.blocked("LNX-02", [("LIN-KERNEL", "Kernel versiyasi")])
    lines = [line for line in source.text.splitlines() if line.strip()]
    match = _KERNEL.fullmatch(lines[0].strip()) if len(lines) == 1 else None
    if match is None:
        return ctx.derive("LNX-02", "not_checked", "uname natijasi kutilgan shaklda emas (bitta «Linux versiya arxitektura» qatori); kernel versiyasi aniqlanmadi.", [source])
    release, machine = match.group(1), match.group(2)
    base = re.match(r"[0-9]+\.[0-9]+(?:\.[0-9]+)?", release).group(0)
    return ctx.derive("LNX-02", "observed", f"Kernel: Linux {release} ({machine}). Kernel qo‘llab-quvvatlash muddati va ochiq zaifliklari bu nazoratda baholanmaydi; paket tuzatmalari LNX-03 va LNX-05 da.",
                      [source], {"release": release, "baseVersion": base, "architecture": machine})


# ---- LNX-04 ----------------------------------------------------------------------------------------------------------

def parse_packages(text: str):
    """(rows, invalid, manager) with rows of (name, version); one package manager per answer, dpkg rows only when installed."""
    rows, invalid, managers, not_installed = [], 0, set(), 0
    for line in text.split("\n"):
        if not line.strip():
            continue
        fields = line.split("\t")
        if fields[0] == "dpkg" and len(fields) == 6 and fields[1] and fields[3]:
            managers.add("dpkg")
            if fields[2] == "installed":
                rows.append((fields[1], fields[3]))
            else:
                not_installed += 1
        elif fields[0] == "rpm" and len(fields) == 5 and fields[1] and fields[3]:
            managers.add("rpm")
            rows.append((fields[1], fields[3]))
        else:
            invalid += 1
    manager = next(iter(managers)) if len(managers) == 1 else None
    return rows, invalid, manager, not_installed


def packages(ctx: Context):
    source = ctx.source("LIN-PACKAGES")
    if not source.ok:
        return ctx.blocked("LNX-04", [("LIN-PACKAGES", "Paketlar ro‘yxati")])
    rows, invalid, manager, not_installed = parse_packages(source.text)
    if not rows or manager is None or invalid or len(rows) > _MAX_PACKAGE_ROWS:
        why = ("yaroqsiz qatorlar bor" if invalid else "paket menejeri bir ma’noli emas" if not rows or manager is None else "qatorlar soni chegaradan oshdi")
        return ctx.derive("LNX-04", "not_checked", f"Paketlar ro‘yxati ishonchli emas ({why}); inventar tasdiqlanmadi va uni CVE nomzodlari uchun ishlatib bo‘lmaydi.", [source])
    names = {name.casefold() for name, _version in rows}
    present = sorted({label for key, label in _SECURITY_PACKAGES.items() if key in names})
    details = {"packageManager": manager, "installedCount": len(rows), "distinctNames": len(names), "notInstalledStates": not_installed, "securityTools": present}
    reason = (f"{'dpkg' if manager == 'dpkg' else 'rpm'} bo‘yicha {len(rows)} ta paket o‘qildi ({len(names)} ta nom). "
              + (f"Xavfsizlik vositalari paketlari: {listed(present, 12)}. " if present else "Tanish xavfsizlik vositalari paketlari topilmadi. ")
              + "Ro‘yxat to‘liq o‘qildi; paketning ishlayotganligi yoki sozlanganligi bu yerda baholanmaydi.")
    return ctx.derive("LNX-04", "observed", reason, [source], details)


# ---- LNX-03 and LNX-05 -----------------------------------------------------------------------------------------------

def _match(ctx: Context):
    found = [item for item in ctx.checks if isinstance(item, dict) and item.get("id") == "KNOWLEDGE-MATCH"]
    return found[0] if len(found) == 1 else None


def _advisory_rows(ctx: Context, match):
    proof = match.get("evidence") if match else None
    details = proof.get("details") if isinstance(proof, dict) else None
    if (match is None or match.get("outcome") != "observed" or not isinstance(details, dict)
            or proof.get("method") != "offline_knowledge_lookup" or details.get("confirmedVulnerabilities") != 0):
        return None
    candidates = [row for row in ctx.advisories if isinstance(row, dict) and row.get("evidenceKind") == "linux-package"]
    thresholds = [row for row in details.get("fixThresholds") or [] if isinstance(row, dict) and row.get("matchBasis") in _THRESHOLDS]
    return candidates, thresholds, int(details.get("fixThresholdCount") or 0)


def _knowledge_gap(ctx: Context, match, identifier, source):
    if match is None:
        return ctx.derive(identifier, "not_checked", "Oflayn bilim bazasi bilan solishtirish bajarilmadi (KNOWLEDGE-MATCH yo‘q): imzolangan advisory to‘plami bo‘lmasa holat noma’lum.", [source])
    reason = match.get("reason") or "Imzolangan advisory to‘plami bu inventarga mos kelmadi."
    return ctx.derive(identifier, "not_checked", f"Oflayn bilim bazasi natijasi yo‘q: {reason} Holat noma’lum, tekshirilmagan paket yangilanishlari bor deb ham, yo‘q deb ham aytilmaydi.", [source, match])


def security_updates(ctx: Context):
    fields, os_source = release_of(ctx)
    package_source = ctx.source("LIN-PACKAGES")
    if fields is None or not package_source.ok:
        return ctx.blocked("LNX-03", [("LIN-OS", "Distributiv ma’lumoti (os-release)"), ("LIN-PACKAGES", "Paketlar ro‘yxati")]) or ctx.derive(
            "LNX-03", "not_checked", "Distributiv aniqlanmadi; xavfsizlik yangilanishlari baholanmadi.", [os_source])
    release_id = (fields.get("ID") or "").casefold()
    if release_id not in FIX_IDS:
        return ctx.derive("LNX-03", "not_checked", f"«{release_id or 'noma’lum'}» distributivi uchun imzolangan tuzatma ma’lumoti qo‘llab-quvvatlanmaydi; yangilanishlar holati noma’lum. Paket menejeri yangilanish bazasi yangilanmaydi va tarmoqqa chiqilmaydi.", [os_source, package_source])
    match = _match(ctx)
    rows = _advisory_rows(ctx, match)
    if rows is None:
        return _knowledge_gap(ctx, match, "LNX-03", package_source)
    candidates, thresholds, threshold_count = rows
    below = [row for row in candidates if row.get("matchBasis") in _BELOW]
    if not below and not threshold_count:
        return ctx.derive("LNX-03", "not_checked", "Imzolangan bazada bu distributiv relizi va paketlari uchun tuzatma yozuvi topilmadi: xavfsizlik yangilanishlari holati noma’lum (yozuv yo‘qligi yangilanish o‘rnatilganini bildirmaydi).",
                          [os_source, package_source, match])
    ids = sorted({str(row.get("advisoryId") or row.get("id")) for row in below})
    names = sorted({str(row.get("observedProduct")) for row in below})
    details = {"belowFixCount": len(below), "packages": names[:50], "advisoryIds": ids[:50], "fixThresholdsMet": threshold_count,
               "patchOrBackportValidated": False, "knowledgeSequence": (below[0] if below else {}).get("knowledgeSequence")}
    if below:
        return ctx.derive("LNX-03", "tentative", f"Imzolangan distributiv yozuvlariga ko‘ra {len(names)} ta paketda ({listed(names, 5)}) o‘rnatilgan manba versiyasi tuzatma versiyasidan past: {len(ids)} ta advisory. "
                          "Bu nomzod: tuzatma boshqa kanaldan o‘rnatilgan bo‘lishi mumkin, qo‘lda tasdiqlang. Hech narsa yangilanmadi.", [os_source, package_source, match], details)
    return ctx.derive("LNX-03", "observed", f"Imzolangan bazadagi {threshold_count} ta tuzatma yozuvi bo‘yicha o‘rnatilgan versiya tuzatmaga teng yoki yuqori; o‘rnatilmagan tuzatma topilmadi. "
                      "Bu barcha xavfsizlik yangilanishlari o‘rnatilganini tasdiqlamaydi: baza faqat o‘z yozuvlarini qamraydi.", [os_source, package_source, match], details)


def package_cve(ctx: Context):
    source = ctx.source("LIN-PACKAGES")
    if not source.ok:
        return ctx.blocked("LNX-05", [("LIN-PACKAGES", "Paketlar ro‘yxati")])
    match = _match(ctx)
    rows = _advisory_rows(ctx, match)
    if rows is None:
        return _knowledge_gap(ctx, match, "LNX-05", source)
    candidates, _thresholds, threshold_count = rows
    fixed = [row for row in candidates if isinstance(row.get("fixThreshold"), dict)]
    open_candidates = [row for row in candidates if not isinstance(row.get("fixThreshold"), dict)]
    ids = sorted({str(row.get("advisoryId") or row.get("id")) for row in open_candidates})
    details = {"candidateCount": len(candidates), "withDistributionFixCount": len(fixed), "unconfirmedCount": len(open_candidates), "advisoryIds": ids[:50],
               "fixThresholdsMet": threshold_count, "manualValidationRequired": True, "patchOrBackportValidated": False, "confirmedVulnerabilities": 0}
    if open_candidates:
        return ctx.derive("LNX-05", "tentative", f"{len(open_candidates)} ta CVE nomzodi paket nomi va versiyasi bo‘yicha mos keldi"
                          + (f"; yana {len(fixed)} tasi uchun distributiv tuzatma versiyasi o‘rnatilgan ko‘rinadi (backport hisobga olindi)" if fixed else "")
                          + ". Versiya mosligi zaiflik tasdig‘i emas: vendor tuzatmasi va aniq build qo‘lda tekshirilishi kerak.", [source, match], details)
    if fixed:
        return ctx.derive("LNX-05", "observed", f"{len(fixed)} ta nomzod uchun distributiv tuzatma versiyasi o‘rnatilgan ko‘rinadi (backport hisobga olindi); tasdiqsiz nomzod qolmadi. Bu zaiflik yo‘qligini tasdiqlamaydi.", [source, match], details)
    return ctx.derive("LNX-05", "observed", "Imzolangan bazada bu paketlar uchun nomzod topilmadi. Bu zaiflik yo‘qligini tasdiqlamaydi: baza faqat o‘z yozuvlarini qamraydi.", [source, match], details)


# ---- LNX-15 ----------------------------------------------------------------------------------------------------------

def mandatory_access_control(ctx: Context):
    selinux, apparmor = ctx.source("LIN-SELINUX"), ctx.source("LIN-APPARMOR")
    states = {"Enforcing", "Permissive", "Disabled"}
    mode = selinux.text.strip() if selinux.ok and selinux.text.strip() in states else None
    values = keyvalues(apparmor.text) if apparmor.ok else {}
    enabled = single(values, "enabled")
    apparmor_on = {"Y": True, "N": False}.get(enabled) if apparmor.ok else None
    profiles = single(values, "profiles") == "readable"
    enforce = int(single(values, "enforce") or 0) if profiles and (single(values, "enforce") or "0").isdigit() else None
    complain = int(single(values, "complain") or 0) if profiles and (single(values, "complain") or "0").isdigit() else None
    sources = [source for source in (selinux, apparmor) if source.item is not None]
    details = {"selinux": mode, "apparmorEnabled": apparmor_on, "apparmorEnforce": enforce, "apparmorComplain": complain}
    if mode == "Enforcing":
        return ctx.derive("LNX-15", "pass", "SELinux joriy paytda majburlash (Enforcing) rejimida.", sources, details)
    if mode == "Permissive":
        item = ctx.derive("LNX-15", "finding", "SELinux faqat qayd etish (Permissive) rejimida: siyosat buzilishlarini to‘smaydi." + (" AppArmor ham baholandi, lekin SELinux asosiy mexanizm." if apparmor_on else ""), sources, details)
        ctx.add_finding("LNX-15", "SELinux faqat qayd etish rejimida", "O‘rta", item, "SELinux rejimini tashkilotning xost siyosati bilan solishtiring va kerak bo‘lsa Enforcing rejimiga o‘tkazing.")
        return item
    if apparmor_on is True:
        if profiles and enforce is not None and complain is not None:
            if enforce > 0:
                return ctx.derive("LNX-15", "pass", f"AppArmor yoqilgan; {enforce} ta profil majburlash va {complain} ta profil qayd etish rejimida.", sources, details)
            item = ctx.derive("LNX-15", "finding", f"AppArmor yoqilgan, lekin majburlash rejimida profil yo‘q ({complain} ta profil faqat qayd etish rejimida).", sources, details)
            ctx.add_finding("LNX-15", "AppArmor profillari majburlanmagan", "O‘rta", item, "Muhim xizmatlar profillarini enforce rejimiga o‘tkazishni ko‘rib chiqing.")
            return item
        return ctx.derive("LNX-15", "observed", "AppArmor yoqilgan, lekin profillar soni va rejimi bu hisob bilan o‘qilmadi (root huquqi kerak); majburlash holati tasdiqlanmadi.", sources, details)
    selinux_none = mode == "Disabled" or selinux.state == "absent"
    apparmor_none = apparmor_on is False or apparmor.state == "absent"
    if selinux_none and apparmor_none:
        what = ("SELinux o‘chirilgan" if mode == "Disabled" else "SELinux topilmadi") + (", AppArmor ham yoqilmagan" if apparmor_on is False else ", AppArmor ham topilmadi")
        return ctx.derive("LNX-15", "observed", f"{what}: majburiy kirish nazorati mexanizmi faol emas. Bu tashkilot siyosati bo‘yicha baholanadi; avtomatik topilma qo‘shilmadi.", sources, details)
    denied = "denied" in {selinux.state, apparmor.state}
    return ctx.derive("LNX-15", "permission_denied" if denied else "not_checked",
                      "SELinux va AppArmor holati to‘liq aniqlanmadi" + (": bir manbaga ruxsat yo‘q." if denied else " (o‘qilmadi yoki qiymat tushunarsiz); holat noma’lum."), sources, details)


# ---- LNX-19 ----------------------------------------------------------------------------------------------------------

_SOURCE_LINE = re.compile(r"(?:server|pool|peer)[ \t]+(\S+)")
_HOST = re.compile(r"[A-Za-z0-9][A-Za-z0-9.:_-]{0,252}")


def time_sources(text: str):
    """Server names written in the time daemon files and whether every directive was understood."""
    names, odd = [], False
    for path, lines in sections(text).items():
        for line in lines:
            body = line.strip()
            if body.startswith(("server", "pool", "peer")):
                match = _SOURCE_LINE.match(body)
                values = [match.group(1)] if match else []
            elif body.startswith(("NTP=", "FallbackNTP=")):
                values = body.partition("=")[2].split()
            else:
                continue
            if not values or any(not _HOST.fullmatch(value) for value in values):
                odd = True
            names.extend(value for value in values if _HOST.fullmatch(value))
    return sorted(set(names))[:50], odd


def time_sync(ctx: Context):
    source = ctx.source("LIN-TIME")
    if not source.ok:
        return ctx.blocked("LNX-19", [("LIN-TIME", "Vaqt sinxronizatsiyasi holati")])
    values = keyvalues(source.text)
    synced = {"yes": True, "no": False}.get(single(values, "NTPSynchronized"))
    daemon = {"yes": True, "no": False}.get(single(values, "NTP"))
    sources_source = ctx.source("LIN-TIME-SOURCES")
    names, odd = time_sources(sources_source.text) if sources_source.ok else ([], False)
    details = {"synchronized": synced, "ntpServiceEnabled": daemon, "configuredSources": names, "sourcesReadable": sources_source.ok and not odd}
    used = [source] + ([sources_source] if sources_source.item is not None else [])
    shown = (f" Sozlangan manbalar: {listed(names, 6)}." if names else " Vaqt manbalari fayllardan o‘qilmadi yoki ular standart (distributiv) manbalarga tayanadi.")
    if synced is None:
        return ctx.derive("LNX-19", "not_checked", "Vaqt sinxronizatsiyasi holati tushunarsiz yoki takroriy; holat noma’lum.", used, details)
    if synced:
        return ctx.derive("LNX-19", "pass", "Tizim vaqti hozir sinxronlangan (bir martalik kuzatuv)." + shown, used, details)
    item = ctx.derive("LNX-19", "finding", "Tizim vaqti hozir sinxronlanmagan." + (" NTP xizmati yoqilgan ko‘rinadi, lekin sinxronlanish yakunlanmagan." if daemon else " NTP xizmati yoqilmagan.") + shown, used, details)
    ctx.add_finding("LNX-19", "Linux vaqt sinxronizatsiyasi ishlamayapti", "Past", item, "Vaqt xizmati (chrony yoki systemd-timesyncd), uning manbalari va tarmoq yo‘lini tekshiring.")
    return item
