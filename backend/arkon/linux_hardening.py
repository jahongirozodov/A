"""LNX-09 ... LNX-12, LNX-14, LNX-16, LNX-17, LNX-18 and LNX-20: firewall, services, file modes, logs, disk encryption, scheduled tasks, backup, containers."""
from __future__ import annotations

import json
import re

from .linux_read import (Context, MAX_LISTED, bounded, keyvalues, listed, parse_enabled_units, parse_running_units, sections, single, unit_base)
from .linux_system import parse_packages

# Obsolete services that send passwords in clear text or have no authentication. Their presence is a finding on any host.
LEGACY_SERVICES = re.compile(r"(?:inetutils-)?(?:telnetd?|rshd?|rlogind?|rexecd?|tftpd?(?:-hpa)?|ypserv|talk|ntalk)", re.IGNORECASE)
_BACKUP_TOOLS = {"restic": "restic", "borgbackup": "BorgBackup", "borg": "BorgBackup", "rsnapshot": "rsnapshot", "duplicity": "duplicity", "bacula-fd": "Bacula",
                 "bareos-filedaemon": "Bareos", "veeam": "Veeam", "amanda-client": "Amanda", "urbackup-client": "UrBackup", "timeshift": "Timeshift"}


def _quoted(value):
    return value.strip().strip('"').strip("'") if isinstance(value, str) else None


# ---- LNX-09 ----------------------------------------------------------------------------------------------------------

def firewall(ctx: Context):
    source = ctx.source("LIN-FIREWALL")
    if not source.ok:
        return ctx.blocked("LNX-09", [("LIN-FIREWALL", "Firewall holati")])
    values = keyvalues(source.text)
    unit = lambda name: single(values, f"unit.{name}")  # noqa: E731
    firewalld = unit("firewalld") == "active" and single(values, "firewalld.state") == "running"
    ufw = unit("ufw") == "active" and single(values, "ufw.ENABLED") == "yes"
    policy = (_quoted(single(values, "ufw.DEFAULT_INPUT_POLICY")) or "").upper()
    zone = single(values, "firewalld.zone")
    some_readable = "kernelrules" not in values and any(f"{tool}.rules" in values for tool in ("iptables", "nft"))
    kernel_readable = some_readable and single(values, "iptables") != "unreadable" and single(values, "nft") != "unreadable"
    policies = [value.casefold() for key in ("iptables.input", "nft.input") for value in values.get(key, []) if value]
    rules = sum(int(value) for key in ("iptables.rules", "nft.rules") for value in values.get(key, []) if value.isdigit())
    details = {"firewalldRunning": firewalld, "ufwEnabled": ufw, "ufwDefaultInput": policy or None, "firewalldZone": zone, "kernelRulesReadable": kernel_readable,
               "inputPolicies": policies, "kernelRuleCount": rules if some_readable else None,
               "serviceActive": {name: unit(name) for name in ("firewalld", "ufw", "nftables", "iptables", "netfilter-persistent")}}
    if firewalld or ufw:
        name = "firewalld" if firewalld else "ufw"
        if (firewalld and zone == "trusted") or (ufw and policy == "ACCEPT"):
            item = ctx.derive("LNX-09", "finding", f"{name} yoqilgan, lekin kiruvchi trafik standart bo‘yicha ruxsat etilgan ({'zona «trusted»' if firewalld else 'DEFAULT_INPUT_POLICY=ACCEPT'}).", [source], details)
            ctx.add_finding("LNX-09-OPEN", "Firewall yoqilgan, lekin standart siyosat hammasiga ochiq", "O‘rta", item, "Standart kiruvchi siyosatni DROP yoki REJECT qiling va faqat kerakli portlarni oching.")
            return item
        if not (zone if firewalld else policy):
            return ctx.derive("LNX-09", "observed", f"{name} yoqilgan va ishlayapti, lekin standart kiruvchi siyosat o‘qilmadi ({'standart zona' if firewalld else 'DEFAULT_INPUT_POLICY'} noma’lum): hammaga ochiq yoki yopiq ekani tasdiqlanmadi, shuning uchun o‘tdi berilmaydi.", [source], details)
        return ctx.derive("LNX-09", "pass", f"{name} yoqilgan va ishlayapti" + (f" (standart zona: {zone})" if firewalld else f" (standart kiruvchi siyosat: {policy})")
                          + ". Qoidalarning yetarliligi bu nazoratda baholanmaydi.", [source], details)
    if some_readable and any(value in {"drop", "reject"} for value in policies):
        return ctx.derive("LNX-09", "pass", "Boshqaruvchi xizmat (firewalld/ufw) faol emas, lekin yadro filtrida kiruvchi trafik standart bo‘yicha taqiqlangan (INPUT siyosati DROP/REJECT). Qoidalarning yetarliligi baholanmaydi.", [source], details)
    managers_known = all(unit(name) not in (None, "") for name in ("firewalld", "ufw"))
    if kernel_readable and managers_known and policies and all(value == "accept" for value in policies) and rules == 0:
        item = ctx.derive("LNX-09", "finding", "Firewall xizmati faol emas, yadro filtrida qoida yo‘q va kiruvchi trafik hamma uchun ruxsat etilgan.", [source], details)
        ctx.add_finding("LNX-09-NONE", "Firewall qoidalari yo‘q", "Yuqori", item, "firewalld, ufw yoki nftables bilan kiruvchi trafikni cheklang.")
        return item
    if not some_readable:
        return ctx.derive("LNX-09", "permission_denied", "Faol firewall xizmati (firewalld/ufw) topilmadi; yadro filtri qoidalarini o‘qish uchun root huquqi kerak, bu hisobda yo‘q. Parol so‘ralmaydi va sudo ishlatilmaydi. Holat noma’lum.", [source], details)
    return ctx.derive("LNX-09", "observed", f"Boshqaruvchi xizmat faol emas; yadro filtrida {rules} ta qoida va INPUT siyosati ({listed(policies) or 'noma’lum'}) bor. Bunday qo‘lda sozlangan filtrning yetarliligi baholanmadi.", [source], details)


# ---- LNX-10 and LNX-11 -----------------------------------------------------------------------------------------------

def _service_control(ctx: Context, identifier, raw, what, parse):
    source = ctx.source(raw)
    if not source.ok:
        return ctx.blocked(identifier, [(raw, what)])
    names, invalid = parse(source.text)
    if invalid or not names:
        return ctx.derive(identifier, "not_checked", f"{what} ishonchli o‘qilmadi ({invalid} ta yaroqsiz qator yoki ro‘yxat bo‘sh); hukm chiqarilmaydi.", [source])
    legacy = sorted({name for name in names if LEGACY_SERVICES.fullmatch(unit_base(name))})
    units, over = bounded(sorted(set(names)), 400)
    details = {"units": units, "unitCount": len(set(names)), "listTruncatedInFact": over, "legacyUnits": legacy, "complete": not over}
    extra = []
    sources = [source]
    if identifier == "LNX-11":
        running = ctx.source("LIN-SERVICES")
        if running.ok:
            now, bad = parse_running_units(running.text)
            if not bad:
                idle = sorted(name for name in set(names) if name not in set(now))
                details["enabledNotRunning"] = bounded(idle, 100)[0]
                extra.append(f"yoqilgan, lekin hozir ishlamayotgan: {len(idle)} ta")
                sources.append(running)
    text = f"{len(set(names))} ta xizmat" + (f" ({'; '.join(extra)})" if extra else "") + ". "
    if legacy:
        item = ctx.derive(identifier, "finding", text + f"Eskirgan va shifrlanmagan xizmat topildi: {listed(legacy)}.", sources, details)
        ctx.add_finding(f"{identifier}-LEGACY", "Eskirgan, shifrlanmagan tarmoq xizmati yoqilgan", "Yuqori", item, "Bunday xizmatni o‘chiring va xavfsiz muqobil (SSH, SFTP) ishlating.")
        return item
    return ctx.derive(identifier, "observed", text + "Eskirgan shifrlanmagan xizmat topilmadi (faqat .service birliklari o‘qiladi; socket orqali ishga tushadigan xizmatlar tekshirilmaydi). Ruxsat etilgan va taqiqlangan xizmatlar tashkilot siyosatiga bog‘liq; siyosat bo‘lmasa faqat kuzatuv qilinadi.", sources, details)


def running_services(ctx: Context):
    return _service_control(ctx, "LNX-10", "LIN-SERVICES", "Ishlayotgan xizmatlar ro‘yxati", parse_running_units)


def enabled_services(ctx: Context):
    return _service_control(ctx, "LNX-11", "LIN-UNITFILES", "Avtomatik yoqiladigan xizmatlar ro‘yxati", lambda text: parse_enabled_units(text, ".service"))


# ---- LNX-12 ----------------------------------------------------------------------------------------------------------

_ROOT = frozenset({"root"})
# path (or glob prefix/suffix) -> (largest allowed mode, owners, groups, severity, required)
FILE_RULES = {
    "/etc/passwd": (0o644, _ROOT, _ROOT, "O‘rta", True), "/etc/passwd-": (0o644, _ROOT, _ROOT, "O‘rta", False),
    "/etc/group": (0o644, _ROOT, _ROOT, "O‘rta", True), "/etc/group-": (0o644, _ROOT, _ROOT, "O‘rta", False),
    "/etc/shadow": (0o640, _ROOT, frozenset({"root", "shadow"}), "Yuqori", True), "/etc/shadow-": (0o640, _ROOT, frozenset({"root", "shadow"}), "Yuqori", False),
    "/etc/gshadow": (0o640, _ROOT, frozenset({"root", "shadow"}), "Yuqori", False), "/etc/gshadow-": (0o640, _ROOT, frozenset({"root", "shadow"}), "Yuqori", False),
    "/etc/sudoers": (0o440, _ROOT, _ROOT, "Yuqori", False), "/etc/ssh/sshd_config": (0o644, _ROOT, _ROOT, "O‘rta", True),
    "/etc/crontab": (0o644, _ROOT, _ROOT, "O‘rta", False), "/etc/fstab": (0o644, _ROOT, _ROOT, "O‘rta", False), "/etc/login.defs": (0o644, _ROOT, _ROOT, "O‘rta", False),
    "/boot/grub/grub.cfg": (0o644, _ROOT, _ROOT, "Past", False), "/boot/grub2/grub.cfg": (0o644, _ROOT, _ROOT, "Past", False),
    "/root": (0o750, _ROOT, _ROOT, "O‘rta", False),
}
_HOST_KEY = re.compile(r"/etc/ssh/ssh_host_[a-z0-9_]+_key")
# ``stat -c %a`` prints the mode without leading zeros: mode 000 (the default of /etc/shadow on RHEL, Rocky and AlmaLinux) is ``0``.
_ROW = re.compile(r"([0-7]{1,4})\|([^|]{1,64})\|([^|]{1,64})\|([^|]{1,40})\|(/[^|\n]{1,200})")


def file_modes(ctx: Context):
    source = ctx.source("LIN-FILEMODES")
    if not source.ok:
        return ctx.blocked("LNX-12", [("LIN-FILEMODES", "Muhim fayllar ruxsatlari")])
    rows, invalid = {}, 0
    for line in source.text.splitlines():
        if not line.strip():
            continue
        match = _ROW.fullmatch(line)
        if match is None or match.group(5) in rows:
            invalid += 1
            continue
        rows[match.group(5)] = (int(match.group(1), 8), match.group(2), match.group(3), match.group(4))
    if invalid or not rows:
        return ctx.derive("LNX-12", "not_checked", f"Fayl ruxsatlari ishonchli o‘qilmadi ({invalid} ta yaroqsiz yoki takroriy qator); hukm chiqarilmaydi.", [source])
    bad, checked = [], 0
    for path, (mode, owner, group, kind) in sorted(rows.items()):
        rule = FILE_RULES.get(path) or ((0o640, _ROOT, frozenset({"root", "ssh_keys"}), "Yuqori", False) if _HOST_KEY.fullmatch(path) else None)
        if rule is None:
            continue
        checked += 1
        limit, owners, groups, severity, _required = rule
        reasons = []
        if mode & ~limit & 0o7777:
            reasons.append(f"ruxsat {mode:o} (ruxsat etilgan eng ko‘pi {limit:o})")
        if owner not in owners:
            reasons.append(f"egasi {owner}")
        if group not in groups:
            reasons.append(f"guruhi {group}")
        if reasons:
            bad.append({"path": path, "mode": f"{mode:o}", "owner": owner, "group": group, "problem": "; ".join(reasons), "severity": severity})
    missing = sorted(path for path, rule in FILE_RULES.items() if rule[4] and path not in rows)
    details = {"checkedFiles": checked, "problems": bad[:MAX_LISTED], "missingRequired": missing}
    if bad:
        item = ctx.derive("LNX-12", "finding", f"{checked} ta muhim fayldan {len(bad)} tasida ruxsat noto‘g‘ri: " + "; ".join(f"{row['path']} ({row['problem']})" for row in bad[:5]) + (" va boshqalar." if len(bad) > 5 else "."), [source], details)
        order = ["Yuqori", "O‘rta", "Past"]
        ctx.add_finding("LNX-12-MODE", "Muhim tizim fayllarida ruxsatlar keng yoki egasi noto‘g‘ri", min((row["severity"] for row in bad), key=order.index), item,
                        "Ruxsatlarni ko‘rsatilgan chegaraga tushiring (masalan, shadow 640 yoki 600, sshd kalitlari 600). Audit hech narsani o‘zgartirmadi.")
        return item
    if missing:
        return ctx.derive("LNX-12", "observed", f"{checked} ta fayl ruxsati me’yorda, lekin majburiy fayllar ro‘yxatda yo‘q: {listed(missing)}; to‘liq tasdiqlanmadi.", [source], details)
    return ctx.derive("LNX-12", "pass", f"{checked} ta muhim fayl (passwd, group, shadow, sshd_config va boshqalar) egasi, guruhi va ruxsatlari belgilangan chegarada.", [source], details)


# ---- LNX-14 ----------------------------------------------------------------------------------------------------------

def security_logs(ctx: Context):
    source = ctx.source("LIN-LOGGING")
    if not source.ok:
        return ctx.blocked("LNX-14", [("LIN-LOGGING", "Jurnal sozlamalari")])
    values = keyvalues(source.text)
    state = lambda name: single(values, f"unit.{name}")  # noqa: E731
    known = {name: state(name) for name in ("systemd-journald", "rsyslog", "syslog-ng", "auditd")}
    daemon = any(known[name] == "active" for name in ("systemd-journald", "rsyslog", "syslog-ng"))
    daemon_known = all(known[name] not in (None, "") for name in ("systemd-journald", "rsyslog", "syslog-ng"))
    persistent = single(values, "journal.persistentdir") == "yes" or single(values, "journald.Storage") == "persistent"
    auth = single(values, "authlog")
    remote = int(single(values, "rsyslog.remote") or 0) if (single(values, "rsyslog.remote") or "").isdigit() else None
    details = {"journaldActive": known["systemd-journald"] == "active", "rsyslogActive": known["rsyslog"] == "active", "syslogNgActive": known["syslog-ng"] == "active",
               "auditdActive": known["auditd"] == "active", "auditdState": known["auditd"] or None, "journalPersistent": persistent, "authLogFile": auth if auth in {"auth.log", "secure"} else None,
               "remoteForwardingRules": remote}
    shown = (f"jurnal xizmati: {'faol' if daemon else 'faol emas'}; jurnal diskda saqlanadi: {'ha' if persistent else 'yo‘q'}; autentifikatsiya jurnali fayli: {details['authLogFile'] or 'yo‘q'}; "
             f"auditd: {'faol' if details['auditdActive'] else 'faol emas' if known['auditd'] in ('inactive', 'failed') else 'noma’lum'}; uzoq serverga yuborish qoidalari (rsyslog): {remote if remote is not None else 'noma’lum'}")
    if daemon_known and not daemon:
        item = ctx.derive("LNX-14", "finding", f"Hech bir jurnal xizmati (journald, rsyslog, syslog-ng) faol emas. {shown}.", [source], details)
        ctx.add_finding("LNX-14-NONE", "Jurnal xizmati ishlamayapti", "Yuqori", item, "systemd-journald yoki rsyslog xizmatini yoqing.")
        return item
    if daemon and not persistent and details["authLogFile"] is None and auth == "none":
        item = ctx.derive("LNX-14", "finding", f"Jurnal faqat xotirada yuritiladi va autentifikatsiya jurnali fayli yo‘q: qayta yuklashda kirish urinishlari yo‘qoladi. {shown}.", [source], details)
        ctx.add_finding("LNX-14-VOLATILE", "Xavfsizlik jurnallari doimiy saqlanmaydi", "O‘rta", item, "journald Storage=persistent yoki rsyslog bilan auth jurnalini yoqing.")
        return item
    if daemon and (persistent or details["authLogFile"]):
        return ctx.derive("LNX-14", "pass", f"Jurnal xizmati faol va jurnallar saqlanadi. {shown}. Uzoq serverga yuborish va auditd talabi tashkilot siyosatiga bog‘liq.", [source], details)
    return ctx.derive("LNX-14", "observed", f"Jurnal holati to‘liq aniqlanmadi. {shown}.", [source], details)


# ---- LNX-16 ----------------------------------------------------------------------------------------------------------

_PAIR = re.compile(r'([A-Z]+)="([^"]*)"')
_BOOT_MOUNTS = ("/boot", "/boot/efi")


def block_rows(text: str):
    rows, invalid = [], 0
    for line in text.splitlines():
        if not line.strip():
            continue
        row = dict(_PAIR.findall(line))
        if not row.get("KNAME") or not row.get("TYPE") or len(_PAIR.findall(line)) < 5:
            invalid += 1
            continue
        rows.append(row)
    return rows, invalid


def disk_encryption(ctx: Context):
    source = ctx.source("LIN-BLOCK")
    if not source.ok:
        return ctx.blocked("LNX-16", [("LIN-BLOCK", "Disklar ro‘yxati")])
    rows, invalid = block_rows(source.text)
    by_name = {row["KNAME"]: row for row in rows}
    if invalid or not rows or len(by_name) != len(rows):
        return ctx.derive("LNX-16", "not_checked", "Disklar ro‘yxati ishonchli o‘qilmadi (yaroqsiz yoki takroriy qator); hukm chiqarilmaydi.", [source])

    def encrypted(row):
        for _ in range(12):
            if row.get("TYPE") == "crypt":
                return True
            row = by_name.get(row.get("PKNAME", ""))
            if row is None:
                return False
        return False

    mounts = [{"mountpoint": row["MOUNTPOINT"], "encrypted": encrypted(row), "device": row["KNAME"]} for row in rows if row.get("MOUNTPOINT", "").startswith("/")]
    swaps = [{"mountpoint": "[SWAP]", "encrypted": encrypted(row), "device": row["KNAME"]} for row in rows if row.get("MOUNTPOINT") == "[SWAP]"]
    root = [mount for mount in mounts if mount["mountpoint"] == "/"]
    if not root:
        return ctx.derive("LNX-16", "not_checked", "Ildiz fayl tizimi (/) blok qurilma sifatida ko‘rinmadi (masalan, konteyner yoki maxsus fayl tizimi): shifrlash holati noma’lum.", [source])
    data = [mount for mount in mounts if mount["mountpoint"] not in _BOOT_MOUNTS]
    plain = [mount["mountpoint"] for mount in data if not mount["encrypted"]]
    details = {"mounts": data[:MAX_LISTED], "swap": swaps[:10], "rootEncrypted": root[0]["encrypted"], "unencryptedMounts": plain[:MAX_LISTED], "anyEncrypted": any(mount["encrypted"] for mount in mounts + swaps)}
    plain_swap = [swap["device"] for swap in swaps if not swap["encrypted"]]
    details["unencryptedSwap"] = plain_swap[:10]
    if not plain and plain_swap:
        return ctx.derive("LNX-16", "observed", f"Ildiz va ulangan hajmlar shifrlangan, lekin almashtirish (swap) hajmi shifrlanmagan: {listed(plain_swap)}. Swap xotira ichidagi maxfiy ma’lumotlarni diskka yozishi mumkin, shuning uchun o‘tdi berilmaydi.", [source], details)
    if not plain:
        return ctx.derive("LNX-16", "pass", f"Ildiz va boshqa {len(data) - 1} ta ulangan hajm (/boot dan tashqari) shifrlangan qurilma (dm-crypt/LUKS) ustida." + (" Almashtirish (swap) hajmi ham shifrlangan." if swaps else " Almashtirish (swap) hajmi topilmadi."), [source], details)
    return ctx.derive("LNX-16", "observed", f"Shifrlanmagan hajmlar: {listed(plain)}. Shifrlash talabi tashkilot siyosatiga bog‘liq; bulut yoki saqlash tizimi darajasidagi shifrlash bu yerda ko‘rinmaydi.", [source], details)


# ---- LNX-17 ----------------------------------------------------------------------------------------------------------

_RISKY_PATHS = ("/tmp/", "/var/tmp/", "/dev/shm/")
_SYSTEM_JOB = re.compile(r"(@[a-z]+|\S+ \S+ \S+ \S+ \S+) ([A-Za-z0-9_.-]{1,64}) (\S+)")
_USER_JOB = re.compile(r"(@[a-z]+|\S+ \S+ \S+ \S+ \S+) (\S+)")


def parse_cron(text: str):
    """(jobs, periodic, user crontabs seen, needs root, invalid): jobs are dicts of schedule, user, program, origin."""
    jobs, periodic, invalid, needs_root, user_seen = [], [], 0, False, False
    origin = None
    for line in text.splitlines():
        if not line.strip():
            continue
        if line.startswith("##ARKON-FILE "):
            origin = ("system", line[13:].strip())
        elif line.startswith("##ARKON-USERCRON "):
            origin, user_seen = ("user", line[17:].strip()), True
        elif line.startswith("periodic."):
            kind, _s, name = line[9:].partition("=")
            periodic.append(f"{kind}/{name}")
        elif line.strip() == "usercron=needs-root":
            needs_root = True
        elif origin is None:
            invalid += 1
        elif origin[0] == "system":
            match = _SYSTEM_JOB.fullmatch(line.strip())
            if match:
                jobs.append({"schedule": match.group(1), "user": match.group(2), "program": match.group(3), "origin": origin[1]})
            else:
                invalid += 1
        else:
            match = _USER_JOB.fullmatch(line.strip())
            if match:
                jobs.append({"schedule": match.group(1), "user": origin[1], "program": match.group(2), "origin": "crontab:" + origin[1]})
            else:
                invalid += 1
    return jobs, periodic, user_seen, needs_root, invalid


def scheduled_tasks(ctx: Context):
    cron, timers = ctx.source("LIN-CRON"), ctx.source("LIN-TIMERS")
    if not cron.ok and not timers.ok:
        return ctx.blocked("LNX-17", [("LIN-CRON", "Cron vazifalari"), ("LIN-TIMERS", "Taymerlar ro‘yxati")])
    jobs, periodic, user_seen, needs_root, invalid = parse_cron(cron.text) if cron.ok else ([], [], False, False, 0)
    timer_names, bad_timers = parse_enabled_units(timers.text, ".timer") if timers.ok else ([], 0)
    if invalid or bad_timers:
        return ctx.derive("LNX-17", "not_checked", f"Rejalashtirilgan vazifalar ishonchli o‘qilmadi ({invalid + bad_timers} ta yaroqsiz qator); hukm chiqarilmaydi.", [source for source in (cron, timers) if source.item is not None])
    risky = [job for job in jobs if job["program"].startswith(_RISKY_PATHS) or (job["user"] == "root" and job["program"].startswith("/home/"))]
    details = {"cronJobCount": len(jobs), "jobs": jobs[:MAX_LISTED], "periodicScripts": periodic[:200], "enabledTimers": sorted(timer_names)[:200], "riskyJobs": risky[:50],
               "cronReadable": cron.ok, "timersReadable": timers.ok, "userCrontabsRead": user_seen and not needs_root, "complete": cron.ok and timers.ok and not needs_root}
    limits = []
    if not cron.ok:
        limits.append("cron fayllari o‘qilmadi")
    if not timers.ok:
        limits.append("systemd taymerlari o‘qilmadi")
    if needs_root:
        limits.append("foydalanuvchilarning shaxsiy crontab fayllari root huquqini talab qiladi va o‘qilmadi")
    text = f"{len(jobs)} ta cron vazifasi, {len(periodic)} ta davriy skript va {len(timer_names)} ta yoqilgan systemd taymeri topildi. " + (("To‘liq emas: " + "; ".join(limits) + ". ") if limits else "")
    sources = [source for source in (cron, timers) if source.item is not None]
    if risky:
        item = ctx.derive("LNX-17", "finding", text + "Hamma yoza oladigan joydagi dastur ishga tushadi: " + listed([f"{job['user']}: {job['program']}" for job in risky], 4) + ".", sources, details)
        ctx.add_finding("LNX-17-WRITABLE", "Rejalashtirilgan vazifa hamma yoza oladigan joydagi dasturni ishga tushiradi", "Yuqori", item,
                        "Vazifa dasturini faqat root yoza oladigan katalogga ko‘chiring (/usr/local/sbin kabi).")
        return item
    return ctx.derive("LNX-17", "observed", text + "Vazifalarning kerakliligini baholash tashkilotga bog‘liq: tasdiqlangan ro‘yxat bu nazoratda yo‘q, shuning uchun o‘tdi berilmaydi.", sources, details)


# ---- LNX-18 ----------------------------------------------------------------------------------------------------------

def backup_state(ctx: Context):
    packages = ctx.source("LIN-PACKAGES")
    if not packages.ok:
        return ctx.blocked("LNX-18", [("LIN-PACKAGES", "Paketlar ro‘yxati")])
    rows, invalid, _manager, _n = parse_packages(packages.text)
    names = {name.casefold() for name, _v in rows}
    tools = sorted({label for key, label in _BACKUP_TOOLS.items() if key in names})
    details = {"backupToolPackages": tools, "lastBackupKnown": False}
    limit = ("Oxirgi zaxiraning sanasi va muvaffaqiyati faqat o‘qish SSH orqali ishonchli aniqlanmaydi: bu nazorat oflayn «Linux zaxira» dalil importi (Sozlamalar va Konfiguratsiya importi) bilan to‘ldiriladi. "
             "O‘rnatilgan vosita zaxira olinayotganini isbotlamaydi.")
    if invalid:
        return ctx.derive("LNX-18", "not_checked", "Paketlar ro‘yxati to‘liq emas; zaxira vositalari aniqlanmadi. " + limit, [packages], details)
    if tools:
        return ctx.derive("LNX-18", "observed", f"Zaxira vositasi paketi o‘rnatilgan: {listed(tools)}. " + limit, [packages], details)
    return ctx.derive("LNX-18", "not_checked", "Paketlar orasida tanish zaxira vositasi topilmadi (boshqa vosita yoki tashqi zaxira ishlatilishi mumkin). " + limit, [packages], details)


# ---- LNX-20 ----------------------------------------------------------------------------------------------------------

_RISKY_BINDS = re.compile(r"^(?:/|/etc|/proc|/sys|/boot|/root|/var/run/docker\.sock|/run/docker\.sock)(?::|$)")
_DANGEROUS_CAPS = {"SYS_ADMIN", "ALL", "SYS_PTRACE", "SYS_MODULE", "DAC_READ_SEARCH"}
_LOOPBACK = ("127.", "[::1]", "::1", "localhost")
_SOCKET_MODE = re.compile(r"[0-7]{1,4}")


def _daemon_config(values, text):
    """(config, state, ok): the parsed daemon.json, what the command said about the file (absent, present, unreadable or None) and whether it is known.

    ``ok`` is True for a file that is confirmed absent (nothing is configured there) or one that was read and is a JSON object whose ``hosts`` is a list of text.
    A file that is unreadable, was not reported, is not valid JSON or has an unexpected shape leaves ``ok`` False: its content is unknown."""
    state = single(values, "daemon.json")
    state = state if state in {"absent", "present", "unreadable"} else None
    if state == "absent":
        return {}, state, True
    lines = sections(text).get("/etc/docker/daemon.json")
    if state != "present" or lines is None:
        return {}, state, False
    try:
        parsed = json.loads("\n".join(lines))
    except ValueError:
        return {}, state, False
    if not isinstance(parsed, dict) or ("hosts" in parsed and not (isinstance(parsed["hosts"], list) and all(isinstance(host, str) for host in parsed["hosts"]))):
        return {}, state, False
    return parsed, state, True


def docker_configuration(ctx: Context):
    source = ctx.source("LIN-DOCKER")
    if not source.ok:
        return ctx.blocked("LNX-20", [("LIN-DOCKER", "Docker konfiguratsiyasi")])
    values = keyvalues(source.text)
    config, file_state, config_ok = _daemon_config(values, source.text)
    socket = (single(values, "docker.socket") or "").split()
    socket_mode = int(socket[0], 8) if socket and _SOCKET_MODE.fullmatch(socket[0]) else None
    tcp = single(values, "docker.tcp")
    tcp_measured = tcp is not None and tcp != "unknown"
    listeners = [part for part in (tcp or "").split(",") if part] if tcp_measured else []
    exposed = [part for part in listeners if not part.startswith(_LOOPBACK)]
    plain_exposed = [part for part in exposed if part.endswith(":2375")]
    hosts = list(config.get("hosts", [])) if config_ok else []
    tcp_hosts = [host for host in hosts if host.startswith("tcp://") and not host.startswith(("tcp://127.", "tcp://localhost", "tcp://[::1]"))]
    tls_on = config.get("tlsverify") is True if config_ok else False
    insecure_tcp = [host for host in tcp_hosts if host.endswith(":2375") or not tls_on]
    api = single(values, "docker.api")
    api = api if api in {"ok", "denied", "notrunning", "unknown"} else None
    entries = [value.split("|") for value in values.get("container", [])]
    containers_total = int(single(values, "docker.containers") or -1) if (single(values, "docker.containers") or "").isdigit() else None
    risky, malformed = [], 0
    for fields in entries:
        if len(fields) != 10:
            malformed += 1
            continue
        name, privileged, network, pid, ipc, _userns, _ro, user, binds, caps = fields
        reasons = []
        if privileged == "true":
            reasons.append("privileged")
        if network == "host":
            reasons.append("host tarmog‘i")
        if pid == "host":
            reasons.append("host PID")
        if ipc == "host":
            reasons.append("host IPC")
        bad_binds = [bind for bind in binds.split(",") if bind and _RISKY_BINDS.match(bind)]
        if bad_binds:
            reasons.append("xavfli ulash: " + ", ".join(bad_binds[:3]))
        bad_caps = sorted(cap for cap in caps.split(",") if cap in _DANGEROUS_CAPS)
        if bad_caps:
            reasons.append("xavfli imkoniyatlar: " + ", ".join(bad_caps))
        if reasons:
            risky.append({"name": name.lstrip("/"), "reasons": reasons, "runsAsRoot": user in ("", "0", "root")})
    containers_complete = api == "ok" and not malformed and containers_total is not None and containers_total == len(entries) and containers_total <= 100
    # A pass needs every input of the rule: the container list AND the daemon file, the listening ports and the socket mode. A missing one is unknown, not "nothing found".
    unknown = [text for text, known in (("daemon.json o‘qilmadi yoki yaroqsiz", config_ok), ("2375/2376 portlarini tinglovchilar aniqlanmadi (ss vositasi yo‘q yoki ishlamadi)", tcp_measured),
                                        ("docker.sock ruxsati aniqlanmadi", socket_mode is not None)) if not known]
    complete = containers_complete and not unknown
    facts = {"apiReadable": api == "ok", "apiState": api, "serviceState": single(values, "docker.unit") or None, "socketMode": f"{socket_mode:o}" if socket_mode is not None else None, "tcpListenersMeasured": tcp_measured, "tcpListeners": listeners[:10],
             "exposedPlainTcp": plain_exposed, "daemonJsonState": file_state, "daemonJsonRead": (config_ok if file_state == "present" else None), "daemonHosts": hosts[:10],
             "tlsVerify": tls_on, "usernsRemap": bool(config.get("userns-remap")) if config_ok else None,
             "containerCount": containers_total, "containersListed": len(entries), "riskyContainers": risky[:MAX_LISTED], "containersComplete": containers_complete, "complete": complete}
    sources = [source]
    problems = []
    if plain_exposed or insecure_tcp:
        where = listed(plain_exposed or insecure_tcp)
        problems.append((f"Docker API tarmoqda shifrlanmagan ochiq ({where})", "LNX-20-TCP", "Docker API tarmoqqa autentifikatsiyasiz yoki shifrlanmasdan ochiq", "Kritik",
                         "Docker API ni faqat unix soketda qoldiring yoki TLS (tlsverify) bilan himoyalang va firewall bilan cheklang."))
    if socket_mode is not None and socket_mode & 0o002:
        problems.append((f"docker.sock hamma uchun yoziladi ({socket_mode:o})", "LNX-20-SOCKET", "Docker soketi hamma foydalanuvchi uchun ochiq", "Yuqori",
                         "docker.sock ruxsatini 660 (root:docker) qiling: unga yozish root huquqiga teng."))
    api_text = {"ok": "o‘qildi", "denied": "bu hisob bilan o‘qilmadi", "notrunning": "so‘rov yuborilmadi (Docker xizmati ishlamayapti)",
                "unknown": "so‘rov yuborilmadi (xizmat holati noma’lum)"}.get(api, "noma’lum")
    shown = (f"Docker o‘rnatilgan; API: {api_text}; ishlayotgan konteynerlar: {containers_total if containers_total is not None else 'noma’lum'}; "
             f"xavfli sozlamali konteynerlar: {len(risky)}. ")
    if problems:
        item = ctx.derive("LNX-20", "finding", shown + "Topilma: " + "; ".join(text for text, *_ in problems) + ".", sources, facts)
        for _t, code, title, severity, advice in problems:
            ctx.add_finding(code, title, severity, item, advice)
        return item
    if risky or not complete:
        why = ("Xavfli sozlamali konteynerlar: " + listed([f"{row['name']} ({', '.join(row['reasons'])})" for row in risky], 3) + ". Imtiyozli konteynerga ruxsat tashkilot siyosatiga bog‘liq. ") if risky else ""
        if api == "notrunning":
            why += ("Docker xizmati (docker.service) ishlamayapti, shuning uchun Docker ga so‘rov yuborilmadi: faol bo‘lmagan xizmatga ulanish uni ishga tushirib yuborishi mumkin, audit esa serverni o‘zgartirmaydi. "
                    "Konteynerlar tekshirilmadi. ")
        elif api == "unknown":
            why += "Docker xizmatining holati aniqlanmadi (systemctl javob bermadi), shuning uchun Docker ga so‘rov yuborilmadi va konteynerlar tekshirilmadi. "
        elif api == "denied":
            why += "Docker API bu hisob bilan o‘qilmadi (docker guruhi huquqi kerak va u root ga teng): konteynerlar tekshirilmadi. "
        elif api is None:
            why += "Docker API holati javobda ko‘rsatilmagan: konteynerlar tekshirilmadi. "
        elif not containers_complete:
            why += "Konteynerlar ro‘yxati to‘liq emas (100 tadan ko‘p yoki qator yaroqsiz). "
        if unknown:
            why += "Aniqlanmagan: " + "; ".join(unknown) + ". Shuning uchun o‘tdi berilmaydi. "
        return ctx.derive("LNX-20", "observed", shown + why, sources, facts)
    return ctx.derive("LNX-20", "pass", shown + "2375 va 2376 portlarida tarmoqqa ochiq Docker API, ochiq soket va imtiyozli/host rejimli konteyner topilmadi; daemon.json " + ("yo‘q" if file_state == "absent" else "o‘qildi") + ".", sources, facts)
