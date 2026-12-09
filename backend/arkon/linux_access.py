"""LNX-06, LNX-07, LNX-08 and LNX-13: accounts, root and sudo rights, SSH daemon configuration, password policy."""
from __future__ import annotations

import fnmatch
import re

from .linux_read import (Context, MAX_LISTED, bounded, keyvalues, listed, parse_group, parse_passwd, parse_shadow, sections, single)

NO_LOGIN_SHELLS = frozenset({"/usr/sbin/nologin", "/sbin/nologin", "/bin/false", "/usr/bin/false", "/bin/sync", "/sbin/halt", "/sbin/shutdown", "/usr/sbin/shutdown", "/usr/sbin/halt"})
PRIVILEGED_GROUPS = ("sudo", "wheel", "admin", "adm", "docker", "root", "shadow", "disk", "lxd", "libvirt")
FULL_GROUPS = ("sudo", "wheel", "admin")


def _login_shell(shell: str) -> bool:
    return bool(shell) and shell not in NO_LOGIN_SHELLS


def _repeated(names) -> list[str]:
    """Names that appear more than once: a lookup (getpwnam, getgrnam, shadow) takes the first row, so which row applies is ambiguous."""
    seen, repeated = set(), set()
    for name in names:
        (repeated if name in seen else seen).add(name)
    return sorted(repeated)


# ---- LNX-06 ----------------------------------------------------------------------------------------------------------

def accounts(ctx: Context):
    needs = [("LIN-PASSWD", "Foydalanuvchilar ro‘yxati"), ("LIN-GROUP", "Guruhlar ro‘yxati")]
    blocked = ctx.blocked("LNX-06", needs)
    if blocked is not None:
        return blocked
    passwd, group, shadow = ctx.source("LIN-PASSWD"), ctx.source("LIN-GROUP"), ctx.source("LIN-SHADOW")
    users, bad_users = parse_passwd(passwd.text)
    groups, bad_groups = parse_group(group.text)
    if not users or not groups or bad_users or bad_groups:
        return ctx.derive("LNX-06", "not_checked", f"Foydalanuvchi yoki guruhlar fayli ishonchli o‘qilmadi ({bad_users + bad_groups} ta yaroqsiz qator yoki fayl bo‘sh); hukm chiqarilmaydi.", [passwd, group])
    rows, bad_shadow = parse_shadow(shadow.text) if shadow.ok else ([], 0)
    shadow_known = shadow.ok and not bad_shadow and bool(rows)
    uid_zero = [name for name, uid, *_ in users if uid == 0]
    extra_root = [name for name in uid_zero if name != "root"]
    duplicate_uids = sorted({uid for _n, uid, *_ in users if sum(1 for row in users if row[1] == uid) > 1})
    duplicate_names = _repeated(name for name, *_ in users)
    duplicate_group_names = _repeated(name for name, *_ in groups)
    duplicate_shadow_names = _repeated(row["name"] for row in rows) if shadow.ok else []
    login_humans = [name for name, uid, _g, _h, shell in users if uid >= 1000 and uid < 65534 and _login_shell(shell)]
    system_login = [name for name, uid, _g, _h, shell in users if 0 < uid < 1000 and _login_shell(shell)]
    empty = sorted(row["name"] for row in rows if row["state"] == "empty") if shadow_known else []
    locked = sum(1 for row in rows if row["state"] == "locked") if shadow_known else None
    members = {name: sorted(members) for name, _gid, members in groups if name in PRIVILEGED_GROUPS and members}
    shown = lambda values: bounded(sorted(values), 50)[0]  # noqa: E731
    details = {"userCount": len(users), "groupCount": len(groups), "uidZeroAccounts": uid_zero, "duplicateUids": duplicate_uids, "duplicateNames": duplicate_names,
               "duplicateGroupNames": duplicate_group_names, "duplicateShadowNames": duplicate_shadow_names,
               "loginUsers": shown(login_humans), "systemAccountsWithLoginShell": shown(system_login), "privilegedGroupMembers": members,
               "emptyPasswordAccounts": shown(empty), "lockedAccountCount": locked, "passwordFieldsRead": shadow_known}
    sources = [passwd, group] + ([shadow] if shadow.item is not None else [])
    problems = []
    if extra_root:
        problems.append(("UID 0 bo‘lgan qo‘shimcha hisob: " + listed(extra_root), "Yuqori", "LNX-06-UID0", "Root bilan bir xil UID 0 ga ega qo‘shimcha hisob bor",
                         "Bu hisobning kerakligini tekshiring; root huquqi faqat «root» hisobida bo‘lishi kerak."))
    if empty:
        problems.append(("parolsiz hisob: " + listed(empty), "Yuqori", "LNX-06-EMPTY", "Parol maydoni bo‘sh hisob bor",
                         "Bu hisoblarga parol qo‘ying yoki ularni bloklang (parol qiymatlari o‘qilmaydi)."))
    if duplicate_uids or duplicate_names or duplicate_group_names or duplicate_shadow_names:
        names = [*map(str, duplicate_uids), *duplicate_names, *(f"guruh {name}" for name in duplicate_group_names), *(f"shadow {name}" for name in duplicate_shadow_names)]
        problems.append(("takroriy UID/nom: " + listed(names), "O‘rta", "LNX-06-DUPLICATE", "Hisoblar yoki guruhlar fayllarida takroriy UID yoki nom bor",
                         "Takroriy UID bir xil huquqni beradi, takroriy nomda esa tizim birinchi qatorni oladi: qatorlarni ajrating yoki o‘chiring."))
    base = (f"{len(users)} ta hisob, {len(groups)} ta guruh o‘qildi; kirish qobig‘i bor oddiy hisoblar: {len(login_humans)}, tizim hisoblaridan kirish qobig‘i borlar: {len(system_login)}. ")
    if problems:
        item = ctx.derive("LNX-06", "finding", base + "; ".join(text for text, *_ in problems) + ".", sources, details)
        for _text, severity, code, title, advice in problems:
            ctx.add_finding(code, title, severity, item, advice)
        return item
    if shadow_known:
        return ctx.derive("LNX-06", "pass", base + "Qo‘shimcha UID 0 hisobi, parolsiz hisob va takroriy UID topilmadi. Hisoblarning kerakliligi tashkilot ro‘yxati bilan solishtirilmadi.", sources, details)
    why = "parol maydonlari o‘qilmadi (ruxsat yo‘q yoki yaroqsiz)" if shadow.state != "absent" else "parol maydonlari fayli yo‘q"
    return ctx.derive("LNX-06", "observed", base + f"Qo‘shimcha UID 0 hisobi va takroriy UID topilmadi, lekin {why}: parolsiz hisoblar tekshirilmadi, shuning uchun o‘tdi berilmaydi.", sources, details)


# ---- LNX-07 ----------------------------------------------------------------------------------------------------------

_ALIAS = re.compile(r"(User_Alias|Runas_Alias|Host_Alias|Cmnd_Alias)[ \t]+([A-Z][A-Z0-9_]*)[ \t]*=[ \t]*(.+)")
_TAG_WORDS = "NOPASSWD|PASSWD|NOEXEC|EXEC|SETENV|NOSETENV|LOG_INPUT|NOLOG_INPUT|LOG_OUTPUT|NOLOG_OUTPUT|MAIL|NOMAIL|FOLLOW|NOFOLLOW|INTERCEPT|NOINTERCEPT"
_TAG = re.compile(rf"({_TAG_WORDS}):[ \t]*")
_TAG_ANYWHERE = re.compile(rf"\b(?:{_TAG_WORDS}):")
_RUNAS = re.compile(r"\([^)]*\)[ \t]*")
_PRINCIPAL = re.compile(r"[!%+#@A-Za-z0-9_.:\\\x00-]{1,100}")
_ALIAS_NAME = re.compile(r"[A-Z][A-Z0-9_]*")
_SPACE = "\x00"  # stands for an escaped space (``%domain\ admins``) while a line is split into words
MAX_SUDO_USERS = 300


def _split_commands(right: str):
    """The comma-separated command list of a rule; a comma inside a (runas) bracket does not separate."""
    parts, depth, buffer = [], 0, ""
    for char in right:
        depth += (char == "(") - (char == ")" and depth > 0)
        if char == "," and depth == 0:
            parts.append(buffer)
            buffer = ""
        else:
            buffer += char
    parts.append(buffer)
    return parts


_DIRECTIVE = re.compile(r"[ \t]*[#@]include(?:dir)?(?=[ \t])")
_ID_TOKEN = re.compile(r"#-?[0-9]")
_ID_BOUNDARY = " \t%,(!:+"


def _strip_comment(line: str):
    """(text, cut, sure): the line without its trailing ``#`` comment.

    sudo ends a word at ``#`` and ignores the rest of the line, except for ``#<number>`` (a user or group given by its id), a backslash-escaped ``\\#``
    and text inside double quotes; the ``#include`` and ``#includedir`` directives keep their leading ``#``. ``sure`` is False when the line cannot be
    split with confidence (an id token glued to a word, a double quote that is never closed): such a line is counted as invalid by the caller."""
    directive = _DIRECTIVE.match(line)
    index, quoted = (directive.end() if directive else 0), False
    while index < len(line):
        char = line[index]
        if char == "\\":
            index += 2
            continue
        if char == '"':
            quoted = not quoted
        elif char == "#" and not quoted:
            if not _ID_TOKEN.match(line, index):
                return line[:index].rstrip(), True, True
            if index and line[index - 1] not in _ID_BOUNDARY:
                return line, False, False
        index += 1
    return line, False, not quoted


def parse_sudoers(text: str):
    """(rules, aliases, defaults, unresolved includes, invalid lines) of every file of the sudoers answer.

    A rule is a dict with principal, commands (list of (command, no_password)). sudo ignores files of /etc/sudoers.d whose name has a dot or ends with ``~``.
    A trailing ``#`` comment is cut before a line is read. A line this reader cannot take apart safely (several host specifications after a ``:``, a runas
    bracket that is not closed, a comment that ends in a backslash, an id token in a command list) counts as invalid."""
    rules, aliases, defaults, unresolved, invalid = [], {}, [], [], 0
    for path, lines in sections(text).items():
        if path.startswith("/etc/sudoers.d/") and ("." in path.rsplit("/", 1)[1] or path.endswith("~")):
            continue
        joined, buffer = [], ""
        for raw in lines:
            line, cut, sure = _strip_comment(raw)
            # a comment that ends in a backslash: sudo versions differ on whether the next line continues it, so the line is not trusted
            if not sure or (cut and raw.endswith("\\")):
                invalid += 1
            if line.endswith("\\") and not cut:
                buffer += line[:-1] + " "
            else:
                joined.append(buffer + line)
                buffer = ""
        if buffer:
            invalid += 1
        for line in joined:
            body = line.strip()
            if not body:
                continue
            if body.startswith(("#include", "@include")):
                target = body.split(None, 1)[1].strip() if len(body.split(None, 1)) == 2 else ""
                if body.split()[0] in {"#includedir", "@includedir"} and target.rstrip("/") == "/etc/sudoers.d":
                    continue
                unresolved.append(target or body)
                continue
            if body.startswith("Defaults"):
                defaults.append(body)
                continue
            alias = _ALIAS.fullmatch(body)
            if alias:
                aliases.setdefault(alias.group(1), {})[alias.group(2)] = [part.strip() for part in alias.group(3).split(":")[0].split(",") if part.strip()]
                continue
            left, separator, right = body.partition("=")
            # "user host1, host2 = ..." is a user list and a host list; commas may be followed by spaces, and a group name may hold ``\ ``.
            parts = re.sub(r"[ \t]*,[ \t]*", ",", left.replace("\\ ", _SPACE)).split()
            if not separator or len(parts) != 2 or any(not _PRINCIPAL.fullmatch(token) for token in parts[0].split(",") + parts[1].split(",")) or any(not token for token in parts[0].split(",")):
                invalid += 1
                continue
            if re.search(r"#-?[0-9]", _RUNAS.sub("", right)):
                invalid += 1  # an id token (#1000) outside a runas bracket: user or comment is not certain
                continue
            who = [name.replace(_SPACE, " ") for name in parts[0].split(",")]
            commands, no_password = [], False
            # "alice h1=(ALL) /bin/ls : h2=(ALL) ALL": a second host specification follows a colon that is not a tag's. Not taken apart, so not trusted.
            broken = re.search(r":[^=:]*=", _RUNAS.sub("", _TAG_ANYWHERE.sub("", right))) is not None
            for chunk in _split_commands(right.strip()):
                chunk = chunk.strip()
                while chunk:
                    tag = _TAG.match(chunk)
                    runas = _RUNAS.match(chunk)
                    if tag:
                        if tag.group(1) in {"NOPASSWD", "PASSWD"}:
                            no_password = tag.group(1) == "NOPASSWD"
                        chunk = chunk[tag.end():]
                    elif runas:
                        chunk = chunk[runas.end():]
                    else:
                        break
                if chunk.startswith("("):
                    broken = True  # an unclosed runas bracket
                if chunk:
                    commands.append((chunk, no_password))
            if broken or not commands:
                invalid += 1
                continue
            for name in who:
                rules.append({"principal": name, "commands": commands, "path": path})
    return rules, aliases, defaults, unresolved, invalid


def _resolve(name, aliases, kind, depth=0):
    members = aliases.get(kind, {}).get(name)
    if members is None or depth > 3:
        return [name]
    out = []
    for member in members:
        out.extend(_resolve(member, aliases, kind, depth + 1))
    return out


def _full(rule, aliases):
    """(full privileges, no password for the full rule): a command ``ALL`` or a Cmnd_Alias that contains ALL."""
    full, free = False, False
    for command, no_password in rule["commands"]:
        names = _resolve(command, aliases, "Cmnd_Alias")
        if "ALL" in names:
            full, free = True, free or no_password
    return full, free


# A rule that is not ``ALL`` but lets the principal start one of these as root is root-equivalent in practice (a shell, ``su``, an editor or a pager
# can run any command). Such rules are listed as a fact and keep a policy pass from being given; they are not counted as "full" (ALL) rights.
_ESCAPES = frozenset({"sh", "bash", "dash", "zsh", "ksh", "csh", "tcsh", "fish", "su", "sudo", "sudoedit", "visudo", "vi", "vim", "view", "vimdiff", "nvim", "nano", "pico",
                      "emacs", "ed", "ex", "less", "more", "most", "man", "env", "python", "python2", "python3", "perl", "ruby", "node", "php", "lua", "awk", "gawk", "find",
                      "xargs", "tar", "zip", "rsync", "scp", "git", "docker", "podman", "nsenter", "chroot", "systemd-run", "script", "screen", "tmux"})
_SYSTEM_DIRS = ("/bin/*", "/sbin/*", "/usr/bin/*", "/usr/sbin/*")


def _escape_like(rule, aliases):
    for command, _no_password in rule["commands"]:
        for name in _resolve(command, aliases, "Cmnd_Alias"):
            words = name.split()
            if not words or name == "ALL":
                continue
            program = words[0].rsplit("/", 1)[-1]
            if program in _ESCAPES or words[0] in _SYSTEM_DIRS or words[0] == "*":
                return True
    return False


def _group_members(users, groups):
    by_gid = {gid: name for name, gid, _m in groups}
    members = {name: set(listed_members) for name, _gid, listed_members in groups}
    for user, _uid, gid, _home, _shell in users:
        if gid in by_gid:
            members[by_gid[gid]].add(user)
    return members


def _accounts(name, users_by_uid, groups_by_gid, members, names, membership_known):
    """(accounts, ok) of one sudoers principal. ``ok`` is False when the name cannot be turned into concrete local accounts:
    a group that /etc/group does not list (a domain group), ``%:`` (a group that is not a Unix group), a netgroup (``+name``), a
    user number that /etc/passwd does not list, an alias that is not defined, or any group or number while passwd and group were not read."""
    if name.startswith("+"):
        return set(), False
    if name.startswith("%"):
        group = name[1:]
        if group.startswith("#"):
            group = groups_by_gid.get(int(group[1:])) if group[1:].isdigit() else None
        if not membership_known or group is None or group.startswith(":") or group not in members:
            return set(), False
        return set(members[group]), True
    if name.startswith("#"):
        found = users_by_uid.get(int(name[1:])) if membership_known and name[1:].isdigit() else None
        return (set(found), True) if found else (set(), False)
    if _ALIAS_NAME.fullmatch(name) and name not in names:
        return set(), False  # an upper-case word that is neither a defined alias nor a local account
    return {name}, True


def sudo_rights(ctx: Context):
    sudoers, passwd, group = ctx.source("LIN-SUDOERS"), ctx.source("LIN-PASSWD"), ctx.source("LIN-GROUP")
    users, bad_users = parse_passwd(passwd.text) if passwd.ok else ([], 1)
    groups, bad_groups = parse_group(group.text) if group.ok else ([], 1)
    membership_known = (passwd.ok and group.ok and not bad_users and not bad_groups and bool(users) and bool(groups)
                        and not _repeated(name for name, *_ in users) and not _repeated(name for name, *_ in groups))
    privileged = {name: sorted(members) for name, members in _group_members(users, groups).items() if name in PRIVILEGED_GROUPS and members} if membership_known else {}
    uid_zero = sorted(name for name, uid, *_ in users if uid == 0) if membership_known else []
    sources = [source for source in (sudoers, passwd, group) if source.item is not None]
    if not sudoers.ok:
        outcome, reason = ("permission_denied", "sudo qoidalari fayli (/etc/sudoers) bu hisob bilan o‘qilmadi: ruxsat yo‘q. Parol so‘ralmaydi va sudo ishlatilmaydi.") if sudoers.state == "denied" else (
            "not_applicable", "Bu xostda sudo sozlamalari fayli yo‘q.") if sudoers.state == "absent" else (
            "not_checked", "sudo qoidalari to‘liq o‘qilmadi (buyruq xatosi, kesilgan yoki yaroqsiz natija); holat noma’lum.")
        if privileged:
            reason += " sudo/wheel/admin guruhi a’zolari: " + "; ".join(f"{name}: {listed(members, 6)}" for name, members in privileged.items() if name in FULL_GROUPS) + ". Bu a’zolar sudo huquqiga ega bo‘lishi mumkin, lekin qoidalar o‘qilmagani uchun tasdiqlanmadi."
        return ctx.derive("LNX-07", outcome, reason, sources, {"sudoersReadable": False, "uidZeroAccounts": uid_zero, "privilegedGroupMembers": privileged})
    rules, aliases, defaults, unresolved, invalid = parse_sudoers(sudoers.text)
    if invalid and not rules:
        return ctx.derive("LNX-07", "not_checked", f"sudo qoidalari ishonchli o‘qilmadi ({invalid} ta tushunarsiz qator); hukm chiqarilmaydi.", sources)
    members = _group_members(users, groups) if membership_known else {}
    users_by_uid: dict[int, set[str]] = {}
    for name, uid, *_rest in users:
        users_by_uid.setdefault(uid, set()).add(name)
    groups_by_gid = {gid: name for name, gid, _members in groups}
    local_names = {name for name, *_rest in users}
    full_principals, free_principals, effective, unresolved_principals = [], [], set(), []
    escape_principals = []
    for rule in rules:
        full, free = _full(rule, aliases)
        if not full:
            if _escape_like(rule, aliases) and rule["principal"] not in escape_principals:
                escape_principals.append(rule["principal"])
            continue
        principal = rule["principal"]
        full_principals.append(principal)
        if free:
            free_principals.append(principal)
        for name in _resolve(principal, aliases, "User_Alias"):
            if name == "ALL" or name.startswith("!"):
                continue  # ALL is judged below; an exclusion only narrows the set, so leaving it out never hides an account
            accounts, known = _accounts(name, users_by_uid, groups_by_gid, members, local_names, membership_known)
            effective.update(accounts)
            if not known and name not in unresolved_principals:
                unresolved_principals.append(name)
    everyone = any("ALL" in _resolve(p, aliases, "User_Alias") for p in full_principals)
    effective.add("root")
    shown_users, cut = bounded(sorted(effective), MAX_SUDO_USERS)
    complete = membership_known and not unresolved and not invalid and not unresolved_principals and not cut
    # ``Defaults !authenticate`` is global; ``Defaults:alice``, ``Defaults@host``, ``Defaults>root`` and ``Defaults!cmd`` limit it to a user, host, runas user or command.
    no_auth_lines = [line for line in defaults if "!authenticate" in line.replace(" ", "")]
    scopes = [(re.match(r"Defaults([:@>!]\S*)", line) or [None, None])[1] for line in no_auth_lines]
    no_authenticate = any(scope is None for scope in scopes)
    no_authenticate_scoped = sorted({scope for scope in scopes if scope})
    details = {"sudoersReadable": True, "ruleCount": len(rules), "fullPrivilegePrincipals": bounded(sorted(set(full_principals)))[0],
               "noPasswordFullPrincipals": bounded(sorted(set(free_principals)))[0], "shellRulePrincipals": [name[:100] for name in sorted(escape_principals)[:50]], "effectiveFullUsers": shown_users, "effectiveFullUsersCut": cut,
               "allUsersFull": everyone, "noAuthenticateDefault": no_authenticate, "noAuthenticateScoped": [scope[:100] for scope in no_authenticate_scoped[:10]], "uidZeroAccounts": uid_zero, "privilegedGroupMembers": privileged,
               "unresolvedIncludes": unresolved[:10], "unresolvedPrincipals": [name[:100] for name in unresolved_principals[:50]], "invalidLines": invalid, "complete": complete}
    text = (f"{len(rules)} ta sudo qoidasi o‘qildi. To‘liq (ALL) huquqli: {listed(sorted(set(full_principals)) or ['yo‘q'], 8)}"
            + (f"; parolsiz (NOPASSWD): {listed(sorted(set(free_principals)), 6)}" if free_principals else "") + ". ")
    if escape_principals:
        text += (f"ALL bo‘lmagan, lekin qobiq (shell), su, muharrir yoki shunga o‘xshash dastur orqali root huquqiga olib borishi mumkin qoidalar bor ({listed(sorted(escape_principals), 4)}); "
                 "ular «to‘liq (ALL) huquqli» hisobiga kirmaydi va alohida ko‘rib chiqilishi kerak. ")
    if unresolved:
        text += f"Boshqa joydagi include ({listed(unresolved, 3)}) o‘qilmadi: ro‘yxat to‘liq emas. "
    if not membership_known:
        text += ("Hisob yoki guruh nomi takrorlangan: qaysi qator amal qilishi aniq emas, guruh orqali huquq olgan foydalanuvchilar aniqlanmadi. "
                 if passwd.ok and group.ok and not bad_users and not bad_groups and users and groups else "Guruh a’zoligi o‘qilmadi: guruh orqali huquq olgan foydalanuvchilar aniqlanmadi. ")
    elif unresolved_principals:
        text += (f"To‘liq huquq berilgan, lekin mahalliy hisob va guruhlar ro‘yxatidan aniqlab bo‘lmagan nomlar bor ({listed(unresolved_principals, 4)}): "
                 "domen guruhi, netgroup yoki noma’lum nom bo‘lishi mumkin; ro‘yxat to‘liq emas. ")
    if invalid:
        text += f"{invalid} ta qator tushunarsiz yoki xavfsiz o‘qib bo‘lmadi: ro‘yxat to‘liq emas. "
    if cut:
        text += f"Huquqli hisoblar {MAX_SUDO_USERS} tadan ko‘p: ro‘yxat to‘liq emas. "
    if everyone or no_authenticate:
        item = ctx.derive("LNX-07", "finding", text + ("Barcha foydalanuvchilarga to‘liq sudo huquqi berilgan." if everyone else "sudo parol so‘ramaslikka sozlangan (Defaults !authenticate)."), sources, details)
        ctx.add_finding("LNX-07-ALL", "sudo barcha foydalanuvchilarga ochiq yoki parolsiz", "Yuqori", item, "sudo qoidalarini aniq foydalanuvchi va guruhlar bilan cheklang.")
        return item
    if no_authenticate_scoped:
        item = ctx.derive("LNX-07", "finding", text + f"sudo faqat ko‘rsatilgan doira uchun parol so‘ramaydi ({listed([f'Defaults{scope}' for scope in no_authenticate_scoped], 3)} qatorida !authenticate): bu doiradagi hisob yoki buyruqlar parolsiz sudo ishlatadi.", sources, details)
        ctx.add_finding("LNX-07-NOAUTH", "sudo ayrim hisob yoki buyruqlar uchun parol so‘ramaydi", "O‘rta", item, "Defaults ... !authenticate qatorini olib tashlang yoki uni faqat zarur buyruq bilan cheklang.")
        return item
    return ctx.derive("LNX-07", "observed", text + "Ruxsat etilgan sudo foydalanuvchilari tashkilot siyosatiga bog‘liq; siyosat bo‘lmasa faqat kuzatuv qilinadi.", sources, details)


# ---- LNX-08 ----------------------------------------------------------------------------------------------------------

SSH_JUDGED = ("permitrootlogin", "permitemptypasswords")
SSH_FACTS = ("passwordauthentication", "pubkeyauthentication", "x11forwarding", "maxauthtries", "logingracetime", "usepam", "allowtcpforwarding", "kbdinteractiveauthentication")
_ROOT_RESTRICTED = {"prohibit-password", "without-password", "forced-commands-only"}
_STANDARD_INCLUDES = {"/etc/ssh/sshd_config.d/*.conf", "/etc/ssh/sshd_config.d/*", "/etc/ssh/sshd_config.d/*.conf "}


def parse_sshd_files(text: str):
    """(global values, match settings, unresolved include, invalid) of the sshd_config files; the first value of a keyword wins outside Match."""
    secs = sections(text)
    if "/etc/ssh/sshd_config" not in secs:
        return None
    values: dict[str, str] = {}
    matches, state = [], {"unresolved": False, "invalid": 0}

    def walk(path, lines, in_match, condition, depth):
        for line in lines:
            parts = re.split(r"[ \t]+|[ \t]*=[ \t]*", line.strip(), maxsplit=1)
            key = parts[0].lower()
            argument = parts[1].strip() if len(parts) == 2 else ""
            if key == "include":
                for pattern in argument.split():
                    pattern = pattern if pattern.startswith("/") else "/etc/ssh/" + pattern
                    found = sorted(name for name in secs if fnmatch.fnmatchcase(name, pattern) and name != "/etc/ssh/sshd_config")
                    if pattern not in _STANDARD_INCLUDES and not found:
                        state["unresolved"] = True
                    if depth < 4:
                        for name in found:
                            walk(name, secs[name], in_match, condition, depth + 1)
                continue
            if key == "match":
                in_match, condition = True, argument
                continue
            if key in SSH_JUDGED or key in SSH_FACTS:
                if not argument or len(argument.split()) != 1:
                    state["invalid"] += 1
                elif in_match:
                    matches.append((condition, key, argument.lower()))
                else:
                    values.setdefault(key, argument.lower())
        return in_match, condition

    walk("/etc/ssh/sshd_config", secs["/etc/ssh/sshd_config"], False, "", 0)
    return values, matches, state["unresolved"], state["invalid"]


def _effective_values(text: str):
    """key -> value of ``sshd -T`` lines; a keyword that appears twice is ambiguous and left out."""
    seen: dict[str, list[str]] = {}
    for line in text.splitlines():
        parts = line.split()
        if len(parts) == 2:
            seen.setdefault(parts[0].lower(), []).append(parts[1].lower())
    return {key: values[0] for key, values in seen.items() if len(values) == 1}


def ssh_configuration(ctx: Context):
    effective_source, files_source = ctx.source("LIN-SSH"), ctx.source("LIN-SSH-FILES")
    if not effective_source.ok and not files_source.ok:
        return ctx.blocked("LNX-08", [("LIN-SSH-FILES", "SSHD konfiguratsiya fayllari"), ("LIN-SSH", "SSHD amaldagi sozlamalari")])
    effective = _effective_values(effective_source.text) if effective_source.ok else {}
    parsed = parse_sshd_files(files_source.text) if files_source.ok else None
    file_values, match_settings, unresolved, invalid = parsed if parsed else ({}, [], False, 0)
    values, origin = {}, {}
    for key in (*SSH_JUDGED, *SSH_FACTS):
        if key in effective:
            values[key], origin[key] = effective[key], "sshd -T"
        elif key in file_values:
            values[key], origin[key] = file_values[key], "fayl"
    match_known = parsed is not None and not unresolved and not invalid
    sources = [source for source in (effective_source, files_source) if source.item is not None]
    mismatch = sorted(key for key in file_values if key in effective and file_values[key] != effective[key] and not match_settings)
    judged_note = [key for key in SSH_JUDGED if key not in values]
    details = {"values": values, "valueOrigin": origin, "matchOverrides": [{"condition": c[:200], "keyword": k, "value": v} for c, k, v in match_settings[:50]],
               "matchKnown": match_known, "unresolvedInclude": unresolved, "invalidLines": invalid, "effectiveSource": effective_source.ok, "filesSource": files_source.ok,
               "fileAndEffectiveDiffer": mismatch}
    problems = []
    root = values.get("permitrootlogin")
    if root == "yes":
        problems.append(("PermitRootLogin yes: root parol bilan SSH orqali kira oladi", "LNX-08-ROOT", "SSHD root loginni ruxsatlaydi", "O‘rta", "PermitRootLogin ni «no» yoki «prohibit-password» qiling."))
    if values.get("permitemptypasswords") == "yes":
        problems.append(("PermitEmptyPasswords yes: bo‘sh parolli hisoblar kira oladi", "LNX-08-EMPTY", "SSHD bo‘sh parollarga ruxsat beradi", "Yuqori", "PermitEmptyPasswords ni «no» qiling."))
    for condition, key, value in match_settings:
        if key == "permitrootlogin" and value == "yes":
            problems.append((f"Match ({condition[:60]}) bloki root loginni ruxsatlaydi", "LNX-08-MATCH-ROOT", "SSHD Match bloki root loginni ruxsatlaydi", "O‘rta", "Match blokidagi PermitRootLogin ni cheklang."))
        if key == "permitemptypasswords" and value == "yes":
            problems.append((f"Match ({condition[:60]}) bloki bo‘sh parollarga ruxsat beradi", "LNX-08-MATCH-EMPTY", "SSHD Match bloki bo‘sh parollarga ruxsat beradi", "Yuqori", "Match blokidagi PermitEmptyPasswords ni «no» qiling."))
    shown = ", ".join(f"{key}={values[key]}" for key in (*SSH_JUDGED, *SSH_FACTS) if key in values) or "qiymat o‘qilmadi"
    if problems:
        item = ctx.derive("LNX-08", "finding", f"SSHD sozlamalari: {shown}. Topilma: " + "; ".join(text for text, *_ in problems) + ".", sources, details)
        for _t, code, title, severity, advice in problems:
            ctx.add_finding(code, title, severity, item, advice)
        return item
    strict_match = all(value == "no" for _c, key, value in match_settings if key in SSH_JUDGED)
    if root == "no" and values.get("permitemptypasswords") == "no" and match_known and strict_match and not mismatch:
        return ctx.derive("LNX-08", "pass", f"SSHD sozlamalari: {shown}. root login va bo‘sh parollar umumiy sozlamada ham, Match bloklarida ham ruxsat etilmagan.", sources, details)
    limits = []
    if root in _ROOT_RESTRICTED:
        limits.append("root login faqat kalit bilan cheklangan (to‘liq taqiqlanmagan)")
    if judged_note:
        limits.append("sozlanmagan kalit so‘zlar: " + ", ".join(judged_note) + " (standart qiymat taxmin qilinmadi)")
    if not match_known:
        limits.append("Match bloklari to‘liq tekshirilmadi (fayl o‘qilmadi, include o‘qilmadi yoki qator yaroqsiz)")
    elif not strict_match:
        limits.append("Match bloklari root login yoki bo‘sh parol qiymatini umumiy sozlamadan boshqacha qo‘ygan")
    if mismatch:
        limits.append("fayl va amaldagi qiymatlar farq qiladi: " + ", ".join(mismatch))
    return ctx.derive("LNX-08", "observed", f"SSHD sozlamalari: {shown}. O‘tdi berilmadi: " + "; ".join(limits or ["qiymatlar to‘liq tasdiqlanmadi"]) + ".", sources, details)


# ---- LNX-13 ----------------------------------------------------------------------------------------------------------

_PAM = re.compile(r"(?:-?(?:password|auth|account|session))[ \t]+(?:\[[^\]]*\]|\S+)[ \t]+(pam_[a-z_0-9]+)\.so(?:[ \t]+(.*))?")
_NUMBER = re.compile(r"-?[0-9]{1,10}")


def _int(value):
    return int(value) if isinstance(value, str) and _NUMBER.fullmatch(value) else None


def _pam_arguments(text: str):
    """module name -> list of {argument: value} dicts of the PAM lines."""
    result: dict[str, list[dict]] = {}
    for _path, lines in sections(text).items():
        for line in lines:
            match = _PAM.fullmatch(line.strip())
            if match:
                arguments = {}
                for token in (match.group(2) or "").split():
                    key, separator, value = token.partition("=")
                    arguments[key] = value if separator else True
                result.setdefault(match.group(1), []).append(arguments)
    return result


def _conf_values(text: str):
    values: dict[str, str] = {}
    for _path, lines in sections(text).items():
        for line in lines:
            key, separator, value = line.partition("=")
            if separator and key.strip():
                values[key.strip()] = value.strip()
    return values


def password_policy(ctx: Context):
    logindefs, pwquality, pam, shadow = ctx.source("LIN-LOGINDEFS"), ctx.source("LIN-PWQUALITY"), ctx.source("LIN-PAM"), ctx.source("LIN-SHADOW")
    used = [source for source in (logindefs, pwquality, pam) if source.ok]
    if not used:
        return ctx.blocked("LNX-13", [("LIN-LOGINDEFS", "login.defs"), ("LIN-PWQUALITY", "Parol sifati sozlamalari"), ("LIN-PAM", "PAM sozlamalari")])
    defs = {}
    if logindefs.ok:
        for line in logindefs.text.splitlines():
            parts = line.split(None, 1)
            if len(parts) == 2 and not line.startswith("##ARKON"):
                defs[parts[0]] = parts[1].strip()
    quality = _conf_values(pwquality.text) if pwquality.ok else {}
    modules = _pam_arguments(pam.text) if pam.ok else {}
    pam_args = {}
    for module in ("pam_pwquality", "pam_cracklib", "pam_unix", "pam_pwhistory", "pam_faillock", "pam_tally2"):
        for arguments in modules.get(module, []):
            for key, value in arguments.items():
                pam_args.setdefault((module, key), value)
    minlen = next((_int(pam_args[(m, "minlen")]) for m in ("pam_pwquality", "pam_cracklib", "pam_unix") if (m, "minlen") in pam_args and _int(pam_args[(m, "minlen")]) is not None), None)
    if minlen is None:
        minlen = _int(quality.get("minlen"))
    history = next((_int(pam_args[(m, "remember")]) for m in ("pam_pwhistory", "pam_unix") if (m, "remember") in pam_args and _int(pam_args[(m, "remember")]) is not None), None)
    lockout = next((_int(pam_args[(m, "deny")]) for m in ("pam_faillock", "pam_tally2") if (m, "deny") in pam_args and _int(pam_args[(m, "deny")]) is not None), None)
    if lockout is None:
        lockout = _int(quality.get("deny"))
    minclass = _int(quality.get("minclass"))
    credits = {}
    for key in ("dcredit", "ucredit", "lcredit", "ocredit"):
        value = next((_int(pam_args[(m, key)]) for m in ("pam_pwquality", "pam_cracklib") if (m, key) in pam_args and _int(pam_args[(m, key)]) is not None), None)
        value = _int(quality.get(key)) if value is None else value
        if value is not None:
            credits[key] = value
    nullok = any(arguments.get("nullok") for arguments in modules.get("pam_unix", []))
    facts = {"minLength": minlen, "maxAgeDays": _int(defs.get("PASS_MAX_DAYS")), "minAgeDays": _int(defs.get("PASS_MIN_DAYS")), "warnDays": _int(defs.get("PASS_WARN_AGE")),
             "history": history, "lockoutThreshold": lockout, "minClasses": minclass, "creditRules": credits, "nullOk": nullok if pam.ok else None,
             "hashMethod": defs.get("ENCRYPT_METHOD") or next((method for method in ("yescrypt", "sha512", "sha256", "blowfish", "md5") if any(arguments.get(method) for arguments in modules.get("pam_unix", []))), None)}
    rows, bad = parse_shadow(shadow.text) if shadow.ok else ([], 0)
    aging_known = shadow.ok and not bad and bool(rows)
    facts["accountAging"] = [{"name": row["name"], "maxDays": row["maxDays"]} for row in rows if row["state"] == "set"][:200] if aging_known else None
    facts["accountAgingComplete"] = aging_known and sum(1 for row in rows if row["state"] == "set") <= 200
    facts["readable"] = {"loginDefs": logindefs.ok, "pwquality": pwquality.ok, "pam": pam.ok, "shadow": aging_known}
    known = {key: value for key, value in facts.items() if key not in {"accountAging", "accountAgingComplete", "readable", "creditRules"} and value is not None}
    if not known and not credits:
        return ctx.derive("LNX-13", "not_checked", "Parol siyosati fayllari o‘qildi, lekin ularda uzunlik, muddat, tarix yoki bloklash qiymati topilmadi; holat noma’lum (standart qiymatlar taxmin qilinmadi).", used, facts)
    parts = []
    if minlen is not None:
        parts.append(f"eng kam uzunlik {minlen}")
    if facts["maxAgeDays"] is not None:
        parts.append("parol muddati cheklanmagan" if facts["maxAgeDays"] >= 99999 else f"parol muddati {facts['maxAgeDays']} kun")
    if facts["minAgeDays"] is not None:
        parts.append(f"eng kam yosh {facts['minAgeDays']} kun")
    if history is not None:
        parts.append(f"tarix {history} ta parol")
    if lockout is not None:
        parts.append(f"bloklash {lockout} urinishdan keyin")
    if minclass is not None or credits:
        parts.append("murakkablik qoidalari bor")
    if facts["hashMethod"]:
        parts.append(f"xesh usuli {facts['hashMethod']}")
    if nullok:
        parts.append("PAM bo‘sh parolga (nullok) ruxsat beradi")
    missing = [label for label, key in (("uzunlik", "minLength"), ("parol muddati", "maxAgeDays"), ("tarix", "history"), ("bloklash", "lockoutThreshold")) if facts[key] is None]
    text = "Parol siyosati: " + ", ".join(parts) + "."
    if missing:
        text += " O‘qilmagan yoki sozlanmagan: " + ", ".join(missing) + " (standart qiymat taxmin qilinmadi)."
    return ctx.derive("LNX-13", "observed", text + " Minimal qiymatlar tashkilot siyosatiga bog‘liq; siyosat bo‘lmasa faqat kuzatuv qilinadi.", used + ([shadow] if aging_known else []), facts)
