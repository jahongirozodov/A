"""Shared reader of the Linux controls LNX-01 ... LNX-20 (TZ section 10).

Nothing here opens a connection. Every control reads checks the audit already stored for the device (the fixed read-only SSH
answers of ``collectors.collect_ssh``, whose evidence method is ``ssh_read_only``) and writes a derived ``LNX-*`` check that names
the checks it was read from by SHA-256, the way the Windows, camera and printer controls do.

Rules shared by every control:

* A source is used only when exactly one check of its id exists and its evidence is a complete answer: exit code 0, not cut
  (``truncated`` false) and not altered by sanitising (``outputAltered`` not true). A missing, failed, cut, altered or duplicated
  source leaves the control without a pass; a source the account may not read is ``permission_denied``, a source that does not
  exist on this host is ``not_applicable``. What was not looked at is written into the text of the verdict.
* ``pass`` needs every input of the rule to be known and complete. An invalid row, an include that was not read or a value that
  could not be read leaves the control at ``observed`` or ``not_checked``, never at ``pass``.
* Nothing is assumed from distribution defaults: a keyword the files do not set is *unknown* unless ``sshd -T`` reported it.
* Judgements that depend on the organisation (allowed sudo users, password minimums, allowed services, encryption, remote logging)
  are not made here: the control stays ``observed`` with the facts, and ``linux_policy`` applies the organisation policy when
  results are read. Without a policy the audit only reports what it saw.
* No password hash is read (the shadow answer holds only ageing fields) and no credential can appear in a stored fact.
"""
from __future__ import annotations

import re

from .linux_commands import ABSENT, DENIED, FILE_MARKER, TITLES as RAW_TITLES
from .network import check, evidence, finding

RAW_METHOD = "ssh_read_only"
DERIVED_METHOD = "linux_control_analysis"
MAX_LISTED = 100

TITLES = {
    "LNX-01": "Linux distributivi va versiyasi", "LNX-02": "Kernel versiyasi", "LNX-03": "Xavfsizlik yangilanishlari",
    "LNX-04": "O‘rnatilgan paketlar", "LNX-05": "Paketlardagi CVE nomzodlari", "LNX-06": "Foydalanuvchilar va guruhlar",
    "LNX-07": "Root va sudo huquqlari", "LNX-08": "SSH xavfsizlik konfiguratsiyasi", "LNX-09": "Firewall holati",
    "LNX-10": "Ishlayotgan xizmatlar", "LNX-11": "Avtomatik ishga tushuvchi xizmatlar", "LNX-12": "Muhim tizim fayllarining ruxsatlari",
    "LNX-13": "Parol siyosati", "LNX-14": "Xavfsizlik jurnallari", "LNX-15": "SELinux / AppArmor holati", "LNX-16": "Disk shifrlash holati",
    "LNX-17": "Rejalashtirilgan vazifalar", "LNX-18": "Zaxira nusxalash holati", "LNX-19": "Vaqt sinxronizatsiyasi",
    "LNX-20": "Docker va konteynerlar xavfsizlik konfiguratsiyasi",
}
CONTROL_IDS = tuple(TITLES)

_WHAT = {"LIN-OS": "Distributiv ma’lumoti (os-release)", "LIN-KERNEL": "Kernel versiyasi", "LIN-PACKAGES": "Paketlar ro‘yxati",
         "LIN-PASSWD": "Foydalanuvchilar ro‘yxati (/etc/passwd)", "LIN-GROUP": "Guruhlar ro‘yxati (/etc/group)",
         "LIN-SHADOW": "Parol muddati maydonlari (/etc/shadow)", "LIN-SUDOERS": "sudo qoidalari", "LIN-SSH": "SSHD amaldagi sozlamalari",
         "LIN-SSH-FILES": "SSHD konfiguratsiya fayllari", "LIN-FIREWALL": "Firewall holati", "LIN-SERVICES": "Ishlayotgan xizmatlar ro‘yxati",
         "LIN-UNITFILES": "Avtomatik yoqiladigan xizmatlar ro‘yxati", "LIN-TIMERS": "Avtomatik yoqiladigan taymerlar ro‘yxati",
         "LIN-FILEMODES": "Muhim fayllar ruxsatlari", "LIN-LOGINDEFS": "login.defs", "LIN-PWQUALITY": "Parol sifati sozlamalari",
         "LIN-PAM": "PAM sozlamalari", "LIN-LOGGING": "Jurnal sozlamalari", "LIN-SELINUX": "SELinux holati", "LIN-APPARMOR": "AppArmor holati",
         "LIN-BLOCK": "Disklar ro‘yxati", "LIN-CRON": "Cron vazifalari", "LIN-TIME": "Vaqt sinxronizatsiyasi holati",
         "LIN-TIME-SOURCES": "Vaqt manbalari sozlamasi", "LIN-DOCKER": "Docker konfiguratsiyasi"}


class Source:
    """One raw SSH read. ``state`` is ok, missing, denied, absent, failed, incomplete or invalid; ``text`` is set only when ok."""
    __slots__ = ("identifier", "state", "text", "item")

    def __init__(self, identifier, state, text="", item=None):
        self.identifier, self.state, self.text, self.item = identifier, state, text, item

    @property
    def ok(self):
        return self.state == "ok"

    @property
    def digest(self):
        proof = self.item.get("evidence") if self.item else None
        return proof.get("sha256") if isinstance(proof, dict) else None


def read_raw(checks, identifier) -> Source:
    found = [item for item in checks if isinstance(item, dict) and item.get("id") == identifier]
    if not found:
        return Source(identifier, "missing")
    if len(found) > 1:
        return Source(identifier, "invalid", item=found[0])
    item = found[0]
    proof = item.get("evidence")
    details = proof.get("details") if isinstance(proof, dict) else None
    if item.get("outcome") == "permission_denied":
        return Source(identifier, "denied", item=item)
    if (not isinstance(proof, dict) or proof.get("method") != RAW_METHOD or proof.get("source") != "network"
            or not isinstance(details, dict) or details.get("check") != identifier):
        return Source(identifier, "failed", item=item)
    code = details.get("exitCode")
    if type(code) is int and code == DENIED:
        return Source(identifier, "denied", item=item)
    if type(code) is int and code == ABSENT:
        return Source(identifier, "absent", item=item)
    output = details.get("output")
    if type(code) is not int or code != 0 or not isinstance(output, str):
        return Source(identifier, "failed", item=item)
    if details.get("truncated") is not False or details.get("outputAltered") is True or "�" in output:
        return Source(identifier, "incomplete", item=item)
    return Source(identifier, "ok", output, item)


_UNUSABLE = {
    "missing": ("not_checked", "{what} bu xost uchun o‘qilmagan (SSH hisobi tanlanmagan yoki o‘qish bajarilmagan); holat noma’lum."),
    "denied": ("permission_denied", "{what} o‘qilmadi: SSH hisobida ruxsat yo‘q. Parol so‘ralmaydi va sudo ishlatilmaydi; o‘qish huquqi berilsa tekshiruv to‘ldiriladi."),
    "absent": ("not_applicable", "Bu xostda {what} manbasi (fayl yoki vosita) mavjud emas."),
    "failed": ("not_checked", "{what} o‘qilmadi (buyruq xato bilan tugadi yoki vaqt chegarasiga yetdi); holat noma’lum."),
    "incomplete": ("not_checked", "{what} to‘liq o‘qilmadi (natija kesilgan yoki belgilari o‘zgartirilgan); to‘liq bo‘lmagan dalil bilan hukm chiqarilmaydi."),
    "invalid": ("not_checked", "{what} dalili yaroqsiz yoki takroriy; hukm chiqarilmaydi."),
}
_PRIORITY = ("denied", "failed", "incomplete", "invalid", "missing", "absent")


def unusable_text(source: Source, what=None):
    outcome, template = _UNUSABLE[source.state]
    return outcome, template.format(what=what or _WHAT.get(source.identifier, source.identifier))


class Context:
    def __init__(self, ip: str, checks: list, advisories=None):
        self.ip, self.checks, self.advisories = ip, checks, advisories if isinstance(advisories, list) else []
        self.results: list[dict] = []
        self.findings: list[dict] = []
        self._cache: dict[str, Source] = {}

    def source(self, identifier) -> Source:
        if identifier not in self._cache:
            self._cache[identifier] = read_raw(self.checks, identifier)
        return self._cache[identifier]

    def derive(self, identifier, outcome, reason, sources=(), details=None):
        refs = []
        for source in sources:
            item = source.item if isinstance(source, Source) else source
            proof = item.get("evidence") if isinstance(item, dict) else None
            if isinstance(proof, dict) and proof.get("sha256"):
                ref = {"checkId": item["id"], "sha256": proof["sha256"]}
                if ref not in refs:
                    refs.append(ref)
        if not refs:
            item = check(identifier, TITLES[identifier], outcome, reason=reason)
        else:
            proof = evidence(DERIVED_METHOD, self.ip, {"control": identifier, "sources": refs, **(details or {})})
            item = check(identifier, TITLES[identifier], outcome, proof, reason)
        item["port"] = 0
        self.results.append(item)
        return item

    def add_finding(self, code, title, severity, item, recommendation, confidence="confirmed"):
        if not isinstance(item.get("evidence"), dict):
            return None
        record = finding(self.ip, 0, code, title, severity, item["evidence"], recommendation, confidence)
        self.findings.append(record)
        return record

    def blocked(self, identifier, needs):
        """Verdict of a control whose sources are not all usable. ``needs`` lists (identifier, what); None when all are ok."""
        sources = [(self.source(raw), what) for raw, what in needs]
        bad = [(source, what) for source, what in sources if not source.ok]
        if not bad:
            return None
        order = {state: index for index, state in enumerate(_PRIORITY)}
        source, what = min(bad, key=lambda pair: order[pair[0].state])
        outcome, reason = unusable_text(source, what)
        if len(bad) > 1:
            reason += " Qolgan manbalar: " + ", ".join(f"{what}" for _s, what in bad if _s is not source) + " ham to‘liq emas."
        return self.derive(identifier, outcome, reason, [source for source, _ in sources])


def sections(text: str) -> dict[str, list[str]]:
    """Lines of each ``##ARKON-FILE <path>`` block. A path that appears twice makes the answer ambiguous and is dropped."""
    result: dict[str, list[str]] = {}
    duplicate: set[str] = set()
    current = None
    for line in text.splitlines():
        if line.startswith(FILE_MARKER):
            current = line[len(FILE_MARKER):].strip()
            if current in result:
                duplicate.add(current)
            result.setdefault(current, [])
        elif current is not None and line.strip():
            result[current].append(line.rstrip())
    for path in duplicate:
        result.pop(path, None)
    return result


def keyvalues(text: str) -> dict[str, list[str]]:
    result: dict[str, list[str]] = {}
    for line in text.splitlines():
        key, separator, value = line.partition("=")
        if separator and re.fullmatch(r"[A-Za-z][A-Za-z0-9_.-]{0,63}", key):
            result.setdefault(key, []).append(value.strip())
    return result


def single(values: dict[str, list[str]], key: str):
    found = values.get(key)
    return found[0] if found and len(found) == 1 else None


def listed(values, limit=8):
    values = [str(value) for value in values]
    shown = ", ".join(values[:limit])
    return shown + (f" va yana {len(values) - limit} ta" if len(values) > limit else "")


def bounded(values, limit=MAX_LISTED):
    values = list(values)
    return values[:limit], len(values) > limit


# ---- /etc/os-release -------------------------------------------------------------------------------------------------

def parse_os_release(text: str):
    """Fields of os-release, or None when a wanted key repeats or a value is not properly quoted."""
    fields = {}
    for line in text.splitlines():
        key, separator, value = line.partition("=")
        if not separator or key not in {"ID", "ID_LIKE", "NAME", "PRETTY_NAME", "VERSION", "VERSION_ID", "VERSION_CODENAME"}:
            continue
        if key in fields:
            return None
        value = value.strip()
        if value.startswith(('"', "'")):
            if len(value) < 2 or not value.endswith(value[0]):
                return None
            value = value[1:-1]
        if not value.isprintable() or len(value) > 200:
            return None
        fields[key] = value
    return fields


# ---- passwd, group, shadow ageing --------------------------------------------------------------------------------------

_NAME = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.@-]{0,63}\$?")
_NUMBER = re.compile(r"[0-9]{1,10}")


def parse_passwd(text: str):
    """(rows, invalid) with rows of (name, uid, gid, home, shell)."""
    rows, invalid = [], 0
    for line in text.splitlines():
        if not line.strip():
            continue
        parts = line.split(":")
        if len(parts) != 7 or not _NAME.fullmatch(parts[0]) or not _NUMBER.fullmatch(parts[2]) or not _NUMBER.fullmatch(parts[3]):
            invalid += 1
            continue
        rows.append((parts[0], int(parts[2]), int(parts[3]), parts[5], parts[6]))
    return rows, invalid


def parse_group(text: str):
    """(rows, invalid) with rows of (name, gid, members)."""
    rows, invalid = [], 0
    for line in text.splitlines():
        if not line.strip():
            continue
        parts = line.split(":")
        if len(parts) != 4 or not _NAME.fullmatch(parts[0]) or not _NUMBER.fullmatch(parts[2]):
            invalid += 1
            continue
        members = [name for name in parts[3].split(",") if name]
        if any(not _NAME.fullmatch(name) for name in members):
            invalid += 1
            continue
        rows.append((parts[0], int(parts[2]), members))
    return rows, invalid


def parse_shadow(text: str):
    """(rows, invalid) with rows of dicts: name, state (set/locked/empty) and the ageing fields as integers or None."""
    rows, invalid = [], 0
    for line in text.splitlines():
        if not line.strip():
            continue
        parts = line.split(":")
        if len(parts) != 8 or not _NAME.fullmatch(parts[0]) or parts[1] not in {"set", "locked", "empty"}:
            invalid += 1
            continue
        numbers = []
        for field in parts[2:]:
            if field == "":
                numbers.append(None)
            elif re.fullmatch(r"-?[0-9]{1,10}", field):
                numbers.append(int(field))
            else:
                numbers = None
                break
        if numbers is None:
            invalid += 1
            continue
        rows.append(dict(zip(("name", "state", "lastChange", "minDays", "maxDays", "warnDays", "inactiveDays", "expire"), [parts[0], parts[1], *numbers])))
    return rows, invalid


# ---- systemd unit lists ------------------------------------------------------------------------------------------------

_UNIT = re.compile(r"[A-Za-z0-9:_.@\\-]{1,200}\.(service|timer)")


def parse_running_units(text: str):
    """(unit names, invalid) of ``systemctl list-units --state=running`` lines."""
    names, invalid = [], 0
    for line in text.splitlines():
        if not line.strip():
            continue
        parts = line.lstrip("● *").split()
        if len(parts) < 4 or not _UNIT.fullmatch(parts[0]) or parts[2] != "active" or parts[3] != "running":
            invalid += 1
            continue
        names.append(parts[0])
    return names, invalid


def parse_enabled_units(text: str, suffix: str):
    """(unit names, invalid) of ``systemctl list-unit-files --state=enabled`` lines."""
    names, invalid = [], 0
    for line in text.splitlines():
        if not line.strip():
            continue
        parts = line.split()
        if len(parts) < 2 or not _UNIT.fullmatch(parts[0]) or not parts[0].endswith(suffix) or not parts[1].startswith("enabled"):
            invalid += 1
            continue
        names.append(parts[0])
    return names, invalid


def unit_base(name: str) -> str:
    return name.rsplit(".", 1)[0].casefold()
