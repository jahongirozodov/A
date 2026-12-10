"""CON-09: the cause of a failed connection, in plain Uzbek, with what the operator can do about it.

A failure is classified from the exception (SSH, LDAPS) or from the answer of the constant PowerShell script (WinRM), and for Windows also from this
audit's own TCP observation of the WinRM port. The raw exception text is read for patterns only; it is **never** stored or shown (it can carry
certificate subjects, user names or addresses). What is kept is a code, a short label, the cause and the advice, all fixed texts written here.

A cause is named only when the evidence says so. A message that matches nothing gives ``unknown`` with ``determinable: false`` and an advice to check the
service log; "the account is locked/expired" is said only when the directory itself answered with that code, never guessed from "authentication failed".
"""
from __future__ import annotations

import re
import socket
import ssl

from . import netsource

CAUSES = {
    "dns": ("DNS nomi topilmadi", "Qurilma nomi IP manzilga aylantirilmadi.",
            "Nomni emas, to‘g‘ridan-to‘g‘ri IP manzilni kiriting yoki DNS yozuvini tekshiring."),
    "tcp_refused": ("Port yopiq (ulanish rad etildi)", "Qurilma ulanishni rad etdi: bu portda xizmat tinglamayapti.",
                    "Xizmat yoqilganini va portni (SSH 22, WinRM HTTPS 5986, LDAPS 636) tekshiring; boshqa port ishlatilsa hisob yozuvida ko‘rsating."),
    "tcp_timeout": ("Ulanish vaqti tugadi", "Qurilmadan javob kelmadi: tarmoq yo‘li yoki firewall paketlarni to‘sayotgan bo‘lishi mumkin.",
                    "Audit kompyuteridan qurilmagacha marshrut va firewall qoidalarini tekshiring; qurilma yoniqligini aniqlang."),
    "tls_certificate": ("TLS sertifikat tekshiruvidan o‘tmadi", "Qurilma sertifikati ishonchli emas, muddati o‘tgan yoki nomi mos emas. Tekshiruv o‘chirilmaydi.",
                        "Sertifikatni ishonchli CA bergan sertifikatga almashtiring yoki hisobda CA faylini (caFile) va kutilgan nomni (expectedHostname) to‘g‘ri ko‘rsating."),
    "tls_handshake": ("TLS ulanishi o‘rnatilmadi", "Shifrlangan ulanishni o‘rnatish vaqtida xato yoki kutish vaqti tugadi.",
                      "Port haqiqatan ham TLS (HTTPS/LDAPS) xizmatimi va qurilma zamonaviy TLS versiyasini qo‘llashini tekshiring."),
    "auth_failed": ("Hisob ma’lumotlari qabul qilinmadi", "Foydalanuvchi nomi yoki parol/kalit noto‘g‘ri yoki bu hisobga kirish ruxsat etilmagan.",
                    "Hisob ma’lumotlarini tekshiring. ARKON parolni taxmin qilmaydi va qayta urinmaydi; bloklanib qolmaslik uchun noto‘g‘ri ma’lumot bilan takrorlamang."),
    "auth_method_rejected": ("Server bu kirish usulini qabul qilmaydi", "Server faqat boshqa autentifikatsiya usulini (masalan, faqat kalit) ruxsat beradi.",
                             "Hisobda serverga mos usulni (kalit yoki parol) tanlang."),
    "account_locked": ("Hisob bloklangan", "Katalog xizmati hisob bloklanganini (lockout) bildirdi.",
                       "Hisobni administrator ochishi kerak; shundan keyin tekshiruvni qayta boshlang."),
    "account_expired": ("Hisob yoki parol muddati tugagan", "Katalog xizmati hisob yoki parol muddati tugaganini bildirdi.",
                        "Parolni yangilang yoki hisob muddatini uzaytiring."),
    "account_disabled": ("Hisob o‘chirilgan", "Katalog xizmati hisob o‘chirilganini bildirdi.", "Hisobni administrator yoqishi kerak."),
    "logon_restricted": ("Hisobga kirish vaqti yoki kompyuter cheklangan", "Katalog xizmati hisob shu vaqtda yoki shu kompyuterdan kira olmasligini bildirdi.",
                         "Hisobning kirish vaqti va ruxsat etilgan kompyuterlar cheklovini tekshiring."),
    "access_denied": ("Ruxsat yetarli emas", "Hisob ulandi, lekin bu amal uchun huquqi yo‘q.",
                      "Hisobga faqat o‘qish uchun kerakli huquqlarni bering (masalan, WinRM va CIM o‘qish ruxsati); ARKON huquqni o‘zi oshirmaydi."),
    "winrm_unavailable": ("WinRM HTTPS xizmatiga ulanib bo‘lmadi", "WinRM HTTPS tinglovchisi yoqilmagan, firewall to‘sgan yoki xizmat ishlamayapti (Windows bu holatlarni bir xil xato bilan bildiradi).",
                          "Qurilmada WinRM HTTPS tinglovchisi (5986) borligini va firewall ruxsat berishini tekshiring."),
    "host_key_mismatch": ("SSH host kaliti mos emas", "Serverning host kaliti known_hosts faylidagi qayd bilan farq qiladi: server almashgan yoki ulanish o‘rtada o‘zgartirilgan bo‘lishi mumkin.",
                          "Kalit almashinuvi qonuniy ekaniga ishonch hosil qilgach, known_hosts yozuvini qo‘lda yangilang. ARKON kalitni avtomatik qabul qilmaydi."),
    "host_key_unknown": ("SSH host kaliti tanilmagan", "Bu server known_hosts faylida yo‘q (yoki boshqa turdagi kalit bilan qayd etilgan).",
                         "Server kalitining barmoq izini mustaqil kanal orqali tekshiring va known_hosts fayliga qo‘shing. ARKON noma’lum kalitni qabul qilmaydi."),
    "protocol": ("Server kutilgan protokolda javob bermadi", "Port ochiq, lekin u yerda kutilgan xizmat (SSH/LDAPS/WinRM) javob bermadi.",
                 "Port raqamini va u yerda qaysi xizmat ishlayotganini tekshiring."),
    "timeout": ("Kutish vaqti tugadi", "Ulanish o‘rnatildi, lekin javob belgilangan vaqtda kelmadi.",
                "Qurilma yukini va tarmoq kechikishini tekshiring; kerak bo‘lsa collector vaqt chegarasini oshiring."),
    "credential_incomplete": ("Hisob ma’lumoti to‘liq emas", "Foydalanuvchi nomi, parol yoki kalit omborda kiritilmagan; serverga ulanilmadi.",
                              "Hisob yozuvini Sozlamalar → Hisoblar omborida to‘ldiring."),
    "key_unreadable": ("SSH shaxsiy kaliti o‘qilmadi", "Saqlangan kalit formati noto‘g‘ri yoki kalit paroli mos emas; serverga ulanilmadi.",
                       "Kalitni (OpenSSH, Ed25519/RSA/ECDSA) va kalit parolini qayta kiriting."),
    "known_hosts_missing": ("known_hosts fayli ko‘rsatilmagan", "SSH host kaliti tekshirilishi uchun oldindan tasdiqlangan known_hosts faylining mahalliy to‘liq yo‘li kerak; ulanilmadi.",
                            "Hisobda known_hosts faylining to‘liq yo‘lini ko‘rsating; ARKON noma’lum kalitni o‘zi qabul qilmaydi."),
    "tls_name_invalid": ("TLS uchun kutilgan nom noto‘g‘ri", "expectedHostname qiymati yaroqsiz belgilarni o‘z ichiga oladi; ulanilmadi.",
                         "Sertifikatdagi aniq DNS nomini yoki IP manzilni kiriting (yulduzcha va belgilarsiz)."),
    "method_unavailable": ("Ruxsat etilgan ulanish usuli yo‘q", "Hisobda ruxsat etilgan usullar saqlangan sirlarga mos kelmaydi; boshqa usulga o‘tilmadi.",
                           "Ruxsat etilgan usullarni yoki hisobdagi parol/kalitni to‘g‘rilang."),
    "unknown": ("Sabab aniqlanmadi", "Ulanish bajarilmadi, lekin xatoning sababini aniq ajratib bo‘lmadi.",
                "Qurilma va ARKON xizmat jurnalini tekshiring; muammo davom etsa, xatoning turi bilan administratorga murojaat qiling."),
}

# AD "data NNN" sub-codes of an LDAP bind failure (Microsoft documents them in the text of resultCode 49).
AD_BIND_CODES = {"525": "auth_failed", "52e": "auth_failed", "530": "logon_restricted", "531": "logon_restricted", "532": "account_expired", "533": "account_disabled",
                 "701": "account_expired", "773": "account_expired", "775": "account_locked"}


def _hresult(code: int) -> int:
    value = 0x80070000 | code
    return value - (1 << 32) if value >= (1 << 31) else value


# HRESULTs that Windows documents for the logon and WinRM failures that are common here. A value not in the table is not guessed.
WINDOWS_HRESULTS = {_hresult(1326): "auth_failed", _hresult(5): "access_denied", _hresult(1909): "account_locked", _hresult(1330): "account_expired",
                    _hresult(1331): "account_disabled", _hresult(1793): "account_expired", _hresult(1327): "logon_restricted", _hresult(1328): "logon_restricted",
                    _hresult(1329): "logon_restricted",
                    -2144108526: "winrm_unavailable"}
WINDOWS_TEXT = (("auth_failed", re.compile(r"user name or password is incorrect|logon failure|access is denied.*credentials", re.I)),
                ("tls_certificate", re.compile(r"certificate|ssl .*(unknown|untrusted|invalid)|CN name", re.I)),
                ("dns", re.compile(r"cannot be resolved|no such host|name or service not known", re.I)),
                ("winrm_unavailable", re.compile(r"winrm cannot complete|cannot connect to the destination|WS-Management service", re.I)),
                ("access_denied", re.compile(r"access is denied|permission denied|access denied", re.I)))


def describe(code: str, **extra) -> dict:
    """The fixed texts of one cause. ``extra`` adds non-secret context (stage, port, ldap sub-code)."""
    label, cause, advice = CAUSES[code]
    return {"code": code, "label": label, "cause": cause, "advice": advice, "determinable": code != "unknown", **extra}


def reason_text(info: dict) -> str:
    """One line for a check: the label, the cause and what to do."""
    return f"{info['label']}. {info['cause']} Tavsiya: {info['advice']}"


def _inner_errors(error: BaseException):
    """The exceptions behind a wrapper (paramiko's NoValidConnectionsError keeps one per address; ``__cause__`` and ``__context__`` are followed)."""
    seen, stack = set(), [error]
    while stack and len(seen) < 12:
        current = stack.pop()
        if id(current) in seen:
            continue
        seen.add(id(current))
        yield current
        errors = getattr(current, "errors", None)
        if isinstance(errors, dict):
            stack.extend(item for item in errors.values() if isinstance(item, BaseException))
        for link in (current.__cause__, current.__context__):
            if isinstance(link, BaseException):
                stack.append(link)


def _network_code(error: BaseException):
    """dns, tcp_refused, tcp_timeout or None for the socket-level exceptions."""
    for item in _inner_errors(error):
        if isinstance(item, socket.gaierror):
            return "dns"
        if isinstance(item, ConnectionRefusedError):
            return "tcp_refused"
        if isinstance(item, (socket.timeout, TimeoutError)):
            return "tcp_timeout"
        if isinstance(item, OSError) and item.errno in {111, 10061}:
            return "tcp_refused"
        if isinstance(item, OSError) and item.errno in {110, 10060, 113, 101, 10065, 10051}:
            return "tcp_timeout"
    return None


def classify_ssh(error: BaseException) -> dict:
    import paramiko
    if isinstance(error, paramiko.BadHostKeyException):
        return describe("host_key_mismatch", stage="host_key")
    text = str(error)
    if isinstance(error, paramiko.BadAuthenticationType):
        return describe("auth_method_rejected", stage="authentication")
    if isinstance(error, paramiko.AuthenticationException):
        return describe("auth_failed", stage="authentication")
    if isinstance(error, paramiko.SSHException) and re.search(r"not found in known_hosts", text):
        return describe("host_key_unknown", stage="host_key")
    network = _network_code(error)
    if network:
        return describe(network, stage="tcp")
    if isinstance(error, paramiko.SSHException) and re.search(r"banner|Error reading SSH protocol|Incompatible ssh|Unable to negotiate|No existing session", text, re.I):
        return describe("protocol", stage="ssh_protocol")
    return describe("unknown", stage="ssh")


def classify_ldap(error: BaseException) -> dict:
    """LDAPS: the socket and TLS errors of ldap3 and the ``data NNN`` code of a refused bind."""
    text = str(error)
    result = getattr(error, "result", None)
    if (result == 49 and type(result) is int) or "InvalidCredentials" in type(error).__name__ or re.search(r"invalidCredentials", text):
        message = str(getattr(error, "message", "") or text)
        found = re.search(r"data ([0-9a-f]{3,4})\b", message, re.I)
        code = AD_BIND_CODES.get(found.group(1).lower()) if found else None
        return describe(code or "auth_failed", stage="bind", **({"ldapSubcode": found.group(1).lower()} if found and code else {}))
    if "InsufficientAccess" in type(error).__name__ or isinstance(error, PermissionError):
        return describe("access_denied", stage="bind")
    if re.search(r"CERTIFICATE_VERIFY_FAILED|doesn't match any name|certificate .*(expired|has expired)|hostname .* doesn't match|self.signed|unable to get local issuer", text, re.I):
        return describe("tls_certificate", stage="tls")
    network = _network_code(error)
    if network:
        return describe(network, stage="tcp")
    if re.search(r"Connection refused|\[Errno 111\]|10061", text):
        return describe("tcp_refused", stage="tcp")
    if re.search(r"Name or service not known|getaddrinfo|Temporary failure in name resolution|\[Errno -2\]|\[Errno -3\]|11001", text):
        return describe("dns", stage="tcp")
    if re.search(r"handshake operation timed out|ssl wrapping error|SSL: |wrong version number|unsupported protocol|TLSV1_ALERT", text, re.I):
        return describe("tls_handshake", stage="tls")
    if re.search(r"timed out|timeout", text, re.I):
        return describe("tcp_timeout", stage="tcp")
    if type(error).__name__ in {"LDAPSocketOpenError", "LDAPSocketReceiveError", "LDAPSessionTerminatedByServerError", "LDAPCommunicationError"}:
        return describe("protocol", stage="ldap")
    return describe("unknown", stage="ldap")


def _state_of(port, reachability):
    """open, refused, timeout or None, from this audit's own TCP probe of ``port`` (the ``NET-REACHABILITY`` evidence details)."""
    if not isinstance(reachability, dict) or type(port) is not int:
        return None
    for name, state in (("openPorts", "open"), ("refusedPorts", "refused"), ("timedOutPorts", "timeout")):
        values = reachability.get(name)
        if isinstance(values, list) and port in values:
            return state
    return None


def classify_windows(answer, *, port, reachability=None) -> dict:
    """Windows: the audit's own TCP observation first (it is exact), then the HRESULT and the message of the failed CIM session.

    ``answer`` is the parsed output of the constant script (``errorHResult`` number, ``errorText`` message, ``errorNative``), or ``None`` when the process itself failed.
    A WinRM failure that carries neither code nor a recognised message stays ``unknown`` and says that it could not be told apart.
    """
    state = _state_of(port, reachability)
    if state == "refused":
        return describe("tcp_refused", stage="tcp", port=port, observedBy="audit_tcp_probe")
    if state == "timeout":
        return describe("tcp_timeout", stage="tcp", port=port, observedBy="audit_tcp_probe")
    if not isinstance(answer, dict):
        return describe("unknown", stage="winrm", port=port)
    code = answer.get("errorHResult")
    if type(code) is int and code in WINDOWS_HRESULTS:
        return describe(WINDOWS_HRESULTS[code], stage="winrm", port=port, hresult=f"0x{code & 0xFFFFFFFF:08X}")
    text = answer.get("errorText") if isinstance(answer.get("errorText"), str) else ""
    for name, pattern in WINDOWS_TEXT:
        if pattern.search(text):
            return describe(name, stage="winrm", port=port, **({"hresult": f"0x{code & 0xFFFFFFFF:08X}"} if type(code) is int else {}))
    return describe("unknown", stage="winrm", port=port, **({"hresult": f"0x{code & 0xFFFFFFFF:08X}"} if type(code) is int else {}))


def probe_tcp(ip: str, port: int, timeout: float = 3.0) -> dict:
    """One plain TCP connect (no data is sent) to the port the collector just failed to use, in the shape ``classify_windows`` reads.

    It is made only after a failure, only to the same address and port, and only to tell "closed" from "silent" from "open"."""
    state = {"openPorts": [], "refusedPorts": [], "timedOutPorts": []}
    try:
        with netsource.create_connection((ip, port), timeout=timeout):
            state["openPorts"].append(port)
    except ConnectionRefusedError:
        state["refusedPorts"].append(port)
    except (socket.timeout, TimeoutError):
        state["timedOutPorts"].append(port)
    except OSError as error:
        code = _network_code(error)
        if code == "tcp_refused":
            state["refusedPorts"].append(port)
        elif code == "tcp_timeout":
            state["timedOutPorts"].append(port)
    return state


def classify_exception(error: BaseException) -> dict:
    """A generic classification for any collector that has no specific one (socket and TLS exceptions only)."""
    if isinstance(error, ssl.SSLCertVerificationError):
        return describe("tls_certificate", stage="tls")
    if isinstance(error, ssl.SSLError):
        return describe("tls_handshake", stage="tls")
    network = _network_code(error)
    return describe(network or "unknown", stage="tcp" if network else "unknown")
