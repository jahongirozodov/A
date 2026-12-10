"""Fixed, read-only SSH reads of the Linux collector (TZ section 10, LNX-01 ... LNX-20).

Every entry is one constant shell command with an output limit. Nothing here installs, writes, restarts, refreshes a package
index or uses ``sudo``: a file the account may not read is reported as *permission denied*, never worked around. The shell code
is POSIX ``sh`` so that it runs under dash, bash and busybox login shells alike.

Exit status convention of the commands written here (the collector turns it into the outcome of the check):

* ``0``   the read completed; the text is the evidence;
* ``64``  the file or tool this read needs is not present on this host (the component does not exist: ``not_applicable``);
* ``77``  the component exists but the account may not read it (``permission_denied``);
* any other non-zero status is an ordinary failure (``not_checked``); status 127 means the command is not installed.

Files that are read in groups are separated by a marker line ``##ARKON-FILE <path>``, written by the command itself and never
taken from a file. Secrets are filtered on the target, so they are never printed and never reach the stored evidence:

* ``/etc/shadow`` is read only by an ``awk`` program that prints the user name, the non-secret aging numbers and one of the words
  ``set``, ``locked`` or ``empty`` instead of the password field;
* ``/etc/passwd`` and ``/etc/group`` are printed with the second field (a password hash on hosts without shadow files) replaced by
  ``x``; the free-text comment (GECOS) field of ``/etc/passwd`` is printed empty;
* cron files are reduced to the schedule, the user and the program path (arguments and environment assignments, which may hold
  passwords, are dropped);
* PAM files keep their lines, but the value of an argument whose name starts with pass, pw, secret, token, key or cred is replaced
  by ``[redacted]``;
* the Docker daemon file is joined to one line, ``user:password@`` parts of URLs are removed and the value (a flat array too) of every key
  whose name contains token, pass, secret, key, auth, cred, cert, bearer, license, private, pw, hec or login is replaced by ``[redacted]``.

Two tools talk to a service that systemd may start on demand: ``docker`` (through ``docker.socket``) and ``firewall-cmd`` (through D-Bus).
They are only run while ``systemctl is-active`` says that the service is ``active``; a stopped or unknown service is reported as such and
the tool is never started, because contacting it could change the state of the audited server.
"""
from __future__ import annotations

ABSENT, DENIED = 64, 77
FILE_MARKER = "##ARKON-FILE "

_HEADER = "printf '\\n##ARKON-FILE %s\\n' \"$f\""


_PLAIN_COMMENTS = "'^[[:space:]]*(#|$)'"
# sudoers keeps its ``#include`` and ``#includedir`` directives and the ``#<uid>`` rules (a user given by number); every other
# comment and blank line is dropped.
_SUDO_COMMENTS = "'^[[:space:]]*(#([^i0-9]|$)|#i([^n]|$)|$)'"


def _ci(word: str) -> str:
    """A case-insensitive bracket expression: ``sed`` has no portable ``I`` flag."""
    return "".join(f"[{char.upper()}{char.lower()}]" for char in word)


# passwd and group: the second field is replaced by ``x`` (on a host without shadow files it holds a password hash); in passwd the
# free-text comment field is printed empty as well. A line with fewer fields than that is printed as it is: it has no such field.
_PASSWD_AWK = "awk -F: 'BEGIN {OFS=\":\"} NF>=2 {$2=\"x\"} NF>=5 {$5=\"\"} {print}'"
_GROUP_AWK = "awk -F: 'BEGIN {OFS=\":\"} NF>=2 {$2=\"x\"} {print}'"

# PAM: the value of an argument whose name starts with one of these words is replaced (``pam_mysql.so passwd=... ``).
_PAM_REDACT = ("'s#(^|[[:space:]])((" + "|".join(_ci(word) for word in ("pass", "pw", "secret", "token", "key", "cred")) + ")[A-Za-z_-]*)=[^[:space:]]*#\\1\\2=[redacted]#g'")


def _file(path: str, comments: str | None = None, through: str | None = None) -> str:
    """One file, whole; with ``comments`` set, lines matching that expression (comments, blank lines) are left out.

    ``through`` is a filter program the file passes on its way out: it removes what must not be stored."""
    body = f'grep -v -E {comments} -- "$f" || true' if comments else f'{through} "$f"' if through else 'cat -- "$f"'
    return f'f={path}; [ -r "$f" ] || {{ [ -e "$f" ] && exit {DENIED}; exit {ABSENT}; }}; {body}'


def _files(patterns: str, comments: str = _PLAIN_COMMENTS, redact: str | None = None) -> str:
    """Every existing regular file of the glob list (comments left out), each after a marker line. Absent when none exists, denied when one cannot be read.

    ``redact`` is a ``sed -E`` script applied to every line that is printed."""
    pipe = f" | sed -E {redact}" if redact else ""
    return (f'n=0; for f in {patterns}; do [ -f "$f" ] || continue; [ -r "$f" ] || exit {DENIED}; '
            f'{_HEADER}; {{ grep -v -E {comments} -- "$f" || true; }}{pipe}; n=1; done; [ "$n" = 1 ] || exit {ABSENT}')


def _tool(name: str, rest: str) -> str:
    return f"command -v {name} >/dev/null 2>&1 || exit {ABSENT}; {rest}"


_SSHD_KEYS = ("permitrootlogin|passwordauthentication|pubkeyauthentication|kbdinteractiveauthentication|challengeresponseauthentication|"
              "permitemptypasswords|maxauthtries|logingracetime|x11forwarding|allowtcpforwarding|gatewayports|usepam|clientaliveinterval|clientalivecountmax")

# Awk program of the shadow read: the password field ($2) is only tested, never printed.
_SHADOW_AWK = ("awk -F: 'NF>=8 {s=\"set\"; if ($2==\"\") s=\"empty\"; else if ($2 ~ /^[!*]/) s=\"locked\"; "
               "printf \"%s:%s:%s:%s:%s:%s:%s:%s\\n\", $1, s, $3, $4, $5, $6, $7, $8}'")

def _cron_awk(with_user: bool) -> str:
    """Cron files are reduced to schedule, user and program. Environment assignments (which may carry passwords) and arguments are dropped."""
    user = "1" if with_user else "0"
    return ("awk '/^[ \\t]*#/ || /^[ \\t]*$/ {next} /^[A-Za-z_][A-Za-z0-9_]*[ \\t]*=/ {next} "
            "{ if ($1 ~ /^@/) {start=2; out=$1} else {start=6; out=$1\" \"$2\" \"$3\" \"$4\" \"$5}; "
            f"if ({user}) {{out=out\" \"$start; start++}}; "
            "i=start; while (i<=NF && $i ~ /=/) i++; if (i<=NF) out=out\" \"$i; print out}'")


# firewall-cmd talks to firewalld over D-Bus, and a stopped but enabled service can be started by such a call: it is only run when systemd
# says that firewalld is active (the unit state is printed anyway, and the control needs both to call firewalld running).
_FIREWALL = (
    "for u in firewalld ufw nftables iptables netfilter-persistent; do "
    "printf 'unit.%s=%s\\n' \"$u\" \"$(systemctl is-active \"$u\" 2>/dev/null)\"; done; "
    "if command -v firewall-cmd >/dev/null 2>&1 && [ \"$(systemctl is-active firewalld 2>/dev/null)\" = active ]; then "
    "printf 'firewalld.state=%s\\n' \"$(firewall-cmd --state 2>/dev/null)\"; "
    "printf 'firewalld.zone=%s\\n' \"$(firewall-cmd --get-default-zone 2>/dev/null)\"; fi; "
    "for c in /etc/ufw/ufw.conf /etc/default/ufw; do [ -r \"$c\" ] && grep -h -E '^(ENABLED|DEFAULT_INPUT_POLICY)=' \"$c\" | sed 's/^/ufw./'; done; "
    "if [ \"$(id -u)\" = 0 ]; then "
    "if command -v iptables >/dev/null 2>&1 && r=$(iptables -S 2>/dev/null); then "
    "printf '%s\\n' \"$r\" | awk '/^-P INPUT /{printf \"iptables.input=%s\\n\",$3} /^-A /{n++} END{printf \"iptables.rules=%d\\n\", n}'; "
    "else printf 'iptables=unreadable\\n'; fi; "
    "if command -v nft >/dev/null 2>&1 && r=$(nft list ruleset 2>/dev/null); then "
    "printf '%s\\n' \"$r\" | awk '/hook input/ {for (i=1;i<=NF;i++) if ($i==\"policy\") {v=$(i+1); gsub(\";\",\"\",v); printf \"nft.input=%s\\n\", v}} "
    "/^[ \\t]+(tcp|udp|ip|ip6|iif|iifname|ct|meta|icmp|icmpv6)[ \\t]/ {n++} END{printf \"nft.rules=%d\\n\", n}'; "
    "else printf 'nft=unreadable\\n'; fi; "
    "else printf 'kernelrules=needs-root\\n'; fi")

_LOGGING = (
    "printf 'journal.persistentdir=%s\\n' \"$([ -d /var/log/journal ] && echo yes || echo no)\"; "
    "for u in systemd-journald rsyslog syslog-ng auditd; do printf 'unit.%s=%s\\n' \"$u\" \"$(systemctl is-active \"$u\" 2>/dev/null)\"; done; "
    "for c in /etc/systemd/journald.conf /etc/systemd/journald.conf.d/*.conf; do [ -r \"$c\" ] && "
    "grep -h -E '^[ \\t]*(Storage|ForwardToSyslog|MaxRetentionSec|SystemMaxUse)=' \"$c\" | sed 's/^[ \\t]*/journald./'; done; "
    "if [ -e /var/log/auth.log ]; then echo authlog=auth.log; elif [ -e /var/log/secure ]; then echo authlog=secure; else echo authlog=none; fi; "
    "printf 'rsyslog.remote=%s\\n' \"$(cat /etc/rsyslog.conf /etc/rsyslog.d/*.conf 2>/dev/null | "
    "grep -c -E '^[ \\t]*[^# \\t].*[ \\t]@{1,2}[^ \\t]+|omfwd')\"")

# daemon.json is joined to one line and passes three ``sed`` programs: URL user information is removed, the value of every key whose name
# contains a secret-like word is replaced (``"splunk-token": "..."``), and so is a flat array under such a key. An object or a nested array
# is kept: the keys inside it are handled on their own. This is a deny-list by key name: a secret under a key without such a word is not
# recognised (the catalogue says so). The command also says whether the file is absent, unreadable or present, and whether ``ss`` could
# list the listening sockets, so that "nothing found" is never confused with "not read".
_DAEMON_SECRET_WORDS = "|".join(_ci(word) for word in ("token", "pass", "secret", "key", "auth", "cred", "cert", "bearer", "license", "private", "pw", "hec", "login"))
_DAEMON_SECRET_KEY = "(\"[^\"]*(" + _DAEMON_SECRET_WORDS + ")[^\"]*\"[[:space:]]*:[[:space:]]*)"
_DAEMON_REDACT = ("-e 's#://[^/@ \"]*@#://[redacted]@#g' "
                  "-e 's#" + _DAEMON_SECRET_KEY + "(\"([^\"\\\\]|\\\\.)*\"|[-+0-9A-Za-z._]+)#\\1\"[redacted]\"#g' "
                  "-e 's#" + _DAEMON_SECRET_KEY + "\\[([^][{}\"]|\"([^\"\\\\]|\\\\.)*\")*\\]#\\1\"[redacted]\"#g'")

# The Docker client is only started when systemd says that ``docker.service`` is active. A stopped service whose ``docker.socket`` still
# listens would be started by the first connection, and that would change the audited server: the client is then not run at all and the
# answer is ``docker.api=notrunning`` (the unit says it is not active) or ``docker.api=unknown`` (``systemctl`` said nothing).
_DOCKER = (
    "command -v docker >/dev/null 2>&1 || exit 64; "
    "u=$(systemctl is-active docker 2>/dev/null); printf 'docker.unit=%s\\n' \"$u\"; "
    "printf 'docker.socket=%s\\n' \"$(stat -L -c '%a %U %G' /var/run/docker.sock 2>/dev/null)\"; "
    "if command -v ss >/dev/null 2>&1 && t=$(ss -H -ltn 2>/dev/null); then "
    "printf 'docker.tcp=%s\\n' \"$(printf '%s\\n' \"$t\" | awk '$4 ~ /:(2375|2376)$/ {print $4}' | tr '\\n' ',')\"; else printf 'docker.tcp=unknown\\n'; fi; "
    "if [ -z \"$u\" ]; then printf 'docker.api=unknown\\n'; "
    "elif [ \"$u\" != active ]; then printf 'docker.api=notrunning\\n'; "
    "elif docker info >/dev/null 2>&1; then printf 'docker.api=ok\\n'; "
    "docker info --format 'docker.info={{.SecurityOptions}} live={{.LiveRestoreEnabled}}' 2>/dev/null; "
    "ids=$(docker ps -q 2>/dev/null | head -n 101); printf 'docker.containers=%s\\n' \"$(printf '%s\\n' \"$ids\" | grep -c .)\"; "
    "for id in $(printf '%s\\n' \"$ids\" | head -n 100); do "
    "docker inspect --format 'container={{.Name}}|{{.HostConfig.Privileged}}|{{.HostConfig.NetworkMode}}|{{.HostConfig.PidMode}}|{{.HostConfig.IpcMode}}|"
    "{{.HostConfig.UsernsMode}}|{{.HostConfig.ReadonlyRootfs}}|{{.Config.User}}|{{range .HostConfig.Binds}}{{.}},{{end}}|{{range .HostConfig.CapAdd}}{{.}},{{end}}' \"$id\" 2>/dev/null; done; "
    "else printf 'docker.api=denied\\n'; fi; "
    "f=/etc/docker/daemon.json; "
    "if [ ! -e \"$f\" ]; then printf 'daemon.json=absent\\n'; "
    "elif [ ! -r \"$f\" ]; then printf 'daemon.json=unreadable\\n'; "
    "else printf 'daemon.json=present\\n##ARKON-FILE %s\\n' \"$f\"; tr '\\n\\r' '  ' < \"$f\" | sed -E " + _DAEMON_REDACT + "; printf '\\n'; fi")

_BLOCK = _tool("lsblk", "lsblk -P -o NAME,KNAME,PKNAME,TYPE,FSTYPE,MOUNTPOINT 2>/dev/null")

_FILEMODES = ("LC_ALL=C stat -L -c '%a|%U|%G|%F|%n' /etc/passwd /etc/passwd- /etc/group /etc/group- /etc/shadow /etc/shadow- /etc/gshadow /etc/gshadow- "
              "/etc/sudoers /etc/ssh/sshd_config /etc/ssh/ssh_host_rsa_key /etc/ssh/ssh_host_ecdsa_key /etc/ssh/ssh_host_ed25519_key "
              "/etc/crontab /etc/fstab /etc/login.defs /boot/grub/grub.cfg /boot/grub2/grub.cfg /root 2>/dev/null; s=$?; [ \"$s\" -le 1 ] || exit \"$s\"")

_CRON = (
    "n=0; for f in /etc/crontab /etc/cron.d/*; do [ -f \"$f\" ] || continue; [ -r \"$f\" ] || exit 77; "
    "printf '\\n##ARKON-FILE %s\\n' \"$f\"; " + _cron_awk(True) + " \"$f\"; n=1; done; "
    "for d in hourly daily weekly monthly; do for f in /etc/cron.$d/*; do [ -f \"$f\" ] && printf 'periodic.%s=%s\\n' \"$d\" \"${f##*/}\"; done; done; "
    "if [ \"$(id -u)\" = 0 ]; then for f in /var/spool/cron/crontabs/* /var/spool/cron/*; do [ -f \"$f\" ] || continue; "
    "printf '\\n##ARKON-USERCRON %s\\n' \"${f##*/}\"; " + _cron_awk(False) + " \"$f\"; n=1; done; else echo usercron=needs-root; fi; "
    "[ \"$n\" = 1 ] || exit 64")

_TIME_SOURCES = (
    "n=0; for f in /etc/chrony.conf /etc/chrony/chrony.conf /etc/chrony/sources.d/*.sources /etc/systemd/timesyncd.conf "
    "/etc/systemd/timesyncd.conf.d/*.conf /etc/ntp.conf; do [ -f \"$f\" ] || continue; [ -r \"$f\" ] || exit 77; "
    "printf '\\n##ARKON-FILE %s\\n' \"$f\"; grep -E '^[ \\t]*(server|pool|peer|refclock|NTP|FallbackNTP)([ \\t=]|$)' \"$f\"; n=1; done; [ \"$n\" = 1 ] || exit 64")

_APPARMOR = (
    "f=/sys/module/apparmor/parameters/enabled; [ -r \"$f\" ] || exit 64; printf 'enabled=%s\\n' \"$(cat -- \"$f\")\"; "
    "p=/sys/kernel/security/apparmor/profiles; "
    "if c=$(cat -- \"$p\" 2>/dev/null); then printf 'profiles=readable\\n'; "
    "printf '%s\\n' \"$c\" | awk '/\\(enforce\\)$/ {e++} /\\(complain\\)$/ {m++} END {printf \"enforce=%d\\ncomplain=%d\\n\", e, m}'; "
    "else printf 'profiles=unreadable\\n'; fi")

# (identifier, title, command, output limit in bytes). The first eight are the original reads and keep their identifiers.
SSH_COMMANDS = (
    ("LIN-OS", "Linux OS", "cat /etc/os-release", 16384),
    ("LIN-KERNEL", "Kernel versiyasi", "uname -srmo", 4096),
    ("LIN-IDENTITY", "Hisob va guruhlar", "id", 4096),
    ("LIN-SSH", "SSHD amaldagi konfiguratsiyasi", "arkon_sshd_config=$(/usr/sbin/sshd -T 2>/dev/null) || exit $?; printf '%s\\n' \"$arkon_sshd_config\" | awk '/^(" + _SSHD_KEYS + ") / {print}'", 32768),
    ("LIN-SERVICES", "Faol systemd xizmatlari", "systemctl list-units --type=service --state=running --no-pager --no-legend", 65536),
    ("LIN-TIME", "Vaqt sinxronizatsiyasi", "timedatectl show -p NTPSynchronized -p NTP --no-pager", 4096),
    ("LIN-SELINUX", "SELinux holati", _tool("getenforce", "getenforce"), 4096),
    ("LIN-PACKAGES", "Paketlar inventari",
     "if command -v dpkg-query >/dev/null 2>&1; then "
     "LC_ALL=C dpkg-query -W -f='dpkg\\t${binary:Package}\\t${db:Status-Status}\\t${Version}\\t${source:Package}\\t${source:Version}\\n'; "
     "elif command -v rpm >/dev/null 2>&1; then "
     "LC_ALL=C rpm -qa --queryformat 'rpm\\t%{NAME}\\t%{EPOCH}\\t%{VERSION}-%{RELEASE}\\t%{SOURCERPM}\\n'; "
     "else exit 127; fi", 524288),
    ("LIN-SSH-FILES", "SSHD konfiguratsiya fayllari", _files("/etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf"), 65536),
    ("LIN-UNITFILES", "Avtomatik yoqiladigan xizmatlar", "systemctl list-unit-files --type=service --state=enabled --no-pager --no-legend", 65536),
    ("LIN-TIMERS", "Avtomatik yoqiladigan systemd taymerlari", "systemctl list-unit-files --type=timer --state=enabled --no-pager --no-legend", 32768),
    ("LIN-TIME-SOURCES", "Vaqt manbalari sozlamasi", _TIME_SOURCES, 32768),
    ("LIN-APPARMOR", "AppArmor holati", _APPARMOR, 4096),
    ("LIN-PASSWD", "Foydalanuvchilar ro‘yxati", _file("/etc/passwd", through=_PASSWD_AWK), 131072),
    ("LIN-GROUP", "Guruhlar ro‘yxati", _file("/etc/group", through=_GROUP_AWK), 131072),
    ("LIN-SHADOW", "Parol muddati maydonlari (xesh chiqarilmaydi)", f'f=/etc/shadow; [ -r "$f" ] || {{ [ -e "$f" ] && exit {DENIED}; exit {ABSENT}; }}; ' + _SHADOW_AWK + ' "$f"', 131072),
    ("LIN-SUDOERS", "sudo qoidalari", _files("/etc/sudoers /etc/sudoers.d/*", _SUDO_COMMENTS), 65536),
    ("LIN-LOGINDEFS", "Parol muddati sozlamalari (login.defs)", _file("/etc/login.defs", _PLAIN_COMMENTS), 32768),
    ("LIN-PWQUALITY", "Parol sifati va bloklash sozlamalari", _files("/etc/security/pwquality.conf /etc/security/pwquality.conf.d/*.conf /etc/security/faillock.conf"), 32768),
    ("LIN-PAM", "PAM parol va kirish sozlamalari", _files("/etc/pam.d/common-password /etc/pam.d/common-auth /etc/pam.d/system-auth /etc/pam.d/password-auth", redact=_PAM_REDACT), 65536),
    ("LIN-FILEMODES", "Muhim tizim fayllari ruxsatlari", _FILEMODES, 8192),
    ("LIN-FIREWALL", "Firewall holati", _tool("systemctl", _FIREWALL), 16384),
    ("LIN-LOGGING", "Xavfsizlik jurnali sozlamalari", _tool("systemctl", _LOGGING), 8192),
    ("LIN-BLOCK", "Disklar va shifrlash", _BLOCK, 65536),
    ("LIN-CRON", "Cron vazifalari", _CRON, 131072),
    ("LIN-DOCKER", "Docker konfiguratsiyasi", _DOCKER, 65536),
)
TITLES = {identifier: title for identifier, title, _command, _limit in SSH_COMMANDS}
RAW_IDS = frozenset(TITLES)
