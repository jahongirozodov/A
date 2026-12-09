"""Per-distribution answers of the fixed read-only SSH commands (``arkon.linux_commands``), written by hand.

They are fixtures, not captures from real machines: they follow the documented formats of os-release, ``systemctl``, ``lsblk -P`` and the
other tools so the parsers and controls are exercised on the shapes each distribution family produces. Real distribution acceptance is not
part of them."""
from __future__ import annotations

import copy

from arkon.linux_commands import ABSENT, DENIED, SSH_COMMANDS
from arkon.network import check, evidence

HOST = "192.0.2.40"


def block(path, *lines):
    return f"\n##ARKON-FILE {path}\n" + "".join(line + "\n" for line in lines)


def _os(**fields):
    return "".join(f'{key}="{value}"\n' if key not in {"ID", "VERSION_CODENAME", "ID_LIKE"} else f"{key}={value}\n" for key, value in fields.items())


# The answers below have the shape the commands print: the password field of passwd and group is ``x`` and the comment field of passwd is empty.
PASSWD = ("root:x:0:0::/root:/bin/bash\ndaemon:x:1:1::/usr/sbin:/usr/sbin/nologin\nsshd:x:110:65534::/run/sshd:/usr/sbin/nologin\n"
          "alice:x:1000:1000::/home/alice:/bin/bash\nbob:x:1001:1001::/home/bob:/bin/bash\nnobody:x:65534:65534::/nonexistent:/usr/sbin/nologin\n")
GROUP = ("root:x:0:\ndaemon:x:1:\nsudo:x:27:alice\nwheel:x:10:alice\nadm:x:4:alice\ndocker:x:998:bob\nalice:x:1000:\nbob:x:1001:\nnogroup:x:65534:\n")
SHADOW = ("root:locked:19800::99999:7::\ndaemon:locked:19800:0:99999:7::\nsshd:locked:19800:0:99999:7::\nalice:set:19900:1:90:7::\nbob:set:19900:1:90:7::\nnobody:locked:19800:0:99999:7::\n")
FILEMODES = ("644|root|root|regular file|/etc/passwd\n644|root|root|regular file|/etc/passwd-\n644|root|root|regular file|/etc/group\n644|root|root|regular file|/etc/group-\n"
             "640|root|shadow|regular file|/etc/shadow\n640|root|shadow|regular file|/etc/shadow-\n640|root|shadow|regular file|/etc/gshadow\n"
             "440|root|root|regular file|/etc/sudoers\n644|root|root|regular file|/etc/ssh/sshd_config\n600|root|root|regular file|/etc/ssh/ssh_host_ed25519_key\n"
             "644|root|root|regular file|/etc/crontab\n644|root|root|regular file|/etc/fstab\n644|root|root|regular file|/etc/login.defs\n700|root|root|directory|/root\n")
# RHEL, Rocky and AlmaLinux: /etc/shadow and /etc/gshadow have mode 000, which ``stat -c %a`` prints as ``0``.
RHEL_FILEMODES = ("644|root|root|regular file|/etc/passwd\n644|root|root|regular file|/etc/passwd-\n644|root|root|regular file|/etc/group\n644|root|root|regular file|/etc/group-\n"
                  "0|root|root|regular empty file|/etc/shadow\n0|root|root|regular empty file|/etc/shadow-\n0|root|root|regular empty file|/etc/gshadow\n0|root|root|regular empty file|/etc/gshadow-\n"
                  "440|root|root|regular file|/etc/sudoers\n600|root|root|regular file|/etc/ssh/sshd_config\n640|root|ssh_keys|regular file|/etc/ssh/ssh_host_ed25519_key\n"
                  "644|root|root|regular file|/etc/crontab\n644|root|root|regular file|/etc/fstab\n644|root|root|regular file|/etc/login.defs\n550|root|root|directory|/root\n")
BLOCK = ('NAME="sda" KNAME="sda" PKNAME="" TYPE="disk" FSTYPE="" MOUNTPOINT=""\nNAME="sda1" KNAME="sda1" PKNAME="sda" TYPE="part" FSTYPE="vfat" MOUNTPOINT="/boot/efi"\n'
         'NAME="sda2" KNAME="sda2" PKNAME="sda" TYPE="part" FSTYPE="ext4" MOUNTPOINT="/boot"\nNAME="sda3" KNAME="sda3" PKNAME="sda" TYPE="part" FSTYPE="crypto_LUKS" MOUNTPOINT=""\n'
         'NAME="cryptroot" KNAME="dm-0" PKNAME="sda3" TYPE="crypt" FSTYPE="ext4" MOUNTPOINT="/"\n')
BLOCK_PLAIN = ('NAME="sda" KNAME="sda" PKNAME="" TYPE="disk" FSTYPE="" MOUNTPOINT=""\nNAME="sda1" KNAME="sda1" PKNAME="sda" TYPE="part" FSTYPE="ext4" MOUNTPOINT="/"\n'
               'NAME="sdb1" KNAME="sdb1" PKNAME="sdb" TYPE="part" FSTYPE="xfs" MOUNTPOINT="/data"\nNAME="sdb" KNAME="sdb" PKNAME="" TYPE="disk" FSTYPE="" MOUNTPOINT=""\n')
CRON = (block("/etc/crontab", "17 * * * * root /usr/bin/run-parts", "25 6 * * * root /usr/bin/test", "@reboot root /usr/local/sbin/start-agent")
        + "periodic.daily=logrotate\nperiodic.daily=apt-compat\nusercron=needs-root\n")
TIMERS = "apt-daily.timer enabled enabled\napt-daily-upgrade.timer enabled enabled\nfstrim.timer enabled enabled\n"
UBUNTU_PACKAGES = ("dpkg\topenssh-server\tinstalled\t1:9.6p1-3ubuntu13.5\topenssh\t1:9.6p1-3ubuntu13.5\ndpkg\tbash\tinstalled\t5.2.21-2ubuntu4\tbash\t5.2.21-2ubuntu4\n"
                   "dpkg\tufw\tinstalled\t0.36.2-6\tufw\t0.36.2-6\ndpkg\tapparmor\tinstalled\t4.0.1really4.0.1-0ubuntu0.24.04.3\tapparmor\t4.0.1really4.0.1-0ubuntu0.24.04.3\n"
                   "dpkg\tolddriver\tconfig-files\t1.0\tolddriver\t1.0\n")
RPM_PACKAGES = ("rpm\topenssh-server\t(none)\t8.7p1-38.el9\topenssh-8.7p1-38.el9.src.rpm\nrpm\tbash\t(none)\t5.1.8-9.el9\tbash-5.1.8-9.el9.src.rpm\n"
                "rpm\tfirewalld\t(none)\t1.3.4-14.el9\tfirewalld-1.3.4-14.el9.src.rpm\nrpm\tkernel\t(none)\t5.14.0-427.el9\tkernel-5.14.0-427.el9.src.rpm\n")
DEFAULT_SERVICES = ("cron.service loaded active running Regular background program processing daemon\nssh.service loaded active running OpenBSD Secure Shell server\n"
                    "systemd-journald.service loaded active running Journal Service\nsystemd-timesyncd.service loaded active running Network Time Synchronization\n")
DEFAULT_ENABLED = "cron.service enabled enabled\nssh.service enabled enabled\nsystemd-timesyncd.service enabled enabled\n"
DEBIAN_PAM = (block("/etc/pam.d/common-password", "password        requisite                       pam_pwquality.so retry=3 minlen=12",
                    "password        [success=1 default=ignore]      pam_unix.so obscure use_authtok try_first_pass yescrypt remember=5")
              + block("/etc/pam.d/common-auth", "auth    [success=1 default=ignore]      pam_unix.so nullok", "auth    required                        pam_faillock.so preauth deny=5"))
RHEL_PAM = (block("/etc/pam.d/system-auth", "auth        required      pam_faillock.so preauth silent deny=3 unlock_time=900",
                  "auth        sufficient    pam_unix.so try_first_pass", "password    requisite     pam_pwquality.so local_users_only",
                  "password    sufficient    pam_unix.so sha512 shadow use_authtok remember=5"))
RHEL_SUDOERS = block("/etc/sudoers", "Defaults   !visiblepw", "Defaults    always_set_home", "root\tALL=(ALL) \tALL", "%wheel\tALL=(ALL)\tALL", "#includedir /etc/sudoers.d")
DEBIAN_SUDOERS = block("/etc/sudoers", "Defaults\tenv_reset", "Defaults\tmail_badpass", 'Defaults\tsecure_path="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"',
                       "root\tALL=(ALL:ALL) ALL", "%sudo\tALL=(ALL:ALL) ALL", "@includedir /etc/sudoers.d")
SSH_EFFECTIVE = ("permitrootlogin without-password\npasswordauthentication no\npubkeyauthentication yes\nkbdinteractiveauthentication no\npermitemptypasswords no\n"
                 "maxauthtries 4\nlogingracetime 60\nx11forwarding no\nallowtcpforwarding yes\ngatewayports no\nusepam yes\nclientaliveinterval 300\nclientalivecountmax 3\n")


def _ubuntu(version, codename, privileged):
    text = {"22.04": "Ubuntu 22.04.4 LTS", "24.04": "Ubuntu 24.04.1 LTS"}[version]
    base = {
        "LIN-OS": _os(PRETTY_NAME=text, NAME="Ubuntu", VERSION_ID=version, VERSION=f"{version} LTS ({codename})", ID="ubuntu", ID_LIKE="debian", VERSION_CODENAME=codename),
        "LIN-KERNEL": "Linux 6.8.0-45-generic x86_64 GNU/Linux\n" if version == "24.04" else "Linux 5.15.0-107-generic x86_64 GNU/Linux\n",
        "LIN-PACKAGES": UBUNTU_PACKAGES,
        "LIN-SELINUX": ("", ABSENT),
        "LIN-APPARMOR": "enabled=Y\nprofiles=readable\nenforce=38\ncomplain=1\n" if privileged else "enabled=Y\nprofiles=unreadable\n",
        "LIN-SUDOERS": DEBIAN_SUDOERS if privileged else ("", DENIED),
        "LIN-PAM": DEBIAN_PAM,
        "LIN-PWQUALITY": block("/etc/security/pwquality.conf", "minlen = 12", "minclass = 3"),
        "LIN-FIREWALL": ("unit.firewalld=inactive\nunit.ufw=active\nunit.nftables=inactive\nunit.iptables=inactive\nunit.netfilter-persistent=inactive\n"
                         "ufw.ENABLED=yes\nufw.DEFAULT_INPUT_POLICY=\"DROP\"\n" + ("iptables.input=DROP\niptables.rules=24\nnft.input=\nnft.rules=0\n" if privileged else "kernelrules=needs-root\n")),
        "LIN-LOGGING": "journal.persistentdir=yes\nunit.systemd-journald=active\nunit.rsyslog=active\nunit.syslog-ng=inactive\nunit.auditd=inactive\nauthlog=auth.log\nrsyslog.remote=0\n",
        "LIN-TIME-SOURCES": block("/etc/systemd/timesyncd.conf", "NTP=ntp1.example.uz ntp2.example.uz"),
        "LIN-BLOCK": BLOCK,
    }
    return base


def _debian(privileged):
    base = _ubuntu("22.04", "jammy", privileged)
    base.update({
        "LIN-OS": _os(PRETTY_NAME="Debian GNU/Linux 12 (bookworm)", NAME="Debian GNU/Linux", VERSION_ID="12", VERSION="12 (bookworm)", VERSION_CODENAME="bookworm", ID="debian"),
        "LIN-KERNEL": "Linux 6.1.0-21-amd64 x86_64 GNU/Linux\n",
        "LIN-PACKAGES": UBUNTU_PACKAGES.replace("ubuntu", "deb12u"),
        "LIN-FIREWALL": ("unit.firewalld=inactive\nunit.ufw=inactive\nunit.nftables=active\nunit.iptables=inactive\nunit.netfilter-persistent=inactive\n"
                         + ("iptables=unreadable\nnft.input=drop\nnft.rules=12\n" if privileged else "kernelrules=needs-root\n")),
        "LIN-LOGGING": "journal.persistentdir=yes\nunit.systemd-journald=active\nunit.rsyslog=inactive\nunit.syslog-ng=inactive\nunit.auditd=inactive\nauthlog=none\nrsyslog.remote=0\n",
        "LIN-APPARMOR": "enabled=Y\nprofiles=readable\nenforce=12\ncomplain=0\n" if privileged else "enabled=Y\nprofiles=unreadable\n",
    })
    return base


def _rhel(release_id, name, privileged):
    pretty = f"{name} 9.4 (Plow)" if release_id == "rhel" else f"{name} 9.4 (Blue Onyx)"
    return {
        "LIN-OS": _os(NAME=name, VERSION="9.4", ID=release_id, ID_LIKE="rhel centos fedora", VERSION_ID="9.4", PRETTY_NAME=pretty),
        "LIN-KERNEL": "Linux 5.14.0-427.13.1.el9_4.x86_64 x86_64 GNU/Linux\n",
        "LIN-PACKAGES": RPM_PACKAGES,
        "LIN-SELINUX": "Enforcing\n",
        "LIN-APPARMOR": ("", ABSENT),
        "LIN-SUDOERS": RHEL_SUDOERS if privileged else ("", DENIED),
        "LIN-PAM": RHEL_PAM,
        "LIN-PWQUALITY": block("/etc/security/pwquality.conf", "minlen = 14", "minclass = 4") + block("/etc/security/faillock.conf", "deny = 3", "unlock_time = 900"),
        "LIN-FIREWALL": ("unit.firewalld=active\nunit.ufw=inactive\nunit.nftables=inactive\nunit.iptables=inactive\nunit.netfilter-persistent=inactive\n"
                         "firewalld.state=running\nfirewalld.zone=public\n" + ("iptables=unreadable\nnft.input=\nnft.rules=40\n" if privileged else "kernelrules=needs-root\n")),
        "LIN-LOGGING": "journal.persistentdir=no\nunit.systemd-journald=active\nunit.rsyslog=active\nunit.syslog-ng=inactive\nunit.auditd=active\nauthlog=secure\nrsyslog.remote=1\n",
        "LIN-TIME-SOURCES": block("/etc/chrony.conf", "pool 2.rhel.pool.ntp.org iburst"),
        "LIN-SERVICES": DEFAULT_SERVICES.replace("ssh.service", "sshd.service").replace("cron.service", "crond.service").replace("systemd-timesyncd.service", "chronyd.service"),
        "LIN-UNITFILES": DEFAULT_ENABLED.replace("ssh.service", "sshd.service").replace("cron.service", "crond.service").replace("systemd-timesyncd.service", "chronyd.service"),
        "LIN-BLOCK": BLOCK,
        "LIN-FILEMODES": RHEL_FILEMODES,
    }


def _generic():
    return {
        "LIN-OS": _os(NAME="Alpine Linux", ID="alpine", VERSION_ID="3.19.1", PRETTY_NAME="Alpine Linux v3.19"),
        "LIN-KERNEL": "Linux 6.6.14-0-lts x86_64 Linux\n",
        "LIN-PACKAGES": ("", 127),
        "LIN-SELINUX": ("", ABSENT), "LIN-APPARMOR": ("", ABSENT),
    }


def outputs(distro="ubuntu-24.04", privileged=False, **overrides):
    """identifier -> (output text, exit code) for every command of ``SSH_COMMANDS``."""
    if distro == "ubuntu-24.04":
        chosen = _ubuntu("24.04", "noble", privileged)
    elif distro == "ubuntu-22.04":
        chosen = _ubuntu("22.04", "jammy", privileged)
    elif distro == "debian-12":
        chosen = _debian(privileged)
    elif distro in {"rhel-9", "rocky-9", "almalinux-9"}:
        release_id, name = {"rhel-9": ("rhel", "Red Hat Enterprise Linux"), "rocky-9": ("rocky", "Rocky Linux"), "almalinux-9": ("almalinux", "AlmaLinux")}[distro]
        chosen = _rhel(release_id, name, privileged)
    elif distro == "generic":
        chosen = _generic()
    else:
        raise ValueError(distro)
    table = {
        "LIN-IDENTITY": "uid=1000(audit) gid=1000(audit) groups=1000(audit)\n",
        "LIN-SSH": (SSH_EFFECTIVE, 0) if privileged else ("", 255),
        "LIN-SSH-FILES": block("/etc/ssh/sshd_config", "Include /etc/ssh/sshd_config.d/*.conf", "KbdInteractiveAuthentication no", "UsePAM yes", "X11Forwarding yes", "Subsystem sftp /usr/lib/openssh/sftp-server")
                         + block("/etc/ssh/sshd_config.d/50-cloud-init.conf", "PasswordAuthentication no"),
        "LIN-SERVICES": DEFAULT_SERVICES, "LIN-UNITFILES": DEFAULT_ENABLED, "LIN-TIMERS": TIMERS,
        "LIN-TIME": "NTP=yes\nNTPSynchronized=yes\n", "LIN-TIME-SOURCES": block("/etc/chrony/chrony.conf", "pool ntp.example.uz iburst"),
        "LIN-PASSWD": PASSWD, "LIN-GROUP": GROUP, "LIN-SHADOW": SHADOW if privileged else ("", DENIED),
        "LIN-SUDOERS": ("", DENIED), "LIN-LOGINDEFS": block("/etc/login.defs", "MAIL_DIR\t/var/mail", "PASS_MAX_DAYS\t99999", "PASS_MIN_DAYS\t0", "PASS_WARN_AGE\t7", "ENCRYPT_METHOD SHA512"),
        "LIN-PWQUALITY": ("", ABSENT), "LIN-PAM": ("", ABSENT), "LIN-FILEMODES": FILEMODES,
        "LIN-FIREWALL": ("", ABSENT), "LIN-LOGGING": ("", ABSENT), "LIN-BLOCK": ("", ABSENT), "LIN-CRON": CRON, "LIN-DOCKER": ("", ABSENT),
    }
    table.update(chosen)
    table.update(overrides)
    result = {}
    for identifier, _title, _command, _limit in SSH_COMMANDS:
        value = table.get(identifier, ("", ABSENT))
        result[identifier] = value if isinstance(value, tuple) else (value, 0)
    return result


def raw_check(identifier, output="", exit_code=0, truncated=False, altered=False, ip=HOST, title=None):
    proof = evidence("ssh_read_only", ip, {"check": identifier, "command": "fixture", "output": output, "exitCode": exit_code, "truncated": truncated, "outputAltered": altered})
    if exit_code == DENIED:
        outcome = "permission_denied"
    elif exit_code == ABSENT:
        outcome = "not_applicable"
    else:
        outcome = "observed" if exit_code == 0 and output.strip() and not truncated else "not_checked"
    return check(identifier, title or identifier, outcome, proof, "")


def host_checks(distro="ubuntu-24.04", privileged=False, connected=True, **overrides):
    """The checks the SSH collector stores for one device (LIN-CONNECT first)."""
    checks = []
    if connected:
        checks.append(check("LIN-CONNECT", "SSH autentifikatsiyasi", "observed", evidence("ssh_verified_connection", HOST, {"hostKeyVerified": True, "authenticated": True})))
    for identifier, (output, code) in outputs(distro, privileged, **overrides).items():
        checks.append(raw_check(identifier, output, code))
    return checks


def replace(checks, identifier, output="", exit_code=0, **flags):
    result = [item for item in copy.deepcopy(checks) if item["id"] != identifier]
    result.append(raw_check(identifier, output, exit_code, **flags))
    return result


def without(checks, identifier):
    return [item for item in copy.deepcopy(checks) if item["id"] != identifier]
