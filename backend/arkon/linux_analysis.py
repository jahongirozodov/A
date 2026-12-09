"""Derived Linux controls LNX-01 ... LNX-20 of one device (TZ section 10); see ``linux_read`` for the rules they share.

The controls run only for a device the SSH collector reached (``LIN-CONNECT`` observed): a host that was never read over SSH gets no
``LNX-*`` check, so the device card never shows a verdict for a machine the audit did not look at."""
from __future__ import annotations

from . import linux_access, linux_hardening, linux_system
from .linux_read import CONTROL_IDS, Context, TITLES
from .network import check

_CONTROLS = (
    ("LNX-01", linux_system.distribution), ("LNX-02", linux_system.kernel), ("LNX-03", linux_system.security_updates), ("LNX-04", linux_system.packages),
    ("LNX-05", linux_system.package_cve), ("LNX-06", linux_access.accounts), ("LNX-07", linux_access.sudo_rights), ("LNX-08", linux_access.ssh_configuration),
    ("LNX-09", linux_hardening.firewall), ("LNX-10", linux_hardening.running_services), ("LNX-11", linux_hardening.enabled_services),
    ("LNX-12", linux_hardening.file_modes), ("LNX-13", linux_access.password_policy), ("LNX-14", linux_hardening.security_logs),
    ("LNX-15", linux_system.mandatory_access_control), ("LNX-16", linux_hardening.disk_encryption), ("LNX-17", linux_hardening.scheduled_tasks),
    ("LNX-18", linux_hardening.backup_state), ("LNX-19", linux_system.time_sync), ("LNX-20", linux_hardening.docker_configuration),
)
assert tuple(identifier for identifier, _ in _CONTROLS) == CONTROL_IDS


def reached_over_ssh(checks) -> bool:
    found = [item for item in checks if item.get("id") == "LIN-CONNECT"]
    return len(found) == 1 and found[0].get("outcome") == "observed"


def linux_checks(ip: str, checks: list, advisories=None):
    """(derived checks, findings) of a device read over SSH; ([], []) for any other device."""
    if not reached_over_ssh(checks):
        return [], []
    ctx = Context(ip, checks, advisories)
    for identifier, control in _CONTROLS:
        count = len(ctx.results)
        try:
            control(ctx)
        except Exception:  # A damaged answer must never stop the audit of the device; the control reports an error instead of a verdict.
            del ctx.results[count:]
            ctx.results.append(check(identifier, TITLES[identifier], "error", reason="Nazoratni baholashda ichki xato; holat tasdiqlanmadi."))
    return ctx.results, ctx.findings
