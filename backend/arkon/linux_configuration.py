"""Offline Linux configuration evidence: AppArmor counts (existing) and the operator's backup record for LNX-18 (``linux.backup``).

``linux.backup`` is ``{"tool": ..., "lastSuccessfulBackupUtc": ..., "collectedAtUtc": ...}``: the last successful backup the operator saw in
the backup product, with the moment the record was taken. A live SSH read cannot see that, so LNX-18 is judged only from this file. The audit
reads the three values and nothing else; whether the backup can be restored is not tested here. The age limit comes from the organisation
policy (``linuxPolicy.backupMaxAgeDays``); without it the control only reports the age.
"""
from __future__ import annotations

from .apparmor_configuration import evaluate_apparmor_configuration
from .windows_time import TICKS_PER_SECOND, timestamp_ticks


def evaluate_backup(value):
    title = "Zaxira nusxalash holati"
    if not isinstance(value, dict):
        return ("LNX-18", title, "not_checked", {}, "Zaxira bo‘limi obyekt emas.")
    tool = value.get("tool")
    last = timestamp_ticks(value.get("lastSuccessfulBackupUtc"))
    collected = timestamp_ticks(value.get("collectedAtUtc"))
    if not isinstance(tool, str) or not 0 < len(tool) <= 64 or not tool.isprintable() or last is None or collected is None or last > collected or last <= 0:
        return ("LNX-18", title, "not_checked", {}, "Zaxira dalili yaroqsiz: tool, lastSuccessfulBackupUtc va collectedAtUtc (Z yoki siljish bilan) kerak va oxirgi zaxira dalil olinishidan keyin bo‘lmasligi kerak.")
    age = (collected - last) // (86400 * TICKS_PER_SECOND)
    return ("LNX-18", title, "observed", {"origin": "operator", "tool": tool, "lastSuccessfulBackupUtc": value["lastSuccessfulBackupUtc"],
                                          "collectedAtUtc": value["collectedAtUtc"], "ageDays": age},
            f"Operator dalilida ({tool}) oxirgi muvaffaqiyatli zaxira {age} kun oldin. Zaxirani tiklash sinovi tekshirilmagan. Tashkilot mezoni (Sozlamalar › Siyosat) berilmaguncha baholanmaydi.")


def evaluate_linux_configuration(settings: object):
    results = list(evaluate_apparmor_configuration(settings))
    if isinstance(settings, dict) and "backup" in settings:
        results.append(evaluate_backup(settings["backup"]))
    return results


def apply_imported_backup(snapshot, device, policy, rules):
    from .windows_hardening_policy import _assess, _imported
    from .windows_policy import _criterion
    limit, control = rules.get("backupMaxAgeDays"), _imported(device, "LNX-18")
    if limit is None or control is None:
        return
    age = control["evidence"]["details"].get("ageDays")
    if type(age) is not int or age < 0:
        return
    criterion = _criterion(policy, {"backupMaxAgeDays": limit})
    if age <= limit:
        _assess(control, "pass", f"Oxirgi muvaffaqiyatli zaxira {age} kun oldin (talab: ko‘pi bilan {limit} kun). Tiklash sinovi tekshirilmagan.", criterion)
    else:
        _assess(control, "finding", f"Oxirgi muvaffaqiyatli zaxira {age} kun oldin, talab ko‘pi bilan {limit} kun.", criterion)
