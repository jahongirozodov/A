"""SEC-20: the diagnostics bundle an administrator can hand to a support person.

The bundle is built from a short list of named facts (versions, platform, which optional modules are present, the state of the guards, counts, the integrity of the
journal, the last journal lines as sequence number, time and action name) and nothing else: no setting, record, snapshot, finding, address, host name or user
name is copied wholesale, and no stored value is passed through. The finished document goes once more through ``redaction.redact_value``, so a secret that reached a journal line before the rules existed is
still removed. The bundle holds no credential, key, token, licence blob, report, evidence or scope.
"""
from __future__ import annotations

import importlib.util
import os
import platform
import sys

from . import __version__, egress, redaction
from .storage import SCHEMA_VERSION, utcnow

SCHEMA = "arkon-diagnostics-1"
OPTIONAL_MODULES = ("paramiko", "ldap3", "pysnmp", "reportlab", "docx", "openpyxl", "PIL", "psutil", "cryptography", "nicegui", "webview")
SETTING_FACTS = ("language", "sessionMinutes", "timeoutMs", "concurrency", "maxHosts")
LICENCE_FACTS = ("state", "valid", "label", "expiresAt", "daysLeft", "deviceBound", "enforced", "mode")
EGRESS_FACTS = ("policy", "installed", "telemetry", "approvedAddresses", "activeApprovals", "denied")
JOURNAL_LINES = 50
NOT_INCLUDED = ("hisob ma’lumotlari va kalitlar", "litsenziya fayli", "audit natijalari, topilmalar va dalillar", "hisobotlar", "audit doirasi, manzillar va qurilma nomlari",
                "foydalanuvchi nomlari va parollar")


def _present(name):
    try:
        return importlib.util.find_spec(name) is not None
    except (ImportError, ValueError):
        return False


def _journal(store):
    check = store.verify_log()
    keep = ("valid", "chainValid", "count", "brokenIndex", "reason", "limitation")
    return {key: check[key] for key in keep if key in check}


def _knowledge(state):
    keep = ("configured", "installed", "sequence", "advisoryCount", "createdAt", "ageDays", "stale", "signatureVerified", "hasPrevious", "message")
    return {key: state[key] for key in keep if isinstance(state, dict) and key in state}


def _software(state):
    keep = ("trustConfigured", "currentVersion", "platform", "sequenceFloor", "canRollback", "restartRequired")
    result = {key: state[key] for key in keep if key in state}
    for name in ("pending", "applied"):
        item = state.get(name)
        result[name] = ({key: item[key] for key in ("version", "sequence", "phase") if key in item} if isinstance(item, dict) else None)
    failure = state.get("lastFailure")
    result["lastFailure"] = {key: failure[key] for key in ("at", "stage") if key in failure} if isinstance(failure, dict) else None
    return result


def collect(context, now=None):
    """The bundle for a running application (``context`` is the ``Application``). Read-only; it writes nothing and contacts nothing."""
    store = context.store
    settings = store.get_settings()
    licence = context.license_status()
    document = {
        "schema": SCHEMA,
        "createdAt": now or utcnow(),
        "application": {"version": __version__, "dataSchemaVersion": SCHEMA_VERSION, "frozen": bool(getattr(sys, "frozen", False)), "native": bool(context.native)},
        "platform": {"system": platform.system(), "release": platform.release(), "machine": platform.machine(), "python": platform.python_version(),
                     "implementation": platform.python_implementation(), "processId": os.getpid()},
        "modules": {name: _present(name) for name in OPTIONAL_MODULES},
        "settings": {key: settings.get(key) for key in SETTING_FACTS if key in settings} | {"sourceInterfaceChosen": bool(settings.get("networkInterface"))},
        "licence": {key: licence.get(key) for key in LICENCE_FACTS if key in licence},
        "egress": {key: egress.status()[key] for key in EGRESS_FACTS},
        "journal": _journal(store),
        "storage": {"records": store.collection_counts(), "events": store.event_count()},
        "knowledge": _knowledge(context.knowledge.status()),
        "softwareUpdate": _software(context.software.status()),
        "engineBusy": bool(context.engine.is_busy()),
        # only what happened and when: who did it, to what and with which values stay in the journal itself
        "recentJournal": [{key: item.get(key) for key in ("seq", "at", "action")} for item in store.list_events(JOURNAL_LINES)],
        "notIncluded": list(NOT_INCLUDED),
    }
    return redaction.redact_value(document)
