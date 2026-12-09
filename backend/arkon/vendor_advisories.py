"""Vendor advisory identifiers carried next to signed fix thresholds (VUL-03).

A fix record says "package X in release R is fixed from version V" and may name the vendor advisory that
announced it (a Debian DSA or DLA, an Ubuntu USN, a Red Hat, Rocky or Alma erratum, ...). The identifier is
display and traceability data only: the fix threshold, compared with the dpkg or rpm ordering of the distribution,
is what the audit evaluates, and an advisory identifier of another vendor than the record's own release is refused.
"""
from __future__ import annotations

import re


_RPM_ADVISORIES = {
    "rhel": re.compile(r"RHSA-[0-9]{4}:[0-9]{4,6}"),
    "rocky": re.compile(r"RLSA-[0-9]{4}:[0-9]{4,6}"),
    "almalinux": re.compile(r"ALSA-[0-9]{4}:[0-9]{4,6}"),
    "centos": re.compile(r"CESA-[0-9]{4}:[0-9]{4,6}"),
    "ol": re.compile(r"ELSA-[0-9]{4}-[0-9]{4,6}"),
    "fedora": re.compile(r"FEDORA-[0-9]{4}-[0-9a-f]{10}"),
    "amzn": re.compile(r"ALAS(?:2|2023)?-[0-9]{4}-[0-9]{1,6}"),
}
_DEBIAN = re.compile(r"D(?:SA|LA)-[0-9]{1,5}-[0-9]{1,2}")
_UBUNTU = re.compile(r"USN-[0-9]{1,5}-[0-9]{1,2}")


def valid_advisory(kind: str, release: str, advisory: object) -> bool:
    """True when ``advisory`` has the identifier shape of the vendor that owns ``kind`` and ``release``."""
    if not isinstance(advisory, str) or len(advisory) > 40:
        return False
    if kind == "debian":
        return _DEBIAN.fullmatch(advisory) is not None
    if kind == "ubuntu":
        return _UBUNTU.fullmatch(advisory) is not None
    pattern = _RPM_ADVISORIES.get(release.partition("-")[0]) if kind == "rpm" and isinstance(release, str) else None
    return pattern is not None and pattern.fullmatch(advisory) is not None


def advisory_family(advisory: str) -> str:
    """Short human label of an advisory identifier's vendor (for the interface)."""
    prefix = advisory.partition("-")[0]
    return {"DSA": "Debian", "DLA": "Debian LTS", "USN": "Ubuntu", "RHSA": "Red Hat", "RLSA": "Rocky Linux",
            "ALSA": "AlmaLinux", "CESA": "CentOS", "ELSA": "Oracle Linux", "FEDORA": "Fedora"}.get(prefix, "Amazon Linux" if prefix.startswith("ALAS") else prefix)
