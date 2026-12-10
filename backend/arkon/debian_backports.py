"""Debian version ordering and release-scoped fix evidence from Debian's tracker."""
from __future__ import annotations

import re
from dataclasses import dataclass
from itertools import zip_longest

from .vendor_advisories import valid_advisory


DEBIAN_TRACKER_URL = "https://security-tracker.debian.org/tracker/data/json"
DEBIAN_RELEASES = frozenset({"bullseye", "bookworm", "trixie", "forky", "sid", "bookworm-backports", "trixie-backports"})
_RELEASE_VERSIONS = {"bullseye": "11", "bookworm": "12", "trixie": "13", "forky": "14"}
_BACKPORT_RELEASES = {"bookworm-backports": "12", "trixie-backports": "13"}
_BACKPORT_MARKER = re.compile(r"~bpo([0-9]+)[+u][0-9]+")
_STABLE_UPDATE_MARKER = re.compile(r"[+~]deb([0-9]+)u[0-9]+")
_SOURCE_PACKAGE = re.compile(r"[a-z0-9][a-z0-9+.-]{1,127}")
_CVE_ID = re.compile(r"CVE-[0-9]{4}-[0-9]{4,19}")
_EPOCH = re.compile(r"[0-9]+")
_UPSTREAM = re.compile(r"[0-9][0-9A-Za-z.+:~-]*")
_REVISION = re.compile(r"[0-9A-Za-z.+~]+")
_VERSION_PARTS = re.compile(r"([^0-9]*)([0-9]*)")
_EPOCH_LIMIT = 2_147_483_647
_VERSION_LIMIT = 256
_PACKAGE_LIMIT = 500
_TRACKER_LIMIT = 128 * 1024 * 1024
_SIGNED_FIELDS = {"kind", "id", "package", "release", "fixedVersion"}

_Version = tuple[int, str, str]


def _parse_version(value: object) -> _Version:
    if not isinstance(value, str) or not value or len(value) > _VERSION_LIMIT:
        raise ValueError("Debian versiyasi yaroqsiz.")
    epoch, delimiter, remainder = value.partition(":")
    if not delimiter:
        epoch, remainder = "0", value
    upstream, delimiter, revision = remainder.rpartition("-")
    if not delimiter:
        upstream, revision = remainder, "0"
    if not _EPOCH.fullmatch(epoch) or not _UPSTREAM.fullmatch(upstream) or not _REVISION.fullmatch(revision):
        raise ValueError("Debian versiyasining epoch, asosiy versiya yoki reviziya qismi yaroqsiz.")
    number = int(epoch)
    if number > _EPOCH_LIMIT:
        raise ValueError("Debian versiyasining epoch qismi juda katta.")
    return number, upstream, revision


def _sign(left, right) -> int:
    return (left > right) - (left < right)


def _character_order(character: str) -> int:
    if character == "~":
        return -1
    if not character:
        return 0
    if "A" <= character <= "Z" or "a" <= character <= "z":
        return ord(character)
    return 256 + ord(character)


def _compare_part(left: str, right: str) -> int:
    parts = zip_longest(_VERSION_PARTS.findall(left), _VERSION_PARTS.findall(right), fillvalue=("", ""))
    for (left_text, left_number), (right_text, right_number) in parts:
        for a, b in zip_longest(left_text, right_text, fillvalue=""):
            order = _sign(_character_order(a), _character_order(b))
            if order:
                return order
        left_number, right_number = left_number.lstrip("0"), right_number.lstrip("0")
        order = _sign(len(left_number), len(right_number)) or _sign(left_number, right_number)
        if order:
            return order
    return 0


def _compare_parsed(left: _Version, right: _Version) -> int:
    return _sign(left[0], right[0]) or _compare_part(left[1], right[1]) or _compare_part(left[2], right[2])


def compare_debian_versions(left: str, right: str) -> int:
    """Return -1, 0 or 1 using Debian epoch, upstream and revision order."""
    return _compare_parsed(_parse_version(left), _parse_version(right))


def _version_matches_release(version: str, release: str) -> bool:
    backports = _BACKPORT_MARKER.findall(version)
    if backports or release in _BACKPORT_RELEASES:
        return bool(backports) and backports[-1] == _BACKPORT_RELEASES.get(release)
    stable_updates = _STABLE_UPDATE_MARKER.findall(version)
    return not stable_updates or stable_updates[-1] == _RELEASE_VERSIONS.get(release)


@dataclass(frozen=True, slots=True)
class DebianBackport:
    id: str
    package: str
    release: str
    fixed_version: str
    _threshold: _Version
    advisory: str | None = None

    def compare_installed(self, installed_version: str) -> int | None:
        """Compare versions after the caller has independently bound the package and release."""
        try:
            installed = _parse_version(installed_version)
        except ValueError:
            return None
        if not _version_matches_release(installed_version, self.release):
            return None
        return _compare_parsed(installed, self._threshold)

    def unsupported_reason(self, installed_version: str) -> str | None:
        """Why ``compare_installed`` returned None: invalid_version or release_mismatch."""
        try:
            _parse_version(installed_version)
        except ValueError:
            return "invalid_version"
        return None if _version_matches_release(installed_version, self.release) else "release_mismatch"

    def is_fixed(self, *, package: str, release: str, installed_version: str) -> bool:
        if package != self.package or release != self.release:
            return False
        comparison = self.compare_installed(installed_version)
        return comparison is not None and comparison >= 0


def _is_release(release: object) -> bool:
    return isinstance(release, str) and release in DEBIAN_RELEASES


def _is_source_package(package: object) -> bool:
    return isinstance(package, str) and _SOURCE_PACKAGE.fullmatch(package) is not None


def compile_backport(record: object, advisory_ids: bool = False) -> DebianBackport:
    """``advisory_ids`` (data schema 1.6) additionally allows the DSA or DLA identifier that announced the fix."""
    fields = _SIGNED_FIELDS | {"advisory"} if advisory_ids and isinstance(record, dict) and "advisory" in record else _SIGNED_FIELDS
    if not isinstance(record, dict) or record.keys() != fields or record["kind"] != "debian":
        raise ValueError("Debian tuzatish yozuvi maydonlari yaroqsiz.")
    cve, package, release, version = (record[field] for field in ("id", "package", "release", "fixedVersion"))
    if "advisory" in record and not valid_advisory("debian", release, record["advisory"]):
        raise ValueError("Debian DSA/DLA identifikatori yaroqsiz.")
    if not isinstance(cve, str) or not _CVE_ID.fullmatch(cve):
        raise ValueError("Debian tuzatish yozuvi uchun yaroqli CVE identifikatori kerak.")
    if not _is_source_package(package) or not _is_release(release):
        raise ValueError("Debian manba paketi yoki reliz nomi yaroqsiz.")
    threshold = _parse_version(version)
    if _compare_parsed(threshold, (0, "0", "0")) == 0 or not _version_matches_release(version, release):
        raise ValueError("Debian reliziga tegishli haqiqiy tuzatish versiyasi kerak.")
    return DebianBackport(cve, package, release, version, threshold, record.get("advisory"))


def gather_debian(fetch_json, *, release: str, packages) -> list[dict[str, str]]:
    """Select resolved fixed versions for explicit source packages and one codename."""
    if not _is_release(release):
        raise ValueError("Qo‘llab-quvvatlanadigan Debian relizining aniq nomini kiriting.")
    if (not isinstance(packages, (list, tuple, set, frozenset)) or not 1 <= len(packages) <= _PACKAGE_LIMIT
            or not all(_is_source_package(package) for package in packages)):
        raise ValueError(f"1–{_PACKAGE_LIMIT} ta yaroqli Debian manba paketi kerak.")
    data = fetch_json(DEBIAN_TRACKER_URL, headers={"Accept": "application/json"}, limit=_TRACKER_LIMIT)
    if not isinstance(data, dict):
        raise ValueError("Debian Security Tracker JSON shakli yaroqsiz.")
    results = []
    for package in sorted(set(packages)):
        advisories = data.get(package, {})
        if not isinstance(advisories, dict):
            continue
        for cve, issue in sorted(advisories.items()):
            releases = issue.get("releases") if isinstance(issue, dict) else None
            details = releases.get(release) if isinstance(releases, dict) else None
            if not isinstance(details, dict) or details.get("status") != "resolved" or details.get("nodsa"):
                continue
            record = {"kind": "debian", "id": cve, "package": package, "release": release,
                      "fixedVersion": details.get("fixed_version")}
            try:
                compile_backport(record)
            except ValueError:
                continue
            results.append(record)
    return results
