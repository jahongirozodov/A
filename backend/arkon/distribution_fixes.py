"""Release-scoped Ubuntu and RPM fix thresholds signed by the knowledge issuer."""
from __future__ import annotations

import re
from dataclasses import dataclass

from .debian_backports import _compare_parsed, _parse_version
from .vendor_advisories import valid_advisory


UBUNTU_RELEASES = {"xenial": "16.04", "bionic": "18.04", "focal": "20.04", "jammy": "22.04",
                   "noble": "24.04", "plucky": "25.04", "questing": "25.10", "resolute": "26.04"}
# os-release ID -> (provider shown to the auditor, dist tag carried in the RPM release field).
RPM_DISTRIBUTIONS = {"rhel": ("Red Hat", "el"), "almalinux": ("AlmaLinux", "el"), "rocky": ("Rocky Linux", "el"),
                     "centos": ("CentOS", "el"), "ol": ("Oracle Linux", "el"), "fedora": ("Fedora", "fc"),
                     "amzn": ("Amazon Linux", "amzn")}

_CVE_ID = re.compile(r"CVE-[0-9]{4}-[0-9]{4,19}")
_SIGNED_FIELDS = frozenset({"kind", "id", "package", "release", "fixedVersion"})
_DPKG_SOURCE = re.compile(r"[a-z0-9][a-z0-9+.-]{1,127}")
_RPM_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,127}")
_RPM_RELEASE_NAME = re.compile(r"(rhel|almalinux|rocky|centos|ol|fedora|amzn)-([1-9][0-9]{0,3})")
_RPM_FIELD = re.compile(r"[0-9A-Za-z._+~^]{1,128}")
_RPM_EPOCH = re.compile(r"[0-9]{1,10}")
_RPM_SEGMENT = re.compile(r"[0-9]+|[A-Za-z]+")
_RPM_DIST_TAG = re.compile(r"(?:^|[._+])(el|fc|amzn)([0-9]{1,4})(?![0-9])")
_SOURCE_RPM = re.compile(r"(.+)-([^-]+)-([^-]+)\.(?:no)?src\.rpm")
_UBUNTU_MARKER = re.compile(r"(?:ubuntu0\.|~ubuntu|~)([0-9]{2}\.[0-9]{2})(?![0-9])")
_EPOCH_LIMIT = 2_147_483_647
_VERSION_LIMIT = 256


def _sign(left, right) -> int:
    return (left > right) - (left < right)


def _rpm_segments(value: str):
    """Yield rpmvercmp tokens: '~', '^', digit runs and letter runs; other separators only split."""
    index = 0
    while index < len(value):
        character = value[index]
        if character in "~^":
            yield character
            index += 1
            continue
        segment = _RPM_SEGMENT.match(value, index)
        if segment is None:
            index += 1
            continue
        yield segment.group()
        index = segment.end()


def rpmvercmp(left: str, right: str) -> int:
    """Compare one RPM version or release field with the ordering used by rpm 4.15 and later."""
    if left == right:
        return 0
    one, two = list(_rpm_segments(left)), list(_rpm_segments(right))
    i = j = 0
    while i < len(one) or j < len(two):
        a = one[i] if i < len(one) else ""
        b = two[j] if j < len(two) else ""
        if a == "~" or b == "~":
            if a != "~":
                return 1
            if b != "~":
                return -1
            i, j = i + 1, j + 1
            continue
        if a == "^" or b == "^":
            if not a:
                return -1
            if not b:
                return 1
            if a != "^":
                return 1
            if b != "^":
                return -1
            i, j = i + 1, j + 1
            continue
        if not a or not b:
            break
        if a[0].isdigit():
            if not b[0].isdigit():
                return 1
            a, b = a.lstrip("0"), b.lstrip("0")
            order = _sign(len(a), len(b)) or _sign(a, b)
        elif b[0].isdigit():
            return -1
        else:
            order = _sign(a, b)
        if order:
            return order
        i, j = i + 1, j + 1
    if i >= len(one) and j >= len(two):
        return 0
    return -1 if i >= len(one) else 1


_RpmVersion = tuple[int, str, str]


def parse_rpm_version(value: object) -> _RpmVersion:
    """Parse an ``[epoch:]version-release`` value with ASCII RPM field characters."""
    if not isinstance(value, str) or not value or len(value) > _VERSION_LIMIT or not value.isascii():
        raise ValueError("RPM versiyasi yaroqsiz.")
    epoch, delimiter, remainder = value.partition(":")
    if not delimiter:
        epoch, remainder = "0", value
    version, delimiter, release = remainder.rpartition("-")
    if (not delimiter or not _RPM_EPOCH.fullmatch(epoch) or not _RPM_FIELD.fullmatch(version)
            or not _RPM_FIELD.fullmatch(release) or int(epoch) > _EPOCH_LIMIT):
        raise ValueError("RPM versiyasining epoch, versiya yoki reliz qismi yaroqsiz.")
    return int(epoch), version, release


def _compare_rpm(left: _RpmVersion, right: _RpmVersion) -> int:
    return _sign(left[0], right[0]) or rpmvercmp(left[1], right[1]) or rpmvercmp(left[2], right[2])


def compare_rpm_versions(left: str, right: str) -> int:
    """Return -1, 0 or 1 using RPM epoch, version and release order."""
    return _compare_rpm(parse_rpm_version(left), parse_rpm_version(right))


def parse_source_rpm(value: object, epoch: str | None) -> tuple[str, str] | None:
    """Return the source package name and ``[epoch:]version-release`` from ``%{SOURCERPM}``.

    A source RPM file name has no epoch. Subpackages inherit the spec epoch, so the
    installed binary package epoch is applied to the source version.
    """
    if not isinstance(value, str):
        return None
    match = _SOURCE_RPM.fullmatch(value.strip())
    if match is None or not _RPM_NAME.fullmatch(match[1]):
        return None
    version = f"{match[2]}-{match[3]}"
    if epoch not in (None, "0"):
        version = f"{epoch}:{version}"
    try:
        parse_rpm_version(version)
    except ValueError:
        return None
    return match[1], version


def rpm_release_key(distro_id: object, version_id: object) -> str | None:
    """Map os-release ``ID`` and ``VERSION_ID`` to the signed release name such as ``rhel-9``."""
    if distro_id not in RPM_DISTRIBUTIONS or not isinstance(version_id, str):
        return None
    major = version_id.partition(".")[0]
    key = f"{distro_id}-{major}"
    return key if _RPM_RELEASE_NAME.fullmatch(key) else None


def _rpm_release_matches(release_field: str, release: str) -> bool:
    if "module" in release_field.casefold():
        return False  # Module stream builds need stream-specific evidence.
    distro, major = _RPM_RELEASE_NAME.fullmatch(release).groups()
    expected = RPM_DISTRIBUTIONS[distro][1], major
    tags = _RPM_DIST_TAG.findall(release_field)
    return bool(tags) and all(tag == expected for tag in tags)


def _ubuntu_release_matches(version: str, release: str) -> bool:
    markers = _UBUNTU_MARKER.findall(version)
    return all(marker == UBUNTU_RELEASES[release] for marker in markers)


@dataclass(frozen=True, slots=True)
class DistributionFix:
    kind: str
    id: str
    package: str
    release: str
    fixed_version: str
    _threshold: tuple
    advisory: str | None = None

    @property
    def provider(self) -> str:
        if self.kind == "ubuntu":
            return "Ubuntu"
        return RPM_DISTRIBUTIONS[self.release.partition("-")[0]][0]

    def compare_installed(self, installed_version: str) -> int | None:
        """Compare after the caller has bound the source package and release from audit evidence."""
        try:
            if self.kind == "ubuntu":
                installed = _parse_version(installed_version)
                if not _ubuntu_release_matches(installed_version, self.release):
                    return None
                return _compare_parsed(installed, self._threshold)
            installed = parse_rpm_version(installed_version)
        except ValueError:
            return None
        if not _rpm_release_matches(installed[2], self.release):
            return None
        return _compare_rpm(installed, self._threshold)

    def unsupported_reason(self, installed_version: str) -> str | None:
        """Why ``compare_installed`` returned None: module_stream, release_mismatch or invalid_version."""
        if self.kind == "rpm":
            return _unsupported_reason_rpm(installed_version, self.release)
        try:
            _parse_version(installed_version)
        except ValueError:
            return "invalid_version"
        return None if _ubuntu_release_matches(installed_version, self.release) else "release_mismatch"


def _unsupported_reason_rpm(installed_version, release):
    try:
        installed = parse_rpm_version(installed_version)
    except ValueError:
        return "invalid_version"
    if "module" in installed[2].casefold():
        return "module_stream"
    return None if _rpm_release_matches(installed[2], release) else "release_mismatch"


def compile_distribution_fix(record: object, advisory_ids: bool = False) -> DistributionFix:
    """``advisory_ids`` (data schema 1.6) additionally allows the vendor advisory identifier that announced the fix."""
    fields = _SIGNED_FIELDS | {"advisory"} if advisory_ids and isinstance(record, dict) and "advisory" in record else _SIGNED_FIELDS
    if not isinstance(record, dict) or record.keys() != fields or record["kind"] not in ("ubuntu", "rpm"):
        raise ValueError("Ubuntu yoki RPM tuzatish yozuvi maydonlari yaroqsiz.")
    kind, cve, package, release, version = (record[field] for field in ("kind", "id", "package", "release", "fixedVersion"))
    if "advisory" in record and not valid_advisory(kind, release, record["advisory"]):
        raise ValueError("Vendor advisory identifikatori reliz egasiga mos emas yoki yaroqsiz.")
    if not isinstance(cve, str) or not _CVE_ID.fullmatch(cve):
        raise ValueError("Tuzatish yozuvi uchun yaroqli CVE identifikatori kerak.")
    if kind == "ubuntu":
        if not isinstance(package, str) or not _DPKG_SOURCE.fullmatch(package) or release not in UBUNTU_RELEASES:
            raise ValueError("Ubuntu manba paketi yoki reliz kod nomi yaroqsiz.")
        threshold = _parse_version(version)
        if _compare_parsed(threshold, (0, "0", "0")) == 0 or not _ubuntu_release_matches(version, release):
            raise ValueError("Ubuntu reliziga tegishli haqiqiy tuzatish versiyasi kerak.")
    else:
        if (not isinstance(package, str) or not _RPM_NAME.fullmatch(package)
                or not isinstance(release, str) or not _RPM_RELEASE_NAME.fullmatch(release)):
            raise ValueError("RPM manba paketi yoki distributiv relizi yaroqsiz.")
        threshold = parse_rpm_version(version)
        if not _rpm_release_matches(threshold[2], release):
            raise ValueError("RPM tuzatish versiyasi tanlangan distributiv relizi tegiga mos emas.")
    return DistributionFix(kind, cve, package, release, version, threshold, record.get("advisory"))
