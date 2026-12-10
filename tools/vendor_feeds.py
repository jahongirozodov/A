"""Read locally saved vendor advisory files into signed fix records with their advisory ids (VUL-03).

Everything here reads files the issuer already saved from the vendor; nothing opens a network connection.
Official sources (retrieved by the issuer, not by this code):

* Debian Security Tracker advisory lists ``data/DSA/list`` and ``data/DLA/list``:
  https://salsa.debian.org/security-tracker-team/security-tracker (data is published for reuse by the Debian project).
* Ubuntu Security Notices JSON: https://ubuntu.com/security/notices.json (Canonical; check the site terms before redistribution).
* OVAL definitions published by Red Hat, Rocky Linux, AlmaLinux, Ubuntu or Debian for one release
  (for example https://security.access.redhat.com/data/oval/v2/ for Red Hat); each vendor's licence applies.

The shapes read here follow the published formats as the author knows them; they have not been checked against
live files in this environment, so the issuer must review the reported counts and a sample before signing.
What a reader does not understand (module streams, unknown test types, unsupported operations, odd versions) is
skipped and counted, never guessed: a skipped definition can only mean a missing fix record, which keeps a candidate
a candidate. Records are validated by the same compilers the application uses.
"""
from __future__ import annotations

import re
import sys
from pathlib import Path
import xml.etree.ElementTree as ElementTree

_ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(_ROOT / "backend")]
from arkon.debian_backports import DEBIAN_RELEASES, compile_backport  # noqa: E402
from arkon.distribution_fixes import UBUNTU_RELEASES, compile_distribution_fix  # noqa: E402
from arkon.vendor_advisories import valid_advisory  # noqa: E402
from tools.score_feeds import read_maybe_gzip  # noqa: E402

DEBIAN_URLS = {"dsa": "https://salsa.debian.org/security-tracker-team/security-tracker/-/raw/master/data/DSA/list",
               "dla": "https://salsa.debian.org/security-tracker-team/security-tracker/-/raw/master/data/DLA/list"}
UBUNTU_URL = "https://ubuntu.com/security/notices.json"
_HEADER = re.compile(r"\[[0-9]{1,2} [A-Z][a-z]{2} [0-9]{4}\] (D[SL]A-[0-9]{1,5}-[0-9]{1,2}) (\S+) - .*")
_CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,19}")
_FIX = re.compile(r"\t\[([a-z0-9-]+)\] - (\S+) (\S+)(?: .*)?")
_UBUNTU_POCKETS = frozenset({"security", "updates"})
MAX_RECORDS = 200_000


def _report():
    return {"records": 0, "skipped": {}, "examples": []}


def _skip(report, reason, detail=None):
    report["skipped"][reason] = report["skipped"].get(reason, 0) + 1
    if detail and len(report["examples"]) < 20:
        report["examples"].append({"reason": reason, "detail": str(detail)[:160]})


def _unique_highest(records, compile_one, replaces):
    """One record per (kind, cve, package, release): the highest fixed version wins; collapsed duplicates are counted.

    ``replaces(rule, version)`` is true when ``version`` is strictly above the threshold of the record already chosen."""
    chosen, collapsed = {}, 0
    for record in records:
        key = (record["kind"], record["id"], record["package"], record["release"])
        if key in chosen:
            collapsed += 1
            if not replaces(compile_one(chosen[key]), record["fixedVersion"]):
                continue
        chosen[key] = record
    return [chosen[key] for key in sorted(chosen)], collapsed


def parse_debian_list(data: bytes, *, releases=None) -> tuple[list[dict], dict]:
    """Debian DSA or DLA list text -> ``debian`` fix records with the advisory id."""
    text = read_maybe_gzip(data).decode("utf-8", "strict")
    wanted = set(releases) if releases else None
    report = _report()
    if wanted and wanted - DEBIAN_RELEASES:
        raise ValueError("Debian relizi qo‘llanmaydi: " + ", ".join(sorted(wanted - DEBIAN_RELEASES)))
    records, advisory, package, cves, in_cves = [], None, None, [], False
    seen_header = False
    for line in text.splitlines():
        header = _HEADER.fullmatch(line)
        if header:
            advisory, package, cves, in_cves, seen_header = header.group(1), header.group(2), [], False, True
            continue
        if advisory is None or not line.startswith(("\t", " ")):
            if line.strip() and not line.startswith(("#", "[")) and not seen_header:
                raise ValueError("Debian ro‘yxati kutilgan shaklda emas: birinchi sarlavha topilmadi.")
            continue
        stripped = line.strip()
        if stripped.startswith("{") or in_cves:
            in_cves = not stripped.endswith("}")
            cves.extend(_CVE.findall(stripped))
            continue
        fix = _FIX.fullmatch(re.sub(r"^[ \t]+", "\t", line))
        if fix is None:
            continue  # NOTE, TODO and other annotation lines
        release, source, version = fix.groups()
        if version.startswith("<"):
            _skip(report, "no_fix_version", f"{advisory} {release} {version}")
            continue
        if wanted is not None and release not in wanted:
            continue
        if release not in DEBIAN_RELEASES:
            _skip(report, "release_not_supported", f"{advisory} {release}")
            continue
        if not cves:
            _skip(report, "no_cve", advisory)
            continue
        for cve in cves:
            candidate = {"kind": "debian", "id": cve, "package": source, "release": release, "fixedVersion": version, "advisory": advisory}
            try:
                compile_backport(candidate, advisory_ids=True)
            except ValueError as exc:
                _skip(report, "record_rejected", f"{advisory} {cve} {release}: {exc}")
                continue
            records.append(candidate)
    if not seen_header:
        raise ValueError("Debian ro‘yxatida birorta DSA/DLA sarlavhasi topilmadi.")
    result, collapsed = _unique_highest(records, lambda row: compile_backport(row, advisory_ids=True),
                                        lambda rule, version: (rule.compare_installed(version) or 0) > 0)
    if len(result) > MAX_RECORDS:
        raise ValueError("Debian yozuvlari soni chegaradan oshdi; relizlar yoki paketlar bilan toraytiring.")
    report.update(records=len(result), collapsedDuplicates=collapsed)
    return result, report


def parse_ubuntu_notices(data: bytes, *, releases=None) -> tuple[list[dict], dict]:
    """Ubuntu security notices JSON (``notices[].release_packages``) -> ``ubuntu`` fix records with the USN id."""
    import json
    from arkon.knowledge import decode_knowledge_json
    try:
        document = decode_knowledge_json(read_maybe_gzip(data))
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise ValueError("Ubuntu bildirishnomalari fayli yaroqli JSON emas.") from exc
    notices = document.get("notices") if isinstance(document, dict) else document
    if not isinstance(notices, list):
        raise ValueError("Ubuntu fayli notices ro‘yxatini o‘z ichiga olishi kerak.")
    wanted = set(releases) if releases else None
    if wanted and wanted - set(UBUNTU_RELEASES):
        raise ValueError("Ubuntu relizi qo‘llanmaydi: " + ", ".join(sorted(wanted - set(UBUNTU_RELEASES))))
    report, records = _report(), []
    for notice in notices:
        if not isinstance(notice, dict) or not isinstance(notice.get("id"), str) or not isinstance(notice.get("release_packages"), dict):
            _skip(report, "notice_shape", notice.get("id") if isinstance(notice, dict) else None)
            continue
        identifier = notice["id"]
        cves = [item for item in (notice.get("cves_ids") or notice.get("cves") or []) if isinstance(item, str)]
        cves = [item for item in cves if _CVE.fullmatch(item)]
        for release, packages in notice["release_packages"].items():
            if wanted is not None and release not in wanted:
                continue
            if release not in UBUNTU_RELEASES:
                _skip(report, "release_not_supported", f"{identifier} {release}")
                continue
            for package in packages if isinstance(packages, list) else []:
                if not isinstance(package, dict) or package.get("is_source") is not True:
                    continue
                if package.get("pocket") not in _UBUNTU_POCKETS:
                    _skip(report, "pocket_not_supported", f"{identifier} {release} {package.get('pocket')}")
                    continue
                if not cves:
                    _skip(report, "no_cve", identifier)
                    continue
                for cve in cves:
                    candidate = {"kind": "ubuntu", "id": cve, "package": package.get("name"), "release": release,
                                 "fixedVersion": package.get("version"), "advisory": identifier}
                    try:
                        compile_distribution_fix(candidate, advisory_ids=True)
                    except ValueError as exc:
                        _skip(report, "record_rejected", f"{identifier} {cve} {release}: {exc}")
                        continue
                    records.append(candidate)
    result, collapsed = _unique_highest(records, lambda row: compile_distribution_fix(row, advisory_ids=True),
                                        lambda rule, version: (rule.compare_installed(version) or 0) > 0)
    if len(result) > MAX_RECORDS:
        raise ValueError("Ubuntu yozuvlari soni chegaradan oshdi; relizlar bilan toraytiring.")
    report.update(records=len(result), collapsedDuplicates=collapsed)
    return result, report


# --- OVAL (a deliberately small subset) ----------------------------------------------------------------------

_OVAL_TESTS = {"rpm": "rpminfo_test", "debian": "dpkginfo_test", "ubuntu": "dpkginfo_test"}
_OVAL_ADVISORY_SOURCES = frozenset({"RHSA", "RLSA", "ALSA", "ELSA", "CESA", "USN", "DSA", "DLA"})
_IGNORED_TESTS = frozenset({"rpmverifyfile_test", "textfilecontent54_test", "family_test", "uname_test"})
MAX_OVAL_BYTES = 256 * 1024 * 1024


def _name(element) -> str:
    return element.tag.rpartition("}")[2]


def _children(element, name):
    return [child for child in element if _name(child) == name]


def _walk_criteria(node, tests, comments):
    if node.get("negate") == "true":
        raise ValueError("negated_criteria")
    for child in node:
        kind = _name(child)
        if kind == "criterion":
            if child.get("negate") == "true":
                raise ValueError("negated_criteria")
            tests.append(child.get("test_ref"))
            comments.append(child.get("comment") or "")
        elif kind == "criteria":
            _walk_criteria(child, tests, comments)
        elif kind == "extend_definition":
            comments.append(child.get("comment") or "")
        else:
            raise ValueError("unknown_criteria_element")


def parse_oval(data: bytes, *, kind: str, release: str) -> tuple[list[dict], dict]:
    """A restricted OVAL file of one release -> fix records.

    Only ``class="patch"`` definitions with one advisory reference, CVE references and criteria made of plain
    ``rpminfo_test`` (or ``dpkginfo_test``) checks whose state is ``evr`` with ``less than`` are used. Module
    streams, other operations, unknown tests, negated criteria and anything else are skipped and counted.
    The package names of such tests are taken as the source package names the application matches on; a
    definition written with binary names simply never matches an installed source package.
    """
    if kind not in _OVAL_TESTS:
        raise ValueError("OVAL turi rpm, debian yoki ubuntu bo‘lishi kerak.")
    raw = read_maybe_gzip(data, MAX_OVAL_BYTES)
    if b"<!DOCTYPE" in raw or b"<!ENTITY" in raw:
        raise ValueError("OVAL fayli DTD yoki entity e’lon qilishi mumkin emas.")
    report = _report()
    try:
        root = ElementTree.fromstring(raw)
    except ElementTree.ParseError as exc:
        raise ValueError("OVAL fayli yaroqli XML emas yoki kesilgan.") from exc
    if _name(root) != "oval_definitions":
        raise ValueError("OVAL fayli oval_definitions ildiziga ega bo‘lishi kerak.")
    sections = {_name(child): child for child in root}
    if "definitions" not in sections or "tests" not in sections or "objects" not in sections or "states" not in sections:
        raise ValueError("OVAL faylida definitions, tests, objects va states bo‘limlari bo‘lishi kerak.")
    objects = {item.get("id"): item for item in sections["objects"]}
    states = {item.get("id"): item for item in sections["states"]}
    tests = {item.get("id"): item for item in sections["tests"]}
    wanted_test = _OVAL_TESTS[kind]
    records = []
    for definition in sections["definitions"]:
        if _name(definition) != "definition":
            continue
        identifier = definition.get("id") or "?"
        if definition.get("class") != "patch":
            _skip(report, "not_patch_definition")
            continue
        metadata = next(iter(_children(definition, "metadata")), None)
        criteria = next(iter(_children(definition, "criteria")), None)
        if metadata is None or criteria is None:
            _skip(report, "definition_shape", identifier)
            continue
        references = _children(metadata, "reference")
        advisories = [ref.get("ref_id") for ref in references if ref.get("source") in _OVAL_ADVISORY_SOURCES]
        cves = sorted({ref.get("ref_id") for ref in references if ref.get("source") == "CVE" and _CVE.fullmatch(ref.get("ref_id") or "")})
        if len(set(advisories)) != 1 or not valid_advisory("rpm" if kind == "rpm" else kind, release, advisories[0]):
            _skip(report, "advisory_reference", identifier)
            continue
        if not cves:
            _skip(report, "no_cve", advisories[0])
            continue
        refs, comments = [], []
        try:
            _walk_criteria(criteria, refs, comments)
        except ValueError as exc:
            _skip(report, str(exc), identifier)
            continue
        if any("module" in comment.casefold() for comment in comments):
            _skip(report, "module_stream", advisories[0])
            continue
        fixes, problem = {}, None
        for reference in refs:
            test = tests.get(reference)
            if test is None:
                problem = "test_missing"
                break
            test_kind = _name(test)
            if test_kind in _IGNORED_TESTS:
                continue
            if test_kind != wanted_test:
                problem = "unknown_test_type"
                break
            state_ref = next(iter(_children(test, "state")), None)
            object_ref = next(iter(_children(test, "object")), None)
            state = states.get(state_ref.get("state_ref")) if state_ref is not None else None
            obj = objects.get(object_ref.get("object_ref")) if object_ref is not None else None
            if state is None or obj is None:
                problem = "test_shape"
                break
            evr = next(iter(_children(state, "evr")), None)
            if evr is None:
                if _children(state, "signature_keyid"):
                    continue  # "is signed with the vendor key": not a fix threshold
                problem = "state_shape"
                break
            name = next(iter(_children(obj, "name")), None)
            if evr.get("operation") != "less than" or evr.get("datatype") not in ("evr_string", "debian_evr_string"):
                problem = "unsupported_operation"
                break
            if name is None or name.get("var_ref") or not (name.text or "").strip() or not (evr.text or "").strip():
                problem = "object_shape"
                break
            package, version = name.text.strip(), evr.text.strip()
            if fixes.get(package, version) != version:
                problem = "ambiguous_threshold"  # two different thresholds for one package in one definition
                break
            fixes[package] = version
        if problem or not fixes:
            _skip(report, problem or "no_fix_test", identifier)
            continue
        for package, version in sorted(fixes.items()):
            for cve in cves:
                candidate = {"kind": "rpm" if kind == "rpm" else kind, "id": cve, "package": package, "release": release,
                             "fixedVersion": version, "advisory": advisories[0]}
                try:
                    (compile_distribution_fix if kind != "debian" else compile_backport)(candidate, advisory_ids=True)
                except ValueError as exc:
                    _skip(report, "record_rejected", f"{advisories[0]} {cve} {package}: {exc}")
                    continue
                records.append(candidate)
    compile_one = (lambda row: compile_backport(row, advisory_ids=True)) if kind == "debian" else (lambda row: compile_distribution_fix(row, advisory_ids=True))
    result, collapsed = _unique_highest(records, compile_one, lambda rule, version: (rule.compare_installed(version) or 0) > 0)
    report.update(records=len(result), collapsedDuplicates=collapsed)
    return result, report
