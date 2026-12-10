"""Vendor advisory readers of the issuer tool (VUL-03): synthetic Debian, Ubuntu and OVAL files only, no network."""
import gzip
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from tools.vendor_feeds import MAX_RECORDS, parse_debian_list, parse_oval, parse_ubuntu_notices  # noqa: E402


def debian_text(*entries):
    return "\n".join(entries).encode("utf-8")


DSA = ("[20 Feb 2026] DSA-5999-1 fixture-tool - security update\n"
       "\t{CVE-2026-99001 CVE-2026-99002}\n"
       "\t[bookworm] - fixture-tool 1.3.4-2+deb12u1\n"
       "\t[bullseye] - fixture-tool 1.3.2-1+deb11u2\n"
       "\tNOTE: synthetic test advisory\n")


class DebianListTests(unittest.TestCase):
    def test_a_dsa_gives_one_record_per_cve_and_release_with_the_advisory_id(self):
        records, report = parse_debian_list(debian_text(DSA))
        self.assertEqual(report["records"], 4)
        self.assertEqual({(row["id"], row["release"]) for row in records},
                         {("CVE-2026-99001", "bookworm"), ("CVE-2026-99001", "bullseye"),
                          ("CVE-2026-99002", "bookworm"), ("CVE-2026-99002", "bullseye")})
        self.assertTrue(all(row["advisory"] == "DSA-5999-1" and row["kind"] == "debian" and row["package"] == "fixture-tool" for row in records))
        self.assertEqual(next(row for row in records if row["release"] == "bookworm")["fixedVersion"], "1.3.4-2+deb12u1")

    def test_release_filter_and_unknown_release_filter(self):
        records, _ = parse_debian_list(debian_text(DSA), releases=["bookworm"])
        self.assertEqual({row["release"] for row in records}, {"bookworm"})
        with self.assertRaises(ValueError):
            parse_debian_list(debian_text(DSA), releases=["woody"])

    def test_gzip_input_is_read_and_a_dla_id_is_kept(self):
        text = DSA.replace("DSA-5999-1", "DLA-9998-1")
        records, _ = parse_debian_list(gzip.compress(debian_text(text)))
        self.assertEqual({row["advisory"] for row in records}, {"DLA-9998-1"})

    def test_multiline_cve_blocks_are_read(self):
        text = ("[20 Feb 2026] DSA-5999-2 fixture-tool - security update\n\t{CVE-2026-99001\n\t CVE-2026-99002}\n"
                "\t[bookworm] - fixture-tool 1.3.4-2+deb12u2\n")
        records, _ = parse_debian_list(debian_text(text))
        self.assertEqual(sorted({row["id"] for row in records}), ["CVE-2026-99001", "CVE-2026-99002"])

    def test_no_fix_version_unknown_release_and_missing_cve_are_skipped_and_counted(self):
        text = ("[20 Feb 2026] DSA-5999-3 fixture-tool - security update\n\t{CVE-2026-99001}\n"
                "\t[bookworm] - fixture-tool <not-affected>\n\t[squeeze] - fixture-tool 1.0-1+deb6u1\n"
                "\t[trixie] - fixture-tool 1.4.0-1\n"
                "[20 Feb 2026] DSA-5999-4 other-tool - security update\n"
                "\t[bookworm] - other-tool 2.0-1+deb12u1\n")
        records, report = parse_debian_list(debian_text(text))
        self.assertEqual([(row["release"], row["package"]) for row in records], [("trixie", "fixture-tool")])
        self.assertEqual(report["skipped"], {"no_fix_version": 1, "release_not_supported": 1, "no_cve": 1})
        self.assertEqual({item["reason"] for item in report["examples"]}, {"no_fix_version", "release_not_supported", "no_cve"})

    def test_an_invalid_version_is_rejected_not_guessed(self):
        text = DSA.replace("1.3.4-2+deb12u1", "not a version")
        records, report = parse_debian_list(debian_text(text), releases=["bookworm"])
        self.assertEqual(records, [])
        self.assertEqual(report["skipped"], {"record_rejected": 2})

    def test_duplicates_collapse_to_the_highest_fixed_version(self):
        low = DSA.replace("DSA-5999-1", "DSA-5990-1").replace("1.3.4-2+deb12u1", "1.3.4-2+deb12u1")
        high = DSA.replace("DSA-5999-1", "DSA-5999-5").replace("1.3.4-2+deb12u1", "1.3.4-2+deb12u3")
        records, report = parse_debian_list(debian_text(low, high), releases=["bookworm"])
        self.assertEqual(report["collapsedDuplicates"], 2)
        self.assertEqual({(row["fixedVersion"], row["advisory"]) for row in records}, {("1.3.4-2+deb12u3", "DSA-5999-5")})
        reversed_records, _ = parse_debian_list(debian_text(high, low), releases=["bookworm"])
        self.assertEqual(records, reversed_records)

    def test_files_that_are_not_a_dsa_list_are_refused(self):
        for label, data in {"empty": b"", "html": b"<html><body>404</body></html>", "json": b'{"a": 1}',
                            "header only noise": b"hello\nworld\n"}.items():
            with self.subTest(label), self.assertRaises(ValueError):
                parse_debian_list(data)
        with self.assertRaises((ValueError, UnicodeError)):
            parse_debian_list(b"\xff\xfe\x00 bad bytes")


UBUNTU_PACKAGE = {"name": "fixture-tool", "version": "1.3.4-2ubuntu0.22.04.1", "is_source": True, "pocket": "security"}


def notices(*rows):
    return json.dumps({"notices": list(rows)}).encode("utf-8")


def notice(identifier="USN-9999-1", cves=("CVE-2026-99001",), release="jammy", packages=(UBUNTU_PACKAGE,)):
    return {"id": identifier, "cves_ids": list(cves), "release_packages": {release: list(packages)}}


class UbuntuNoticeTests(unittest.TestCase):
    def test_source_packages_of_security_and_updates_pockets_are_read(self):
        records, report = parse_ubuntu_notices(notices(
            notice(packages=(UBUNTU_PACKAGE, {**UBUNTU_PACKAGE, "name": "fixture-lib", "pocket": "updates", "version": "2.0-1ubuntu0.22.04.2"}))))
        self.assertEqual(report["records"], 2)
        self.assertEqual({(row["package"], row["advisory"], row["release"]) for row in records},
                         {("fixture-tool", "USN-9999-1", "jammy"), ("fixture-lib", "USN-9999-1", "jammy")})

    def test_binary_packages_other_pockets_and_other_releases_are_not_used(self):
        records, report = parse_ubuntu_notices(notices(notice(packages=(
            {**UBUNTU_PACKAGE, "is_source": False}, {**UBUNTU_PACKAGE, "pocket": "esm-infra", "name": "esm-tool"},
            {**UBUNTU_PACKAGE, "pocket": "proposed", "name": "proposed-tool"}))), releases=["jammy"])
        self.assertEqual(records, [])
        self.assertEqual(report["skipped"], {"pocket_not_supported": 2})
        other, _ = parse_ubuntu_notices(notices(notice()), releases=["noble"])
        self.assertEqual(other, [])
        with self.assertRaises(ValueError):
            parse_ubuntu_notices(notices(notice()), releases=["hoary"])

    def test_a_version_of_another_ubuntu_release_is_rejected(self):
        records, report = parse_ubuntu_notices(notices(notice(packages=({**UBUNTU_PACKAGE, "version": "1.3.4-2ubuntu0.20.04.1"},))))
        self.assertEqual(records, [])
        self.assertEqual(report["skipped"], {"record_rejected": 1})

    def test_unknown_release_missing_cve_and_bad_shapes_are_counted(self):
        records, report = parse_ubuntu_notices(notices(
            notice(release="warty"), notice(identifier="USN-9999-2", cves=()), notice(identifier="USN-9999-3", cves=("not-a-cve",)),
            {"id": "USN-9999-4"}, "junk", {"id": 5, "release_packages": {}}))
        self.assertEqual(records, [])
        self.assertEqual(report["skipped"], {"release_not_supported": 1, "no_cve": 2, "notice_shape": 3})

    def test_a_bad_notice_id_is_rejected(self):
        records, report = parse_ubuntu_notices(notices(notice(identifier="USN-bad"), notice(identifier="DSA-1-1")))
        self.assertEqual(records, [])
        self.assertEqual(report["skipped"], {"record_rejected": 2})

    def test_duplicates_collapse_to_the_highest_fixed_version(self):
        records, report = parse_ubuntu_notices(notices(
            notice("USN-9999-1", packages=(UBUNTU_PACKAGE,)),
            notice("USN-9999-2", packages=({**UBUNTU_PACKAGE, "version": "1.3.4-2ubuntu0.22.04.3"},)),
            notice("USN-9999-3", packages=({**UBUNTU_PACKAGE, "version": "1.3.4-2ubuntu0.22.04.2"},))))
        self.assertEqual([(row["fixedVersion"], row["advisory"]) for row in records], [("1.3.4-2ubuntu0.22.04.3", "USN-9999-2")])
        self.assertEqual(report["collapsedDuplicates"], 2)

    def test_not_json_or_wrong_container_is_refused(self):
        for label, data in {"text": b"nothing", "empty": b"", "scalar": b"5", "wrong key": b'{"notices": 5}',
                            "truncated": notices(notice())[:-5], "duplicate key": b'{"notices": [], "notices": []}'}.items():
            with self.subTest(label), self.assertRaises(ValueError):
                parse_ubuntu_notices(data)

    def test_gzip_and_top_level_list_are_accepted(self):
        records, _ = parse_ubuntu_notices(gzip.compress(json.dumps([notice()]).encode("utf-8")))
        self.assertEqual(len(records), 1)


OVAL_HEAD = ('<?xml version="1.0" encoding="UTF-8"?>\n'
             '<oval_definitions xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5" '
             'xmlns:lin="http://oval.mitre.org/XMLSchema/oval-definitions-5#linux">\n')


def oval(definitions="", tests="", objects="", states="", head=OVAL_HEAD, tail="</oval_definitions>"):
    return (f"{head}<definitions>{definitions}</definitions><tests>{tests}</tests><objects>{objects}</objects><states>{states}</states>{tail}").encode("utf-8")


def definition(identifier="oval:test:def:1", advisory="RHSA-2026:0001", cves=("CVE-2026-99001",), criteria=None, klass="patch",
               source="RHSA", extra_refs=""):
    refs = f'<reference source="{source}" ref_id="{advisory}"/>' + "".join(f'<reference source="CVE" ref_id="{cve}"/>' for cve in cves) + extra_refs
    criteria = criteria if criteria is not None else '<criteria operator="AND"><criterion test_ref="oval:test:tst:1" comment="fixture-tool is earlier than 0:1.3.4-2.el9_3"/></criteria>'
    return f'<definition id="{identifier}" class="{klass}"><metadata><title>test</title>{refs}</metadata>{criteria}</definition>'


def rpm_test(number=1, package="fixture-tool", evr="0:1.3.4-2.el9_3", operation="less than", datatype="evr_string", tag="rpminfo"):
    return {
        "tests": f'<lin:{tag}_test id="oval:test:tst:{number}"><lin:object object_ref="oval:test:obj:{number}"/><lin:state state_ref="oval:test:ste:{number}"/></lin:{tag}_test>',
        "objects": f'<lin:{tag}_object id="oval:test:obj:{number}"><lin:name>{package}</lin:name></lin:{tag}_object>',
        "states": f'<lin:{tag}_state id="oval:test:ste:{number}"><lin:evr datatype="{datatype}" operation="{operation}">{evr}</lin:evr></lin:{tag}_state>',
    }


def rpm_oval(*, definitions=None, parts=None, **kwargs):
    parts = parts or [rpm_test()]
    return oval(definitions if definitions is not None else definition(), "".join(p["tests"] for p in parts),
                "".join(p["objects"] for p in parts), "".join(p["states"] for p in parts), **kwargs)


class OvalTests(unittest.TestCase):
    def parse(self, data, kind="rpm", release="rhel-9"):
        return parse_oval(data, kind=kind, release=release)

    def test_a_plain_patch_definition_gives_fix_records_with_the_advisory(self):
        records, report = self.parse(rpm_oval())
        self.assertEqual(records, [{"kind": "rpm", "id": "CVE-2026-99001", "package": "fixture-tool", "release": "rhel-9",
                                    "fixedVersion": "0:1.3.4-2.el9_3", "advisory": "RHSA-2026:0001"}])
        self.assertEqual((report["records"], report["skipped"]), (1, {}))

    def test_rocky_and_alma_ids_follow_their_release_vendor(self):
        data = rpm_oval(definitions=definition(advisory="RLSA-2026:0001", source="RLSA"))
        records, _ = self.parse(data, release="rocky-9")
        self.assertEqual(records[0]["advisory"], "RLSA-2026:0001")
        # a Red Hat id inside a Rocky release is a different vendor and is not accepted
        records, report = self.parse(rpm_oval(), release="rocky-9")
        self.assertEqual(records, [])
        self.assertEqual(report["skipped"], {"advisory_reference": 1})

    def test_multiple_cves_and_packages_expand_to_records(self):
        parts = [rpm_test(1, "fixture-tool", "0:1.3.4-2.el9_3"), rpm_test(2, "fixture-lib", "0:2.0-1.el9_3")]
        criteria = ('<criteria operator="AND"><criterion test_ref="oval:test:tst:1" comment="a"/><criterion test_ref="oval:test:tst:2" comment="b"/></criteria>')
        records, _ = self.parse(rpm_oval(definitions=definition(cves=("CVE-2026-99001", "CVE-2026-99002"), criteria=criteria), parts=parts))
        self.assertEqual(len(records), 4)
        self.assertEqual({row["package"] for row in records}, {"fixture-tool", "fixture-lib"})

    def test_debian_and_ubuntu_dpkg_oval(self):
        deb = rpm_oval(definitions=definition(advisory="DSA-5999-1", source="DSA", criteria='<criteria><criterion test_ref="oval:test:tst:1" comment="x"/></criteria>'),
                       parts=[rpm_test(package="fixture-tool", evr="1.3.4-2+deb12u1", datatype="debian_evr_string", tag="dpkginfo")])
        records, _ = self.parse(deb, kind="debian", release="bookworm")
        self.assertEqual((records[0]["kind"], records[0]["advisory"], records[0]["fixedVersion"]), ("debian", "DSA-5999-1", "1.3.4-2+deb12u1"))
        ubuntu = rpm_oval(definitions=definition(advisory="USN-9999-1", source="USN", criteria='<criteria><criterion test_ref="oval:test:tst:1" comment="x"/></criteria>'),
                          parts=[rpm_test(package="fixture-tool", evr="1.3.4-2ubuntu0.22.04.1", datatype="debian_evr_string", tag="dpkginfo")])
        records, _ = self.parse(ubuntu, kind="ubuntu", release="jammy")
        self.assertEqual((records[0]["kind"], records[0]["advisory"]), ("ubuntu", "USN-9999-1"))

    def test_module_streams_are_skipped_not_matched(self):
        criteria = ('<criteria operator="AND"><criterion test_ref="oval:test:tst:1" comment="Module nodejs:18 is enabled"/>'
                    '<criterion test_ref="oval:test:tst:1" comment="fixture-tool is earlier than 0:1.3.4-2.el9_3"/></criteria>')
        records, report = self.parse(rpm_oval(definitions=definition(criteria=criteria)))
        self.assertEqual(records, [])
        self.assertEqual(report["skipped"], {"module_stream": 1})

    def test_unknown_shapes_are_skipped_and_counted(self):
        cases = {
            "unsupported_operation": rpm_oval(parts=[rpm_test(operation="equals")]),
            "not_patch_definition": rpm_oval(definitions=definition(klass="vulnerability")),
            "advisory_reference": rpm_oval(definitions=definition(advisory="RHSA-bad")),
            "no_cve": rpm_oval(definitions=definition(cves=())),
            "negated_criteria": rpm_oval(definitions=definition(criteria='<criteria negate="true"><criterion test_ref="oval:test:tst:1" comment="x"/></criteria>')),
            "negated_criterion": rpm_oval(definitions=definition(criteria='<criteria><criterion negate="true" test_ref="oval:test:tst:1" comment="x"/></criteria>')),
            "unknown_criteria_element": rpm_oval(definitions=definition(criteria='<criteria><mystery test_ref="oval:test:tst:1"/></criteria>')),
            "unknown_test_type": rpm_oval(parts=[rpm_test(tag="ind")]),
            "test_missing": rpm_oval(definitions=definition(criteria='<criteria><criterion test_ref="oval:test:tst:99" comment="x"/></criteria>')),
            "object_shape": rpm_oval(parts=[rpm_test(package="")]),
            "definition_shape": rpm_oval(definitions='<definition id="oval:test:def:5" class="patch"><metadata/></definition>'),
        }
        for reason, data in cases.items():
            with self.subTest(reason):
                records, report = self.parse(data)
                self.assertEqual(records, [])
                self.assertEqual(sum(report["skipped"].values()), 1, report)
                self.assertIn(reason.replace("negated_criterion", "negated_criteria"), report["skipped"])

    def test_two_different_thresholds_for_one_package_are_ambiguous(self):
        parts = [rpm_test(1, "fixture-tool", "0:1.3.4-2.el9_3"), rpm_test(2, "fixture-tool", "0:1.3.5-1.el9_3")]
        criteria = '<criteria><criterion test_ref="oval:test:tst:1" comment="a"/><criterion test_ref="oval:test:tst:2" comment="b"/></criteria>'
        records, report = self.parse(rpm_oval(definitions=definition(criteria=criteria), parts=parts))
        self.assertEqual(records, [])
        self.assertEqual(report["skipped"], {"ambiguous_threshold": 1})

    def test_a_threshold_of_the_wrong_release_tag_is_rejected(self):
        records, report = self.parse(rpm_oval(parts=[rpm_test(evr="0:1.3.4-2.el8_3")]))
        self.assertEqual(records, [])
        self.assertEqual(report["skipped"], {"record_rejected": 1})

    def test_duplicate_definitions_collapse_to_the_highest_version(self):
        first = definition("oval:test:def:1", advisory="RHSA-2026:0001")
        second = definition("oval:test:def:2", advisory="RHSA-2026:0002",
                            criteria='<criteria><criterion test_ref="oval:test:tst:2" comment="x"/></criteria>')
        parts = [rpm_test(1, evr="0:1.3.4-2.el9_3"), rpm_test(2, evr="0:1.3.4-3.el9_4")]
        records, report = self.parse(rpm_oval(definitions=first + second, parts=parts))
        self.assertEqual([(row["fixedVersion"], row["advisory"]) for row in records], [("0:1.3.4-3.el9_4", "RHSA-2026:0002")])
        self.assertEqual(report["collapsedDuplicates"], 1)

    def test_doctype_and_entities_are_refused(self):
        bomb = OVAL_HEAD.replace("<oval_definitions", '<!DOCTYPE oval_definitions [<!ENTITY a "aaaa">]>\n<oval_definitions', 1)
        with self.assertRaisesRegex(ValueError, "DTD"):
            self.parse(rpm_oval(head=bomb))
        with self.assertRaisesRegex(ValueError, "DTD"):
            self.parse(b'<?xml version="1.0"?><!ENTITY x "y"><oval_definitions/>')

    def test_broken_or_foreign_xml_is_refused(self):
        for label, data in {"truncated": rpm_oval()[:-30], "not xml": b"hello", "empty": b"", "wrong root": b"<feed></feed>",
                            "missing sections": b'<oval_definitions xmlns="x"><definitions/></oval_definitions>'}.items():
            with self.subTest(label), self.assertRaises(ValueError):
                self.parse(data)

    def test_kind_must_be_known_and_gzip_is_accepted(self):
        with self.assertRaises(ValueError):
            parse_oval(rpm_oval(), kind="slackware", release="x")
        records, _ = self.parse(gzip.compress(rpm_oval()))
        self.assertEqual(len(records), 1)

    def test_signature_checks_are_not_fix_thresholds(self):
        signature = {"tests": '<lin:rpminfo_test id="oval:test:tst:7"><lin:object object_ref="oval:test:obj:7"/><lin:state state_ref="oval:test:ste:7"/></lin:rpminfo_test>',
                     "objects": '<lin:rpminfo_object id="oval:test:obj:7"><lin:name>fixture-tool</lin:name></lin:rpminfo_object>',
                     "states": '<lin:rpminfo_state id="oval:test:ste:7"><lin:signature_keyid operation="equals">199e2f91fd431d51</lin:signature_keyid></lin:rpminfo_state>'}
        criteria = '<criteria><criterion test_ref="oval:test:tst:1" comment="a"/><criterion test_ref="oval:test:tst:7" comment="signed"/></criteria>'
        records, _ = self.parse(rpm_oval(definitions=definition(criteria=criteria), parts=[rpm_test(), signature]))
        self.assertEqual(len(records), 1)
        only_signature = definition(criteria='<criteria><criterion test_ref="oval:test:tst:7" comment="signed"/></criteria>')
        records, report = self.parse(rpm_oval(definitions=only_signature, parts=[signature]))
        self.assertEqual((records, report["skipped"]), ([], {"no_fix_test": 1}))


class ReaderLimitTests(unittest.TestCase):
    def test_record_limit_constant_is_sane(self):
        self.assertGreaterEqual(MAX_RECORDS, 1000)


if __name__ == "__main__":
    unittest.main()
