"""TZ 22 (final package): the remaining-gaps document is computed from the catalogue, and the QA notes name tests that exist.

``docs/REMAINING_GAPS.md`` keeps its counts and code lists between generated markers. These tests compare the document with
``scripts/remaining_gaps.py`` (so a count cannot be typed by hand or drift), recount the catalogue independently, and check that no
QA item claims more than lab evidence: the statuses stay ``lab_evidence_only`` / ``not_validated``, nothing is ``validated``, and
every test a QA ``acceptanceNote`` names exists in the repository.
"""

import json
import re
import unittest
from collections import Counter
from pathlib import Path

from scripts import remaining_gaps as gaps

ROOT = Path(__file__).resolve().parents[2]
CATALOG = json.loads((ROOT / "docs" / "check-catalog.json").read_text(encoding="utf-8"))
DOCUMENT = (ROOT / "docs" / "REMAINING_GAPS.md").read_text(encoding="utf-8")
BACKEND_TESTS = ROOT / "backend" / "tests"
FRONTEND_TESTS = ROOT / "tests"
FILE_REFERENCE = re.compile(r"(test_\w+\.py|[\w-]+\.test\.mjs)(?:::(\w+))?")
QA_ITEMS = [item for item in CATALOG["items"] if item["id"].startswith("QA-")]


def read_test_sources() -> dict[str, str]:
    sources = {path.name: path.read_text(encoding="utf-8") for path in BACKEND_TESTS.glob("test_*.py")}
    sources.update({path.name: path.read_text(encoding="utf-8") for path in FRONTEND_TESTS.glob("*.test.mjs")})
    return sources


class DocumentMatchesCatalogueTests(unittest.TestCase):
    def test_every_generated_block_equals_what_the_script_computes(self):
        self.assertEqual(gaps.render_document(DOCUMENT, CATALOG), DOCUMENT, "run: python scripts/remaining_gaps.py --write")

    def test_a_document_with_a_wrong_count_is_detected(self):
        tampered = DOCUMENT.replace("| **Jami** | **316** |", "| **Jami** | **317** |", 1)
        self.assertNotEqual(tampered, DOCUMENT)
        self.assertNotEqual(gaps.render_document(tampered, CATALOG), tampered)

    def test_a_missing_block_is_an_error_not_a_silent_pass(self):
        with self.assertRaises(ValueError):
            gaps.render_document(DOCUMENT.replace("<!-- generated:counts -->", ""), CATALOG)

    def test_the_counts_are_recounted_independently_from_the_catalogue(self):
        items = CATALOG["items"]
        by_status = Counter(item["implementation"] for item in items)
        data = gaps.counts(CATALOG)
        self.assertEqual(data["total"], len(items))
        self.assertEqual(len(items), 316)
        self.assertEqual(dict(data["byStatus"]), dict(by_status))
        self.assertEqual(sum(by_status.values()), 316)
        self.assertEqual(data["validated"], 0)
        self.assertFalse(CATALOG["fullSpecificationAccepted"])
        block = gaps.counts_block(CATALOG)
        for status, number in by_status.items():
            self.assertIn(f"| {gaps.STATUS_LABELS[status]} | {number} |", block)
        self.assertIn("**0** ta kod", block)
        self.assertIn("**316** talab kodi", DOCUMENT)

    def test_nothing_is_validated_and_the_block_says_so(self):
        self.assertTrue(all(item["validated"] is False for item in CATALOG["items"]))
        self.assertIn("(`validated`): **0** ta kod", DOCUMENT)

    def test_a_validated_item_would_change_the_reported_count(self):
        changed = json.loads(json.dumps(CATALOG))
        changed["items"][0]["validated"] = True
        self.assertEqual(gaps.counts(changed)["validated"], 1)
        self.assertIn("**1** ta kod", gaps.counts_block(changed))

    def test_the_per_prefix_rows_add_up_to_the_catalogue(self):
        data = gaps.counts(CATALOG)
        self.assertEqual(sum(sum(row.values()) for row in data["byPrefix"].values()), 316)
        for prefix, row in data["byPrefix"].items():
            expected = Counter(item["implementation"] for item in CATALOG["items"] if item["id"].split("-", 1)[0] == prefix)
            self.assertEqual(dict(row), dict(expected), prefix)


class GroupsTests(unittest.TestCase):
    def test_every_code_that_is_not_implemented_is_in_exactly_one_group(self):
        open_ids = [item["id"] for item in CATALOG["items"] if item["implementation"] != "implemented"]
        listed = [item["id"] for items in gaps.not_done(CATALOG).values() for item in items]
        self.assertEqual(sorted(listed), sorted(open_ids))
        self.assertEqual(len(listed), len(set(listed)))
        self.assertTrue(open_ids)

    def test_an_implemented_code_is_never_listed_as_a_gap(self):
        implemented = {item["id"] for item in CATALOG["items"] if item["implementation"] == "implemented"}
        listed = {item["id"] for items in gaps.not_done(CATALOG).values() for item in items}
        self.assertFalse(implemented & listed)

    def test_an_unplaced_code_stops_the_script(self):
        changed = json.loads(json.dumps(CATALOG))
        changed["items"].append({"id": "ZZZ-01", "title": "x", "implementation": "partial", "validated": False})
        with self.assertRaises(ValueError):
            gaps.not_done(changed)

    def test_exact_ids_win_over_prefixes(self):
        self.assertEqual(gaps.group_of("CON-12"), "deferred")
        self.assertEqual(gaps.group_of("CON-02"), "windows")
        self.assertEqual(gaps.group_of("SEC-19"), "review")
        self.assertEqual(gaps.group_of("SEC-12"), "release")
        self.assertEqual(gaps.group_of("REP-10"), "russian")
        self.assertEqual(gaps.group_of("VUL-15"), "russian")

    def test_every_group_has_a_section_and_a_generated_block_in_the_document(self):
        for key in gaps.GROUP_KEYS:
            self.assertIn(f"<!-- generated:group:{key} -->", DOCUMENT, key)
            self.assertIn(f"<!-- /generated:group:{key} -->", DOCUMENT, key)
            self.assertIn(f"(`{key}`)", DOCUMENT, key)

    def test_the_group_listings_name_every_open_code_in_the_document(self):
        for item in CATALOG["items"]:
            if item["implementation"] != "implemented":
                self.assertIn(f"| {item['id']} | `{item['implementation']}` |", DOCUMENT, item["id"])

    def test_no_item_is_claimed_as_implemented_inside_the_open_listings(self):
        listings = "\n".join(gaps.group_block(CATALOG, key) for key in gaps.GROUP_KEYS)
        self.assertNotIn("`implemented`", listings)


class QaEvidenceTests(unittest.TestCase):
    def test_there_are_25_qa_items_and_none_is_more_than_lab_evidence(self):
        self.assertEqual([item["id"] for item in QA_ITEMS], [f"QA-{number:02d}" for number in range(1, 26)])
        for item in QA_ITEMS:
            self.assertIn(item["implementation"], ("lab_evidence_only", "not_validated"), item["id"])
            self.assertIs(item["validated"], False, item["id"])

    def test_every_note_separates_lab_evidence_from_what_real_acceptance_still_needs(self):
        for item in QA_ITEMS:
            note = item["acceptanceNote"]
            self.assertTrue(note.startswith("Laboratoriya dalili"), item["id"])
            self.assertIn("Haqiqiy qabul uchun hali kerak:", note, item["id"])
            self.assertIn("Bu band tasdiqlanmagan", note, item["id"])
            self.assertLess(note.index("Laboratoriya dalili"), note.index("Haqiqiy qabul uchun hali kerak:"), item["id"])
            self.assertLessEqual(len(note), 1000, item["id"])

    def test_no_note_claims_an_accepted_or_measured_result(self):
        for item in QA_ITEMS:
            lowered = item["acceptanceNote"].lower()
            for claim in ("qabul qilindi", "tasdiqlandi", "o‘lchandi va", "mustaqil ko‘rikdan o‘tdi", "imzolangan installer o‘tdi"):
                self.assertNotIn(claim, lowered, f"{item['id']}: {claim}")

    def test_every_test_file_class_and_function_a_note_names_exists(self):
        sources = read_test_sources()
        everything = "\n".join(sources.values())
        for item in QA_ITEMS:
            note = item["acceptanceNote"]
            references = FILE_REFERENCE.findall(note)
            self.assertTrue(references, f"{item['id']} names no test file")
            for filename, member in references:
                self.assertIn(filename, sources, f"{item['id']}: {filename} does not exist")
                if member:
                    pattern = rf"^\s*(?:async\s+)?(?:class|def)\s+{re.escape(member)}\b"
                    self.assertRegex(sources[filename], re.compile(pattern, re.M), f"{item['id']}: {filename}::{member}")
            bare = set(re.findall(r"\btest_\w+", FILE_REFERENCE.sub(" ", note)))
            for name in bare:
                defined = re.search(rf"^\s*(?:async\s+)?def\s+{re.escape(name)}\b", everything, re.M)
                self.assertTrue(defined, f"{item['id']}: no test function {name}")

    def test_the_acceptance_lab_module_is_cited_where_it_gives_evidence(self):
        cited = {item["id"] for item in QA_ITEMS if "test_acceptance_lab.py" in item["acceptanceNote"]}
        for identifier in ("QA-02", "QA-03", "QA-04", "QA-10", "QA-11", "QA-12", "QA-13", "QA-14", "QA-15", "QA-16", "QA-23", "QA-24", "QA-25"):
            self.assertIn(identifier, cited)


if __name__ == "__main__":
    unittest.main()
