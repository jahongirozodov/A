"""CON-07: the privilege level is read only from the outcomes of the reads that were made, and it never claims more than they show."""
from __future__ import annotations

import json
import unittest

from arkon.account_privilege import LEVELS, evaluate
from arkon.network import check


def checks(prefix, outcomes):
    return [check(f"{prefix}{index:02d}", f"Tekshiruv {index}", outcome, reason="sabab" if outcome != "observed" else "") for index, outcome in enumerate(outcomes)]


class PrivilegeTests(unittest.TestCase):
    def test_all_reads_answered_is_full_and_says_what_it_does_not_prove(self):
        result = evaluate("ssh", checks("LIN-", ["observed", "pass", "finding"]), connected=True)
        self.assertEqual((result["level"], result["label"]), ("full", LEVELS["full"]))
        self.assertEqual((result["answered"], result["denied"], result["undecided"], result["affected"]), (3, 0, 0, []))
        self.assertIn("tasdiqlangani degani emas", result["text"])
        self.assertIn("sudo", result["note"])

    def test_a_refused_read_makes_it_limited_and_names_the_affected_checks(self):
        rows = checks("WIN-", ["observed", "permission_denied", "observed", "permission_denied"])
        result = evaluate("windows", rows, connected=True)
        self.assertEqual(result["level"], "limited")
        self.assertEqual({item["id"] for item in result["affected"]}, {"WIN-01", "WIN-03"})
        self.assertEqual((result["answered"], result["denied"]), (2, 2))
        self.assertTrue(all(item["outcome"] == "permission_denied" and item["reason"] for item in result["affected"]))

    def test_a_failed_connection_or_no_answer_is_unknown_and_never_full(self):
        failed = evaluate("ad", [], connected=False)
        self.assertEqual((failed["level"], failed["label"]), ("unknown", LEVELS["unknown"]))
        silent = evaluate("ssh", checks("LIN-", ["not_checked", "error"]), connected=True)
        self.assertEqual(silent["level"], "unknown")
        self.assertEqual(evaluate("ssh", [], connected=True)["level"], "unknown")

    def test_undecided_reads_keep_it_unknown_and_are_listed(self):
        result = evaluate("windows", checks("WIN-", ["observed", "observed", "error", "not_checked"]), connected=True)
        self.assertEqual(result["level"], "unknown")
        self.assertEqual({item["id"] for item in result["affected"]}, {"WIN-02", "WIN-03"})
        self.assertIn("tasdiqlanmadi", result["text"])

    def test_not_applicable_reads_say_nothing_about_rights(self):
        result = evaluate("ssh", checks("LIN-", ["observed", "not_applicable", "not_applicable"]), connected=True)
        self.assertEqual(result["level"], "full")
        self.assertEqual(result["answered"], 1)

    def test_a_denial_wins_over_unanswered_reads(self):
        result = evaluate("ssh", checks("LIN-", ["observed", "error", "permission_denied"]), connected=True)
        self.assertEqual(result["level"], "limited")
        self.assertEqual([item["id"] for item in result["affected"]], ["LIN-02"])

    def test_connection_checks_and_other_collectors_are_not_counted(self):
        rows = [check("LIN-CONNECT", "SSH", "observed"), check("LIN-OS-COVERAGE", "Qamrov", "not_checked"), check("WIN-OS", "Windows", "permission_denied"),
                check("LIN-OS", "OS", "observed")]
        result = evaluate("ssh", rows, connected=True)
        self.assertEqual((result["level"], result["answered"], result["denied"], result["undecided"]), ("full", 1, 0, 0))

    def test_the_result_is_a_fixed_vocabulary_without_secrets(self):
        rows = checks("LIN-", ["permission_denied"])
        rows[0]["reason"] = "x" * 1000
        result = evaluate("ssh", rows, connected=True)
        self.assertLessEqual(len(result["affected"][0]["reason"]), 240)
        self.assertNotIn("password", json.dumps(result).lower())

    def test_it_never_suggests_raising_rights_itself(self):
        text = json.dumps([evaluate("ssh", checks("LIN-", ["permission_denied"]), connected=True), evaluate("ssh", [], connected=False)], ensure_ascii=False)
        self.assertIn("oshirishga urinmaydi", text)


if __name__ == "__main__":
    unittest.main()
