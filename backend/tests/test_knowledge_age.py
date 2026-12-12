"""VUL-19: the age of the offline CVE base against a configurable threshold."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import unittest

from arkon.knowledge_age import DEFAULT_STALE_DAYS, base_state, compact, stale_days, with_threshold

NOW = datetime(2026, 12, 9, 8, 0, tzinfo=timezone.utc)


def status(days_old, **extra):
    return {"installed": True, "sequence": 7, "createdAt": (NOW - timedelta(days=days_old)).isoformat().replace("+00:00", "Z"), **extra}


class BaseStateTests(unittest.TestCase):
    def test_fresh_base_shows_its_date_and_age(self):
        value = base_state(status(10), threshold_days=30, at=NOW)
        self.assertEqual((value["state"], value["stale"], value["ageDays"], value["date"], value["sequence"]), ("fresh", False, 10, "2026-11-29", 7))
        self.assertIn("2026-11-29", value["text"])

    def test_threshold_is_exclusive_and_configurable(self):
        self.assertFalse(base_state(status(30), threshold_days=30, at=NOW)["stale"])
        self.assertTrue(base_state(status(31), threshold_days=30, at=NOW)["stale"])
        self.assertTrue(base_state(status(10), threshold_days=7, at=NOW)["stale"])
        self.assertFalse(base_state(status(100), threshold_days=365, at=NOW)["stale"])

    def test_stale_text_says_a_clean_result_is_weaker(self):
        value = base_state(status(45), threshold_days=30, at=NOW)
        self.assertEqual(value["state"], "stale")
        self.assertIn("eskirgan", value["text"])
        self.assertIn("ishonchli emas", value["text"])

    def test_missing_or_unreadable_base_is_neither_fresh_nor_stale(self):
        for given in (None, {}, {"installed": False}, "x"):
            value = base_state(given, threshold_days=30, at=NOW)
            self.assertEqual((value["state"], value["stale"], value["date"]), ("absent", False, None))
        value = base_state({"installed": True, "createdAt": "kecha", "sequence": 3}, threshold_days=30, at=NOW)
        self.assertEqual((value["state"], value["stale"]), ("unknown", False))

    def test_a_base_dated_in_the_future_is_unknown_never_fresh(self):
        for days_ahead in (3, 400):
            with self.subTest(days_ahead=days_ahead):
                value = base_state(status(-days_ahead), threshold_days=30, at=NOW)
                self.assertEqual((value["state"], value["stale"], value["ageDays"]), ("unknown", False, None))
                self.assertIn("kelajakda", value["text"])
                self.assertIn("ishonchli emas", value["text"])
        ahead = (datetime.now(timezone.utc) + timedelta(days=3)).isoformat().replace("+00:00", "Z")
        self.assertEqual(base_state({**status(0), "createdAt": ahead}, threshold_days=30)["state"], "unknown")  # the live banner (no reference moment) too, measured on the real clock

    def test_a_package_a_few_hours_ahead_is_time_zone_slack_and_stays_fresh(self):
        self.assertEqual(base_state(status(0), threshold_days=30, at=NOW - timedelta(hours=5))["state"], "fresh")

    def test_age_is_measured_at_the_audit_start_so_a_stored_statement_does_not_drift(self):
        then = base_state(status(10), threshold_days=30, at=NOW)
        later = base_state(status(10), threshold_days=30, at=NOW.isoformat())
        self.assertEqual(then, later)
        self.assertEqual(base_state(status(10), threshold_days=30, at=(NOW + timedelta(days=100)).isoformat())["ageDays"], 110)

    def test_threshold_setting_falls_back_to_the_default_when_missing_or_bad(self):
        self.assertEqual(stale_days({"knowledgeStaleDays": 14}), 14)
        for bad in ({}, {"knowledgeStaleDays": 0}, {"knowledgeStaleDays": 366}, {"knowledgeStaleDays": "30"}, {"knowledgeStaleDays": True}, None):
            self.assertEqual(stale_days(bad), DEFAULT_STALE_DAYS)

    def test_status_follows_the_configured_threshold_and_compact_keeps_the_date(self):
        shown = with_threshold(status(10, stale=False, staleAfterDays=30), 7)
        self.assertEqual((shown["stale"], shown["staleAfterDays"], shown["baseState"]["state"]), (True, 7, "stale"))
        self.assertEqual(set(compact(shown["baseState"])), {"state", "stale", "date", "sequence", "ageDays", "staleAfterDays", "text"})
        self.assertNotIn("stale", with_threshold({"installed": False}, 7) | {})  # a missing base keeps no stale flag

if __name__ == "__main__":
    unittest.main()
