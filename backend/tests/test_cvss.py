"""CVSS 3.1 / 4.0 vector validation and score handling with synthetic vectors (VUL-04)."""
import unittest

from arkon import cvss
from backend.tests.package_fixtures import V31_CRITICAL, V31_MEDIUM, V40_HIGH


class VectorTests(unittest.TestCase):
    def test_valid_vectors_are_parsed_into_their_metrics(self):
        self.assertEqual(cvss.parse_vector(V31_CRITICAL)["AV"], "N")
        self.assertEqual(len(cvss.parse_vector(V31_CRITICAL)), 8)
        self.assertEqual(cvss.parse_vector(V40_HIGH)["VC"], "H")
        self.assertEqual(len(cvss.parse_vector(V40_HIGH)), 11)
        with_optional = V31_CRITICAL + "/E:P/RL:O/RC:C/CR:H/MAV:L"
        self.assertEqual(cvss.parse_vector(with_optional, "3.1")["E"], "P")
        self.assertEqual(cvss.parse_vector(V40_HIGH + "/E:A/S:P/AU:Y/R:I/V:C/RE:H/U:Amber")["U"], "Amber")

    def test_invalid_vectors_are_refused(self):
        bad = (
            None, 7, "", "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            "CVSS:2.0/AV:N/AC:L/Au:N/C:P/I:P/A:P", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H", "CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            "CVSS:3.1/AV:N/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/ZZ:Q",
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/", "cvss:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H ", "CVSS:4.0/AV:N/AC:L/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:X/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", "CVSS:3.1/" + "A:N/" * 300,
            V40_HIGH.replace("CVSS:4.0", "CVSS:3.1"),
        )
        for vector in bad:
            with self.subTest(vector=vector), self.assertRaises(ValueError):
                cvss.parse_vector(vector)
        with self.assertRaises(ValueError):
            cvss.parse_vector(V31_CRITICAL, "4.0")

    def test_31_base_score_matches_the_specification_examples(self):
        examples = {
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H": 9.8, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H": 10.0,
            "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:N": 5.4, "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H": 7.8,
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N": 6.1, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N": 0.0,
            "CVSS:3.1/AV:P/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N": 1.6, "CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H": 6.5,
        }
        for vector, expected in examples.items():
            with self.subTest(vector=vector):
                self.assertEqual(cvss.base_score_v31(vector), expected)

    def test_rating_scale_and_uzbek_labels(self):
        self.assertEqual([cvss.rating(value) for value in (0, 0.1, 3.9, 4.0, 6.9, 7.0, 8.9, 9.0, 10)],
                         ["none", "low", "low", "medium", "medium", "high", "high", "critical", "critical"])
        self.assertEqual(cvss.rating_label(9.8), "Kritik")
        self.assertEqual(cvss.highest_rating([2.0, 7.5, 5.0]), "high")
        self.assertIsNone(cvss.highest_rating([]))


class MetricTests(unittest.TestCase):
    def metric(self, **changes):
        return {"version": "3.1", "vector": V31_MEDIUM, "baseScore": 5.4, "source": "nvd@example.invalid", "type": "Primary", **changes}

    def test_matching_31_score_is_flagged_as_consistent_and_40_is_taken_from_the_source(self):
        self.assertTrue(cvss.validate_metric(self.metric())["scoreMatchesVector"])
        item = cvss.validate_metric(self.metric(version="4.0", vector=V40_HIGH, baseScore=8.8))
        self.assertEqual((item["baseScore"], item["severity"], item["scoreMatchesVector"]), (8.8, "high", None))

    def test_contradicting_score_is_kept_and_flagged_not_replaced(self):
        item = cvss.validate_metric(self.metric(baseScore=9.0))
        self.assertEqual(item["baseScore"], 9.0)
        self.assertIs(item["scoreMatchesVector"], False)

    def test_invalid_metrics_are_refused(self):
        bad = (
            None, [], self.metric(version="3.0"), self.metric(version=None), self.metric(vector="CVSS:3.1/AV:N"),
            self.metric(vector=V40_HIGH), self.metric(baseScore=None), self.metric(baseScore="5.4"), self.metric(baseScore=True),
            self.metric(baseScore=10.1), self.metric(baseScore=-1), self.metric(baseScore=5.43), self.metric(baseScore=float("nan")),
            self.metric(source=""), self.metric(source=" nvd"), self.metric(source=7), self.metric(type="Tertiary"),
            {**self.metric(), "extra": 1}, {k: v for k, v in self.metric().items() if k != "type"},
        )
        for value in bad:
            with self.subTest(value=value), self.assertRaises(ValueError):
                cvss.validate_metric(value)

    def test_score_boundaries_are_accepted(self):
        for score in (0, 0.0, 10, 10.0, 9.9, 0.1):
            with self.subTest(score=score):
                self.assertEqual(cvss.validate_metric(self.metric(baseScore=score))["baseScore"], float(score))


if __name__ == "__main__":
    unittest.main()
