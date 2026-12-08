"""Synthetic version comparisons for signed advisory data schema 1.1."""
import unittest

from arkon.advisory_versions import compile_advisory


def advisory(**fields):
    return {"id": "CVE-2026-000099999", "product": "  SyntheticServer  ", "evidenceKind": "linux-package", **fields}


def bounds(minimum, maximum):
    return {"minInclusive": minimum, "maxExclusive": maximum}


class AdvisoryVersionsTests(unittest.TestCase):
    def test_exact_literals_preserve_full_build_versions_after_normalization(self):
        compiled = compile_advisory(advisory(versions=[" 1:2.3.4-5+synthetic.1 ", "1.2.3"]))
        self.assertEqual(compiled.product, "syntheticserver")
        self.assertEqual(compiled.evidence_kind, "linux-package")
        self.assertEqual(compiled.versions, {"1:2.3.4-5+synthetic.1", "1.2.3"})
        self.assertEqual(compiled.match(" 1:2.3.4-5+synthetic.1 "), ("exact_product_version", None))
        self.assertIsNone(compiled.match("2.3.4"))
        self.assertIsNone(compiled.match("1.2.3-patched"))

    def test_numeric_bounds_compare_components_and_preserve_signed_order(self):
        first = bounds("1.9.0", "2.0.0")
        second = bounds("1.10.0", "2.1.0")
        compiled = compile_advisory(advisory(evidenceKind="operating-system", affectedRanges=[first, second]))
        self.assertEqual(compiled.evidence_kind, "operating-system")
        self.assertEqual(compiled.match("1.9.0"), ("numeric_version_range", first))
        self.assertEqual(compiled.match("1.10.0"), ("numeric_version_range", first))
        self.assertEqual(compiled.match("2.0.0"), ("numeric_version_range", second))
        self.assertIsNone(compiled.match("1.8.999999"))
        self.assertIsNone(compiled.match("2.1.0"))

    def test_exclusion_overrides_exact_and_every_matching_range(self):
        compiled = compile_advisory(advisory(
            versions=["1.5.0", "1.6.0", "2.1.2-synthetic"],
            affectedRanges=[bounds("1.0.0", "2.0.0"), bounds("1.1.0", "3.0.0")],
            excludedVersions=[" 1.5.0 ", "1.5.1", "2.1.2-synthetic"],
        ))
        self.assertEqual(compiled.excluded, {"1.5.0", "1.5.1", "2.1.2-synthetic"})
        self.assertIsNone(compiled.match("1.5.0"))
        self.assertIsNone(compiled.match("1.5.1"))
        self.assertIsNone(compiled.match("2.1.2-synthetic"))
        self.assertEqual(compiled.match("1.6.0"), ("exact_product_version", None))

    def test_unsupported_numeric_versions_are_never_coerced(self):
        compiled = compile_advisory(advisory(affectedRanges=[bounds("0.0.0", "2.0.0")]))
        for value in (None, True, [1, 2, 3], "", "1.2", "1.2.3.4", "01.2.3", "1.02.3", "1.2.03",
                      "１.2.3", "1.٢.3", "1.2.1000000", "1.2.3-1", "1.2.3+local", "0:1.2.3"):
            with self.subTest(version=value):
                self.assertIsNone(compiled.match(value))

    def test_compile_rejects_invalid_core_fields_and_absent_positive_rules(self):
        for overrides in (
            {"id": "cve-2026-0001"}, {"id": "CVE-2026-123"}, {"id": "CVE-2026-" + "1" * 20},
            {"id": "CVE-٢٠٢٦-0001"}, {"id": 1234}, {"product": "\t "}, {"product": []},
            {"evidenceKind": "inventory"}, {"evidenceKind": ["linux-package"]}, {"evidenceKind": None},
            {"versions": []}, {"versions": "1.2.3"}, {"versions": [123]}, {"versions": [" "]},
            {"excludedVersions": "1.2.3"}, {"excludedVersions": [None]}, {"excludedVersions": [" "]},
        ):
            with self.subTest(overrides=overrides), self.assertRaises(ValueError):
                compile_advisory(advisory(**({"versions": ["1.2.3"]} | overrides)))
        for record in ([], None, True, advisory(excludedVersions=["1.2.3"])):
            with self.subTest(record=record), self.assertRaises(ValueError):
                compile_advisory(record)

    def test_compile_rejects_invalid_and_duplicate_ranges_and_exact_versions(self):
        for ranges in (
            None, "1.2.3", ["1.2.3"], [{"maxExclusive": "2.0.0"}],
            [dict(bounds("1.0.0", "2.0.0"), minExclusive="1.0.0")],
            [bounds("1.0.0", "1.0.0")], [bounds("2.0.0", "1.0.0")],
            [bounds("1.0.0-rc1", "2.0.0")], [bounds("01.0.0", "2.0.0")],
            [bounds(" 1.0.0", "2.0.0")], [bounds("1.0.0", 2)],
            [bounds("1.0.0", "2.0.0")] * 2, [bounds(f"1.{index}.0", f"1.{index}.1") for index in range(65)],
        ):
            with self.subTest(ranges=ranges), self.assertRaises(ValueError):
                compile_advisory(advisory(versions=["1.2.3"], affectedRanges=ranges))
        for overrides in ({"versions": ["1.2.3", " 1.2.3 "]}, {"excludedVersions": ["1.2.3", " 1.2.3 "]}):
            with self.subTest(overrides=overrides), self.assertRaises(ValueError):
                compile_advisory(advisory(**({"versions": ["1.2.3"]} | overrides)))

    def test_compiled_rules_are_detached_from_input_and_returned_bounds(self):
        signed_bounds = bounds("1.0.0", "2.0.0")
        compiled = compile_advisory(advisory(affectedRanges=[signed_bounds]))
        signed_bounds["maxExclusive"] = "1.1.0"
        match = compiled.match("1.2.3")
        self.assertEqual(match, ("numeric_version_range", bounds("1.0.0", "2.0.0")))
        match[1]["maxExclusive"] = "1.1.1"
        self.assertEqual(compiled.match("1.2.3"), ("numeric_version_range", bounds("1.0.0", "2.0.0")))

    def test_compile_enforces_exact_list_size_before_matching(self):
        maximum = [f"synthetic-{index}" for index in range(10_000)]
        self.assertEqual(len(compile_advisory(advisory(versions=maximum)).versions), 10_000)
        for field in ("versions", "excludedVersions"):
            with self.subTest(field=field), self.assertRaises(ValueError):
                compile_advisory(advisory(**({"versions": ["1.2.3"]} | {field: maximum + ["one-too-many"]})))

    def test_maximum_valid_numeric_components_range_count_and_cve_serial(self):
        maximum = bounds("999999.999999.999998", "999999.999999.999999")
        ranges = [bounds(f"0.{index}.0", f"0.{index}.1") for index in range(63)] + [maximum]
        compiled = compile_advisory(advisory(id="CVE-2026-" + "1" * 19, affectedRanges=ranges))
        self.assertEqual(len(compiled.ranges), 64)
        self.assertEqual(compiled.match(maximum["minInclusive"]), ("numeric_version_range", maximum))
        self.assertIsNone(compiled.match(maximum["maxExclusive"]))
