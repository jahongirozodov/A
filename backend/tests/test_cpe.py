"""Synthetic CPE 2.3 applicability statements and observed inventory."""
import unittest

from arkon.cpe import compile_binding, compile_configurations


def cpe(product="widget", version="*", *, part="a", vendor="fixture", update="*", edition="*", language="*",
        sw_edition="*", target_sw="*", target_hw="*", other="*"):
    return ":".join(("cpe", "2.3", part, vendor, product, version, update, edition, language,
                     sw_edition, target_sw, target_hw, other))


def criterion(binding, *, vulnerable=True, **bounds):
    return {"criteria": binding, "vulnerable": vulnerable, **bounds}


def node(*criteria, operator="OR", negate=False, children=None):
    value = {"operator": operator, "negate": negate, "cpeMatch": list(criteria)}
    if children is not None:
        value["children"] = children
    return value


class CpeTests(unittest.TestCase):
    def test_binding_uses_full_identity_and_substitutes_only_version_any(self):
        binding = compile_binding(cpe(product=r"Widg\:et", vendor="Fixture", edition="plus", target_sw="linux"))
        self.assertEqual(binding.product_key, ("a", "fixture", "widg:et"))
        self.assertTrue(binding.version_is_any)
        rendered = binding.with_version("1:2.3.4+local*test?")
        self.assertEqual(rendered, cpe(product=r"Widg\:et", vendor="Fixture", version=r"1\:2.3.4\+local\*test\?",
                                       edition="plus", target_sw="linux"))
        self.assertFalse(compile_binding(rendered).version_is_any)
        self.assertIsNone(compile_binding(cpe(vendor="*")).product_key)
        for source in (cpe(version="1.2.3"), cpe(version="-"), cpe(version=r"\*")):
            with self.subTest(source=source), self.assertRaises(ValueError):
                compile_binding(source).with_version("1.2.3")

    def test_all_attributes_are_compared_and_unknown_constraint_does_not_match(self):
        binding = cpe(version="1.2.3", update="sp1", edition="enterprise", language="en-us",
                      sw_edition="full", target_sw="linux", target_hw="x64", other="plus")
        compiled = compile_configurations([{"nodes": [node(criterion(binding))]}])
        self.assertEqual(compiled.product_keys, {("a", "fixture", "widget")})
        self.assertEqual(compiled.match([(1, binding.upper().replace("CPE", "cpe", 1))]), {1})
        for suffix in ("sp1", "enterprise", "en-us", "full", "linux", "x64", "plus"):
            with self.subTest(suffix=suffix):
                for value in ("*", "-"):
                    self.assertEqual(compiled.match([(1, binding.replace(":" + suffix, ":" + value, 1))]), set())
        self.assertEqual(compiled.match([(1, cpe(product="widget_alt", version="1.2.3"))]), set())

    def test_any_na_and_escaped_star_are_distinct(self):
        expected_na = compile_configurations([{"nodes": [node(criterion(cpe(edition="-")))]}])
        self.assertEqual(expected_na.match([(1, cpe(version="1.2.3", edition="-")),
                                            (2, cpe(version="1.2.3", edition="*")),
                                            (3, cpe(version="1.2.3", edition="pro"))]), {1})
        literal_star = compile_configurations([{"nodes": [node(criterion(cpe(version=r"\*")))]}])
        self.assertEqual(literal_star.match([(1, cpe(version=r"\*")), (2, cpe(version="*"))]), {1})
        versionless = compile_configurations([{"nodes": [node(criterion(cpe()))]}])
        self.assertEqual(versionless.match([(1, cpe(version="1.2.3")), (2, cpe()), (3, cpe(version="-"))]), {1, 3})

    def test_and_requires_nonvulnerable_prerequisite_and_returns_only_vulnerable_evidence(self):
        operating_system = cpe(product="test_os", part="o", version="12.0")
        app = cpe(version="1.4.0", target_sw="linux")
        compiled = compile_configurations([{"operator": "AND", "nodes": [
            node(criterion(app)), node(criterion(operating_system, vulnerable=False)),
        ]}])
        self.assertEqual(compiled.product_keys, {("a", "fixture", "widget")})
        self.assertEqual(compiled.match([(17, app)]), set())
        self.assertEqual(compiled.match([(17, app), (30, operating_system)]), {17})
        self.assertEqual(compiled.match([(17, app), (30, cpe(product="test_os", part="o"))]), set())

    def test_or_keeps_only_supporting_branches_and_alternative_configurations(self):
        wanted = cpe(version="1.3.0")
        second = cpe(product="second", version="2.0.0")
        missing = cpe(product="missing_os", part="o", version="3.0.0")
        compiled = compile_configurations([
            {"nodes": [node(children=[node(criterion(wanted)),
                                       node(criterion(second), criterion(missing, vulnerable=False), operator="AND")])]},
            {"nodes": [node(criterion(cpe(product="third", version="3.0.0")))]},
        ])
        self.assertEqual(compiled.match([(1, wanted), (2, second), (3, cpe(product="third", version="3.0.0"))]), {1, 3})

    def test_negation_cannot_treat_absent_or_ambiguous_evidence_as_false(self):
        app = cpe(version="1.3.0")
        platform = cpe(part="o", product="test_os", version="2.0.0")
        compiled = compile_configurations([{"operator": "AND", "nodes": [
            node(criterion(app)), node(criterion(platform, vulnerable=False), negate=True),
        ]}])
        other_version = cpe(part="o", product="test_os", version="3.0.0")
        self.assertEqual(compiled.match([(1, app)]), set())
        self.assertEqual(compiled.match([(1, app), (2, cpe(part="o", product="other_os", version="3.0.0"))]), set())
        self.assertEqual(compiled.match([(1, app), (2, cpe(part="o", product="test_os"))]), set())
        self.assertEqual(compiled.match([(1, app), (2, platform), (3, other_version)]), set())
        self.assertEqual(compiled.match([(1, app), (2, other_version)]), set())

    def test_double_negation_preserves_positive_support(self):
        app = cpe(version="1.3.0")
        compiled = compile_configurations([{"negate": True, "nodes": [node(criterion(app), negate=True)]}])
        self.assertEqual(compiled.match([(1, app)]), {1})

    def test_omitted_operator_does_not_guess_a_negated_multi_node_relation(self):
        app = cpe(version="1.3.0")
        present = cpe(part="o", product="test_os", version="2.0.0")
        different = cpe(part="o", product="test_os", version="3.0.0")
        compiled = compile_configurations([{"negate": True, "nodes": [
            node(criterion(app), negate=True), node(criterion(present, vulnerable=False)),
        ]}])
        self.assertEqual(compiled.match([(1, app), (2, present)]), set())
        self.assertEqual(compiled.match([(1, app), (2, different)]), set())

    def test_matching_index_can_be_reused_across_configurations(self):
        from arkon.cpe import index_observations

        first = compile_configurations([{"nodes": [node(criterion(cpe(version="1.3.0")))]}])
        second = compile_configurations([{"nodes": [node(criterion(cpe(product="second", version="2.0.0")))]}])
        observations = [(1, cpe(version="1.3.0")), (2, cpe(product="second", version="2.0.0")), (3, "invalid")]
        indexed = index_observations(observations)
        self.assertEqual(first.match_index(indexed), first.match(observations))
        self.assertEqual(first.match_index(indexed), {1})
        self.assertEqual(second.match_index(indexed), {2})

    def test_range_bounds_are_numeric_only_for_versions_of_matching_arity(self):
        compiled = compile_configurations([{"nodes": [node(criterion(
            cpe(), versionStartExcluding="1.9.0", versionEndIncluding="1.11.0",
        ))]}])
        versions = ["1.9.0", "1.9.1", "1.10.0", "1.11.0", "1.11.1", "1.10", "1.010.0", r"1.10.0\+local", "*", "-"]
        self.assertEqual(compiled.match([(index, cpe(version=value)) for index, value in enumerate(versions)]), {1, 2, 3})
        unsupported = compile_configurations([{"nodes": [node(criterion(cpe(), versionEndExcluding="2.0-rc1"))]}])
        self.assertEqual(unsupported.match([(1, cpe(version="1.2.3"))]), set())

    def test_unsupported_wildcards_remain_unknown(self):
        broad = compile_configurations([{"nodes": [node(criterion(cpe(vendor="*", version="1.2.3")))]}])
        wildcard = compile_configurations([{"nodes": [node(criterion(cpe(version="1.2.*")))]}])
        self.assertEqual(broad.product_keys, set())
        self.assertEqual(broad.match([(1, cpe(version="1.2.3"))]), set())
        self.assertEqual(wildcard.match([(1, cpe(version="1.2.3"))]), set())
        self.assertEqual(wildcard.product_keys, {("a", "fixture", "widget")})

    def test_malformed_values_and_excessive_nesting_are_rejected(self):
        for binding in (None, cpe() + ":extra", cpe().rsplit(":", 1)[0], cpe(product=""), cpe(product=r"bad\q"),
                        cpe(product="bad+name"), cpe(product="wid*get"), cpe(part="application"), cpe(language="english")):
            with self.subTest(binding=binding), self.assertRaises(ValueError):
                compile_binding(binding)
        deep = node(criterion(cpe()))
        for _ in range(30):
            deep = node(children=[deep])
        for raw in (None, {}, [{"nodes": []}], [{"nodes": [node(operator="XOR")]}], [{"nodes": [node(negate="true")]}],
                    [{"nodes": [node(criterion(cpe(), vulnerable=1))]}], [{"nodes": [deep]}],
                    [{"nodes": [node(criterion(cpe(), versionStartIncluding="1.0", versionStartExcluding="1.1"))]}],
                    [{"nodes": [node(criterion(cpe(), versionStartIncluding="2.0", versionEndIncluding="1.0"))]}],
                    [{"nodes": [node(criterion(cpe(), versionStartIncluding="1.0-rc1", versionEndIncluding=2))]}]):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                compile_configurations(raw)
