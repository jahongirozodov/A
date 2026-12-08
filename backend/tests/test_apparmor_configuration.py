"""AppArmor konfiguratsiya dalillarini oflayn baholash sinovlari."""
import unittest

from backend.arkon.apparmor_configuration import evaluate_apparmor_configuration


def results(settings):
    return {identifier: (assessment, details) for identifier, _, assessment, details, _ in
            evaluate_apparmor_configuration(settings)}


class AppArmorConfigurationTests(unittest.TestCase):
    def test_enabled_setting_and_profile_counts_have_separate_assessments(self):
        self.assertEqual(results({"appArmorEnabled": True, "appArmorEnforceProfiles": 8,
                                  "appArmorComplainProfiles": 3}), {
            "LIN-APPARMOR-ENABLED": ("pass", {"appArmorEnabled": True}),
            "LIN-APPARMOR-PROFILE-MODES": ("observed", {
                "appArmorEnforceProfiles": 8, "appArmorComplainProfiles": 3,
            }),
        })

    def test_disabled_setting_with_zero_tallies_is_reported(self):
        self.assertEqual(results({"appArmorEnabled": False, "appArmorEnforceProfiles": 0,
                                  "appArmorComplainProfiles": 0}), {
            "LIN-APPARMOR-ENABLED": ("finding", {"appArmorEnabled": False}),
            "LIN-APPARMOR-PROFILE-MODES": ("observed", {
                "appArmorEnforceProfiles": 0, "appArmorComplainProfiles": 0,
            }),
        })

    def test_nonzero_tallies_conflict_with_explicit_disable(self):
        for enforce, complain in ((1, 0), (0, 1)):
            with self.subTest(enforce=enforce, complain=complain):
                actual = results({"appArmorEnabled": False, "appArmorEnforceProfiles": enforce,
                                  "appArmorComplainProfiles": complain})
                self.assertEqual(actual["LIN-APPARMOR-ENABLED"][0], "finding")
                self.assertEqual(actual["LIN-APPARMOR-PROFILE-MODES"][0], "not_checked")

    def test_unknown_enablement_does_not_block_an_independent_tally(self):
        for invalid in (1, "true", None):
            with self.subTest(invalid=invalid):
                actual = results({"appArmorEnabled": invalid, "appArmorEnforceProfiles": 1_000_000,
                                  "appArmorComplainProfiles": 0})
                self.assertEqual(actual["LIN-APPARMOR-ENABLED"], ("not_checked", {}))
                self.assertEqual(actual["LIN-APPARMOR-PROFILE-MODES"][0], "observed")

    def test_incomplete_or_malformed_tallies_are_not_observed(self):
        for invalid in (True, -1, 1_000_001, 1.0, "1", None):
            with self.subTest(invalid=invalid):
                actual = results({"appArmorEnabled": True, "appArmorEnforceProfiles": invalid,
                                  "appArmorComplainProfiles": 0})
                self.assertEqual(actual["LIN-APPARMOR-ENABLED"][0], "pass")
                self.assertEqual(actual["LIN-APPARMOR-PROFILE-MODES"],
                                 ("not_checked", {"appArmorComplainProfiles": 0}))

    def test_malformed_sections_and_unrelated_fields_are_not_reproduced(self):
        for settings in (None, [], "configuration", {"profiles": ["private-profile"], "password": "secret"},
                         {"appArmorEnabled": "secret", "appArmorEnforceProfiles": {"secret": 1}}):
            with self.subTest(settings=settings):
                self.assertEqual(results(settings), {
                    "LIN-APPARMOR-ENABLED": ("not_checked", {}),
                    "LIN-APPARMOR-PROFILE-MODES": ("not_checked", {}),
                })
