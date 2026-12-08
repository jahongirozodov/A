"""Oflayn Windows konfiguratsiya dalillarining nazorat sinovlari."""
import unittest

from backend.arkon.windows_configuration import evaluate_windows_configuration


def evaluate(settings):
    return {
        identifier: (assessment, details, reason)
        for identifier, _title, assessment, details, reason in evaluate_windows_configuration(settings)
    }


class WindowsConfigurationTests(unittest.TestCase):
    def test_enabled_uac_policy_normalizes_boolean_and_dword(self):
        for value in (True, 1):
            with self.subTest(value=value):
                assessment, details, reason = evaluate({"enableLua": value})["WIN-UAC-ENABLELUA"]
                self.assertEqual(assessment, "pass")
                self.assertIs(details["enableLua"], True)
                self.assertIn("siyosat", reason)
                self.assertIn("amaldagi holat", reason)

    def test_disabled_uac_policy_makes_admin_prompt_inapplicable(self):
        for value in (False, 0):
            with self.subTest(value=value):
                checks = evaluate({"enableLua": value, "consentPromptBehaviorAdmin": 2})
                self.assertEqual(checks["WIN-UAC-ENABLELUA"][0], "finding")
                self.assertIs(checks["WIN-UAC-ENABLELUA"][1]["enableLua"], False)
                self.assertEqual(checks["WIN-UAC-ADMIN-PROMPT"][0], "not_applicable")

    def test_admin_prompt_policy_distinguishes_conditional_and_unconditional_settings(self):
        expected = {0: "finding", 1: "pass", 2: "pass", 3: "pass", 4: "pass", 5: "observed"}
        for mode, expected_assessment in expected.items():
            with self.subTest(mode=mode):
                assessment, details, reason = evaluate({"enableLua": True, "consentPromptBehaviorAdmin": mode})[
                    "WIN-UAC-ADMIN-PROMPT"
                ]
                self.assertEqual(assessment, expected_assessment)
                self.assertEqual(details, {"enableLua": True, "consentPromptBehaviorAdmin": mode})
                if mode == 5:
                    self.assertIn("Windows tarkibiga kirmaydigan", reason)

    def test_secure_boot_distinguishes_disabled_unsupported_and_unknown(self):
        for state, expected_assessment in (
            ("enabled", "pass"), ("disabled", "finding"), ("unsupported", "not_applicable"),
            ("unknown", "not_checked"),
        ):
            with self.subTest(state=state):
                assessment, details, _reason = evaluate({"secureBoot": state})["WIN-SECURE-BOOT"]
                self.assertEqual(assessment, expected_assessment)
                self.assertEqual(details, {"secureBoot": state})

    def test_malformed_fields_cannot_be_coerced_into_known_settings(self):
        for value in (None, 1.0, 0.0, "1", "enabled", -1, 2, [], {}):
            with self.subTest(value=value):
                checks = evaluate({"enableLua": value, "consentPromptBehaviorAdmin": 3})
                self.assertEqual(checks["WIN-UAC-ENABLELUA"][0], "not_checked")
                self.assertEqual(checks["WIN-UAC-ADMIN-PROMPT"][0], "not_checked")
                self.assertEqual(checks["WIN-UAC-ENABLELUA"][1], {})
        for value in (None, False, True, 2.0, "2", 6, -1, [], {}):
            with self.subTest(prompt=value):
                assessment, details, _reason = evaluate({"enableLua": 1, "consentPromptBehaviorAdmin": value})[
                    "WIN-UAC-ADMIN-PROMPT"
                ]
                self.assertEqual(assessment, "not_checked")
                self.assertEqual(details, {"enableLua": True})
        for value in (None, False, True, "Disabled", "enabled ", 1, [], {}):
            with self.subTest(secure_boot=value):
                assessment, details, _reason = evaluate({"secureBoot": value})["WIN-SECURE-BOOT"]
                self.assertEqual(assessment, "not_checked")
                self.assertEqual(details, {})

    def test_omitted_settings_and_unknown_keys_do_not_add_evidence(self):
        for settings in (None, [], "enabled", {}, {"password": "omit-me", "unknown": "omit-me"}):
            with self.subTest(settings=settings):
                checks = evaluate(settings)
                self.assertEqual(set(checks), {"WIN-UAC-ENABLELUA", "WIN-UAC-ADMIN-PROMPT", "WIN-SECURE-BOOT"})
                self.assertTrue(all(assessment == "not_checked" and not details
                                    for assessment, details, _reason in checks.values()))
                self.assertNotIn("omit-me", repr(checks))
