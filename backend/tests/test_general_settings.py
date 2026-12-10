"""SET-01: language, theme and in-app notification choices are validated, saved and returned; nothing fake is offered."""
from __future__ import annotations

import unittest

from backend.arkon import general_settings as gs
from backend.tests.settings_fixtures import SettingsApiCase


class ValidationTests(unittest.TestCase):
    def test_only_the_available_languages_are_accepted(self):
        self.assertEqual(gs.validate_language("uz"), "uz")
        self.assertEqual(gs.validate_language("ru"), "ru")  # REP-10: the Russian catalogue exists
        for bad in ("de", "en", "UZ", "", None, 5, ["uz"]):
            with self.assertRaises(ValueError, msg=repr(bad)) as raised:
                gs.validate_language(bad)
            self.assertIn("«uz»", str(raised.exception))
            self.assertIn("«ru»", str(raised.exception))

    def test_the_language_list_never_claims_a_translation_that_does_not_exist(self):
        listed = {item["code"]: item["available"] for item in gs.catalogue()["languages"]}
        self.assertEqual(listed, {"uz": True, "ru": True})
        from arkon import i18n
        self.assertEqual(set(listed), set(i18n.LANGUAGES))
        self.assertTrue(i18n.entries("ru"), "a language is listed as available only with a loaded catalogue")

    def test_theme_must_be_one_of_the_three(self):
        for good in gs.THEMES:
            self.assertEqual(gs.validate_theme(good), good)
        for bad in ("blue", "", None, "Dark", 1):
            with self.assertRaises(ValueError, msg=repr(bad)):
                gs.validate_theme(bad)

    def test_notifications_are_complete_booleans_and_unknown_kinds_are_refused(self):
        self.assertEqual(gs.validate_notifications(None), {key: True for key in gs.NOTIFICATION_KEYS})
        partial = gs.validate_notifications({"auditFinished": False})
        self.assertEqual(partial["auditFinished"], False)
        self.assertTrue(all(partial[key] for key in gs.NOTIFICATION_KEYS if key != "auditFinished"))
        with self.assertRaises(ValueError) as unknown:
            gs.validate_notifications({"spam": True})
        self.assertIn("spam", str(unknown.exception))
        for bad in ({"auditFinished": "yes"}, {"auditFinished": 1}, {"auditFinished": None}, [], "all", 5):
            with self.assertRaises(ValueError, msg=repr(bad)):
                gs.validate_notifications(bad)

    def test_warning_banners_are_not_a_notification_kind(self):
        # A stale knowledge base, an expired licence or missing evidence are shown whatever the operator prefers.
        self.assertEqual(set(gs.NOTIFICATION_KEYS), {"auditFinished", "highFindings", "licenseExpiry", "knowledgeStale"})
        self.assertIn("bannerlari", gs.__doc__)


class ApiTests(SettingsApiCase):
    def test_defaults_are_returned(self):
        settings = self.get("/api/settings").json()
        self.assertEqual((settings["language"], settings["theme"]), ("uz", "system"))
        self.assertEqual(settings["notifications"], {key: True for key in gs.NOTIFICATION_KEYS})

    def test_choices_are_saved_and_survive_a_restart_of_the_store(self):
        changed = self.put("/api/settings", {"theme": "dark", "notifications": {"auditFinished": False, "licenseExpiry": False}})
        self.assertEqual(changed.status_code, 200, changed.text)
        value = changed.json()
        self.assertEqual(value["theme"], "dark")
        self.assertEqual([key for key, on in value["notifications"].items() if not on], ["auditFinished", "licenseExpiry"])
        again = self.store.get_settings()
        self.assertEqual((again["theme"], again["notifications"]["auditFinished"], again["notifications"]["highFindings"]), ("dark", False, True))
        self.assertTrue(any(event["action"] == "settings.updated" and "theme" in event["details"]["fields"] for event in self.store.list_events()))

    def test_bad_values_are_refused_and_nothing_is_stored(self):
        for payload, text in (({"language": "de"}, "«ru»"), ({"theme": "pink"}, "Mavzu"),
                              ({"notifications": {"nope": True}}, "nope"), ({"notifications": {"highFindings": "yes"}}, "highFindings"),
                              ({"notifications": "all"}, "obyekt")):
            made = self.put("/api/settings", payload)
            self.assertEqual(made.status_code, 400, payload)
            self.assertIn(text, made.json()["detail"])
        stored = self.get("/api/settings").json()
        self.assertEqual((stored["language"], stored["theme"]), ("uz", "system"))
        self.assertTrue(all(stored["notifications"].values()))

    def test_saving_other_settings_keeps_the_choices(self):
        self.put("/api/settings", {"theme": "light", "notifications": {"knowledgeStale": False}})
        self.put("/api/settings", {"organization": "Sinov tashkiloti"})
        stored = self.get("/api/settings").json()
        self.assertEqual((stored["theme"], stored["notifications"]["knowledgeStale"], stored["organization"]), ("light", False, "Sinov tashkiloti"))

    def test_only_the_administrator_changes_them_but_everyone_can_read_the_options(self):
        self.login_as("kuzatuvchi", "viewer")
        self.assertEqual(self.put("/api/settings", {"theme": "dark"}).status_code, 403)
        options = self.get("/api/general/options")
        self.assertEqual(options.status_code, 200)
        self.assertEqual([item["code"] for item in options.json()["themes"]], ["system", "light", "dark"])
        self.assertEqual([item["code"] for item in options.json()["languages"] if item["available"]], ["uz", "ru"])
        self.login_admin()
        self.assertEqual(self.get("/api/settings").json()["theme"], "system")


if __name__ == "__main__":
    unittest.main()
