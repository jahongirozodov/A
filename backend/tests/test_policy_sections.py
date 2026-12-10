"""SET-11 and SET-13 through the API: the policy sections that have their own editor, saved as policy versions, and what the risk engine settings do to a stored audit."""
from __future__ import annotations

import base64
import json

from backend.tests.settings_fixtures import SettingsApiCase


def imported(case, *, severity="Yuqori"):
    payload = {"devices": [{"ip": "192.0.2.10", "name": "arxiv-serveri", "category": "server", "type": "Server", "services": [{"port": 80, "name": "HTTP"}]}],
               "findings": [{"id": "f1", "ip": "192.0.2.10", "title": "Sinov topilmasi", "severity": severity}]}
    made = case.post("/api/import", {"filename": "lab.json", "contentBase64": base64.b64encode(json.dumps(payload).encode()).decode()})
    case.assertEqual(made.status_code, 200, made.text)
    return made.json()


class RiskSettingsApiTests(SettingsApiCase):
    def test_the_view_shows_the_stored_effective_and_default_values_with_descriptions(self):
        view = self.get("/api/risk/settings").json()
        self.assertEqual(view["stored"], {})
        self.assertEqual(view["effective"]["epssStaleAfterDays"], 30)
        self.assertEqual(view["defaults"], view["effective"])
        self.assertTrue(all(item["label"] and item["help"] for item in view["fields"]))
        self.assertIn("matritsa", view["note"])

    def test_saving_settings_is_a_new_policy_version_that_names_the_section(self):
        saved = self.put("/api/policy/sections/riskSettings", {"value": {"epssStaleAfterDays": 60, "exposureSteps": 2}, "changeReason": "Tashkilot uchun EPSS muddati uzaytirildi"})
        self.assertEqual(saved.status_code, 200, saved.text)
        self.assertEqual(saved.json()["version"], 2)
        record = self.get("/api/policy/versions/2").json()
        self.assertEqual((record["source"], record["reason"]), ({"type": "section", "section": "riskSettings"}, "Tashkilot uchun EPSS muddati uzaytirildi"))
        self.assertEqual({row["path"] for row in record["changes"]}, {"riskSettings.epssStaleAfterDays", "riskSettings.exposureSteps"})
        view = self.get("/api/risk/settings").json()
        self.assertEqual((view["stored"]["exposureSteps"], view["effective"]["epssStaleAfterDays"], view["effective"]["mitigationSteps"]), (2, 60, 1))

    def test_a_bad_value_is_refused_in_plain_words_and_changes_nothing(self):
        for value in ({"epssStaleAfterDays": 0}, {"defaultLikelihood": "Past"}, {"epssBands": {"veryHigh": 0.3, "high": 0.4, "medium": 0.02}}, {"surprise": 1}, [], "x"):
            with self.subTest(value=value):
                refused = self.put("/api/policy/sections/riskSettings", {"value": value})
                self.assertEqual(refused.status_code, 400)
                self.assertTrue(refused.json()["detail"])
        self.assertEqual(self.put("/api/policy/sections/riskSettings", {}).status_code, 400)
        self.assertEqual(self.policy()["version"], 1)

    def test_a_null_field_is_refused_by_both_ways_of_saving_and_changes_nothing(self):
        for name in ("epssStaleAfterDays", "epssBands", "defaultLikelihood", "exposureSteps", "mitigationSteps", "criticalityDefaults"):
            with self.subTest(name):
                section = self.put("/api/policy/sections/riskSettings", {"value": {name: None}})
                self.assertEqual(section.status_code, 400, section.text)
                self.assertTrue(section.json()["detail"])
                whole = self.save_policy(riskSettings={name: None})
                self.assertEqual(whole.status_code, 400, whole.text)
        self.assertEqual(self.policy()["version"], 1)
        self.assertEqual(self.get("/api/risk/settings").status_code, 200)

    def test_a_policy_stored_with_null_fields_does_not_break_the_risk_view_the_import_or_a_reassessment(self):
        # A policy saved before null was refused (or edited on disk): the risk endpoints, import and re-assessment must keep working on defaults.
        base = self.policy()
        damaged = {name: None for name in ("epssStaleAfterDays", "epssBands", "defaultLikelihood", "exposureSteps", "mitigationSteps", "criticalityDefaults")}
        self.store.save_settings({"policy": {**base, "riskSettings": damaged}}, actor="test")
        view = self.get("/api/risk/settings")
        self.assertEqual(view.status_code, 200, view.text)
        self.assertEqual(view.json()["effective"], view.json()["defaults"])
        run = imported(self)  # POST /api/import runs the whole enrichment on the stored policy
        risk = self.get(f"/api/audits/{run['auditId']}/risk")
        self.assertEqual(risk.status_code, 200, risk.text)
        self.assertEqual(self.get(f"/api/audits/{run['auditId']}").status_code, 200)
        self.assertEqual(self.get("/api/policy").status_code, 200)
        # saving a clean section over the damaged one repairs it
        fixed = self.put("/api/policy/sections/riskSettings", {"value": {"exposureSteps": 2}})
        self.assertEqual(fixed.status_code, 200, fixed.text)
        self.assertEqual(self.get("/api/risk/settings").json()["effective"]["exposureSteps"], 2)

    def test_the_rest_of_the_policy_is_kept_when_one_section_is_saved(self):
        self.save_policy(windowsPolicy={"passwordMinLength": 12}, notes="saqlanadi")
        self.put("/api/policy/sections/riskSettings", {"value": {"mitigationSteps": 0}})
        policy = self.policy()
        self.assertEqual((policy["windowsPolicy"], policy["notes"], policy["riskSettings"]), ({"passwordMinLength": 12}, "saqlanadi", {"mitigationSteps": 0}))

    def test_only_listed_sections_have_this_editor(self):
        self.assertEqual(self.put("/api/policy/sections/windowsPolicy", {"value": {}}).status_code, 404)
        self.assertEqual(self.put("/api/policy/sections/version", {"value": 9}).status_code, 404)
        self.assertEqual(self.put("/api/policy/sections/name", {"value": "x"}).status_code, 404)

    def test_a_changed_setting_lets_an_old_audit_be_reassessed_while_the_stored_result_stays_as_it_was(self):
        run = imported(self, severity="Past")
        stored = self.get(f"/api/audits/{run['auditId']}").json()
        refused = self.post(f"/api/audits/{run['auditId']}/reassessments", {"reason": "Hech narsa o‘zgarmadi, lekin sinab ko‘ramiz"})
        self.assertEqual(refused.status_code, 400)
        self.assertEqual(self.put("/api/policy/sections/riskSettings", {"value": {"defaultLikelihood": "Yuqori"}}).status_code, 200)
        made = self.post(f"/api/audits/{run['auditId']}/reassessments", {"reason": "Xavf dvigateli sozlamasi o‘zgargandan keyin"})
        self.assertEqual(made.status_code, 200, made.text)
        version = made.json()
        self.assertEqual(version["policyVersion"], 2)
        finding = version["findings"][stored["findings"][0]["id"]]
        self.assertEqual(finding["likelihood"], stored["findings"][0]["contextRisk"]["likelihood"] + 1)
        again = self.post(f"/api/audits/{run['auditId']}/reassessments", {"reason": "Yana shu holatda qayta baholash"})
        self.assertEqual(again.status_code, 400)
        after = self.get(f"/api/audits/{run['auditId']}").json()
        self.assertEqual(after["snapshotIntegrity"], stored["snapshotIntegrity"])
        self.assertEqual(after["findings"][0]["contextRisk"], stored["findings"][0]["contextRisk"])

    def test_a_category_default_criticality_reaches_the_current_view_and_is_labelled_as_a_default(self):
        run = imported(self, severity="Past")
        self.put("/api/policy/sections/riskSettings", {"value": {"criticalityDefaults": {"server": 4}}})
        view = self.get(f"/api/audits/{run['auditId']}/risk").json()
        device = view["devices"][0]
        self.assertEqual((device["criticality"]["level"], device["criticality"]["source"]), (4, "default"))
        item = view["findings"][run["findings"][0]["id"]]
        self.assertTrue(item["provisional"])
        self.assertIn("standart", next(factor for factor in item["factors"] if factor["id"] == "criticality")["text"])

    def test_viewers_can_read_the_settings_but_cannot_save_them(self):
        self.login_as("watcher", "viewer")
        self.assertEqual(self.get("/api/risk/settings").status_code, 200)
        self.assertEqual(self.put("/api/policy/sections/riskSettings", {"value": {"exposureSteps": 2}}).status_code, 403)


class SoftwareListsApiTests(SettingsApiCase):
    ENTRY = {"id": "tv", "list": "prohibited", "name": "TeamViewer*", "reason": "Masofaviy boshqaruv taqiqlangan"}

    def test_an_empty_state_is_served_with_the_labels_for_the_form(self):
        view = self.get("/api/policy/software-lists").json()
        self.assertEqual(view["value"], {"mode": "deny_only", "entries": []})
        self.assertEqual(view["summary"]["total"], 0)
        self.assertEqual(set(view["listLabels"]), {"allowed", "prohibited", "special"})
        self.assertEqual(view["platforms"], ["any", "windows", "linux"])

    def test_lists_are_saved_as_a_policy_version_and_normalised(self):
        value = {"mode": "deny_only", "entries": [{**self.ENTRY, "name": "  TeamViewer*  "}, {"id": "sp", "list": "special", "name": "AnyDesk", "reason": "Sinov davri",
                                                                                              "owner": "Axborot xavfsizligi", "expiresAt": "2027-06-30"}]}
        saved = self.put("/api/policy/sections/softwareLists", {"value": value, "changeReason": "Taqiqlangan va maxsus dasturlar kiritildi"})
        self.assertEqual(saved.status_code, 200, saved.text)
        stored = self.policy()["softwareLists"]
        self.assertEqual(stored["entries"][0]["name"], "TeamViewer*")
        self.assertEqual(stored["entries"][1]["expiresAt"], "2027-06-30")
        view = self.get("/api/policy/software-lists").json()
        self.assertEqual(view["summary"]["counts"], {"allowed": 0, "prohibited": 1, "special": 1})
        self.assertEqual(view["policyVersion"], 2)
        self.assertEqual(self.get("/api/policy/versions/2").json()["changes"][0]["path"], "softwareLists.entries")

    def test_bad_lists_are_refused_and_nothing_is_saved(self):
        bad = [{"entries": [{**self.ENTRY, "name": "a*b"}]}, {"mode": "allow_list", "entries": [self.ENTRY]}, {"entries": [{**self.ENTRY, "reason": ""}]},
               {"entries": [{"id": "x", "list": "special", "name": "A", "reason": "sabab bor", "owner": "Mas’ul"}]}, {"entries": [self.ENTRY, {**self.ENTRY, "name": "teamviewer*"}]},
               {"entries": "x"}, {"mode": "yes"}]
        for value in bad:
            with self.subTest(value=value):
                refused = self.put("/api/policy/sections/softwareLists", {"value": value})
                self.assertEqual(refused.status_code, 400)
                self.assertTrue(refused.json()["detail"])
        self.assertEqual(self.policy()["version"], 1)
        self.assertEqual(self.policy()["softwareLists"], {})

    def test_the_whole_policy_save_validates_the_lists_too(self):
        refused = self.save_policy(softwareLists={"entries": [{**self.ENTRY, "list": "maybe"}]})
        self.assertEqual(refused.status_code, 400)
        accepted = self.save_policy(softwareLists={"entries": [self.ENTRY]})
        self.assertEqual(accepted.status_code, 200, accepted.text)
        self.assertEqual(accepted.json()["softwareLists"]["entries"][0]["platform"], "any")
