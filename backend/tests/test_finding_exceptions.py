"""SET-12: exceptions with an object, a reason, an owner and an expiry. Expired ones stop applying, and reports show them."""
from __future__ import annotations

import json
import unittest
from copy import deepcopy
from datetime import datetime, timedelta, timezone

from backend.arkon import finding_exceptions as fx
from backend.tests.risk_fixtures import device as risk_device, finding as risk_finding, snapshot as risk_snapshot
from backend.tests.settings_fixtures import SettingsApiCase

NOW = datetime(2026, 12, 9, 12, 0, tzinfo=timezone.utc)


def day(offset):
    return (NOW + timedelta(days=offset)).date().isoformat()


def record(check="NET-07", device="192.0.2.10", expires=30, **extra):
    return {"id": extra.pop("id", "exc-1"), "object": {"checkId": check, "device": device, **({"port": extra.pop("port")} if "port" in extra else {})}, "reason": "Biznes qarori",
            "owner": "Axborot xavfsizligi", "expiresAt": day(expires), "createdAt": "2026-12-01T00:00:00Z", "createdBy": "admin", "revokedAt": None, "revokedBy": None,
            "revokeReason": None, **extra}


def finding(ident="f1", check="NET-07", ip="192.0.2.10", **extra):
    return {"id": ident, "checkId": check, "ip": ip, "device": "srv-1", "deviceId": "dev-1", "port": 3389, "title": "Ochiq port", "severity": "O‘rta", **extra}


class ValidationTests(unittest.TestCase):
    PAYLOAD = {"object": {"checkId": "NET-07", "device": "192.0.2.10"}, "reason": "Eski tizim almashtirilgunicha", "owner": "IT bo‘limi", "expiresAt": day(60)}

    def test_a_valid_exception_is_stored_with_who_and_when(self):
        value = fx.validate_new(self.PAYLOAD, actor="admin", now=NOW)
        self.assertEqual((value["createdBy"], value["createdAt"], value["revokedAt"]), ("admin", "2026-12-09T12:00:00Z", None))
        self.assertEqual(value["object"], {"checkId": "NET-07", "device": "192.0.2.10"})
        with_port = fx.validate_new({**self.PAYLOAD, "object": {**self.PAYLOAD["object"], "port": 445}}, actor="admin", now=NOW)
        self.assertEqual(with_port["object"]["port"], 445)
        wildcard = fx.validate_new({**self.PAYLOAD, "object": {"checkId": "NET-07", "device": "*"}}, actor="admin", now=NOW)
        self.assertEqual(wildcard["object"]["device"], "*")

    def test_bad_payloads_are_refused_with_a_plain_message(self):
        cases = {
            "not an object": [],
            "unknown field": {**self.PAYLOAD, "status": "ok"},
            "no object": {k: v for k, v in self.PAYLOAD.items() if k != "object"},
            "object extra field": {**self.PAYLOAD, "object": {**self.PAYLOAD["object"], "command": "x"}},
            "bad check id": {**self.PAYLOAD, "object": {"checkId": "NET 07!", "device": "x"}},
            "empty check id": {**self.PAYLOAD, "object": {"checkId": "", "device": "x"}},
            "no device": {**self.PAYLOAD, "object": {"checkId": "NET-07"}},
            "blank device": {**self.PAYLOAD, "object": {"checkId": "NET-07", "device": "  "}},
            "port zero": {**self.PAYLOAD, "object": {**self.PAYLOAD["object"], "port": 0}},
            "port text": {**self.PAYLOAD, "object": {**self.PAYLOAD["object"], "port": "80"}},
            "port bool": {**self.PAYLOAD, "object": {**self.PAYLOAD["object"], "port": True}},
            "short reason": {**self.PAYLOAD, "reason": "yo"},
            "long reason": {**self.PAYLOAD, "reason": "x" * 501},
            "control chars in reason": {**self.PAYLOAD, "reason": "sabab\x07bor"},
            "no owner": {**self.PAYLOAD, "owner": ""},
            "no expiry": {k: v for k, v in self.PAYLOAD.items() if k != "expiresAt"},
            "unreadable expiry": {**self.PAYLOAD, "expiresAt": "kelgusi oy"},
            "expiry in the past": {**self.PAYLOAD, "expiresAt": day(-1)},
            "expiry today but earlier": {**self.PAYLOAD, "expiresAt": "2026-12-09T11:00:00Z"},
            "expiry too far": {**self.PAYLOAD, "expiresAt": day(fx.MAX_DAYS + 5)},
        }
        for label, payload in cases.items():
            with self.subTest(label), self.assertRaises(ValueError) as caught:
                fx.validate_new(payload, actor="admin", now=NOW)
            self.assertTrue(str(caught.exception))

    def test_a_bare_date_is_valid_through_the_end_of_that_day(self):
        today = fx.validate_new({**self.PAYLOAD, "expiresAt": day(0)}, actor="admin", now=NOW)
        self.assertEqual(fx.state(today, NOW), "active")
        self.assertEqual(fx.state(today, NOW + timedelta(hours=12)), "expired")


class StateAndMatchTests(unittest.TestCase):
    def test_state_follows_the_clock_and_a_revocation(self):
        item = record(expires=1)
        self.assertEqual(fx.state(item, NOW), "active")
        self.assertEqual(fx.state(item, NOW + timedelta(days=2)), "expired")
        self.assertEqual(fx.state({**item, "revokedAt": "2026-12-09T00:00:00Z"}, NOW), "revoked")
        self.assertEqual(fx.state({**item, "expiresAt": "garbage"}, NOW), "expired")
        self.assertEqual(fx.state({}, NOW), "expired")
        self.assertEqual(fx.state(None, NOW), "expired")

    def test_matching_is_by_check_and_by_device_ip_name_or_id_and_optionally_by_port(self):
        item = record()
        self.assertTrue(fx.matches(item, finding()))
        self.assertFalse(fx.matches(item, finding(check="NET-01")))
        self.assertFalse(fx.matches(item, finding(ip="192.0.2.99")))
        for device in ("SRV-1", "dev-1", "203.0.113.9"):
            self.assertTrue(fx.matches(record(device=device), finding(ip="203.0.113.9")), device)
        self.assertTrue(fx.matches(record(device="*"), finding(ip="203.0.113.9")))
        self.assertTrue(fx.matches(record(port=3389), finding()))
        self.assertFalse(fx.matches(record(port=445), finding()))
        self.assertFalse(fx.matches(item, {"id": "x"}))
        self.assertFalse(fx.matches(item, "not a finding"))
        self.assertFalse(fx.matches({"object": "damaged"}, finding()))

    def test_a_similar_address_is_not_a_match(self):
        self.assertFalse(fx.matches(record(device="192.0.2.1"), finding(ip="192.0.2.10")))
        self.assertFalse(fx.matches(record(device="srv"), finding()))


class AnnotateTests(unittest.TestCase):
    def test_an_active_exception_marks_the_finding_and_an_expired_one_does_not_cover_it(self):
        items = [finding("a"), finding("b", check="NET-01")]
        before = deepcopy(items)
        fx.annotate(items, [record(id="exc-1", expires=10)], NOW)
        self.assertEqual(items[0]["exception"]["id"], "exc-1")
        self.assertNotIn("exceptionExpired", items[0])
        self.assertEqual({k: v for k, v in items[0].items() if k != "exception"}, before[0])  # nothing else changed: no outcome, no severity
        self.assertEqual(items[1], before[1])
        later = deepcopy(before)
        fx.annotate(later, [record(id="exc-1", expires=10)], NOW + timedelta(days=11))
        self.assertNotIn("exception", later[0])
        self.assertEqual(later[0]["exceptionExpired"]["id"], "exc-1")

    def test_a_revoked_exception_leaves_no_mark_and_marks_are_recomputed_not_kept(self):
        items = [finding()]
        fx.annotate(items, [record(revokedAt="2026-12-05T00:00:00Z")], NOW)
        self.assertNotIn("exception", items[0])
        self.assertNotIn("exceptionExpired", items[0])
        fx.annotate(items, [record()], NOW)
        self.assertIn("exception", items[0])
        fx.annotate(items, [], NOW)
        self.assertNotIn("exception", items[0])

    def test_when_several_apply_the_active_one_wins_over_an_expired_one(self):
        items = [finding()]
        fx.annotate(items, [record(id="old", expires=-5), record(id="new", expires=40)], NOW)
        self.assertEqual(items[0]["exception"]["id"], "new")
        self.assertNotIn("exceptionExpired", items[0])
        others = [finding()]
        fx.annotate(others, [record(id="old", expires=-5), record(id="older", expires=-50)], NOW)
        self.assertEqual(others[0]["exceptionExpired"]["id"], "old")

    def test_damaged_records_and_findings_do_not_break_the_overlay(self):
        items = [finding(), "x", None, {}]
        fx.annotate(items, [record(), {"id": "bad"}, "x", None, {"object": None}], NOW)
        self.assertIn("exception", items[0])

    def test_report_rows_list_every_exception_with_what_it_covers(self):
        rows = fx.report_rows([finding("a"), finding("b", check="NET-01")],
                              [record(id="exc-1"), record(id="exc-2", expires=-3), record(id="exc-3", revokedAt="2026-12-01T00:00:00Z"), record(id="exc-4", check="X-1")], NOW)
        by_id = {row["id"]: row for row in rows}
        self.assertEqual((by_id["exc-1"]["state"], by_id["exc-1"]["findingIds"], by_id["exc-1"]["applies"]), ("active", ["a"], True))
        self.assertEqual((by_id["exc-2"]["state"], by_id["exc-2"]["findingCount"], by_id["exc-2"]["applies"]), ("expired", 1, False))
        self.assertEqual((by_id["exc-3"]["state"], by_id["exc-3"]["findingIds"]), ("revoked", []))
        self.assertEqual(by_id["exc-4"]["findingCount"], 0)


class ExceptionApiTests(SettingsApiCase):
    PAYLOAD = {"object": {"checkId": "WIN-TEST", "device": "192.0.2.4"}, "reason": "Eski tizim almashtirilgunicha", "owner": "IT bo‘limi"}

    def make(self, **extra):
        value = {**self.PAYLOAD, "expiresAt": (datetime.now(timezone.utc) + timedelta(days=60)).date().isoformat(), **extra}
        return self.post("/api/exceptions", value)

    def imported_with_check(self):
        """A finished audit with one finding of check WIN-TEST on 192.0.2.4, stored the way the engine stores a result (an import does not keep check ids)."""
        snap = risk_snapshot(findings=[risk_finding("f-1", "Yuqori")], devices=[risk_device()], auditId="audit-exc-1")
        saved = self.store.save_run(snap, actor="admin")
        return {"auditId": saved["auditId"]}

    def expire(self, ident):
        stored = self.store._get("exception", ident)
        stored["expiresAt"] = (datetime.now(timezone.utc) - timedelta(days=1)).date().isoformat()
        self.store._put("exception", ident, stored)
        self.store._db.commit()

    def test_an_administrator_records_an_exception_and_it_is_listed_with_its_state(self):
        made = self.make()
        self.assertEqual(made.status_code, 200, made.text)
        item = made.json()
        self.assertEqual((item["state"], item["createdBy"], item["owner"]), ("active", "admin", "IT bo‘limi"))
        self.assertTrue(item["id"].startswith("exc-"))
        listed = self.get("/api/exceptions").json()
        self.assertEqual([entry["id"] for entry in listed["items"]], [item["id"]])
        self.assertEqual(listed["maxDays"], fx.MAX_DAYS)
        events = [event for event in self.store.list_events() if event["action"] == "exception.created"]
        self.assertEqual(len(events), 1)
        self.assertNotIn("Eski tizim", json.dumps(events))  # the free text stays out of the event log

    def test_bad_requests_are_refused_and_nothing_is_stored(self):
        for extra in ({"expiresAt": "2020-01-01"}, {"expiresAt": "x"}, {"owner": ""}, {"reason": "yo"}, {"object": {"checkId": "a b", "device": "x"}}, {"surprise": 1}):
            with self.subTest(extra=extra):
                self.assertEqual(self.make(**extra).status_code, 400)
        self.assertEqual(self.get("/api/exceptions").json()["items"], [])

    def test_roles(self):
        made = self.make().json()
        self.login_as("auditor1", "auditor")
        self.assertEqual(self.make().status_code, 403)
        self.assertEqual(self.get("/api/exceptions").status_code, 200)
        revoked = self.post(f"/api/exceptions/{made['id']}/revoke", {"reason": "Auditor tekshiruvidan keyin bekor qilindi"})
        self.assertEqual(revoked.status_code, 200, revoked.text)
        self.assertEqual(revoked.json()["state"], "revoked")
        self.login_admin()
        self.login_as("viewer1", "viewer")
        self.assertEqual(self.make().status_code, 403)
        self.assertEqual(self.post(f"/api/exceptions/{made['id']}/revoke", {"reason": "Kuzatuvchi bekor qila olmaydi"}).status_code, 403)

    def test_revoking_needs_a_reason_and_works_once(self):
        made = self.make().json()
        self.assertEqual(self.post(f"/api/exceptions/{made['id']}/revoke", {"reason": "yo"}).status_code, 400)
        self.assertEqual(self.post(f"/api/exceptions/{made['id']}/revoke", {"reason": "Endi kerak emas, tizim almashtirildi"}).status_code, 200)
        self.assertEqual(self.post(f"/api/exceptions/{made['id']}/revoke", {"reason": "Yana bekor qilish urinishi"}).status_code, 400)
        self.assertEqual(self.post("/api/exceptions/exc-yoq/revoke", {"reason": "Mavjud bo‘lmagan istisno"}).status_code, 404)
        self.assertEqual(self.get("/api/exceptions").json()["items"][0]["state"], "revoked")

    def test_an_active_exception_marks_the_audit_findings_without_changing_the_stored_audit(self):
        run = self.imported_with_check()
        before = self.get(f"/api/audits/{run['auditId']}").json()
        self.assertEqual(before["findings"][0]["checkId"], "WIN-TEST")
        self.assertNotIn("exception", before["findings"][0])
        made = self.make().json()
        after = self.get(f"/api/audits/{run['auditId']}").json()
        self.assertEqual(after["findings"][0]["exception"]["id"], made["id"])
        self.assertEqual(after["snapshotIntegrity"], before["snapshotIntegrity"])
        plain = {key: value for key, value in after["findings"][0].items() if key != "exception"}
        self.assertEqual(plain, before["findings"][0])  # severity and outcome are untouched: an exception is not a pass
        listed = self.get("/api/findings").json()["items"]
        self.assertEqual(listed[0]["exception"]["id"], made["id"])

    def test_an_expired_exception_stops_applying_and_the_finding_is_an_ordinary_finding_again(self):
        run = self.imported_with_check()
        made = self.make().json()
        self.expire(made["id"])
        finding = self.get(f"/api/audits/{run['auditId']}").json()["findings"][0]
        self.assertNotIn("exception", finding)
        self.assertEqual(finding["exceptionExpired"]["id"], made["id"])
        self.assertEqual(self.get("/api/exceptions").json()["items"][0]["state"], "expired")

    def test_a_revoked_exception_stops_applying_at_once(self):
        run = self.imported_with_check()
        made = self.make().json()
        self.post(f"/api/exceptions/{made['id']}/revoke", {"reason": "Qaror bekor qilindi, tizim yangilandi"})
        finding = self.get(f"/api/audits/{run['auditId']}").json()["findings"][0]
        self.assertNotIn("exception", finding)
        self.assertNotIn("exceptionExpired", finding)

    def test_an_exception_for_another_check_or_device_covers_nothing(self):
        run = self.imported_with_check()
        self.make(object={"checkId": "LAB-002", "device": "192.0.2.4"})
        self.make(object={"checkId": "WIN-TEST", "device": "192.0.2.99"})
        self.assertNotIn("exception", self.get(f"/api/audits/{run['auditId']}").json()["findings"][0])

    def test_reports_list_exceptions_with_their_state_and_the_findings_they_cover(self):
        run = self.imported_with_check()
        plain = self.get(f"/api/audits/{run['auditId']}/report?format=json&type=technical").json()["snapshotSha256"]
        active = self.make().json()
        html = self.get(f"/api/audits/{run['auditId']}/report?format=html&type=technical")
        self.assertEqual(html.status_code, 200)
        text = html.text
        self.assertIn("Istisnolar", text)
        self.assertIn(active["id"], text)
        self.assertIn("Amalda", text)
        self.assertIn("istisno " + active["id"], text)  # the finding row itself says it is covered
        self.assertIn("topilmani o‘chirmaydi", text)
        report = self.get(f"/api/audits/{run['auditId']}/report?format=json&type=technical").json()
        self.assertEqual(report["snapshotSha256"], plain)  # the overlay is not part of the snapshot hash: the same audit has the same hash with and without an exception
        self.expire(active["id"])
        later = self.get(f"/api/audits/{run['auditId']}/report?format=html&type=technical").text
        self.assertIn("Muddati tugagan", later)
        self.assertIn("istisno muddati tugagan", later)
        self.assertIn("oddiy topilma sifatida", later)
        csv_text = self.get(f"/api/audits/{run['auditId']}/report?format=csv&type=management").content.decode("utf-8-sig")
        self.assertIn("Istisnolar", csv_text)

    def test_reports_without_exceptions_have_no_exception_table(self):
        run = self.imported_with_check()
        self.assertNotIn("Istisnolar", self.get(f"/api/audits/{run['auditId']}/report?format=html&type=technical").text)


if __name__ == "__main__":
    unittest.main()
