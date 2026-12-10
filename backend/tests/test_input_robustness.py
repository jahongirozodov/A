"""Whole-product regression: malformed input is a client error with a reason, never an HTTP 500.

The final regression pass fuzzed every write route of the local API with bodies that are not objects, broken JSON, ``NaN``/``Infinity``, huge numbers,
lone surrogates, very deep nesting and values of the wrong type (a list or an object where text is expected), and it fed damaged files to the import
readers. The cases below are the ones that used to fail (an unhashable value in a ``in {...}`` test, a scope that was not text, retention days that
were ``null`` or text, a spreadsheet without a workbook part, a CSV whose first row was damaged, a body nested so deeply that it exhausted the stack and
came back as a conflict) plus a sweep over every write route so a new route cannot silently skip the rule.

Nothing here touches a network: the audit start uses the loopback address only and is refused or never reached by the cases that matter."""
import base64
import io
import json
import sys
import tempfile
import unittest
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from fastapi.testclient import TestClient
from arkon.api import MAX_JSON_DEPTH, create_app, json_depth
from arkon.imports import parse_import
from arkon.scope import _tokens

# Routes whose normal effect would end the test itself (the session) or replace the store; they are exercised by their own tests.
SKIPPED_ROUTES = {"/api/logout", "/api/restore"}
CLIENT_ERRORS = {400, 401, 403, 404, 409, 415, 422, 429}


def nested(depth, leaf=1):
    value = leaf
    for _ in range(depth):
        value = [value]
    return value


def deep_object_text(depth):
    return '{"a":' * depth + "1" + "}" * depth


RAW_BODIES = [
    b"", b"{", b"[", b"null", b"[]", b"123", b'"text"', b"{'a':1}", b'{"a":NaN}', b'{"a":Infinity}', b'{"a":-Infinity}', b'{"a":1e999}',
    b'{"a":123456789012345678901234567890}', b'{"a":"\\ud800"}', b'{"a":"\\udc00x"}', b"\xff\xfe\x00", b'{"a":"\\u0000"}',
    ("[" * 5000 + "]" * 5000).encode(), deep_object_text(5000).encode(), ("[" * 200 + "]" * 200).encode(),
    ('{"x":' + "[" * 200 + "]" * 200 + "}").encode(),
]


class ApiCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.app = create_app(self.tmp.name, allow_test_host=True)
        self.client = TestClient(self.app, raise_server_exceptions=False)
        self.client.__enter__()
        self.addCleanup(self.client.__exit__, None, None, None)
        csrf = self.client.get("/api/bootstrap").json()["csrf"]
        response = self.client.post("/api/setup", json={"username": "admin", "password": "Test-password-42!"}, headers={"X-CSRF-Token": csrf})
        self.assertEqual(response.status_code, 200, response.text)
        self.csrf = response.json()["csrf"]

    def send(self, method, path, value=None, raw=None):
        headers = {"X-CSRF-Token": self.csrf, "Content-Type": "application/json"}
        if raw is not None:
            return self.client.request(method, path, content=raw, headers=headers)
        return self.client.request(method, path, content=json.dumps(value, allow_nan=True), headers=headers)

    def imported_audit(self):
        payload = {"devices": [{"ip": "192.0.2.10", "name": "dev", "services": [{"port": 80, "name": "HTTP"}]}],
                   "findings": [{"id": "f1", "ip": "192.0.2.10", "title": "t", "severity": "Yuqori"}]}
        response = self.send("POST", "/api/import", {"filename": "lab.json", "contentBase64": base64.b64encode(json.dumps(payload).encode()).decode()})
        self.assertEqual(response.status_code, 200, response.text)
        return response.json()

    def assertClientError(self, response, what):
        self.assertLess(response.status_code, 500, f"{what}: {response.status_code} {response.text[:160]}")
        self.assertNotIn("recursion", response.text.lower(), what)
        self.assertIn(response.status_code, CLIENT_ERRORS | {200}, what)


class WriteRouteSweepTests(ApiCase):
    def test_every_write_route_answers_a_malformed_body_with_a_client_error(self):
        audit = self.imported_audit()
        ident, finding = audit["auditId"], audit["findings"][0]["id"]
        copy = self.send("POST", f"/api/audits/{ident}/report-copies", {"type": "technical", "format": "json"}).json()["id"]
        self.send("POST", "/api/vault", {"id": "cred-one", "kind": "ssh", "scope": "192.0.2.10", "username": "auditor", "password": "never-shown-1"})
        substitutes = {"ident": ident, "audit_id": ident, "finding_id": finding, "cid": copy}
        routes = []
        for route in self.app.routes:
            for method in sorted(getattr(route, "methods", None) or ()):
                if method in {"POST", "PUT", "PATCH", "DELETE"} and route.path not in SKIPPED_ROUTES and route.path.startswith("/api/"):
                    routes.append((method, route.path))
        self.assertGreater(len(routes), 40, "the sweep must see the write routes of the API")
        for method, template in routes:
            path = template
            for name, value in substitutes.items():
                path = path.replace("{" + name + "}", value)
            path = path.replace("{kind}", "device").replace("{number}", "1").replace("{version}", "1").replace("{name}", "policy")
            path = path.replace("{key}", "k").replace("{asset_id}", "a").replace("{device_id}", "d")
            if template.startswith(("/api/vault/", "/api/users/")) or template == "/api/password":
                continue  # destructive on the session owner; covered by the account tests
            for raw in RAW_BODIES:
                with self.subTest(route=f"{method} {template}", body=raw[:40]):
                    self.assertClientError(self.send(method, path, raw=raw), f"{method} {template} {raw[:40]!r}")

    def test_a_body_nested_deeper_than_the_limit_is_refused_before_anything_reads_it(self):
        self.assertEqual(json_depth({"a": [1, {"b": []}]}), 4)
        self.assertEqual(json_depth(nested(MAX_JSON_DEPTH)), MAX_JSON_DEPTH)
        self.assertGreater(json_depth(nested(MAX_JSON_DEPTH + 1)), MAX_JSON_DEPTH)
        self.assertGreater(json_depth(nested(100000)), MAX_JSON_DEPTH, "the measure itself must not recurse")
        for path in ("/api/policy", "/api/settings", "/api/compliance", "/api/report-template"):
            with self.subTest(path=path):
                response = self.send("PUT", path, {"value": nested(MAX_JSON_DEPTH + 5)})
                self.assertEqual(response.status_code, 400, response.text)
                self.assertNotIn("recursion", response.text.lower())

    def test_a_normal_body_is_not_touched_by_the_depth_limit(self):
        policy = self.client.get("/api/policy").json()
        saved = self.client.put("/api/policy", json=policy, headers={"X-CSRF-Token": self.csrf})
        self.assertEqual(saved.status_code, 200, saved.text)


class WrongTypeTests(ApiCase):
    """A value of the wrong type (a list or object where text is expected) is a 400 with a reason, never an unhandled error."""

    UNHASHABLE = ([], {}, [1], {"a": 1}, [[]])
    NOT_TEXT = (None, True, -1, 0, 1.5, 10 ** 30, float("nan"), float("inf"), [], {}, ["a"], {"a": 1})

    def test_the_control_action_must_be_text(self):
        ident = self.imported_audit()["auditId"]
        for action in self.UNHASHABLE + (None, 1, True):
            with self.subTest(action=action):
                response = self.send("POST", f"/api/audits/{ident}/control", {"action": action})
                self.assertEqual(response.status_code, 400, response.text)

    def test_the_report_type_and_format_must_be_text(self):
        ident = self.imported_audit()["auditId"]
        for key in ("type", "format"):
            for value in self.UNHASHABLE + (None, 1, True):
                with self.subTest(key=key, value=value):
                    body = {"type": "technical", "format": "json", **{key: value}}
                    response = self.send("POST", f"/api/audits/{ident}/report-copies", body)
                    self.assertEqual(response.status_code, 400, response.text)

    def test_the_import_scope_must_be_text_or_a_list_of_text(self):
        blob = base64.b64encode(json.dumps({"devices": [{"ip": "192.0.2.10"}]}).encode()).decode()
        for scope in (True, 5, 1.5, {"a": 1}, float("nan")):
            with self.subTest(scope=scope):
                response = self.send("POST", "/api/import", {"filename": "a.json", "contentBase64": blob, "scope": scope})
                self.assertEqual(response.status_code, 400, response.text)
        ok = self.send("POST", "/api/import", {"filename": "a.json", "contentBase64": blob, "scope": ["192.0.2.0/24"]})
        self.assertEqual(ok.status_code, 200, ok.text)

    def test_retention_days_must_be_whole_numbers_in_range(self):
        for key in ("auditDays", "evidenceDays"):
            for value in (None, "x", "30", True, 1.5, -1, 0, 10 ** 9, [], {}, float("nan")):
                if value is None:
                    continue  # an absent period means "the saved period"; null is treated as absent
                with self.subTest(key=key, value=value):
                    response = self.send("POST", "/api/retention/archive", {key: value})
                    self.assertEqual(response.status_code, 400, response.text)
            response = self.send("POST", "/api/retention/archive", {key: None})
            self.assertLess(response.status_code, 500, response.text)

    def test_audit_start_fields_of_the_wrong_type_never_start_work_or_fail(self):
        expires = (datetime.now(timezone.utc) + timedelta(minutes=5)).isoformat()
        base = {"scope": "127.0.0.1", "ports": [1], "timeoutMs": 200, "concurrency": 1, "authorization": {"confirmed": True, "expiresAt": expires}}
        # An empty list of exclusions or credentials and an empty confirmation mean "none chosen": those start the audit as they always did.
        def none_chosen(key, value):
            if key == "safeConfirmation":
                return value is None or value == {} or (value == 0 and not isinstance(value, bool))
            return key in {"exclusions", "credentialIds"} and (value is None or value == [])

        for key in ("scope", "ports", "timeoutMs", "concurrency", "maxHosts", "exclusions", "credentialIds", "authorization", "collectorTimeoutMs", "safeConfirmation"):
            for value in self.NOT_TEXT:
                if none_chosen(key, value):
                    continue
                with self.subTest(key=key, value=value):
                    response = self.send("POST", "/api/audits", {**base, key: value})
                    self.assertLess(response.status_code, 500, response.text)
                    self.assertNotEqual(response.status_code, 200, f"{key}={value!r} must not start an audit")
        self.assertEqual(self.client.get("/api/audits").json()["items"], [])

    def test_a_scope_that_is_not_text_is_refused_by_the_scope_reader(self):
        for value in (True, 5, 1.5, None, {"a": 1}, b"192.0.2.1"):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    _tokens(value)
        self.assertEqual(_tokens("192.0.2.1, 192.0.2.2"), ["192.0.2.1", "192.0.2.2"])
        self.assertEqual(_tokens(["192.0.2.1", "192.0.2.0/30"]), ["192.0.2.1", "192.0.2.0/30"])


def workbook_bytes(members):
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w") as archive:
        for name, content in members.items():
            archive.writestr(name, content)
    return stream.getvalue()


class DamagedFileTests(unittest.TestCase):
    """A file that cannot be read is a ValueError with a plain reason; nothing else may escape the import readers."""

    def refused(self, name, blob, scope=None):
        with self.assertRaises(ValueError) as caught:
            parse_import(name, blob, scope)
        return str(caught.exception)

    def test_a_spreadsheet_without_a_workbook_part_is_refused(self):
        self.assertIn("XLSX", self.refused("a.xlsx", workbook_bytes({"[Content_Types].xml": "<Types/>"})))
        self.assertIn("XLSX", self.refused("a.xlsx", workbook_bytes({"xl/workbook.xml": "<a>", "xl/worksheets/sheet1.xml": "<b>"})))
        self.assertIn("XLSX", self.refused("a.xlsx", b"PK\x03\x04 not really a zip"))

    def test_a_csv_whose_first_row_is_damaged_is_refused(self):
        # A bare carriage return inside an unquoted field of the very first row used to escape as csv.Error.
        self.assertIn("CSV", self.refused("a.csv", b"IPAddress,Hardware\rAddress,State\n192.0.2.1,aa-bb-cc-dd-ee-ff,Reachable\n"))
        self.assertIn("CSV", self.refused("a.csv", b"ip,na\rme\n192.0.2.1,a\n"))

    def test_deeply_nested_json_files_and_broken_xml_are_refused(self):
        deep = ("[" * 5000 + "]" * 5000).encode()
        self.refused("a.json", deep)
        self.refused("a.json", b'{"devices":' + b"[" * 2000 + b"]" * 2000 + b"}")
        self.refused("a.xml", b"<nmaprun><host>")
        self.refused("a.json", b'{"devices":[{"ip":"192.0.2.1","services":[{"port":NaN}]}]}')

    def test_a_valid_small_file_of_each_kind_is_still_read(self):
        accepted = parse_import("a.csv", b"ip,name\n192.0.2.1,a\n", None)
        self.assertEqual([item["ip"] for item in accepted["devices"]], ["192.0.2.1"])
        accepted = parse_import("a.txt", b"192.0.2.1\n# comment\n192.0.2.2\n", None)
        self.assertEqual([item["ip"] for item in accepted["devices"]], ["192.0.2.1", "192.0.2.2"])


if __name__ == "__main__":
    unittest.main()
