"""REP-17: credentials are never in a report; IP addresses, device names and account names can be masked; the hashes still name the real audit."""
from __future__ import annotations

import hashlib
import io
import json
import unittest
import zipfile
from copy import deepcopy
from unittest.mock import patch

from reportlab.platypus import Paragraph

from backend.arkon import report_masking as masking
from backend.arkon.reports import FORMATS, render_report, render_with_info
from backend.tests.settings_fixtures import SettingsApiCase
from backend.tests.test_report_template import snapshot as base_snapshot

SECRET = "Sirli-parol-9981"
TOKEN = "tok_live_ABCDEF123456"


def audit():
    """An audit with addresses, a device name and an account name in several places, and a credential that must never reach any report."""
    value = deepcopy(base_snapshot())
    value["devices"].append({"id": "host-2", "ip": "192.0.2.77", "name": "buxgalteriya-pc", "type": "Workstation", "status": "checked", "source": "network", "services": [], "checks": [], "findings": []})
    value["devices"][0]["name"] = "fayl-server"
    value["devices"][0]["inventory"] = {"lastUser": "Aliyev.B", "gateway": "192.0.2.1"}
    value["findings"][0]["evidence"] = "fayl-server (192.0.2.4) javobi: foydalanuvchi Aliyev.B, shlyuz 192.0.2.1, ikkinchi qurilma 192.0.2.77"
    value["findings"][0]["username"] = "Aliyev.B"
    value["devices"][0]["credential"] = {"username": "svc-audit", "password": SECRET, "token": TOKEN}
    value["devices"][0]["connection"] = {"method": "ssh", "password": SECRET, "privateKey": "-----BEGIN KEY-----abc"}
    return value


def everything(content, fmt):
    """All the text a report file carries, so that a value can be searched for in every format (PDF text is checked through the paragraph strings elsewhere)."""
    if fmt in {"docx", "xlsx"}:
        with zipfile.ZipFile(io.BytesIO(content)) as archive:
            return "\n".join(archive.read(name).decode("utf-8", "replace") for name in archive.namelist() if name.endswith((".xml", ".rels")))
    if fmt in {"pdf", "png"}:
        return ""
    return content.decode("utf-8-sig", "replace")


class CredentialTests(unittest.TestCase):
    def test_a_credential_in_the_data_never_reaches_any_report_format(self):
        for fmt in FORMATS:
            for kind in ("technical", "management"):
                with self.subTest(fmt=fmt, kind=kind):
                    content = render_report(audit(), fmt, {"reportType": kind})[0]
                    text = everything(content, fmt)
                    for forbidden in (SECRET, TOKEN, "BEGIN KEY"):
                        self.assertNotIn(forbidden, text)
                        self.assertNotIn(forbidden.encode(), content, "not even as raw bytes")

    def test_the_credential_fields_are_replaced_not_dropped_so_the_reader_sees_something_was_removed(self):
        document = json.loads(render_report(audit(), "json", {"reportType": "technical"})[0])
        device = document["snapshot"]["devices"][0]
        self.assertEqual(device["credential"]["password"], masking.REDACTED)
        self.assertEqual(device["credential"]["token"], masking.REDACTED)
        self.assertEqual(device["connection"]["privateKey"], masking.REDACTED)
        self.assertEqual(device["connection"]["method"], "ssh", "a field that is not a credential stays")
        self.assertIn("Hisobotda hisob ma’lumoti", json.dumps(document["masking"], ensure_ascii=False))

    def test_scrub_leaves_empty_values_and_other_fields_alone(self):
        value = {"password": "", "token": None, "note": "ok", "nested": [{"password": "x", "name": "n"}]}
        result = masking.scrub(value)
        self.assertEqual(result["password"], "")
        self.assertIsNone(result["token"])
        self.assertEqual(result["nested"][0], {"password": masking.REDACTED, "name": "n"})
        self.assertEqual(value["nested"][0]["password"], "x", "the original is not changed")


class MaskingTests(unittest.TestCase):
    def masked(self, fmt="json", **options):
        return render_report(audit(), fmt, {"reportType": "technical", "masking": options})[0]

    def test_nothing_is_masked_unless_asked(self):
        text = self.masked("html").decode()
        self.assertIn("192.0.2.4", text)
        self.assertIn("fayl-server", text)
        self.assertNotIn("IP-001", text)
        info = render_with_info(audit(), "json", {"reportType": "technical"})[3]
        self.assertIsNone(info["maskedDataSha256"])
        self.assertEqual(info["masking"]["counts"], {"ip": 0, "hostname": 0, "username": 0})

    def test_ip_addresses_are_replaced_everywhere_by_the_same_pseudonym(self):
        for fmt in ("html", "csv", "json", "svg"):
            with self.subTest(fmt=fmt):
                text = self.masked(fmt, ip=True).decode("utf-8-sig")
                self.assertNotRegex(text.replace("192.0.2.0/24", ""), r"\b192\.0\.2\.(4|77|1)\b")
                self.assertIn("IP-", text)
        document = json.loads(self.masked("json", ip=True))
        devices = {device["name"]: device["ip"] for device in document["snapshot"]["devices"]}
        self.assertTrue(all(value.startswith("IP-") for value in devices.values()))
        self.assertNotEqual(devices["fayl-server"], devices["buxgalteriya-pc"], "two addresses are never given one pseudonym")
        evidence = document["snapshot"]["findings"][0]["evidence"]
        self.assertIn(devices["fayl-server"], evidence, "the same address has the same pseudonym in the evidence text and in the device record")
        self.assertIn(devices["buxgalteriya-pc"], evidence)

    def test_device_names_and_account_names_are_replaced_when_asked(self):
        document = json.loads(self.masked("json", hostname=True, username=True))
        text = json.dumps(document["snapshot"], ensure_ascii=False)
        for real in ("fayl-server", "buxgalteriya-pc", "Aliyev.B", "svc-audit"):
            self.assertNotIn(real, text)
        self.assertRegex(text, r"HOST-00[12]")
        self.assertRegex(text, r"USER-00[12]")
        self.assertIn("192.0.2.4", text, "addresses stay unless ip masking is on")

    def test_each_option_works_alone(self):
        only_ip = json.dumps(json.loads(self.masked("json", ip=True))["snapshot"], ensure_ascii=False)
        self.assertIn("fayl-server", only_ip)
        self.assertIn("Aliyev.B", only_ip)
        only_host = json.dumps(json.loads(self.masked("json", hostname=True))["snapshot"], ensure_ascii=False)
        self.assertNotIn("fayl-server", only_host)
        self.assertIn("192.0.2.4", only_host)
        self.assertIn("Aliyev.B", only_host)

    def test_the_pseudonyms_are_the_same_every_time_so_two_reports_of_one_audit_agree(self):
        first = json.loads(self.masked("json", ip=True, hostname=True, username=True))["snapshot"]
        second = json.loads(self.masked("json", ip=True, hostname=True, username=True))["snapshot"]
        self.assertEqual(first, second)

    def test_the_mapping_from_real_values_to_pseudonyms_is_not_in_the_report(self):
        text = self.masked("json", ip=True, hostname=True, username=True).decode()
        document = json.loads(text)
        self.assertEqual(set(document["masking"]), {"ip", "hostname", "username", "counts", "credentials"})
        self.assertIsInstance(document["masking"]["counts"]["ip"], int)
        for real in ("192.0.2.77", "buxgalteriya-pc", "Aliyev.B"):
            self.assertNotIn(real, text)

    def test_the_report_says_what_was_masked_and_what_masking_cannot_promise(self):
        html = self.masked("html", ip=True).decode()
        self.assertIn("Niqoblangan hisobot: IP-manzillar", html)
        self.assertIn("erkin matn ichida faqat shunday topilgan nomlar almashtiriladi", html)
        self.assertIn("SHA-256 qiymatlari niqoblanmagan audit nusxasiga tegishli", html)

    def test_the_hashes_name_the_real_audit_and_the_masked_data_has_its_own_hash(self):
        plain = render_with_info(audit(), "json", {"reportType": "technical"})[3]
        masked = render_with_info(audit(), "json", {"reportType": "technical", "masking": {"ip": True}})[3]
        self.assertEqual(plain["snapshotSha256"], masked["snapshotSha256"])
        self.assertEqual(plain["reportDataSha256"], masked["reportDataSha256"])
        self.assertRegex(masked["maskedDataSha256"], r"^[0-9a-f]{64}$")
        other = render_with_info(audit(), "json", {"reportType": "technical", "masking": {"hostname": True}})[3]
        self.assertNotEqual(masked["maskedDataSha256"], other["maskedDataSha256"])
        self.assertEqual(masked["masking"]["counts"]["ip"], 4)

    def test_the_name_of_a_service_or_a_product_is_not_taken_for_a_host_name(self):
        info = render_with_info(audit(), "json", {"reportType": "technical", "masking": {"hostname": True}})[3]
        self.assertEqual(info["masking"]["counts"]["hostname"], 2, "only the two devices; the service called https stays")
        text = render_report(audit(), "json", {"reportType": "technical", "masking": {"hostname": True}})[0].decode()
        self.assertIn('"name": "https"', text)

    def test_a_name_that_is_too_short_or_looks_like_an_address_is_not_taken_for_a_device_name(self):
        value = audit()
        value["devices"][1]["name"] = "ab"
        text = json.dumps(json.loads(render_report(value, "json", {"reportType": "technical", "masking": {"hostname": True}})[0])["snapshot"], ensure_ascii=False)
        self.assertIn('"name": "ab"', text, "two letters would damage ordinary words")
        value["devices"][1]["name"] = "192.0.2.77"
        info = render_with_info(value, "json", {"reportType": "technical", "masking": {"hostname": True}})[3]
        self.assertEqual(info["masking"]["counts"]["hostname"], 1)

    def test_pdf_and_docx_are_masked_too(self):
        docx = render_report(audit(), "docx", {"reportType": "technical", "masking": {"ip": True, "hostname": True}})[0]
        text = everything(docx, "docx")
        self.assertNotIn("buxgalteriya-pc", text)
        self.assertNotRegex(text, r"\b192\.0\.2\.(4|77|1)\b")
        self.assertIn("HOST-", text)
        xlsx = everything(render_report(audit(), "xlsx", {"reportType": "technical", "masking": {"ip": True}})[0], "xlsx")
        self.assertNotRegex(xlsx, r"\b192\.0\.2\.(4|77|1)\b")
        seen = []
        original = Paragraph.__init__

        def spy(this, text, *args, **kwargs):
            seen.append(text)
            return original(this, text, *args, **kwargs)

        with patch.object(Paragraph, "__init__", spy):
            self.assertTrue(render_report(audit(), "pdf", {"reportType": "technical", "masking": {"ip": True, "hostname": True, "username": True}})[0].startswith(b"%PDF"))
        joined = " ".join(seen)
        self.assertNotRegex(joined, r"\b192\.0\.2\.(4|77|1)\b")
        self.assertNotIn("Aliyev.B", joined)
        self.assertIn("IP-", joined)


class MaskingApiTests(SettingsApiCase):
    def test_the_option_comes_from_the_request_or_the_template_and_a_stored_copy_records_it(self):
        self.store.save_run({**audit(), "findingWorkflow": {}}, actor="test")
        ident = audit()["auditId"]
        plain = self.get(f"/api/audits/{ident}/report?type=technical&format=json")
        self.assertEqual(plain.status_code, 200, plain.text)
        self.assertIn("192.0.2.77", plain.text)
        masked = self.get(f"/api/audits/{ident}/report?type=technical&format=json&mask=ip,username")
        self.assertEqual(masked.status_code, 200, masked.text)
        self.assertNotIn("192.0.2.77", masked.text)
        self.assertNotIn("Aliyev.B", masked.text)
        self.assertEqual(masked.headers["X-Content-SHA256"], hashlib.sha256(masked.content).hexdigest())
        copies = self.get(f"/api/audits/{ident}/report-copies").json()["items"]
        recorded = [item for item in copies if item["masking"]["ip"]]
        self.assertEqual(len(recorded), 1)
        self.assertTrue(recorded[0]["masking"]["username"])
        self.assertFalse(recorded[0]["masking"]["hostname"])
        self.assertGreater(recorded[0]["masking"]["counts"]["ip"], 0)
        self.assertEqual(recorded[0]["source"]["snapshotSha256"], json.loads(plain.text)["snapshotSha256"])
        bad = self.get(f"/api/audits/{ident}/report?type=technical&format=json&mask=password")
        self.assertEqual(bad.status_code, 400, bad.text)
        self.assertEqual(self.put("/api/report-template", {"masking": {"ip": True}}).status_code, 200)
        by_template = self.get(f"/api/audits/{ident}/report?type=technical&format=json")
        self.assertNotIn("192.0.2.77", by_template.text)
        switched_off = self.get(f"/api/audits/{ident}/report?type=technical&format=json&mask=")
        self.assertEqual(switched_off.status_code, 200, switched_off.text)
        self.assertIn("192.0.2.77", switched_off.text, "an explicit empty choice overrides the template's default")

    def test_the_stored_audit_and_the_manifest_hold_no_credential(self):
        self.store.save_run({**audit(), "findingWorkflow": {}}, actor="test")
        ident = audit()["auditId"]
        made = self.post(f"/api/audits/{ident}/report-copies", {"type": "technical", "format": "json"})
        self.assertEqual(made.status_code, 200, made.text)
        copy = made.json()
        manifest = self.get(f"/api/report-copies/{copy['id']}/manifest")
        body = self.get(f"/api/report-copies/{copy['id']}/download").text
        for text in (manifest.text, body, json.dumps(copy)):
            self.assertNotIn(SECRET, text)
            self.assertNotIn(TOKEN, text)
        self.assertNotRegex(manifest.text, r"(?i)password|privateKey")


if __name__ == "__main__":
    unittest.main()
