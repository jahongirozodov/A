"""SET-17: organisation name, logo (validated and stored locally), default language/type/formats and section choices of the report template."""
from __future__ import annotations

import base64
import io
import json
import unittest
import zipfile

from PIL import Image

from backend.arkon import report_template as rt
from backend.arkon.reports import render_report
from backend.arkon.storage import Store
from backend.tests.settings_fixtures import SettingsApiCase


def png(width=120, height=60, color=(200, 30, 30), **options):
    out = io.BytesIO()
    Image.new("RGB", (width, height), color).save(out, format="PNG", **options)
    return out.getvalue()


def jpeg(width=120, height=60):
    out = io.BytesIO()
    Image.new("RGB", (width, height), (10, 120, 200)).save(out, format="JPEG")
    return out.getvalue()


def snapshot():
    return {"schemaVersion": "2.0", "auditId": "audit-1", "source": "network", "demo": False, "scope": "192.0.2.0/24",
            "startedAt": "2026-01-01T00:00:00Z", "finishedAt": "2026-01-01T00:00:01Z", "resultStatus": "complete", "complete": True, "partial": False,
            "devices": [{"id": "host-1", "ip": "192.0.2.4", "name": "srv-1", "type": "Server", "status": "limited", "source": "network",
                         "services": [{"port": 443, "protocol": "tcp", "name": "https"}],
                         "checks": [{"id": "tls", "title": "TLS", "outcome": "not_checked", "reason": "Huquq yetarli emas"}], "findings": []}],
            "findings": [{"id": "finding-1", "ip": "192.0.2.4", "title": "Sinov topilmasi", "severity": "medium", "outcome": "finding",
                          "evidence": "Dalil matni", "recommendation": "Tuzating"}],
            "coverage": {"planned": 1, "discovered": 1, "checked": 0, "limited": 1, "unreachable": 0, "pending": 0}}


def settings(template=None, logo=None, **extra):
    return {"reportType": "technical", "organization": "Asosiy tashkilot", "reportTemplate": template, "reportLogo": logo, **extra}


class TemplateValidationTests(unittest.TestCase):
    def test_defaults_fill_every_field(self):
        value = rt.effective(None)
        self.assertEqual((value["defaultLanguage"], value["defaultType"], value["defaultFormats"], value["logo"]), ("uz", "technical", ["pdf"], None))
        self.assertTrue(all(value["sections"].values()) and set(value["sections"]) == set(rt.SECTION_KEYS))
        self.assertEqual(rt.effective({"sections": {"assets": False}})["sections"]["assets"], False)
        self.assertEqual(rt.effective({"sections": {"assets": False}})["sections"]["checks"], True)

    def test_a_valid_template_is_normalised(self):
        value = rt.validate({"organizationName": "  Sinov bank  ", "defaultType": "management", "defaultFormats": ["docx", "pdf"], "sections": {"assets": False}})
        self.assertEqual((value["organizationName"], value["defaultType"], value["defaultFormats"]), ("Sinov bank", "management", ["docx", "pdf"]))
        self.assertEqual([key for key, on in value["sections"].items() if not on], ["assets"])
        self.assertEqual(rt.validate({"organizationName": ""}, current_logo={"sha256": "x"})["logo"], {"sha256": "x"})

    def test_bad_values_are_refused(self):
        cases = ({"organizationName": "x" * 201}, {"organizationName": "<b>x</b>"}, {"organizationName": 5}, {"defaultLanguage": "de"}, {"defaultLanguage": "en"}, {"defaultLanguage": "RU"},
                 {"defaultType": "secret"}, {"defaultFormats": []}, {"defaultFormats": ["pdf", "pdf"]}, {"defaultFormats": ["exe"]}, {"defaultFormats": "pdf"},
                 {"sections": {"findings": False}}, {"sections": {"assets": "no"}}, {"sections": []}, {"color": "red"})
        for value in cases:
            with self.assertRaises(ValueError, msg=value):
                rt.validate(value)
        with self.assertRaises(ValueError) as logo:
            rt.validate({"logo": {"sha256": "x"}})
        self.assertIn("alohida yuklanadi", str(logo.exception))
        with self.assertRaises(ValueError):
            rt.validate([])


class LogoValidationTests(unittest.TestCase):
    def test_png_and_jpeg_are_accepted_and_stored_as_a_clean_png(self):
        for name, blob in (("logo.png", png()), ("LOGO.JPG", jpeg()), ("logo.jpeg", jpeg())):
            info = rt.normalise_logo(name, blob)
            self.assertTrue(info["png"].startswith(rt.PNG_MAGIC), name)
            self.assertEqual((info["width"], info["height"]), (120, 60))
            self.assertEqual(len(info["sha256"]), 64)
            self.assertEqual(info["size"], len(info["png"]))

    def test_a_big_picture_is_scaled_down_with_its_proportions(self):
        info = rt.normalise_logo("big.png", png(3000, 1500, color=(255, 255, 255)))  # 4.5 million pixels, inside the limit
        self.assertEqual((info["width"], info["height"]), (512, 256))

    def test_extra_bytes_and_metadata_are_dropped(self):
        info = rt.normalise_logo("tail.png", png() + b"<?php evil ?>")
        self.assertNotIn(b"evil", info["png"])
        exif = io.BytesIO()
        picture = Image.new("RGB", (64, 64), (1, 2, 3))
        exif_data = Image.Exif()
        exif_data[270] = "SECRET-DESCRIPTION"
        picture.save(exif, format="JPEG", exif=exif_data)
        self.assertIn(b"SECRET-DESCRIPTION", exif.getvalue())
        self.assertNotIn(b"SECRET-DESCRIPTION", rt.normalise_logo("e.jpg", exif.getvalue())["png"])

    def test_wrong_types_are_refused_with_a_plain_message(self):
        svg = b"<svg xmlns='http://www.w3.org/2000/svg' width='20' height='20'><script>alert(1)</script></svg>" * 2
        gif = io.BytesIO()
        Image.new("P", (40, 40)).save(gif, format="GIF")
        webp = io.BytesIO()
        Image.new("RGB", (40, 40)).save(webp, format="WEBP")
        cases = (("logo.svg", svg), ("logo.gif", gif.getvalue()), ("logo.webp", webp.getvalue()), ("logo.png", svg), ("logo.png", jpeg()), ("logo.jpg", png()),
                 ("logo.bmp", png()), ("logo", png()), ("logo.png.exe", png()), ("logo.png", b"\x89PNG\r\n\x1a\n" + b"x" * 200), ("logo.png", png()[:80]))
        for name, blob in cases:
            with self.assertRaises(ValueError, msg=name):
                rt.normalise_logo(name, blob)

    def test_size_and_dimension_limits(self):
        with self.assertRaises(ValueError) as heavy:
            rt.normalise_logo("a.png", b"\x89PNG\r\n\x1a\n" + b"0" * (rt.LOGO_UPLOAD_MAX + 1))
        self.assertIn("256 KiB", str(heavy.exception))
        for blob in (png(8, 8), png(3001, 16), png(16, 3001), png(3000, 3001), png(4000, 4000)):
            with self.assertRaises(ValueError):
                rt.normalise_logo("a.png", blob)
        for blob in (b"", b"\x89PNG", None):
            with self.assertRaises(ValueError):
                rt.normalise_logo("a.png", blob)

    def test_an_animated_picture_is_refused(self):
        frames = io.BytesIO()
        first, second = Image.new("RGB", (40, 40), (255, 0, 0)), Image.new("RGB", (40, 40), (0, 255, 0))
        first.save(frames, format="PNG", save_all=True, append_images=[second], duration=100, loop=0)
        with self.assertRaises(ValueError) as animated:
            rt.normalise_logo("a.png", frames.getvalue())
        self.assertIn("Animatsiyali", str(animated.exception))


class ReportTests(unittest.TestCase):
    LOGO = rt.normalise_logo("logo.png", png())

    def template(self, **changes):
        return {**rt.effective(None), "logo": {"sha256": self.LOGO["sha256"], "width": 120, "height": 60, "name": "logo.png", "size": self.LOGO["size"]}, **changes}

    def html(self, **kwargs):
        return render_report(snapshot(), "html", settings(**kwargs))[0].decode("utf-8")

    def test_the_organisation_name_and_logo_appear_in_html(self):
        html = self.html(template=self.template(organizationName="Namuna Bank"), logo=self.LOGO["png"])
        self.assertIn("Namuna Bank", html)
        self.assertIn("data:image/png;base64," + base64.b64encode(self.LOGO["png"]).decode(), html)
        self.assertIn("Namuna Bank logotipi", html)
        self.assertNotIn("Asosiy tashkilot", html.split("<header>")[1].split("</header>")[0])

    def test_without_a_template_the_report_is_unchanged(self):
        html = self.html()
        self.assertIn("Asosiy tashkilot", html)
        self.assertNotIn("data:image/png", html)
        self.assertNotIn("<img", html)

    def test_a_logo_the_template_does_not_point_at_is_not_used(self):
        self.assertNotIn("data:image/png", self.html(template=rt.effective(None), logo=self.LOGO["png"]))

    def test_pdf_and_docx_carry_the_logo(self):
        plain_pdf = render_report(snapshot(), "pdf", settings())[0]
        pdf = render_report(snapshot(), "pdf", settings(template=self.template(), logo=self.LOGO["png"]))[0]
        self.assertTrue(pdf.startswith(b"%PDF"))
        self.assertGreater(len(pdf), len(plain_pdf))
        docx = render_report(snapshot(), "docx", settings(template=self.template(), logo=self.LOGO["png"]))[0]
        with zipfile.ZipFile(io.BytesIO(docx)) as archive:
            media = [name for name in archive.namelist() if name.startswith("word/media/")]
            self.assertEqual(len(media), 1)
            self.assertEqual(archive.read(media[0]), self.LOGO["png"])
        with zipfile.ZipFile(io.BytesIO(render_report(snapshot(), "docx", settings())[0])) as archive:
            self.assertFalse([name for name in archive.namelist() if name.startswith("word/media/")])

    def test_csv_xlsx_and_json_have_no_picture_but_keep_the_name(self):
        values = settings(template=self.template(organizationName="Namuna Bank"), logo=self.LOGO["png"])
        csv_text = render_report(snapshot(), "csv", values)[0].decode("utf-8-sig")
        self.assertIn("Namuna Bank", csv_text)
        self.assertNotIn("base64", csv_text)
        document = json.loads(render_report(snapshot(), "json", values)[0])
        self.assertEqual(document["organization"], "Namuna Bank")
        with zipfile.ZipFile(io.BytesIO(render_report(snapshot(), "xlsx", values)[0])) as archive:
            self.assertFalse([name for name in archive.namelist() if "media" in name])

    def test_a_switched_off_section_is_left_out_and_named_in_the_limitations(self):
        template = self.template(sections={**rt.effective(None)["sections"], "assets": False, "checks": False})
        html = self.html(template=template)
        self.assertNotIn("<h2>Aktivlar</h2>", html)
        self.assertNotIn("<h2>Nazoratlar</h2>", html)
        self.assertIn("<h2>Topilmalar va dalillar</h2>", html)
        self.assertIn("Hisobot shabloniga ko‘ra bu bo‘limlar chiqarilmagan: Aktivlar, Nazoratlar", html)
        self.assertIn("yashirilmaydi", html)
        for fmt in ("csv", "json"):
            self.assertIn("chiqarilmagan", render_report(snapshot(), fmt, settings(template=template))[0].decode("utf-8-sig"))
        full = self.html(template=self.template())
        self.assertIn("<h2>Aktivlar</h2>", full)
        self.assertNotIn("chiqarilmagan", full)

    def test_summary_findings_and_limitations_cannot_be_left_out(self):
        template = self.template(sections={key: False for key in rt.SECTION_KEYS})
        html = self.html(template=template)
        for needed in ("<h2>Topilmalar va dalillar</h2>", "Qamrov va cheklovlar", "Snapshot SHA-256", "Rejadagi manzillar", "Tekshirilgan"):
            self.assertIn(needed, html)
        self.assertEqual(set(rt.TITLE_SECTIONS.values()), set(rt.SECTION_KEYS))
        self.assertNotIn("Topilmalar va dalillar", rt.TITLE_SECTIONS)
        self.assertNotIn("Veb-xizmatlar bo‘yicha qamrab olinmagan", rt.TITLE_SECTIONS)
        self.assertNotIn("Istisnolar", rt.TITLE_SECTIONS)

    def test_the_snapshot_hash_does_not_depend_on_the_template(self):
        plain = json.loads(render_report(snapshot(), "json", settings())[0])["snapshotSha256"]
        styled = json.loads(render_report(snapshot(), "json", settings(template=self.template(organizationName="Boshqa"), logo=self.LOGO["png"]))[0])["snapshotSha256"]
        self.assertEqual(plain, styled)


class ApiTests(SettingsApiCase):
    def upload(self, name="logo.png", blob=None):
        return self.put("/api/report-template/logo", {"filename": name, "contentBase64": base64.b64encode(blob if blob is not None else png()).decode()})

    def test_defaults(self):
        value = self.get("/api/report-template").json()
        self.assertEqual(value["template"]["defaultFormats"], ["pdf"])
        self.assertFalse(value["logoStored"])
        self.assertEqual({item["code"] for item in value["languages"]}, {"uz", "ru"})
        self.assertEqual(self.get("/api/report-template/logo").status_code, 404)

    def test_template_is_saved_validated_and_returned_in_settings(self):
        saved = self.put("/api/report-template", {"organizationName": "Namuna Bank", "defaultType": "management", "defaultFormats": ["docx"], "sections": {"checks": False}})
        self.assertEqual(saved.status_code, 200, saved.text)
        self.assertEqual(self.get("/api/report-template").json()["template"]["organizationName"], "Namuna Bank")
        self.assertEqual(self.get("/api/settings").json()["reportTemplate"]["defaultFormats"], ["docx"])
        bad = self.put("/api/report-template", {"defaultLanguage": "de"})
        self.assertEqual(bad.status_code, 400)
        self.assertIn("«ru»", bad.json()["detail"])
        self.assertEqual(self.put("/api/report-template", {"defaultLanguage": "ru"}).status_code, 200)  # REP-10: Russian is a real report language
        self.assertEqual(self.put("/api/settings", {"reportTemplate": {"sections": {"findings": False}}}).status_code, 400)
        again = self.put("/api/settings", {"reportTemplate": {"organizationName": "Boshqa"}})
        self.assertEqual(again.status_code, 200)
        self.assertEqual(again.json()["reportTemplate"]["organizationName"], "Boshqa")

    def test_a_logo_is_uploaded_stored_served_and_removed(self):
        made = self.upload()
        self.assertEqual(made.status_code, 200, made.text)
        meta = made.json()["logo"]
        self.assertEqual((meta["width"], meta["height"], meta["mime"]), (120, 60, "image/png"))
        served = self.get("/api/report-template/logo")
        self.assertEqual((served.status_code, served.headers["content-type"]), (200, "image/png"))
        self.assertIn("nosniff", served.headers["x-content-type-options"])
        self.assertEqual(served.headers["x-content-sha256"], meta["sha256"])
        self.assertTrue(served.content.startswith(rt.PNG_MAGIC))
        settings_text = self.get("/api/settings").text
        self.assertNotIn("base64", settings_text)
        self.assertTrue(any(event["action"] == "report.logo.set" for event in self.store.list_events()))
        self.assertTrue(self.get("/api/report-template").json()["logoStored"])
        removed = self.delete("/api/report-template/logo")
        self.assertEqual(removed.status_code, 200)
        self.assertIsNone(removed.json()["logo"])
        self.assertEqual(self.get("/api/report-template/logo").status_code, 404)
        self.assertTrue(any(event["action"] == "report.logo.removed" for event in self.store.list_events()))

    def test_bad_logos_are_refused_and_nothing_is_stored(self):
        for name, blob in (("logo.svg", b"<svg/>" * 40), ("logo.png", png()[:60]), ("logo.png", png(8, 8)), ("../logo.png", png()), ("logo.png", b"x" * (rt.LOGO_UPLOAD_MAX + 10))):
            made = self.upload(name, blob)
            self.assertEqual(made.status_code, 400, name)
        self.assertEqual(self.put("/api/report-template/logo", {"filename": "a.png", "contentBase64": "###"}).status_code, 400)
        self.assertFalse(self.get("/api/report-template").json()["logoStored"])

    def test_saving_the_template_keeps_the_logo(self):
        self.upload()
        self.put("/api/report-template", {"organizationName": "Namuna"})
        self.assertIsNotNone(self.get("/api/report-template").json()["template"]["logo"])
        self.assertEqual(self.get("/api/report-template/logo").status_code, 200)

    def test_a_tampered_logo_record_is_not_used(self):
        self.upload()
        record = self.store._get("asset", "report-logo")
        record["base64"] = base64.b64encode(png(color=(0, 0, 0))).decode()
        with self.store._lock, self.store._db:
            self.store._put("asset", "report-logo", record)
        self.assertIsNone(self.store.get_report_logo())
        self.assertEqual(self.get("/api/report-template/logo").status_code, 404)

    def test_the_logo_is_in_the_report_and_in_the_backup(self):
        self.upload()
        self.put("/api/report-template", {"organizationName": "Namuna Bank"})
        run = self.import_run()
        html = self.get(f"/api/audits/{run['auditId']}/report?format=html&type=technical").text
        self.assertIn("data:image/png;base64,", html)
        self.assertIn("Namuna Bank", html)
        before = self.store.get_report_logo()["png"]
        backup = self.store.backup("Backup-parol-2026!")
        self.store.remove_report_logo(actor="test")
        self.assertIsNone(self.store.get_report_logo())
        self.store.restore("Backup-parol-2026!", backup)
        self.assertEqual(self.store.get_report_logo()["png"], before)

    def test_only_an_administrator_changes_the_template(self):
        self.login_as("auditor1", "auditor")
        self.assertEqual(self.put("/api/report-template", {"organizationName": "x"}).status_code, 403)
        self.assertEqual(self.upload().status_code, 403)
        self.assertEqual(self.delete("/api/report-template/logo").status_code, 403)
        self.assertEqual(self.get("/api/report-template").status_code, 200)


if __name__ == "__main__":
    unittest.main()
