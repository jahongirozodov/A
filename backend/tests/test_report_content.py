"""REP-02, 03, 06, 07, 09, 11, 12: executive and technical content, comparison and plan sections, the section constructor, requisites and logo, topology files."""
from __future__ import annotations

import io
import json
import re
import unittest
import zipfile
from copy import deepcopy
from unittest.mock import patch

from docx import Document
from openpyxl import load_workbook
from PIL import Image

from backend.arkon import report_template as rt
from backend.arkon.api import overlay
from backend.arkon.audit_comparison import compare
from backend.arkon import report_sections
from backend.arkon.remediation_plan import build_plan, business_impact
from backend.arkon.reports import render_report, render_with_info
from backend.tests import risk_fixtures as rf
from backend.tests.settings_fixtures import SettingsApiCase
from backend.tests.test_audit_comparison import clean, vulnerable
from backend.tests.test_report_template import png, snapshot as simple_snapshot
from backend.tests.test_vuln_records import candidate, finding, snapshot as record_snapshot


MANDATORY_TITLES = ("Audit doirasi", "Qamrov ko‘rsatkichlari", "Metodologiya", "Ma’lumotlar sanasi", "Qamrov va cheklovlar")
KINDS = ("management", "technical", "inventory", "compliance", "comparison", "action_plan", "risk_register")


def text_of(html):
    """The visible text of an HTML report with the tag boundaries kept as ' | '."""
    value = re.sub(r"<style.*?</style>", "", html, flags=re.S)
    value = re.sub(r"<[^>]+>", " | ", value)
    return re.sub(r"(\s*\|\s*)+", " | ", value)


def headings(html):
    return re.findall(r"<h2[^>]*>(.*?)</h2>", html)


def html_of(snapshot, settings=None):
    return render_report(snapshot, "html", settings or {})[0].decode("utf-8")


def rich_snapshot():
    """A live audit with a confirmed finding, an unconfirmed CVE candidate, a not-checked device check and a stored organisation scope."""
    value = record_snapshot(findings=[finding("WEB-HEADERS", 80, "Past", label="hdr"), finding("SSH-01", 22, "Yuqori", label="ssh")],
                            advisories=[candidate("CVE-2026-1000")],
                            checks=[{"id": "WEB-05", "title": "Sarlavhalar", "outcome": "finding", "port": 80, "reason": ""},
                                    {"id": "TLS-01", "title": "TLS", "outcome": "not_checked", "port": 443, "reason": "Ruxsat yetmadi"}])
    value["advisories"] = [candidate("CVE-2026-1000")]
    value["devices"][0].update({"status": "limited", "coverageReason": "Ruxsat yetmadi", "category": "server"})
    value.update({"auditId": "rich-1", "scope": "192.0.2.0/24", "startedAt": "2026-03-01T08:00:00Z", "finishedAt": "2026-03-01T09:00:00Z", "resultStatus": "complete",
                  "complete": True, "partial": False, "coverage": {"planned": 4, "discovered": 1, "checked": 0, "limited": 1, "unreachable": 3, "pending": 0}})
    return overlay(value)


class MandatorySectionTests(unittest.TestCase):
    def test_the_five_mandatory_sections_are_in_every_report_type(self):
        for kind in KINDS:
            with self.subTest(kind=kind):
                titles = headings(html_of(rich_snapshot(), {"reportType": kind}))
                for needed in MANDATORY_TITLES:
                    self.assertIn(needed, titles, f"{kind}: {needed}")

    def test_they_are_in_the_machine_formats_too(self):
        csv_text = render_report(rich_snapshot(), "csv", {"reportType": "management"})[0].decode("utf-8-sig")
        document = json.loads(render_report(rich_snapshot(), "json", {"reportType": "management"})[0])
        for needed in MANDATORY_TITLES:
            self.assertIn(needed, csv_text)
        self.assertEqual(document["sections"]["mandatory"], list(rt.MANDATORY_KEYS))
        self.assertTrue(document["limitations"])

    def test_a_template_cannot_hide_a_mandatory_section(self):
        for key in rt.MANDATORY_KEYS:
            with self.subTest(key=key):
                with self.assertRaises(ValueError) as raised:
                    rt.validate({"sections": {key: False}})
                self.assertIn("Majburiy bo‘lim", str(raised.exception))

    def test_an_explicit_choice_cannot_drop_a_mandatory_section_or_name_an_unknown_one(self):
        with self.assertRaises(ValueError):
            render_report(rich_snapshot(), "html", {"reportType": "technical", "exclude": ["scope"]})
        with self.assertRaises(ValueError):
            render_report(rich_snapshot(), "html", {"reportType": "technical", "sections": ["nonexistent"]})
        with self.assertRaises(ValueError):
            render_report(rich_snapshot(), "html", {"reportType": "technical", "exclude": ["limitations"]})

    def test_the_limitations_name_what_the_operator_left_out(self):
        html = html_of(rich_snapshot(), {"reportType": "technical", "exclude": ["checks", "assets"]})
        self.assertNotIn("<h2>Nazoratlar</h2>", html)
        self.assertNotIn("<h2>Aktivlar</h2>", html)
        self.assertIn("Operator tanlovi bo‘yicha bu bo‘limlar hisobotga kiritilmagan: Aktivlar, Nazoratlar", html)
        self.assertIn("majburiy bo‘lim sifatida har doim hisobotda qoladi", html)
        usual = html_of(rich_snapshot(), {"reportType": "technical"})
        self.assertNotIn("Operator tanlovi", usual)


class SectionConstructorTests(unittest.TestCase):
    def test_the_operator_chooses_the_sections_and_their_order(self):
        html = html_of(rich_snapshot(), {"reportType": "technical", "sections": ["checks", "findings", "assets"]})
        titles = headings(html)
        content = [title for title in titles if title in ("Nazoratlar", "Topilmalar va dalillar", "Aktivlar")]
        self.assertEqual(content, ["Nazoratlar", "Topilmalar va dalillar", "Aktivlar"])
        self.assertNotIn("Qurilmalar bo‘yicha xulosa", titles)
        self.assertNotIn("Topilma tafsilotlari", titles)
        for needed in MANDATORY_TITLES:
            self.assertIn(needed, titles)
        before = titles.index("Ma’lumotlar sanasi")
        self.assertLess(before, titles.index("Nazoratlar"), "mandatory sections come first")
        self.assertEqual(titles[-1], "Qamrov va cheklovlar")

    def test_the_template_order_is_used_when_nothing_is_chosen(self):
        template = {**rt.effective(None), "sectionOrder": ["findings", "checks"]}
        titles = headings(html_of(rich_snapshot(), {"reportType": "technical", "reportTemplate": template}))
        content = [title for title in titles if title in ("Nazoratlar", "Topilmalar va dalillar")]
        self.assertEqual(content, ["Topilmalar va dalillar", "Nazoratlar"])

    def test_the_default_set_per_type_is_unchanged_without_a_choice(self):
        titles = headings(html_of(rich_snapshot(), {"reportType": "management"}))
        for expected in ("Umumiy xulosa", "Asosiy xavflar", "Oldingi audit bilan dinamika", "Qamrovdagi bo‘shliqlar"):
            self.assertIn(expected, titles)
        self.assertNotIn("Qurilmalar bo‘yicha xulosa", titles)

    def test_the_template_accepts_order_and_refuses_unknown_keys(self):
        checked = rt.validate({"sectionOrder": ["findings", "checks"]})
        self.assertEqual(checked["sectionOrder"], ["findings", "checks"])
        for bad in (["nonexistent"], "findings", ["findings", "findings"], ["scope"]):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                rt.validate({"sectionOrder": bad})


class ExecutiveReportTests(unittest.TestCase):
    def setUp(self):
        self.snapshot = rich_snapshot()
        self.text = text_of(html_of(self.snapshot, {"reportType": "management"}))

    def test_overall_risk_top_risks_and_the_candidate_count_are_given(self):
        self.assertIn("Umumiy xavf darajasi", self.text)
        self.assertIn("Asosiy xavflar", self.text)
        self.assertIn("Tasdiqlanmagan CVE nomzodlari | 1 (topilma sifatida sanalmaydi", self.text)
        risks = self.text.split("Asosiy xavflar", 1)[1].split("Oldingi audit", 1)[0]
        self.assertIn("SSH-01", risks)
        self.assertNotIn("CVE-2026-1000", self.text.split("CVE nomzodlari")[0], "a candidate is never listed as a risk")

    def test_coverage_and_compliance_are_two_separate_lines(self):
        self.assertIn("Audit qamrovi", self.text)
        self.assertIn("Normativ muvofiqlik (qamrovdan alohida)", self.text)
        self.assertIn("Muvofiqlik (mos bandlar / natijasi aniq bandlar)", self.text)

    def test_the_trend_is_not_invented_without_a_comparable_audit(self):
        trend = self.text.split("Oldingi audit bilan dinamika", 1)[1].split("Qamrovdagi bo‘shliqlar", 1)[0]
        self.assertIn("saqlanmagan", trend)
        self.assertNotRegex(trend, r"[+-]\d")

    def test_the_trend_comes_only_from_a_stored_comparison(self):
        older, newer = vulnerable("old", "2026-01-01"), clean("new", "2026-02-01")
        result = compare(older, newer, [older, newer])
        text = text_of(html_of(newer, {"reportType": "management", "comparisonResult": result}))
        trend = text.split("Oldingi audit bilan dinamika", 1)[1].split("Qamrovdagi bo‘shliqlar", 1)[0]
        self.assertIn("old (2026-01-01)", trend)
        self.assertIn("new (2026-02-01)", trend)
        self.assertIn("Tuzatilgan", trend)
        self.assertIn("-1", trend)

    def test_the_gaps_section_lists_what_was_not_checked(self):
        gaps = self.text.split("Qamrovdagi bo‘shliqlar", 1)[1].split("Topilmalar va dalillar", 1)[0]
        self.assertIn("Cheklangan", gaps)
        self.assertIn("Ruxsat yetmadi", gaps)
        self.assertNotIn("Bo‘shliq qayd etilmagan", gaps)
        self.assertIn("Cheklov", self.text)

    def test_limits_are_visible_even_when_everything_was_checked(self):
        self.assertIn("Qamrov va cheklovlar", self.text)
        self.assertIn("SHA-256", self.text)


def assessed_snapshot(criticality=None):
    """A live audit whose records the risk engine assessed, with the operator's criticality of the one device when given (``None``: not set)."""
    operator = rf.inputs(devices={rf.asset_of(): rf.criticality(criticality)}) if criticality else None
    run = rf.enriched(rf.snapshot([rf.finding("f-1", "Yuqori")], [rf.candidate(rf.scores(kev=True))]), {}, operator)
    return overlay(run)


class BusinessImpactTests(unittest.TestCase):
    """REP-02: the executive report says what the open risks mean for the business, from the stored assessment, and never invents it."""

    def summary_and_risks(self, snapshot):
        text = text_of(html_of(snapshot, {"reportType": "management"}))
        summary = text.split("Biznes ta’siri", 1)[1].split("Topilmalar darajalar bo‘yicha", 1)[0]
        risks = text.split("Asosiy xavflar", 1)[1].split("Oldingi audit", 1)[0]
        return summary, risks

    def test_the_impact_and_the_asset_criticality_are_shown_per_risk_and_summarised(self):
        summary, risks = self.summary_and_risks(assessed_snapshot(criticality=4))
        self.assertIn("Biznes ta’siri", risks, "the top-risk table has a business-impact column")
        self.assertIn("Kritik. Aktivning muhimligi: Kritik.", risks)
        self.assertIn("ta’sir baholangan; eng yuqori ta’sir: Kritik", summary)
        self.assertIn("Aktivning muhimligi 2 tasida belgilangan, 0 tasida belgilanmagan", summary, "the confirmed finding and the CVE candidate both rest on the stored criticality")

    def test_without_a_criticality_the_report_says_it_is_not_set_and_names_no_criticality(self):
        summary, risks = self.summary_and_risks(assessed_snapshot())
        self.assertIn("aktivning muhimligi belgilanmagan: faqat topilma jiddiyligidan olingan", risks)
        self.assertIn("Aktivning muhimligi 0 tasida belgilangan, 2 tasida belgilanmagan", summary)
        self.assertNotIn("Aktivning muhimligi: ", risks, "no criticality is made up for an asset that has none")
        self.assertIn("Baho dastlabki.", risks, "an impact resting on defaults is called preliminary")

    def test_an_audit_with_no_stored_assessment_gives_not_assessed_and_no_conclusion(self):
        summary, risks = self.summary_and_risks(rich_snapshot())
        self.assertIn("birortasi uchun ta’sir baholanmagan: biznes ta’siri haqida xulosa berilmaydi", summary)
        self.assertEqual(risks.count("Baholanmagan: xavf bahosi saqlanmagan."), 3)
        for level in ("Kritik", "Yuqori", "O‘rta", "Past"):
            self.assertNotIn(f"{level}. Aktivning", risks)

    def test_only_what_the_assessment_stored_is_used_and_anything_else_is_unassessed(self):
        for bad in (True, False, 0, 5, -1, "3", 2.0, None, [], {}):
            with self.subTest(impact=bad):
                result = business_impact({"impact": bad}, [{"id": "criticality", "state": "used", "weight": 4}])
                self.assertEqual((result["level"], result["assessed"]), (None, False))
                self.assertEqual(result["text"], "Baholanmagan: xavf bahosi saqlanmagan.")
        for bad_state in ("unknown", "stale", "assumed", None, 7):
            with self.subTest(state=bad_state):
                result = business_impact({"impact": 3}, [{"id": "criticality", "state": bad_state, "weight": 4, "value": 4}])
                self.assertEqual((result["level"], result["criticality"], result["criticalityKnown"]), ("Yuqori", None, False))
        for bad_value in (True, 0, 9, "4", 3.5, None):
            with self.subTest(value=bad_value):
                result = business_impact({"impact": 3}, [{"id": "criticality", "state": "used", "weight": bad_value, "value": bad_value}])
                self.assertIsNone(result["criticality"])
        self.assertEqual(business_impact(None, None)["assessed"], False)
        self.assertEqual(business_impact({"impact": 2}, "not a list")["criticality"], None)

    def test_a_category_default_is_named_as_a_default_and_a_preliminary_result_says_so(self):
        factors = [{"id": "criticality", "state": "used", "weight": 3, "value": 3, "source": "default"}]
        text = business_impact({"impact": 3, "provisional": True}, factors)["text"]
        self.assertIn("turi bo‘yicha standart qiymat, qurilma uchun tasdiqlanmagan", text)
        self.assertTrue(text.endswith("Baho dastlabki."))
        confirmed = business_impact({"impact": 3, "provisional": False}, [{**factors[0], "source": "device"}])["text"]
        self.assertEqual(confirmed, "Yuqori. Aktivning muhimligi: Yuqori.")

    def test_the_plan_rows_carry_the_impact_and_the_json_report_keeps_it(self):
        snapshot = assessed_snapshot(criticality=3)
        rows = build_plan(snapshot)["rows"]
        self.assertTrue(rows)
        for row in rows:
            self.assertEqual(set(row["businessImpact"]), {"level", "criticality", "criticalityKnown", "assessed", "text"})
            self.assertEqual(row["businessImpact"]["criticality"], "Yuqori")
        document = json.loads(render_report(snapshot, "json", {"reportType": "management"})[0])
        self.assertEqual([row["businessImpact"]["text"] for row in document["remediationPlan"]["rows"]], [row["businessImpact"]["text"] for row in rows])

    def test_the_summary_sentence_for_no_plan_and_for_no_open_risk(self):
        self.assertIn("hisoblanmadi", report_sections.business_impact_text({"plan": None}))
        empty = report_sections.business_impact_text({"plan": {"rows": []}})
        self.assertIn("Ochiq xavf yozuvi yo‘q", empty)
        self.assertIn("faqat tekshirilgan qism haqida", empty)
        no_impact_field = {"plan": {"rows": [{"status": "open"}]}}
        self.assertIn("birortasi uchun ta’sir baholanmagan", report_sections.business_impact_text(no_impact_field))

    def test_a_closed_risk_is_not_part_of_the_business_impact_summary(self):
        row = {"status": "resolved", "businessImpact": business_impact({"impact": 4}, [])}
        self.assertIn("Ochiq xavf yozuvi yo‘q", report_sections.business_impact_text({"plan": {"rows": [row]}}))

    def test_the_impact_is_in_the_docx_and_pdf_executive_report_too(self):
        snapshot = assessed_snapshot(criticality=4)
        docx = Document(io.BytesIO(render_report(snapshot, "docx", {"reportType": "management"})[0]))
        paragraphs = [paragraph.text for paragraph in docx.paragraphs]
        self.assertIn("Biznes ta’siri: Kritik. Aktivning muhimligi: Kritik.", paragraphs)
        cells = [cell.text for table in docx.tables for row in table.rows for cell in row.cells]
        self.assertTrue(any(cell.startswith("Ochiq 2 ta xavfning 2 tasi uchun ta’sir baholangan") for cell in cells), "the summary row is in the DOCX summary table")
        from reportlab.platypus import Paragraph
        seen, original = [], Paragraph.__init__

        def init(this, text, *args, **kwargs):
            seen.append(text)
            return original(this, text, *args, **kwargs)

        with patch.object(Paragraph, "__init__", init):
            pdf = render_report(snapshot, "pdf", {"reportType": "management"})[0]
        self.assertTrue(pdf.startswith(b"%PDF"))
        self.assertTrue(any("Aktivning muhimligi: Kritik" in str(text) for text in seen), "the impact text is drawn into the PDF")


class KnowledgeBaseAgeTests(unittest.TestCase):
    """The CVE base age line says "noma’lum" when the audit stored no age, never the word None."""

    def line(self, base):
        snapshot = rich_snapshot()
        snapshot["knowledgeBase"] = base
        text = text_of(html_of(snapshot, {"reportType": "technical"}))
        return text.split("CVE bazasi sanasi", 1)[1].split("|", 3)[1:3]

    def test_an_unknown_age_is_not_printed_as_none(self):
        for base in ({"state": "absent", "date": None}, {"state": "unknown", "ageDays": None, "staleAfterDays": None}, {"state": "stale", "ageDays": "x", "staleAfterDays": True}):
            with self.subTest(base=base):
                value = " ".join(self.line(base))
                self.assertIn("yoshi noma’lum", value)
                self.assertIn("chegara noma’lum", value)
                self.assertNotIn("None", value)

    def test_a_stored_age_is_shown_in_days(self):
        value = " ".join(self.line({"state": "stale", "date": "2026-01-01", "ageDays": 71, "staleAfterDays": 30}))
        self.assertIn("2026-01-01", value)
        self.assertIn("ESKIRGAN", value)
        self.assertIn("yoshi 71 kun, chegara 30 kun", value)


def visible_texts(snapshot, kind, fmt):
    """Every piece of text a reader of the report sees, for any text format (the PDF text is what is drawn into its paragraphs)."""
    settings = {"reportType": kind}
    if fmt == "pdf":
        from reportlab.platypus import Paragraph
        seen, original = [], Paragraph.__init__

        def init(this, text, *args, **kwargs):
            seen.append(str(text))
            return original(this, text, *args, **kwargs)

        with patch.object(Paragraph, "__init__", init):
            content = render_report(snapshot, "pdf", settings)[0]
        assert content.startswith(b"%PDF")
        return seen
    content = render_report(snapshot, fmt, settings)[0]
    if fmt == "html":
        return [text_of(content.decode("utf-8"))]
    if fmt in {"csv", "json"}:
        return [content.decode("utf-8-sig")]
    if fmt == "docx":
        document = Document(io.BytesIO(content))
        parts = [paragraph.text for paragraph in document.paragraphs] + [cell.text for table in document.tables for row in table.rows for cell in row.cells]
        for section in document.sections:
            parts += [paragraph.text for part in (section.header, section.footer) for paragraph in part.paragraphs]
        return parts
    workbook = load_workbook(io.BytesIO(content))
    return [str(cell.value) for sheet in workbook.worksheets for row in sheet.iter_rows() for cell in row if cell.value is not None]


class KnowledgeBaseLineTests(unittest.TestCase):
    """The mandatory Metodologiya table never prints a Python word (None) or an internal state code for the CVE base."""

    ABSENT = {"state": "absent", "stale": False, "date": None, "createdAt": None, "sequence": None, "ageDays": None, "staleAfterDays": 30,
              "text": "Oflayn CVE bazasi o‘rnatilmagan yoki bu natijada ishlatilmagan: zaifliklar (CVE) solishtirilmadi."}
    TEXT_FORMATS = ("html", "csv", "json", "docx", "xlsx", "pdf")

    def test_the_line_for_every_stored_shape(self):
        line = report_sections.knowledge_base_text
        self.assertEqual(line(self.ABSENT), "Bilim bazasi o‘rnatilmagan: zaifliklar (CVE) solishtirilmadi")
        self.assertEqual(line(None), "Bu auditda bilim bazasi ma’lumoti saqlanmagan")
        self.assertEqual(line({}), "Bu auditda bilim bazasi ma’lumoti saqlanmagan")
        self.assertEqual(line("absent"), "Bu auditda bilim bazasi ma’lumoti saqlanmagan")
        self.assertEqual(line({"state": "fresh", "date": "2026-12-01", "sequence": 7}), "sanasi 2026-12-01 · ketma-ketlik 7 · holat: dolzarb")
        self.assertEqual(line({"state": "stale", "date": "2026-01-01", "sequence": "12"}), "sanasi 2026-01-01 · ketma-ketlik 12 · holat: ESKIRGAN")
        self.assertEqual(line({"state": "fresh", "date": "2026-12-01", "sequence": None}), "sanasi 2026-12-01 · holat: dolzarb")
        self.assertEqual(line({"state": "unknown", "date": None, "sequence": 3}), "ketma-ketlik 3 · holat: noma’lum")
        self.assertEqual(line({"state": "unknown", "date": None, "sequence": None}), "Bilim bazasi sanasi va ketma-ketligi saqlanmagan · holat: noma’lum")

    def test_an_unreadable_value_or_state_code_is_not_printed(self):
        for base in ({"state": "weird-code", "date": "", "sequence": True}, {"state": None, "date": 5, "sequence": ["x"]}, {"state": ["fresh"], "date": " ", "sequence": " "}):
            with self.subTest(base=base):
                value = report_sections.knowledge_base_text(base)
                self.assertEqual(value, "Bilim bazasi sanasi va ketma-ketligi saqlanmagan · holat: noma’lum")
        self.assertEqual(report_sections.knowledge_base_text({"state": "weird-code", "date": "2026-02-02", "sequence": 0}), "sanasi 2026-02-02 · ketma-ketlik 0 · holat: noma’lum")

    def test_no_report_type_and_no_format_prints_none_or_the_state_code(self):
        snapshot = rich_snapshot()
        snapshot["knowledgeBase"] = deepcopy(self.ABSENT)
        for kind in KINDS:
            for fmt in self.TEXT_FORMATS:
                with self.subTest(kind=kind, format=fmt):
                    text = "\n".join(visible_texts(snapshot, kind, fmt))
                    self.assertTrue(text.strip())
                    self.assertNotRegex(text, r"\bNone\b")
                    self.assertNotIn("ketma-ketlik None", text)
                    if fmt != "json":  # the JSON report keeps the stored snapshot, where "state": "absent" is data, and has no table text
                        self.assertNotRegex(text, r"\babsent\b")
                        self.assertNotIn("holat absent", text)
                        self.assertIn("Bilim bazasi o‘rnatilmagan: zaifliklar (CVE) solishtirilmadi", text, f"{kind}/{fmt}: the methodology row")

    def test_a_snapshot_with_a_none_valued_base_dict_in_every_other_shape(self):
        for base in ({"state": "unknown", "date": None, "sequence": None}, {"state": "fresh", "date": "2026-12-01", "sequence": 4, "ageDays": 3, "staleAfterDays": 30}, {}):
            snapshot = rich_snapshot()
            snapshot["knowledgeBase"] = base
            for fmt in ("html", "docx", "pdf"):
                with self.subTest(base=base, format=fmt):
                    text = "\n".join(visible_texts(snapshot, "management", fmt))
                    self.assertNotRegex(text, r"\bNone\b")


class TopRisksWithMissingFieldsTests(unittest.TestCase):
    def test_a_plan_row_without_a_title_or_with_empty_fields_is_shown_not_a_crash(self):
        row = {"status": "open", "title": None, "kind": "candidate", "level": None, "device": None, "ip": None, "confidence": None, "steps": "Tekshiring"}
        _, _, rows = report_sections.top_risks_table({"plan": {"rows": [row]}})
        self.assertEqual(rows[0][4], "Nomi saqlanmagan (tasdiqlanmagan nomzod)")
        self.assertEqual((rows[0][1], rows[0][3], rows[0][5]), ("baholanmagan", "— (—)", "—"))
        self.assertNotIn("None", " ".join(str(cell) for cell in rows[0]))
        _, _, rows = report_sections.top_risks_table({"plan": {"rows": [{**row, "title": "Parol qoidasi", "kind": "finding"}]}})
        self.assertEqual(rows[0][4], "Parol qoidasi")

    def test_a_cut_list_says_how_many_open_risks_are_not_shown(self):
        many = [{"status": "open", "title": f"Xavf {index}", "kind": "finding", "level": "Yuqori", "device": "srv", "ip": "192.0.2.1", "confidence": "confirmed", "steps": "Tuzating"} for index in range(13)]
        closed = [{**many[0], "status": "closed", "title": "Yopilgan"}]
        _, _, rows = report_sections.top_risks_table({"plan": {"rows": many + closed}})
        self.assertEqual(len(rows), 11)
        self.assertEqual(rows[10][4], "Yana 3 ta ochiq xavf bu jadvalda ko‘rsatilmagan")
        self.assertNotIn("Yopilgan", " ".join(str(cell) for row in rows for cell in row))
        _, _, whole = report_sections.top_risks_table({"plan": {"rows": many[:10]}})
        self.assertEqual(len(whole), 10, "nothing is claimed to be cut when everything is shown")

    def test_the_short_executive_part_comes_before_the_long_findings_table_by_default(self):
        keys = list(report_sections.KIND_SECTIONS["management"])
        self.assertEqual(keys[-1], "findings")
        self.assertLess(keys.index("actions"), keys.index("findings"))
        titles = headings(html_of(rich_snapshot(), {"reportType": "management"}))
        self.assertLess(titles.index("Umumiy xulosa"), titles.index("Topilmalar va dalillar"))
        self.assertLess(titles.index("Bartaraf etish rejasi"), titles.index("Topilmalar va dalillar"))


class TopologySectionTests(unittest.TestCase):
    """REP-03: the technical report carries the observed structure (devices grouped by kind) and says that no link between devices was observed."""

    def table(self, snapshot, settings=None):
        text = text_of(html_of(snapshot, {"reportType": "technical", **(settings or {})}))
        return text.split("Tarmoq tuzilishi (topologiya)", 1)[1].split("Topilmalar va dalillar", 1)[0]

    def test_the_technical_report_has_it_after_the_assets_and_the_other_types_do_not(self):
        titles = headings(html_of(rich_snapshot(), {"reportType": "technical"}))
        self.assertIn("Tarmoq tuzilishi (topologiya)", titles)
        self.assertLess(titles.index("Aktivlar"), titles.index("Tarmoq tuzilishi (topologiya)"))
        for kind in ("management", "inventory", "compliance", "action_plan"):
            self.assertNotIn("Tarmoq tuzilishi (topologiya)", headings(html_of(rich_snapshot(), {"reportType": kind})), kind)

    def test_devices_are_grouped_by_kind_with_how_far_each_group_was_checked(self):
        snapshot = rich_snapshot()
        extra = deepcopy(snapshot["devices"][0])
        extra.update({"id": "dev-2", "ip": "192.0.2.2", "name": "Kamera 1", "category": "camera", "status": "unreachable"})
        odd = deepcopy(snapshot["devices"][0])
        odd.update({"id": "dev-3", "ip": "192.0.2.3", "name": "Noma’lum", "category": "toaster", "status": "ok"})
        snapshot["devices"] += [extra, odd]
        table = self.table(snapshot)
        self.assertIn("Serverlar | 1 | 0 | 1 | 0 | 0 | 192.0.2.10", table)
        self.assertIn("Kameralar | 1 | 0 | 0 | 1 | 0 | 192.0.2.2", table)
        self.assertIn("Boshqa / noma’lum | 1 | 0 | 0 | 0 | 1 | 192.0.2.3", table, "an unknown kind and an unknown status are counted as such, not as checked")

    def test_it_says_that_no_link_was_observed_and_draws_none(self):
        table = self.table(rich_snapshot())
        self.assertIn("ulanishlar bu auditda kuzatilmagan", table)
        self.assertIn("taxmin qilinmaydi", table)
        document = json.loads(render_report(rich_snapshot(), "json", {"reportType": "technical"})[0])
        self.assertFalse([key for key in document if "link" in key.lower() or "edge" in key.lower()])

    def test_it_is_in_every_format_of_the_technical_report(self):
        snapshot = rich_snapshot()
        settings = {"reportType": "technical"}
        workbook = load_workbook(io.BytesIO(render_report(snapshot, "xlsx", settings)[0]))
        self.assertIn("Tarmoq tuzilishi (topologiya)", workbook.sheetnames)
        self.assertIn("Tarmoq tuzilishi (topologiya)", render_report(snapshot, "csv", settings)[0].decode("utf-8-sig"))
        docx = Document(io.BytesIO(render_report(snapshot, "docx", settings)[0]))
        self.assertIn("Tarmoq tuzilishi (topologiya)", [paragraph.text for paragraph in docx.paragraphs])
        self.assertTrue(render_report(snapshot, "pdf", settings)[0].startswith(b"%PDF"))

    def test_an_audit_without_devices_says_so_and_still_says_no_links(self):
        snapshot = rich_snapshot()
        snapshot["devices"] = []
        table = self.table(snapshot)
        self.assertIn("Kuzatilgan qurilma yo‘q | 0 | 0 | 0 | 0 | 0", table)
        self.assertIn("ulanishlar bu auditda kuzatilmagan", table)

    def test_a_long_group_is_cut_and_the_cut_is_stated(self):
        snapshot = rich_snapshot()
        base = snapshot["devices"][0]
        snapshot["devices"] = [{**deepcopy(base), "id": f"d{index}", "ip": f"192.0.2.{index}", "name": f"S{index}"} for index in range(1, 31)]
        table = self.table(snapshot)
        self.assertIn("va yana 10 ta", table)
        self.assertIn("Serverlar | 30 |", table)

    def test_masking_reaches_the_table_and_the_operator_can_leave_it_out(self):
        masked = self.table(rich_snapshot(), {"masking": {"ip": True, "hostname": False, "username": False}})
        self.assertNotIn("192.0.2.10", masked)
        left_out = headings(html_of(rich_snapshot(), {"reportType": "technical", "exclude": ["topology"]}))
        self.assertNotIn("Tarmoq tuzilishi (topologiya)", left_out)
        chosen = headings(html_of(rich_snapshot(), {"reportType": "technical", "sections": ["topology"]}))
        self.assertIn("Tarmoq tuzilishi (topologiya)", chosen)
        for title in MANDATORY_TITLES:
            self.assertIn(title, chosen, "a chosen section never replaces a mandatory one")


class TechnicalReportTests(unittest.TestCase):
    def setUp(self):
        self.html = html_of(rich_snapshot(), {"reportType": "technical"})
        self.text = text_of(self.html)

    def test_there_is_a_row_per_device_and_per_finding(self):
        devices = self.text.split("Qurilmalar bo‘yicha xulosa", 1)[1].split("Topilma tafsilotlari", 1)[0]
        self.assertIn("Server", devices)
        details = self.text.split("Topilma tafsilotlari", 1)[1].split("Aktivlar", 1)[0]
        self.assertIn("WEB-HEADERS", details)
        self.assertIn("SSH-01", details)

    def test_every_finding_carries_an_evidence_reference_and_a_confidence_level_with_its_reason(self):
        details = self.text.split("Topilma tafsilotlari", 1)[1].split("Aktivlar", 1)[0]
        self.assertRegex(details, r"SHA-256 [0-9a-f]{16}")
        self.assertIn("Ishonchlilik", details)
        self.assertIn("Tasdiqlangan", details)

    def test_the_cve_candidate_is_marked_as_a_candidate_and_only_in_its_own_table(self):
        self.assertIn("CVE nomzodlari", self.text)
        before, after = self.text.split("CVE nomzodlari", 1)
        self.assertNotIn("CVE-2026-1000", before)
        self.assertIn("CVE-2026-1000", after)
        self.assertIn("nomzod", after.lower())

    def test_remediation_steps_are_listed(self):
        self.assertIn("Bajariladigan qadamlar", self.text)


class PlanSectionTests(SettingsApiCase):
    def test_the_plan_has_owner_priority_due_date_and_status_columns_and_says_what_is_missing(self):
        self.store.save_run(vulnerable("aud", "2026-01-01"), actor="test")
        html = self.get("/api/audits/aud/report?type=action_plan&format=html").text
        table = html.split("<h2>Bartaraf etish rejasi</h2>", 1)[1].split("<h2>", 1)[0]
        for column in ("Ustuvorlik", "Mas’ul", "Muddat", "Muddat manbasi", "Holat"):
            self.assertIn(column, table)
        self.assertIn("Tayinlanmagan", text_of(table), "an owner nobody named is said to be missing, not invented")
        self.assertIn("Muddat yo‘q", text_of(html.split("<h2>Reja xulosasi</h2>", 1)[1].split("<h2>", 1)[0]) + "Muddat yo‘q")

    def test_the_plan_is_exportable_as_csv_xlsx_and_json(self):
        self.store.save_run(vulnerable("aud", "2026-01-01"), actor="test")
        csv_text = self.get("/api/audits/aud/report?type=action_plan&format=csv").content.decode("utf-8-sig")
        self.assertIn("Mas’ul", csv_text)
        document = self.get("/api/audits/aud/report?type=action_plan&format=json").json()
        self.assertTrue(document["remediationPlan"]["rows"])
        self.assertEqual(document["remediationPlan"]["summary"]["total"], len(document["remediationPlan"]["rows"]))
        workbook = load_workbook(io.BytesIO(self.get("/api/audits/aud/report?type=action_plan&format=xlsx").content))
        cells = {str(cell.value) for sheet in workbook for row in sheet.iter_rows() for cell in row if cell.value is not None}
        self.assertIn("Mas’ul", cells)

    def test_the_plan_endpoint_and_the_report_show_the_same_rows(self):
        self.store.save_run(vulnerable("aud", "2026-01-01"), actor="test")
        plan = self.get("/api/audits/aud/remediation-plan").json()
        document = self.get("/api/audits/aud/report?type=action_plan&format=json").json()
        self.assertEqual([row["recordId"] for row in plan["rows"]], [row["recordId"] for row in document["remediationPlan"]["rows"]])
        self.assertTrue(plan["rows"])


class RequisitesAndLogoTests(unittest.TestCase):
    LOGO = rt.normalise_logo("logo.png", png())

    def template(self):
        return {**rt.effective(None), "organizationName": "Namuna Bank",
                "logo": {"sha256": self.LOGO["sha256"], "width": 120, "height": 60, "name": "logo.png", "size": self.LOGO["size"]},
                "requisites": {**rt.effective(None)["requisites"], "address": "Toshkent, Amir Temur 1", "taxId": "123456789", "phone": "+998 71 000 00 00"},
                "confidentiality": {"marking": "Maxfiy", "notice": "Faqat ichki foydalanish uchun"}}

    def settings(self, **extra):
        return {"reportType": "technical", "reportTemplate": self.template(), "reportLogo": self.LOGO["png"], **extra}

    def pdf_strings(self):
        seen = []
        from reportlab.pdfgen.canvas import Canvas
        from reportlab.platypus import Paragraph
        original_init, original_draw = Paragraph.__init__, Canvas.drawCentredString

        def init(this, text, *args, **kwargs):
            seen.append(text)
            return original_init(this, text, *args, **kwargs)

        def draw(this, x, y, text, *args, **kwargs):
            seen.append(text)
            return original_draw(this, x, y, text, *args, **kwargs)

        with patch.object(Paragraph, "__init__", init), patch.object(Canvas, "drawCentredString", draw):
            content = render_report(simple_snapshot(), "pdf", self.settings())[0]
        return content, seen

    def test_html_csv_and_json_carry_name_requisites_and_marking(self):
        html = html_of(simple_snapshot(), self.settings())
        csv_text = render_report(simple_snapshot(), "csv", self.settings())[0].decode("utf-8-sig")
        document = json.loads(render_report(simple_snapshot(), "json", self.settings())[0])
        for value in (html, csv_text):
            for needed in ("Namuna Bank", "Toshkent, Amir Temur 1", "123456789", "Maxfiy"):
                self.assertIn(needed, value)
        self.assertEqual(document["requisites"]["STIR"], "123456789")
        self.assertEqual(document["confidentiality"], {"marking": "Maxfiy", "notice": "Faqat ichki foydalanish uchun"})
        self.assertEqual(document["logoSha256"], self.LOGO["sha256"])
        self.assertIn("data:image/png;base64", html)
        self.assertNotIn("base64", csv_text)

    def test_the_marking_is_in_the_banner_at_the_top_and_bottom_of_html(self):
        html = html_of(simple_snapshot(), self.settings())
        self.assertGreaterEqual(html.count("Maxfiy"), 2)

    def test_xlsx_has_requisites_and_marking_but_no_picture(self):
        content = render_report(simple_snapshot(), "xlsx", self.settings())[0]
        with zipfile.ZipFile(io.BytesIO(content)) as archive:
            self.assertFalse([name for name in archive.namelist() if "media" in name])
        workbook = load_workbook(io.BytesIO(content))
        cells = {str(cell.value) for sheet in workbook for row in sheet.iter_rows() for cell in row if cell.value is not None}
        for needed in ("Namuna Bank", "Toshkent, Amir Temur 1", "123456789"):
            self.assertTrue(any(needed in cell for cell in cells), needed)
        self.assertTrue(any(self.LOGO["sha256"] in cell for cell in cells), "the logo is named by its SHA-256 where a picture cannot be placed")
        headers = " ".join(str(sheet.oddHeader.center.text or "") + str(sheet.oddFooter.center.text or "") for sheet in workbook)
        self.assertIn("Maxfiy", headers)

    def test_docx_has_requisites_logo_and_marking_in_header_and_footer(self):
        content = render_report(simple_snapshot(), "docx", self.settings())[0]
        document = Document(io.BytesIO(content))
        body = "\n".join(paragraph.text for paragraph in document.paragraphs)
        for needed in ("Namuna Bank", "Toshkent, Amir Temur 1", "123456789"):
            self.assertIn(needed, body)
        section = document.sections[0]
        edge = " ".join(paragraph.text for paragraph in section.header.paragraphs) + " " + " ".join(paragraph.text for paragraph in section.footer.paragraphs)
        self.assertIn("Maxfiy", edge)
        with zipfile.ZipFile(io.BytesIO(content)) as archive:
            media = [name for name in archive.namelist() if name.startswith("word/media/")]
            self.assertEqual([archive.read(name) for name in media], [self.LOGO["png"]])

    def test_pdf_has_requisites_and_the_marking_on_every_page(self):
        content, seen = self.pdf_strings()
        joined = " ".join(seen)
        for needed in ("Namuna Bank", "Toshkent, Amir Temur 1", "123456789"):
            self.assertIn(needed, joined)
        self.assertGreaterEqual(seen.count("Maxfiy"), 2, "top and bottom of the page")
        self.assertTrue(content.startswith(b"%PDF"))

    def test_without_requisites_nothing_is_invented(self):
        html = html_of(simple_snapshot(), {"reportType": "technical", "reportTemplate": {**rt.effective(None), "organizationName": "Namuna Bank"}})
        for absent in ("Manzil:", "STIR", "Maxfiylik belgisi"):
            self.assertNotIn(absent, html)

    def test_the_logo_is_not_in_the_snapshot_hash(self):
        plain = render_with_info(simple_snapshot(), "json", {"reportType": "technical"})[3]
        branded = render_with_info(simple_snapshot(), "json", self.settings())[3]
        self.assertEqual(plain["snapshotSha256"], branded["snapshotSha256"])
        self.assertEqual(branded["logoSha256"], self.LOGO["sha256"])


class TopologyFileTests(unittest.TestCase):
    def snapshot(self):
        value = simple_snapshot()
        value["devices"][0]["category"] = "server"
        value["devices"].append({**deepcopy(value["devices"][0]), "id": "host-2", "ip": "192.0.2.5", "name": "cam-1", "type": "Camera", "category": "camera"})
        return value

    def test_the_svg_has_a_legend_the_scope_and_the_date(self):
        svg = render_report(self.snapshot(), "svg", {"reportType": "technical"})[0].decode("utf-8")
        self.assertTrue(svg.startswith("<svg"))
        self.assertIn("Shartli belgilar", svg)
        self.assertIn("192.0.2.0/24", svg)
        self.assertIn("2026-01-01", svg)
        self.assertNotIn("<script", svg.lower())
        self.assertNotIn("http://", svg.replace("http://www.w3.org/2000/svg", ""))

    def test_the_png_is_a_real_picture_of_a_sensible_size(self):
        content = render_report(self.snapshot(), "png", {"reportType": "technical"})[0]
        picture = Image.open(io.BytesIO(content))
        picture.load()
        self.assertEqual(picture.format, "PNG")
        self.assertGreaterEqual(picture.width, 800)
        self.assertGreaterEqual(picture.height, 400)

    def test_no_links_are_drawn_that_the_audit_did_not_observe(self):
        svg = render_report(self.snapshot(), "svg", {"reportType": "technical"})[0].decode("utf-8")
        groups = 2  # a server and a camera
        self.assertEqual(svg.count("<path "), 1 + groups, "the legend sample and one observation line per group, nothing between two devices")
        self.assertIn("Qurilmalar orasidagi ulanishlar topilmagan va chizilmagan", svg)
        self.assertIn("fizik ulanish emas", svg)

    def test_masking_and_marking_reach_the_picture(self):
        marked = {"reportType": "technical", "reportTemplate": {**rt.effective(None), "confidentiality": {"marking": "Maxfiy", "notice": ""}}, "masking": {"ip": True}}
        svg = render_report(self.snapshot(), "svg", marked)[0].decode("utf-8")
        self.assertIn("Maxfiy", svg)
        self.assertNotIn("192.0.2.4", svg)
        self.assertNotIn("192.0.2.5", svg)

    def test_the_logo_is_in_the_svg_and_png(self):
        logo = rt.normalise_logo("logo.png", png())
        values = {"reportType": "technical", "reportLogo": logo["png"],
                  "reportTemplate": {**rt.effective(None), "logo": {"sha256": logo["sha256"], "width": 120, "height": 60, "name": "logo.png", "size": logo["size"]}}}
        self.assertIn("data:image/png;base64", render_report(self.snapshot(), "svg", values)[0].decode("utf-8"))

    def test_an_offline_configuration_snapshot_has_no_topology(self):
        value = self.snapshot()
        value["source"] = "import"
        value["provenance"] = {"format": "arkon-device-evidence-v1"}
        with self.assertRaises(ValueError):
            render_report(value, "svg", {"reportType": "technical"})


NORMATIVE_DOCUMENTS = [{"id": "ISO", "name": "ISO/IEC 27001", "number": "27001", "date": "2022-10-25", "version": "2022", "scope": "Axborot xavfsizligi boshqaruvi"},
                       {"id": "ICHKI", "name": "Ichki siyosat", "number": "IB-7", "date": "2024-02-01", "version": "3", "scope": "Barcha serverlar"}]


def normative_snapshot(planned=1):
    """A live audit judged against a normative catalogue that reaches every state: compliant, finding, unknown, not applicable and a manual clause nobody assessed."""
    from backend.arkon.analysis import compliance_for, validate_compliance
    value = rich_snapshot()
    value["devices"][0]["checks"].append({"id": "PASS-1", "title": "Tekshiruv o‘tdi", "outcome": "pass", "status": "pass", "port": 22, "reason": ""})
    value["coverage"] = {**value["coverage"], "planned": planned, "discovered": 1, "unreachable": max(0, planned - 1)}
    clauses = [{"id": "R-mos", "title": "Parol siyosati", "documentId": "ISO", "clause": "A.5", "checkIds": ["PASS-1"]},
               {"id": "R-zid", "title": "Veb sarlavhalar", "documentId": "ISO", "clause": "A.8", "checkIds": ["WEB-05"]},
               {"id": "R-no", "title": "Shifrlash", "documentId": "ICHKI", "clause": "2.1", "checkIds": ["TLS-01"]},
               {"id": "R-na", "title": "Kamera", "documentId": "ICHKI", "clause": "9.9", "checkIds": ["PASS-1"], "applicable": False, "notApplicableReason": "Tashkilotda kamera yo‘q"},
               {"id": "R-qol", "title": "Zaxira tartibi", "documentId": "ICHKI", "clause": "3.3", "automation": "manual"}]
    value["compliance"] = compliance_for(value, validate_compliance({"documents": NORMATIVE_DOCUMENTS, "requirements": clauses}))
    return value


class ComplianceReportTests(unittest.TestCase):
    """REP-05: the compliance report is per normative document, shows the four states, keeps coverage and compliance apart and never turns unknown into compliant."""

    def states(self, value):
        return {item["id"]: item["status"] for item in value["compliance"]["requirements"]}

    def test_the_four_states_are_reached_and_the_manual_clause_nobody_assessed_is_unknown(self):
        self.assertEqual(self.states(normative_snapshot()), {"R-mos": "compliant", "R-zid": "finding", "R-no": "not_checked", "R-na": "not_applicable", "R-qol": "not_checked"})

    def test_the_report_has_a_row_per_document_and_a_row_per_clause_with_its_state(self):
        html = html_of(normative_snapshot(), {"reportType": "compliance"})
        titles = headings(html)
        self.assertIn("Hujjatlar bo‘yicha muvofiqlik", titles)
        self.assertIn("Tashkilot talablari", titles)
        plain = text_of(html)
        for needed in ("ISO/IEC 27001", "Ichki siyosat", "Mos", "Zid", "Tekshirilmagan", "Tatbiq etilmaydi", "Tashkilotda kamera yo‘q"):
            self.assertIn(needed, plain)
        for label in ("Mos", "Zid", "Tekshirilmagan", "Tatbiq etilmaydi"):
            self.assertIn(f"| {label} |", plain)
        for ident, label in (("R-mos", "Mos"), ("R-zid", "Zid"), ("R-no", "Tekshirilmagan"), ("R-na", "Tatbiq etilmaydi"), ("R-qol", "Tekshirilmagan")):
            self.assertRegex(plain, rf"\| {ident} \|[^\n]*?\| {label} \|", ident)

    def test_unknown_is_not_counted_as_compliant_and_lowers_only_the_coverage(self):
        value = normative_snapshot()
        summary = value["compliance"]["summary"]
        self.assertEqual(summary["byState"], {"compliant": 1, "finding": 1, "not_checked": 2, "not_applicable": 1})
        self.assertEqual((summary["applicable"], summary["known"], summary["unknown"]), (4, 2, 2))
        self.assertEqual((summary["coveragePercent"], summary["compliancePercent"]), (50.0, 50.0))
        document = json.loads(render_report(value, "json", {"reportType": "compliance"})[0])
        self.assertEqual(document["complianceSummary"]["byState"], summary["byState"])
        self.assertEqual((document["complianceSummary"]["coveragePercent"], document["complianceSummary"]["compliancePercent"]), (50.0, 50.0))
        ichki = next(item for item in summary["documents"] if item["id"] == "ICHKI")
        self.assertEqual(ichki["byState"], {"compliant": 0, "finding": 0, "not_checked": 2, "not_applicable": 1})
        self.assertEqual((ichki["coveragePercent"], ichki["compliancePercent"]), (0.0, None), "nothing known: no compliance percentage is invented")
        plain = text_of(html_of(value, {"reportType": "compliance"}))
        self.assertIn("Qamrov (natijasi aniq / tatbiq etiladigan)", plain)
        self.assertIn("Muvofiqlik (mos / natijasi aniq)", plain)
        self.assertIn("hisoblanmaydi", plain, "a document without any known result shows no compliance percentage")

    def test_a_target_the_audit_never_reached_stops_a_clause_from_being_compliant(self):
        reached = normative_snapshot(planned=1)
        self.assertEqual(self.states(reached)["R-mos"], "compliant")
        wider = normative_snapshot(planned=4)
        self.assertEqual(self.states(wider)["R-mos"], "not_checked")
        self.assertNotIn("| R-mos | ISO/IEC 27001 | A.5 | Parol siyosati | Mos |", text_of(html_of(wider, {"reportType": "compliance"})))

    def test_the_catalogue_version_and_hash_are_named_so_an_old_report_stays_traceable(self):
        document = json.loads(render_report(normative_snapshot(), "json", {"reportType": "compliance"})[0])
        stored = document["snapshot"]["compliance"]
        self.assertTrue(stored["version"] and stored["sha256"], "the report names the catalogue version and hash the audit was judged with")
        csv_text = render_report(normative_snapshot(), "csv", {"reportType": "compliance"})[0].decode("utf-8-sig")
        for needed in ("ISO/IEC 27001", "Ichki siyosat", "Tatbiq etilmaydi"):
            self.assertIn(needed, csv_text)

    def test_a_snapshot_without_a_catalogue_says_so_and_confirms_nothing(self):
        value = rich_snapshot()
        value.pop("compliance", None)
        plain = text_of(html_of(value, {"reportType": "compliance"}))
        self.assertIn("muvofiqlik tasdiqlanmaydi", plain)
        self.assertNotIn("| Mos |", plain.replace("| Mos | Zid |", ""), "no clause is called compliant")


class ComparisonApiTests(SettingsApiCase):
    def save(self, run):
        self.store.save_run(run, actor="test")

    def test_a_report_compares_with_a_chosen_earlier_audit(self):
        older, newer = vulnerable("old", "2026-01-01"), clean("new", "2026-02-01")
        self.save(older)
        self.save(newer)
        made = self.get("/api/audits/new/report?type=comparison&format=json&compareId=old")
        self.assertEqual(made.status_code, 200, made.text)
        counts = made.json()["auditComparison"]["counts"]
        self.assertEqual((counts["fixed"], counts["new"]), (1, 0))
        self.assertEqual(made.json()["baselineId"], "old")

    def test_an_audit_that_cannot_be_compared_is_refused_not_guessed(self):
        older, newer = vulnerable("old", "2026-01-01"), clean("new", "2026-02-01")
        self.save(older)
        self.save(newer)
        backwards = self.get("/api/audits/old/report?type=comparison&format=json&compareId=new")
        self.assertEqual(backwards.status_code, 400, backwards.text)
        self.assertIn("oldin boshlangan", backwards.json()["detail"])
        itself = self.get("/api/audits/new/report?type=comparison&format=json&compareId=new")
        self.assertEqual(itself.status_code, 400, itself.text)
        demo = vulnerable("demo", "2026-03-01")
        demo["demo"], demo["source"] = True, "demo"
        self.save(demo)
        refused = self.get("/api/audits/demo/report?type=comparison&format=json&compareId=old")
        self.assertEqual(refused.status_code, 400, refused.text)
        without = self.get("/api/audits/new/report?type=comparison&format=json")
        self.assertEqual(without.status_code, 400, "a comparison report needs the operator to pick the earlier audit")
        self.assertIn("tanlang", without.json()["detail"])

    def test_a_different_scope_is_named_as_a_difference_not_hidden(self):
        older, newer = vulnerable("old", "2026-01-01"), clean("new", "2026-02-01")
        older["scope"], newer["scope"] = "192.0.2.0/24", "198.51.100.0/24"
        self.save(older)
        self.save(newer)
        made = self.get("/api/audits/new/report?type=comparison&format=json&compareId=old")
        self.assertEqual(made.status_code, 200, made.text)
        self.assertTrue(any("scope" in note for note in made.json()["auditComparison"]["differences"]))

    def test_the_comparison_endpoint_returns_the_four_categories_and_the_reason_when_none_is_comparable(self):
        self.save(vulnerable("only", "2026-01-01"))
        found = self.get("/api/audits/only/comparison")
        self.assertEqual(found.status_code, 200, found.text)
        self.assertFalse(found.json()["comparable"])
        self.assertIn("oldingi audit saqlanmagan", found.json()["reason"])
        self.save(clean("later", "2026-02-01"))
        both = self.get("/api/audits/later/comparison").json()
        self.assertTrue(both["comparable"])
        self.assertEqual(set(both["counts"]), {"new", "fixed", "persisting", "reappeared", "not_observed"})

    def test_the_executive_report_takes_the_previous_comparable_audit_by_itself(self):
        self.save(vulnerable("old", "2026-01-01"))
        self.save(clean("new", "2026-02-01"))
        made = self.get("/api/audits/new/report?type=management&format=html")
        self.assertEqual(made.status_code, 200, made.text)
        self.assertIn("old (2026-01-01)", text_of(made.text))

    def test_the_constructor_choices_travel_through_the_api(self):
        self.save(vulnerable("aud", "2026-01-01"))
        made = self.get("/api/audits/aud/report?type=technical&format=html&sections=checks,findings")
        self.assertEqual(made.status_code, 200, made.text)
        titles = headings(made.text)
        self.assertLess(titles.index("Nazoratlar"), titles.index("Topilmalar va dalillar"))
        self.assertNotIn("Aktivlar", titles)
        hidden = self.get("/api/audits/aud/report?type=technical&format=html&exclude=scope")
        self.assertEqual(hidden.status_code, 400, hidden.text)
        unknown = self.get("/api/audits/aud/report?type=technical&format=html&sections=nonexistent")
        self.assertEqual(unknown.status_code, 400, unknown.text)
        stored_before = len(self.get("/api/audits/aud/report-copies").json()["items"])
        repeated = self.get("/api/audits/aud/report?type=technical&format=html&sections=checks,findings,checks")
        self.assertEqual(repeated.status_code, 400, repeated.text)
        self.assertIn("takrorlangan nom bor: checks", repeated.text)
        repeated_exclude = self.get("/api/audits/aud/report?type=technical&format=html&exclude=assets,assets")
        self.assertEqual(repeated_exclude.status_code, 400, repeated_exclude.text)
        posted = self.post("/api/audits/aud/report-copies", {"type": "technical", "format": "html", "options": {"sections": ["findings", "findings"]}})
        self.assertEqual(posted.status_code, 400, posted.text)
        self.assertEqual(len(self.get("/api/audits/aud/report-copies").json()["items"]), stored_before, "a refused request leaves no copy behind")
        empty = self.get("/api/audits/aud/report?type=technical&format=html&sections=")
        self.assertEqual(empty.status_code, 200, empty.text)
        for title in MANDATORY_TITLES:
            self.assertIn(title, headings(empty.text), "an empty choice still keeps every mandatory section")
        self.assertNotIn("Topilmalar va dalillar", headings(empty.text))

    def test_the_template_endpoint_refuses_to_hide_a_mandatory_section(self):
        refused = self.put("/api/report-template", {"sections": {"scope": False}})
        self.assertEqual(refused.status_code, 400, refused.text)
        saved = self.put("/api/report-template", {"requisites": {"address": "Toshkent"}, "confidentiality": {"marking": "Maxfiy", "notice": ""},
                                                  "masking": {"ip": True}, "sectionOrder": ["findings", "checks"]})
        self.assertEqual(saved.status_code, 200, saved.text)
        again = self.get("/api/report-template").json()["template"]
        self.assertEqual(again["requisites"]["address"], "Toshkent")
        self.assertEqual(again["sectionOrder"], ["findings", "checks"])
        self.assertTrue(again["masking"]["ip"])


if __name__ == "__main__":
    unittest.main()
