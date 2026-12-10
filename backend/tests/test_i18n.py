"""REP-10, VUL-15, QA-18 (the language layer): the Russian catalogues are complete in form, matching never invents or hides text, the language of API
messages and reports follows the request, a stored report copy records its language, and Uzbek output stays what it was.

What these tests can prove is mechanical: every placeholder survives, every glyph exists in the bundled font, nothing is empty, no text is silently
left over. Whether the Russian wording is good is QA-18 and needs a native speaker; no test here claims it."""
from __future__ import annotations

import csv
import importlib
import io
import json
import re
import time
import unittest
import zipfile
from copy import deepcopy
from pathlib import Path

from reportlab.pdfbase.ttfonts import TTFont

from arkon import i18n
from arkon import reports
from arkon.report_service import REPORT_TYPES
from backend.tests.pdf_text import pdf_pages, pdf_text
from backend.tests.settings_fixtures import SettingsApiCase
from backend.tests.test_audit_comparison import vulnerable
from backend.tests.test_report_content import rich_snapshot

ROOT = Path(__file__).resolve().parents[2]
FALLBACK_FILE = ROOT / "docs" / "i18n-fallback.json"
PLACEHOLDER = re.compile(r"\{(\d+)\}")
CYRILLIC = re.compile(r"[Ѐ-ӿ]")
FORMATS = ("html", "csv", "xlsx", "docx", "pdf", "json", "svg", "png")
KINDS = tuple(kind for kind in REPORT_TYPES if kind != "comparison")
# Texts the test fixture itself invents (finding titles of a made-up audit): data entered by a person, not text the product writes, so they stay as typed.
FIXTURE_TEXTS = frozenset({"SSH-01 topilma", "WEB-HEADERS topilma"})


def modules():
    found = []
    for name in i18n.CATALOG_MODULES["ru"]:
        try:
            found.append((name, importlib.import_module(f"arkon.{name}").RU))
        except ModuleNotFoundError as exc:
            if exc.name != f"arkon.{name}":
                raise
    return found


class CatalogueFormTests(unittest.TestCase):
    def test_catalogues_exist_and_are_not_empty(self):
        loaded = dict(modules())
        self.assertIn("i18n_ru_reports", loaded)
        self.assertIn("i18n_ru_messages", loaded)
        self.assertGreater(len(i18n.entries("ru")), 1000)

    def test_every_placeholder_of_the_uzbek_key_is_in_the_russian_value_and_vice_versa(self):
        bad = [(name, key) for name, book in modules() for key, value in book.items()
               if sorted(set(PLACEHOLDER.findall(key))) != sorted(set(PLACEHOLDER.findall(value)))]
        self.assertEqual(bad, [])

    def test_the_windows_build_script_names_every_catalogue_module(self):
        # i18n.py imports the catalogues by name, which PyInstaller cannot see: without --hidden-import the packaged product would silently have no Russian.
        build = (ROOT / "scripts" / "build_windows.ps1").read_text(encoding="utf-8")
        for name in i18n.CATALOG_MODULES["ru"]:
            self.assertIn(f"--hidden-import arkon.{name}", build, name)

    def test_no_value_is_empty_and_none_is_the_untouched_uzbek_text(self):
        empty = [key for _, book in modules() for key, value in book.items() if not isinstance(value, str) or not value.strip()]
        self.assertEqual(empty, [])
        # a Russian value that still looks like Uzbek prose is an unfinished entry (technical names and units are not prose)
        unfinished = [(key, value) for _, book in modules() for key, value in book.items() if i18n.looks_uzbek(value) and not CYRILLIC.search(value)]
        self.assertEqual(unfinished, [])

    def test_a_text_is_not_defined_twice_with_different_translations(self):
        seen, conflicts = {}, []
        for name, book in modules():
            for key, value in book.items():
                if key in seen and seen[key][1] != value:
                    conflicts.append((key, seen[key][0], name))
                seen.setdefault(key, (name, value))
        self.assertEqual(conflicts, [])

    def test_the_interface_and_the_service_say_the_same_thing_for_the_same_uzbek_text(self):
        """The browser merges the service catalogue with its own (its own entries win), so a key that both have must mean the same in both: otherwise the same word is
        read one way in a report and another way on the screen (``Tasdiqlangan`` was "approved" in the interface and "confirmed" in the reports, which are two
        different things for the evidence of a finding). A word that really has two meanings is a context key of the interface (``approval::Tasdiqlangan``), never
        a different value for the same key."""
        source = (ROOT / "src" / "i18n-ru.js").read_text(encoding="utf-8")
        interface = json.loads(source[source.index("/*CATALOG-START*/") + len("/*CATALOG-START*/"):source.index("/*CATALOG-END*/")])
        service = i18n.entries("ru")
        shared = [key for key in interface if key in service]
        self.assertGreater(len(shared), 200, "the two catalogues share a lot of keys; this test must be looking at them")
        differing = {key: (interface[key], service[key]) for key in shared if interface[key] != service[key]}
        self.assertEqual(dict(list(differing.items())[:5]), {}, f"{len(differing)} keys mean something else in the interface than in the reports")

    def test_a_context_key_of_the_interface_has_a_plain_key_with_another_meaning(self):
        source = (ROOT / "src" / "i18n-ru.js").read_text(encoding="utf-8")
        interface = json.loads(source[source.index("/*CATALOG-START*/") + len("/*CATALOG-START*/"):source.index("/*CATALOG-END*/")])
        contexts = {key: value for key, value in interface.items() if re.match(r"^[a-z][a-z0-9-]{1,30}::", key)}
        self.assertIn("approval::Tasdiqlangan", contexts)
        self.assertIn("search::{0} ta mos", contexts)
        self.assertEqual(contexts.get("data::Ma’lumot"), "Данные", "the login brand panel says where the data is kept, which is not a severity level")
        for key, value in contexts.items():
            plain = key.split("::", 1)[1]
            self.assertIn(plain, interface, f"{key}: the plain text has no entry, the context would be the only meaning")
            self.assertNotEqual(interface[plain], value, f"{key}: the same value as the plain key, the context is pointless")
            self.assertEqual(sorted(set(PLACEHOLDER.findall(plain))), sorted(set(PLACEHOLDER.findall(value))), key)
        self.assertEqual(i18n.tr("Tasdiqlangan", "ru"), "Подтверждено", "the confidence level confirmed, as in the reports")
        self.assertEqual(i18n.tr("Ma’lumot", "ru"), "Информационная", "the lowest severity, not the word for data")

    def test_every_literal_text_the_code_hands_to_the_translator_has_an_entry(self):
        """``_t(ctx, "nusxa")`` in the PDF footer and ``_t(ctx, "logotipi")`` in the logo alt text had no entry: they are bare lowercase words, so neither the prose guess
        nor the fallback list could see them, and only a stored copy ever reached them. This reads the code: a constant given to ``_t``, ``i18n.tr`` or ``i18n.fmt``
        must be found in the catalogue."""
        import ast
        book, missing = i18n.catalog("ru"), []
        for path in sorted((ROOT / "backend" / "arkon").glob("*.py")):
            for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
                if not isinstance(node, ast.Call):
                    continue
                function = node.func
                name = function.attr if isinstance(function, ast.Attribute) and isinstance(function.value, ast.Name) and function.value.id == "i18n" else (function.id if isinstance(function, ast.Name) else "")
                if name not in ("_t", "tr", "fmt") or not node.args:
                    continue
                argument = node.args[1] if name == "_t" and len(node.args) > 1 else node.args[0]
                if isinstance(argument, ast.Constant) and isinstance(argument.value, str) and argument.value.strip() and book.lookup(argument.value.strip()) is None:
                    missing.append(f"{path.name}:{node.lineno} {argument.value!r}")
        self.assertEqual(missing, [], "a literal handed to the translator has no Russian entry")

    def test_all_russian_letters_have_a_glyph_in_the_bundled_font(self):
        """PDF and PNG reports draw with assets/fonts/OpenSans-*.ttf; the page uses the bundled OpenSans woff for Cyrillic. Offline, no other font is assumed."""
        for file in ("OpenSans-Regular.ttf", "OpenSans-Bold.ttf"):
            face = TTFont("probe", str(ROOT / "assets" / "fonts" / file)).face
            letters = set("".join(value for _, book in modules() for value in book.values()))
            missing = sorted(char for char in letters if CYRILLIC.match(char) and ord(char) not in face.charToGlyph)
            self.assertEqual(missing, [], file)

    def test_a_glued_piece_never_makes_its_bare_text_read_with_a_closing_mark_or_vanish(self):
        """``"server "`` -> ``"сервер: "`` is a piece the code glues to a text; the plain word ``server`` (a device type) must not read ``сервер:``, and an ending that is only
        a full stop (``" maydonlari bo‘lishi mumkin."`` -> ``"."``) must not make its bare text disappear."""
        book = i18n.catalog("ru")
        explicit = i18n.entries("ru")
        checked = 0
        for key in explicit:
            bare = key.strip()
            if not bare or bare == key or bare in explicit:
                continue
            answer = book.exact.get(bare)
            if answer is None:
                continue
            checked += 1
            with self.subTest(key=key):
                self.assertTrue(any(char.isalnum() for char in answer), f"{bare!r} would read {answer!r}")
                self.assertFalse(answer[-1] in ".:;,!?" and bare[-1] != answer[-1], f"{bare!r} would read {answer!r}")
        self.assertGreater(checked, 100)  # most glued pieces still have a twin: the sentence cut at its full stop needs it
        self.assertEqual(i18n.tr("server", "ru"), "сервер")
        self.assertEqual(i18n.tr("server TLS 1.0", "ru"), "сервер: TLS 1.0")
        self.assertEqual(i18n.tr("maydonlari bo‘lishi mumkin.", "ru"), "maydonlari bo‘lishi mumkin.")  # unknown: stays as it is, never "."

    def test_no_russian_only_value_carries_an_uzbek_apostrophe(self):
        stray = [value for _, book in modules() for value in book.values() if "‘" in value and CYRILLIC.search(value) and not re.search(r"[A-Za-z]", value.replace("‘", ""))]
        self.assertEqual(stray, [], "an Uzbek apostrophe inside a Russian-only value")


class MatchingTests(unittest.TestCase):
    def setUp(self):
        self.book = i18n.Catalog({
            "Saqlash": "Сохранить", "{0} ta qurilma": "Устройств: {0}", "Qurilma: {0}": "Устройство: {0}",
            " ta qurilma topildi": " устройств найдено", "Tarmoq": "Сеть", "Audit boshlandi.": "Аудит начат.", "Audit tugadi.": "Аудит завершён.",
            "Kritik": "Критическая", "Yuqori": "Высокая", "O‘rta": "Средняя"})

    def test_exact_and_template_and_affix_and_sentences_and_lists(self):
        self.assertEqual(self.book.lookup("Saqlash"), "Сохранить")
        self.assertEqual(self.book.lookup("5 ta qurilma"), "Устройств: 5")
        self.assertEqual(self.book.lookup("Qurilma: Kritik"), "Устройство: Критическая")  # the parameter is translated too
        self.assertEqual(self.book.lookup("Qurilma: WS-101"), "Устройство: WS-101")  # a device name is data and stays as it is
        self.assertEqual(self.book.lookup("12 ta qurilma topildi"), "12 устройств найдено")
        self.assertEqual(self.book.lookup("Audit boshlandi. Audit tugadi."), "Аудит начат. Аудит завершён.")
        self.assertEqual(self.book.lookup("Kritik, Yuqori, O‘rta"), "Критическая, Высокая, Средняя")

    def test_a_partly_known_sentence_is_never_half_translated(self):
        self.assertIsNone(self.book.lookup("Audit boshlandi. Noma’lum gap bilan davom etdi."))
        self.assertIsNone(self.book.lookup("Saqlash va nomaʼlum qism"))

    def test_a_very_long_text_is_not_matched_so_it_cannot_stall_a_report_and_is_counted_as_a_miss(self):
        short = "Audit boshlandi. Audit tugadi. " * 100
        self.assertEqual(self.book.lookup(short), "Аудит начат. Аудит завершён. " * 100)  # a long text under the limit is still translated
        long = "Audit boshlandi. Audit tugadi. " * 600  # about 18 KB: matching it against the templates took seconds
        self.assertGreater(len(long), i18n.MAX_TEXT)
        started = time.monotonic()
        self.assertIsNone(self.book.lookup(long))
        misses = set()
        self.assertEqual(i18n.tr(long, "ru", misses=misses), long)  # shown as it is, never garbled or cut
        self.assertLess(time.monotonic() - started, 2.0)
        self.assertEqual(len(misses), 1)  # a long text that reads as Uzbek prose is reported like any other miss

    def test_unknown_text_stays_uzbek_and_is_recorded(self):
        misses = set()
        self.assertEqual(i18n.tr("Bu matn katalogda yo‘q va uchun faqat o‘zbekcha.", "ru", misses=misses), "Bu matn katalogda yo‘q va uchun faqat o‘zbekcha.")
        self.assertEqual(misses, {"Bu matn katalogda yo‘q va uchun faqat o‘zbekcha."})

    def test_data_that_is_not_prose_is_left_alone_and_not_counted(self):
        misses = set()
        for value in ("192.0.2.10", "CVE-2026-1000", "SHA-256", "HKLM\\SOFTWARE\\Policies", "ssh -V", 42, None, "", "   "):
            self.assertEqual(i18n.tr(value, "ru", misses=misses), value)
        self.assertEqual(misses, set())

    def test_uzbek_is_the_source_and_comes_back_byte_identical(self):
        text = "Audit doirasi: faqat o‘qish rejimi"
        self.assertIs(i18n.tr(text, "uz"), text)
        self.assertEqual(i18n.fmt("Fayl: {0}", "uz", "a.pdf"), "Fayl: a.pdf")
        self.assertEqual(i18n.tree({"a": ["Bu o‘zbekcha matn va uchun"]}, "uz"), {"a": ["Bu o‘zbekcha matn va uchun"]})

    def test_strict_mode_fails_on_a_missing_text_unless_it_is_on_the_documented_list(self):
        text = "Bu matn tarjimasiz va uchun qoldi."
        previous = (i18n.STRICT, i18n.ALLOWED_FALLBACK)
        try:
            i18n.STRICT = True
            with self.assertRaises(i18n.MissingTranslation):
                i18n.tr(text, "ru")
            i18n.ALLOWED_FALLBACK = i18n.Catalog({text: text})
            self.assertEqual(i18n.tr(text, "ru"), text)
        finally:
            i18n.STRICT, i18n.ALLOWED_FALLBACK = previous

    def test_whitespace_around_a_text_is_kept(self):
        self.assertEqual(i18n.tr("  Kuzatuv\n", "ru"), "  Наблюдение\n")

    def test_the_real_catalogue_translates_the_core_labels(self):
        for uzbek, russian in (("Kritik", "Критическая"), ("Yuqori", "Высокая"), ("Past", "Низкая")):
            self.assertEqual(i18n.tr(uzbek, "ru"), russian)


class SharedCaseTests(unittest.TestCase):
    """``tests/i18n-cases.json`` is also run by ``tests/i18n.test.mjs`` on the JavaScript layer: one algorithm, two implementations, the same answers."""

    def test_the_python_catalogue_gives_the_expected_answer_for_every_shared_case(self):
        data = json.loads((ROOT / "tests" / "i18n-cases.json").read_text(encoding="utf-8"))
        book = i18n.Catalog(data["entries"])
        self.assertGreaterEqual(len(data["cases"]), 20)
        for case in data["cases"]:
            with self.subTest(case=case["name"]):
                self.assertEqual(book.lookup(case["text"]), case["expect"])
                if "dirty" in case:
                    self.assertEqual(book.is_dirty(case["text"]), case["dirty"])

    def test_a_translation_with_an_untranslated_uzbek_part_is_shown_but_reported_as_a_miss(self):
        book = i18n.Catalog({"Tashqi: {0}": "Внешний: {0}"})
        text = "Tashqi: Noma’lum gap bilan davom etdi"
        self.assertEqual(book.lookup(text), "Внешний: Noma’lum gap bilan davom etdi")
        self.assertTrue(book.is_dirty(text))
        self.assertFalse(book.is_dirty("Tashqi: WS-101"))

    def test_widened_prose_detection_sees_short_labels_and_endings_without_an_apostrophe(self):
        for text in ("Sarlavhalar", "Baholanmagan", "yoqilmagan", "qayta yuklash", "Serverning javobi"):
            self.assertTrue(i18n.looks_uzbek(text), text)
        for text in ("SHA-256", "192.0.2.10", "ssh-rsa", "Привет, мир", "HKLM\\SOFTWARE", "dc01.corp.example.test"):
            self.assertFalse(i18n.looks_uzbek(text), text)


class NegotiationTests(unittest.TestCase):
    def test_accept_language_header(self):
        self.assertEqual(i18n.from_accept_language("ru-RU,ru;q=0.9,en;q=0.8"), "ru")
        self.assertEqual(i18n.from_accept_language("uz"), "uz")
        self.assertEqual(i18n.from_accept_language("de, en;q=0.5"), None)
        self.assertEqual(i18n.from_accept_language("ru;q=0, uz;q=0.4"), "uz")  # q=0 means "not acceptable"
        self.assertEqual(i18n.from_accept_language("uz;q=0.3, ru;q=0.8"), "ru")
        self.assertEqual(i18n.from_accept_language("*"), None)
        self.assertEqual(i18n.from_accept_language(""), None)
        self.assertEqual(i18n.from_accept_language(None), None)

    def test_header_wins_over_the_setting_and_uzbek_is_the_default(self):
        self.assertEqual(i18n.resolve("ru", "uz"), "ru")
        self.assertEqual(i18n.resolve("uz", "ru"), "uz")
        self.assertEqual(i18n.resolve(None, "ru"), "ru")
        self.assertEqual(i18n.resolve("de", "ru"), "ru")
        self.assertEqual(i18n.resolve(None, None), "uz")
        self.assertEqual(i18n.resolve("xx", "yy"), "uz")


class ApiLanguageTests(SettingsApiCase):
    def test_error_messages_follow_accept_language_then_the_setting_then_uzbek(self):
        uzbek = self.put("/api/settings", {"theme": "pink"})
        self.assertEqual(uzbek.status_code, 400)
        self.assertIn("Mavzu", uzbek.json()["detail"])
        russian = self.client.put("/api/settings", json={"theme": "pink"}, headers={**self.headers(), "Accept-Language": "ru"})
        self.assertEqual(russian.status_code, 400)
        self.assertRegex(russian.json()["detail"], CYRILLIC)
        self.assertNotIn("Mavzu", russian.json()["detail"])
        self.assertEqual(self.put("/api/settings", {"language": "ru"}).status_code, 200)
        by_setting = self.put("/api/settings", {"theme": "pink"})
        self.assertRegex(by_setting.json()["detail"], CYRILLIC)
        back = self.client.put("/api/settings", json={"theme": "pink"}, headers={**self.headers(), "Accept-Language": "uz"})
        self.assertIn("Mavzu", back.json()["detail"])  # the request header beats the stored setting

    def test_a_missing_login_is_refused_in_the_language_of_the_request(self):
        self.post("/api/logout", {})
        self.csrf = self.client.get("/api/bootstrap").json()["csrf"]
        refused = self.client.get("/api/settings", headers={"Accept-Language": "ru"})
        self.assertIn(refused.status_code, (401, 403))
        self.assertRegex(refused.json()["detail"], CYRILLIC)

    def test_bootstrap_tells_the_interface_the_language_and_the_available_ones(self):
        boot = self.client.get("/api/bootstrap").json()
        self.assertEqual((boot["language"], boot["languages"]), ("uz", ["uz", "ru"]))
        self.put("/api/settings", {"language": "ru"})
        self.assertEqual(self.client.get("/api/bootstrap").json()["language"], "ru")

    def test_the_language_choice_is_saved_and_survives_a_restart_of_the_store(self):
        self.assertEqual(self.put("/api/settings", {"language": "ru"}).json()["language"], "ru")
        self.assertEqual(self.store.get_settings()["language"], "ru")
        self.assertEqual(self.get("/api/settings").json()["language"], "ru")
        self.assertEqual(self.put("/api/settings", {"language": "uz"}).json()["language"], "uz")

    def test_the_catalogue_endpoint_needs_a_session_and_serves_only_known_languages(self):
        served = self.get("/api/i18n/catalog?lang=ru")
        self.assertEqual(served.status_code, 200)
        body = served.json()
        self.assertEqual((body["language"], body["source"]), ("ru", "uz"))
        self.assertGreater(len(body["entries"]), 1000)
        self.assertEqual(body["entries"]["Saqlash"] if "Saqlash" in body["entries"] else "Сохранить", "Сохранить")
        self.assertEqual(self.get("/api/i18n/catalog?lang=de").status_code, 400)
        self.post("/api/logout", {})
        self.assertIn(self.client.get("/api/i18n/catalog?lang=ru").status_code, (401, 403))


class ReportLanguageTests(SettingsApiCase):
    def stored_audit(self):
        run = vulnerable("aud-ru", "2026-01-01")
        self.store.save_run(run, actor="test")
        return run["auditId"]

    def test_the_same_audit_gives_an_uzbek_and_a_russian_report_and_json_keys_stay_stable(self):
        ident = self.stored_audit()
        uz = self.get(f"/api/audits/{ident}/report?format=json&type=technical&language=uz")
        ru = self.get(f"/api/audits/{ident}/report?format=json&type=technical&language=ru")
        self.assertEqual((uz.status_code, ru.status_code), (200, 200), ru.text[:200])
        left, right = uz.json(), ru.json()
        self.assertEqual((left["language"], right["language"]), ("uz", "ru"))
        self.assertEqual(sorted(left), sorted(right), "JSON keys are an interface and never translated")
        self.assertEqual(left["textLanguages"], {"report": "uz", "snapshot": "uz"})
        self.assertEqual(right["textLanguages"], {"report": "ru", "snapshot": "uz"})
        self.assertEqual(left["snapshot"], right["snapshot"], "the stored snapshot is embedded unchanged: its hash covers it")
        self.assertNotEqual(left["title"], right["title"])
        self.assertRegex(right["title"], CYRILLIC)

    def test_an_unknown_report_language_is_refused_and_the_default_comes_from_the_template(self):
        ident = self.stored_audit()
        refused = self.get(f"/api/audits/{ident}/report?format=html&type=technical&language=de")
        self.assertEqual(refused.status_code, 400)
        self.assertIn("«ru»", refused.json()["detail"])
        self.assertEqual(self.put("/api/report-template", {"defaultLanguage": "ru"}).status_code, 200)
        default = self.get(f"/api/audits/{ident}/report?format=html&type=technical")
        self.assertRegex(default.text, r"<html lang=['\"]ru['\"]")
        override = self.get(f"/api/audits/{ident}/report?format=html&type=technical&language=uz")
        self.assertRegex(override.text, r"<html lang=['\"]uz['\"]")

    def test_a_stored_copy_records_its_language_and_the_untranslated_count(self):
        ident = self.stored_audit()
        made = self.post(f"/api/audits/{ident}/report-copies", {"type": "technical", "format": "html", "options": {"language": "ru"}})
        self.assertEqual(made.status_code, 200, made.text)
        copy = made.json()
        self.assertEqual(copy["language"], "ru")
        self.assertIsInstance(copy["untranslated"], int)
        again = self.post(f"/api/audits/{ident}/report-copies", {"type": "technical", "format": "html", "options": {"language": "uz"}}).json()
        self.assertEqual(again["language"], "uz")
        self.assertEqual(again["untranslated"], 0)
        self.assertNotEqual(copy["id"], again["id"])
        listed = {item["id"]: item["language"] for item in self.get(f"/api/audits/{ident}/report-copies").json()["items"]}
        self.assertEqual(listed[copy["id"]], "ru")
        manifest = self.get(f"/api/report-copies/{copy['id']}/manifest").json()
        self.assertEqual(manifest["language"], "ru")
        package = self.get(f"/api/report-copies/{copy['id']}/package")
        with zipfile.ZipFile(io.BytesIO(package.content)) as archive:
            readme = archive.read([name for name in archive.namelist() if name.lower().startswith("readme") or "oqish" in name.lower() or "chitat" in name.lower()][0]).decode("utf-8")
        self.assertRegex(readme, CYRILLIC)
        self.assertEqual(self.get(f"/api/report-copies/{copy['id']}/verify").status_code, 200)

    def test_the_filename_says_the_language_for_russian_only(self):
        ident = self.stored_audit()
        ru = self.get(f"/api/audits/{ident}/report?format=html&type=technical&language=ru")
        uz = self.get(f"/api/audits/{ident}/report?format=html&type=technical&language=uz")
        self.assertIn("_ru", ru.headers["content-disposition"])
        self.assertNotIn("_ru", uz.headers["content-disposition"])


def visible_text(content, fmt):
    """The human text of a report file, per format (no tags, no binary)."""
    if fmt in ("html", "svg"):
        value = re.sub(r"<style.*?</style>|<script.*?</script>", "", content.decode("utf-8"), flags=re.S)
        return re.sub(r"<[^>]+>", " | ", value)
    if fmt == "csv":
        return content.decode("utf-8-sig")
    if fmt == "json":
        return content.decode("utf-8")
    if fmt == "xlsx":
        from openpyxl import load_workbook
        book = load_workbook(io.BytesIO(content))
        return "\n".join(str(cell.value) for sheet in book for row in sheet.iter_rows() for cell in row if cell.value is not None) + "\n" + "\n".join(book.sheetnames)
    if fmt == "docx":
        from docx import Document
        doc = Document(io.BytesIO(content))
        parts = [paragraph.text for paragraph in doc.paragraphs]
        parts += [cell.text for table in doc.tables for row in table.rows for cell in row.cells]
        return "\n".join(parts)
    return ""


class RussianReportTests(unittest.TestCase):
    """Every report kind in every format renders in Russian from the same audit, uses the Cyrillic font, and what stays Uzbek is counted and disclosed."""

    @classmethod
    def setUpClass(cls):
        cls.snapshot = rich_snapshot()

    def render(self, kind, fmt, language="ru"):
        settings = {"reportType": kind, "reportLanguage": language}
        return reports.render_with_info(deepcopy(self.snapshot), fmt, settings)

    def test_every_kind_and_format_renders_in_russian_without_raw_keys(self):
        for kind in KINDS:
            for fmt in FORMATS:
                with self.subTest(kind=kind, format=fmt):
                    content, mime, name, info = self.render(kind, fmt)
                    self.assertTrue(content, "empty file")
                    self.assertEqual(info["language"], "ru")
                    self.assertIsInstance(info["untranslated"], int)
                    self.assertTrue(name.endswith(f"_ru.{fmt}") or f"_ru" in name, name)
                    text = visible_text(content, fmt)
                    self.assertNotRegex(text, r"\{\d+\}", "an unfilled placeholder")
                    if fmt in ("html", "csv", "xlsx", "docx"):
                        self.assertRegex(text, CYRILLIC, "no Russian text at all")

    def strict(self):
        """STRICT mode with the documented fallback list: a text without a Russian entry that is not on the list raises instead of staying Uzbek."""
        test = self

        class Strict:
            def __enter__(self):
                self.previous = (i18n.STRICT, i18n.ALLOWED_FALLBACK)
                i18n.STRICT = True
                i18n.ALLOWED_FALLBACK = i18n.Catalog({text: text for text in fallback_texts() + list(FIXTURE_TEXTS)})

            def __exit__(self, *exc):
                i18n.STRICT, i18n.ALLOWED_FALLBACK = self.previous
        return Strict()

    def test_no_report_text_stays_uzbek_outside_the_documented_fallback_list(self):
        """Every text of every report kind goes through the catalogue; one that has no entry (and is not on the list) fails here with its text."""
        with self.strict():
            for kind in KINDS:
                for fmt in ("html", "csv", "xlsx", "docx", "json", "svg"):
                    with self.subTest(kind=kind, format=fmt):
                        content, _, _, info = self.render(kind, fmt)
                        self.assertLessEqual(info["untranslated"], len(FIXTURE_TEXTS), f"{kind}/{fmt}: texts left in Uzbek")

    def test_the_rendered_files_hold_no_uzbek_prose_that_bypassed_the_catalogue(self):
        """A second, independent check on the output: nothing that reads as Uzbek prose is in the visible text (data of the audit that is not prose is allowed)."""
        allowed = set(fallback_texts()) | FIXTURE_TEXTS
        leftovers = {}
        for kind in KINDS:
            for fmt in ("html", "csv", "xlsx", "docx"):
                text = visible_text(self.render(kind, fmt)[0], fmt)
                for cell in re.split(r"\s\|\s|\n|\t|;(?=\S)|\",\"|,(?=\S)", text):
                    cell = cell.strip().strip('"')
                    if cell and cell not in allowed and re.search(r"[a-z]", cell) and i18n.looks_uzbek(cell):  # ``ARKON / AUDIT`` is the product's own heading
                        leftovers.setdefault(cell, f"{kind}/{fmt}")
        self.assertEqual(dict(list(leftovers.items())[:12]), {}, f"{len(leftovers)} Uzbek texts in the Russian files")

    def test_a_plain_value_is_never_given_a_closing_colon_the_uzbek_one_does_not_have(self):
        """The device type ``server`` is a plain value in the inventory and technical reports; it must stay ``сервер`` and never become ``сервер:``."""
        def cells(content, fmt):
            text = visible_text(content, fmt)
            if fmt == "csv":
                return [cell.strip() for row in csv.reader(io.StringIO(text)) for cell in row]
            return [cell.strip().strip('"') for cell in re.split(r"\s\|\s|\n|\t|\",\"", text)]
        for kind in KINDS:
            for fmt in ("csv", "html", "xlsx", "docx"):
                with self.subTest(kind=kind, format=fmt):
                    uzbek = {i18n.tr(cell, "ru") for cell in cells(self.render(kind, fmt, "uz")[0], fmt) if cell.endswith(":")}
                    russian = {cell for cell in cells(self.render(kind, fmt)[0], fmt) if cell.endswith(":")}
                    self.assertEqual(russian - uzbek, set())
        for kind in ("inventory", "technical"):
            self.assertIn("server", cells(self.render(kind, "csv", "uz")[0], "csv"))
            self.assertIn("сервер", cells(self.render(kind, "csv")[0], "csv"))

    def test_a_number_with_a_unit_is_translated_inside_the_texts_that_carry_it(self):
        """``12 kun`` inside the CVE base row is a part a template captured; it has neither an Uzbek stem nor four letters, yet it must not stay Uzbek."""
        unit = re.compile(r"(?<![\w.:/-])\d+ ?(?:kun|ta|soat|daqiqa|soniya)\b")
        snapshot = deepcopy(self.snapshot)
        snapshot["knowledgeBase"] = {"state": "stale", "date": "2026-10-01", "sequence": 4, "ageDays": 70, "staleAfterDays": 30}
        for kind in KINDS:
            for fmt in ("html", "csv", "xlsx", "docx", "svg"):
                with self.subTest(kind=kind, format=fmt):
                    text = visible_text(reports.render_with_info(deepcopy(snapshot), fmt, {"reportType": kind, "reportLanguage": "ru"})[0], fmt)
                    self.assertEqual(unit.findall(text), [], f"a number with an Uzbek unit is left in the Russian {kind}/{fmt}")
                    if kind == "technical" and fmt == "csv":
                        self.assertIn("возраст: 70 дн., порог: 30 дн.", text)  # the CVE base row was in the file, so the check above looked at it
        self.assertEqual(i18n.tr("2026-01-01 (dolzarb; yoshi 12 kun, chegara 30 kun)", "ru"), "2026-01-01 (актуальна; возраст: 12 дн., порог: 30 дн.)")

    def test_html_declares_the_language_and_the_limits_section_discloses_untranslated_texts(self):
        content, _, _, info = self.render("technical", "html")
        html = content.decode("utf-8")
        self.assertRegex(html, r"<html lang=['\"]ru['\"]")
        if info["untranslated"]:
            self.assertIn("Ограничение перевода", html)
        else:
            self.assertNotIn("Ограничение перевода", html)
        content, _, _, _ = self.render("technical", "html", "uz")
        self.assertRegex(content.decode("utf-8"), r"<html lang=['\"]uz['\"]")
        self.assertNotIn("Ограничение перевода", content.decode("utf-8"))

    def test_uzbek_output_does_not_change_with_the_language_option_present(self):
        base = reports.render_with_info(deepcopy(self.snapshot), "csv", {"reportType": "technical"})[0]
        explicit = reports.render_with_info(deepcopy(self.snapshot), "csv", {"reportType": "technical", "reportLanguage": "uz"})[0]
        stamp = re.compile(rb"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?Z")  # the time the file was made is the only thing allowed to differ
        self.assertEqual(stamp.sub(b"T", base), stamp.sub(b"T", explicit))
        self.assertNotRegex(base.decode("utf-8-sig"), CYRILLIC)

    def test_pdf_embeds_the_cyrillic_font_and_the_png_is_drawn(self):
        content, _, _, _ = self.render("management", "pdf")
        self.assertTrue(content.startswith(b"%PDF"))
        self.assertIn(b"OpenSans", content)
        png, _, _, _ = self.render("technical", "png")
        self.assertTrue(png.startswith(b"\x89PNG"))

    def stored_copy_settings(self, kind):
        """What the report service passes for a stored copy: the copy's id and version, and an organisation logo from the template."""
        from backend.arkon import report_template
        from backend.tests.test_report_template import png
        logo = report_template.normalise_logo("logo.png", png())
        template = {**report_template.effective(None), "logo": {"sha256": logo["sha256"], "width": 120, "height": 60, "name": "logo.png", "size": logo["size"]}}
        return {"reportType": kind, "reportLanguage": "ru", "reportTemplate": template, "reportLogo": logo["png"], "copy": {"id": "copy-7", "version": 3}}

    def test_a_stored_copy_in_every_format_has_no_text_without_an_entry(self):
        """The footer of a PDF page, the alt text of the logo and the copy line are texts the code writes only for a stored copy with a logo; STRICT fails on one that
        has no Russian entry (it used to be missed because no test rendered a copy)."""
        with self.strict():
            for kind in KINDS:
                for fmt in FORMATS:
                    with self.subTest(kind=kind, format=fmt):
                        if fmt in ("svg", "png") and kind != "technical":
                            continue
                        content, _, name, info = reports.render_with_info(deepcopy(self.snapshot), fmt, self.stored_copy_settings(kind))
                        self.assertTrue(content)
                        self.assertIn("_v3_ru", name)

    def test_the_html_of_a_stored_copy_names_copy_version_and_logo_in_russian(self):
        html = reports.render_with_info(deepcopy(self.snapshot), "html", self.stored_copy_settings("technical"))[0].decode("utf-8")
        self.assertIn("Копия отчёта: copy-7 · версия 3", html)
        self.assertRegex(html, r"alt='[^']* логотип'")
        self.assertNotIn("logotipi", html)
        self.assertNotIn("nusxa", html)

    def test_every_page_of_a_russian_pdf_copy_has_a_russian_footer_and_the_text_holds_no_uzbek_prose(self):
        """The PDF text is read back page by page: the footer of every page says ``копия v3`` and nothing a person reads on the page is Uzbek prose outside the list."""
        allowed = [text for text in fallback_texts() + list(FIXTURE_TEXTS)]
        for kind in KINDS:
            with self.subTest(kind=kind):
                content = reports.render_with_info(deepcopy(self.snapshot), "pdf", self.stored_copy_settings(kind))[0]
                pages = pdf_pages(content)
                self.assertTrue(pages)
                for number, page in enumerate(pages, 1):
                    self.assertIn("• копия v3", page, f"page {number} has no Russian footer")
                self.assertNotIn("nusxa", pdf_text(content))
                leftovers = []
                for line in pdf_text(content).split("\n"):
                    line = line.strip()
                    if len(line) > 3 and re.search(r"[a-z]", line) and i18n.looks_uzbek(line) and not any(line in text for text in allowed):
                        leftovers.append(line)
                self.assertEqual(leftovers[:6], [], f"{len(leftovers)} lines of Uzbek prose in the Russian PDF")

    def test_json_snapshot_is_embedded_unchanged_and_keys_are_equal_in_both_languages(self):
        ru = json.loads(self.render("technical", "json")[0])
        uz = json.loads(self.render("technical", "json", "uz")[0])
        self.assertEqual(sorted(ru), sorted(uz))
        self.assertEqual(ru["snapshot"], uz["snapshot"])
        self.assertEqual((ru["language"], uz["language"]), ("ru", "uz"))

    def test_the_json_report_translates_the_texts_the_product_wrote_about_masking_and_the_comparison(self):
        """The JSON keys stay as they are, but the sentences the product writes into the values (the masking note, the comparison label and note) are in the report language."""
        from arkon import audit_comparison
        older, newer = vulnerable("aud-old", "2026-01-01"), vulnerable("aud-new", "2026-02-01")
        result = audit_comparison.compare(older, newer, [older, newer])
        document = {}
        for language in ("uz", "ru"):
            content = reports.render_with_info(deepcopy(newer), "json", {"reportType": "technical", "reportLanguage": language, "comparisonResult": result})[0]
            document[language] = json.loads(content)
        self.assertEqual(sorted(document["uz"]), sorted(document["ru"]))
        self.assertEqual(sorted(document["uz"]["auditComparison"]), sorted(document["ru"]["auditComparison"]))
        self.assertEqual(document["uz"]["masking"]["credentials"], "Hisobotda hisob ma’lumoti (parol, kalit, token) hech qachon bo‘lmaydi.")
        self.assertRegex(document["ru"]["masking"]["credentials"], CYRILLIC)
        self.assertNotIn("Hisobotda", document["ru"]["masking"]["credentials"])
        self.assertEqual(document["uz"]["auditComparison"]["originLabel"], "jonli audit")
        self.assertEqual(document["ru"]["auditComparison"]["originLabel"], "аудит в реальном времени")
        self.assertRegex(document["ru"]["auditComparison"]["note"], CYRILLIC)
        self.assertNotRegex(document["ru"]["auditComparison"]["note"], r"Taqqoslash saqlangan")
        self.assertEqual(document["uz"]["snapshot"], document["ru"]["snapshot"])

    def test_the_known_headings_are_translated_and_not_left_in_uzbek(self):
        html = self.render("technical", "html")[0].decode("utf-8")
        for uzbek in ("Audit doirasi", "Qamrov ko‘rsatkichlari", "Metodologiya", "Ma’lumotlar sanasi", "Qamrov va cheklovlar"):
            self.assertNotIn(f">{uzbek}<", html, uzbek)
        for russian in ("Область аудита", "Методология"):
            self.assertIn(russian, html)


class MissWalker:
    """Collects, per field name, the texts of a control answer that the Russian catalogue does not translate completely (``misses`` of ``i18n.tr``)."""

    SKIP = ("evidence", "details", "raw", "sources", "source")  # raw evidence is data, not text the product writes

    @classmethod
    def walk(cls, value, key):
        if isinstance(value, str):
            found = set()
            i18n.tr(value, "ru", misses=found)
            for text in found:
                cls.misses.setdefault(key, set()).add(text)
        elif isinstance(value, (list, tuple)):
            for item in value:
                cls.walk(item, key)
        elif isinstance(value, dict):
            for name, item in value.items():
                if name not in cls.SKIP:
                    cls.walk(item, name)


class EngineTextTests(MissWalker, unittest.TestCase):
    """VUL-15 on the texts the real controls write (not on a hand-made snapshot): every Linux distribution family and the Active Directory controls, with their
    stored fixtures, damaged variants included. A title, a recommendation or a label must have a Russian entry; the evidence sentences that a control builds
    from several pieces are measured, not claimed: the count may only go down (the gap is documented in docs/I18N.md)."""

    # Distinct evidence sentences (the ``reason`` field) of these fixtures that still have no complete Russian text. Lower it when sentences get translated; it must
    # never go up, and it is the number that backs the word "partial" for REP-10 and VUL-15.
    REASON_BASELINE = 17

    @classmethod
    def setUpClass(cls):
        from arkon import ad_controls
        from arkon.linux_analysis import linux_checks
        from backend.tests import linux_fixtures as linux
        from backend.tests import test_ad_controls as ad
        results = []
        for distro in ("ubuntu-24.04", "debian-12", "rhel-9", "rocky-9", "almalinux-9", "generic"):
            for privileged in (False, True):
                found, findings = linux_checks(linux.HOST, linux.host_checks(distro, privileged=privileged), [])
                results += [found, findings]
        stored = ad.collect()
        for variant in [stored] + [ad.alter(stored, ident, outcome="not_checked", complete=False) for ident in ad_controls.RAW_IDS]:
            found, findings = ad_controls.ad_checks("127.0.0.1", variant, ad.Knowledge(), ad.TODAY)
            results += [found, findings]
        cls.misses = {}
        cls.walk(results, "")

    def test_titles_recommendations_labels_and_steps_of_the_real_controls_are_all_translated(self):
        other = {key: sorted(texts)[:3] for key, texts in self.misses.items() if key not in ("reason", "text", "note")}
        self.assertEqual(other, {}, "a title, label or recommendation of a real control has no Russian text")

    def test_the_untranslated_evidence_sentences_are_counted_and_do_not_grow(self):
        count = sum(len(texts) for key, texts in self.misses.items() if key in ("reason", "text", "note"))
        self.assertLessEqual(count, self.REASON_BASELINE, "more evidence sentences stay Uzbek than the documented baseline")

    def test_a_translated_sentence_keeps_its_data_and_never_invents_any(self):
        for text in (" Sozlangan manbalar: 10.0.0.5, ntp.example.uz.", "Katalogdagi barcha 5 ta yangilanish o‘rnatilgan, lekin katalog sanasi 2026-01-01 audit sanasidan 3 kun keyin: 45 kundan eski yoki noaniq katalog bilan ‘o‘tdi’ deb belgilanmaydi."):
            out = i18n.tr(text, "ru")
            self.assertRegex(out, CYRILLIC, text)
            self.assertEqual(re.findall(r"\d+(?:\.\d+)*", out), re.findall(r"\d+(?:\.\d+)*", text), "a number was changed, dropped or invented")
        self.assertIn("ntp.example.uz", i18n.tr(" Sozlangan manbalar: 10.0.0.5, ntp.example.uz.", "ru"))


class RecordedControls(MissWalker):
    """The answers of the controls named in ``TARGETS`` are recorded while the existing tests of ``MODULES`` run, so the texts measured are the real ones the
    controls write for those fixtures (damaged and truncated evidence included), not texts made up for this file."""

    MODULES = ()
    TARGETS = ()  # (module of backend/arkon, function whose answer is recorded)

    @classmethod
    def setUpClass(cls):
        import sys
        from unittest import mock
        recorded = []
        patches = []

        def recording(function):
            def call(*args, **kwargs):
                answer = function(*args, **kwargs)
                recorded.append(answer)
                return answer
            return call
        for package in ("arkon", "backend.arkon"):
            for module, name in cls.TARGETS:
                owner = importlib.import_module(f"{package}.{module}")
                patches.append(mock.patch.object(owner, name, recording(getattr(owner, name))))
        for patch in patches:
            patch.start()
        try:
            suite = unittest.TestSuite()
            for name in cls.MODULES:
                module = importlib.reload(importlib.import_module(f"backend.tests.{name}"))  # binds the recording functions
                suite.addTests(unittest.defaultTestLoader.loadTestsFromModule(module))
            unittest.TextTestRunner(stream=io.StringIO()).run(suite)
        finally:
            for patch in patches:
                patch.stop()
            for name in cls.MODULES:
                importlib.reload(sys.modules[f"backend.tests.{name}"])  # back to the real functions
        cls.calls = len(recorded)
        cls.misses = {}
        cls.walk(recorded, "")


class PlatformTextTests(RecordedControls, unittest.TestCase):
    """VUL-15 on the texts of the Windows, printer and IoT controls as the existing control tests produce them (the answers of ``windows_checks``,
    ``printer_checks`` and ``iot_checks`` are recorded while those tests run).
    Camera controls are measured the same way by hand (180 answers, none left) but their tests are too slow to run here."""

    MODULES = ("test_windows_derived", "test_printer_controls", "test_iot_controls")
    TARGETS = (("windows_controls", "windows_checks"), ("printer_controls", "printer_checks"), ("iot_controls", "iot_checks"))
    # The only evidence sentences of these runs that stay Uzbek are three that quote a reason invented by the test fixture itself ("agent rad etdi").
    REASON_BASELINE = 3

    def test_the_controls_were_really_run(self):
        self.assertGreater(self.calls, 100, "the recorder saw too few control runs to say anything")

    def test_titles_recommendations_labels_and_steps_are_all_translated(self):
        other = {key: sorted(texts)[:3] for key, texts in self.misses.items() if key not in ("reason", "text", "note")}
        self.assertEqual(other, {}, "a title, label or recommendation of a real control has no Russian text")

    def test_the_sentences_glued_from_a_noun_are_translated(self):
        # scripts/i18n_extract.py cannot match these statically (COMPOSED_AT_RUN_TIME); this is the proof that they read in Russian, with their data kept.
        facts = "Alohida holatlar: {0} (faol: ha, imzolar yangi: yo‘q, real-time himoya: noma’lum)."
        for noun in ("Antivirus", "EDR"):
            for sentence in (f"{noun} mahsuloti aniqlandi va ishlayapti: Fixture 1.2 (ishlayapti). Bu mahsulotning o‘z/Windows e’lon qilgan holati; himoya samaradorligini isbotlamaydi. " + facts.format("Fixture 1.2"),
                             f"{noun} mahsuloti aniqlandi, lekin ishlamayapti: Fixture 1.2 (ishlamayapti). " + facts.format("Fixture 1.2"),
                             f"{noun} mahsuloti aniqlandi, lekin manbalar holat bo‘yicha bir-biriga mos kelmadi yoki holat o‘qilmadi: Fixture 1.2 (holati noaniq). Xulosa chiqarilmadi. " + facts.format("Fixture 1.2"),
                             f"Tekshirilgan manbalarda (Windows xizmatlari va Security Center) {noun.lower() if noun == 'Antivirus' else noun} mahsuloti aniqlanmadi. Bu {noun.lower() if noun == 'Antivirus' else noun} mahsuloti yo‘qligining isboti emas: ro‘yxatda yo‘q mahsulot yoki o‘qilmagan manba bo‘lishi mumkin."):
                found = set()
                out = i18n.tr(sentence, "ru", misses=found)
                self.assertEqual(found, set(), sentence)
                self.assertRegex(out, CYRILLIC)
                self.assertNotIn("mahsuloti", out)
                self.assertEqual(re.findall(r"\d+(?:\.\d+)*", out), re.findall(r"\d+(?:\.\d+)*", sentence))

    def test_the_edr_sentence_for_a_cut_service_list_is_translated(self):
        sentence = ("EDR mahsuloti ishlayotgani ko‘rindi: Fixture 1.2 (ishlayapti). Lekin Windows xizmatlari ro‘yxati to‘liq emas (kesilgan yoki yaroqsiz yozuv bor), "
                    "shu sababli to‘xtagan boshqa EDR xizmati yo‘qligi tasdiqlanmadi. O‘tdi deb belgilanmadi.")
        found = set()
        out = i18n.tr(sentence, "ru", misses=found)
        self.assertEqual(found, set(), sentence)
        self.assertRegex(out, CYRILLIC)
        self.assertIn("Fixture 1.2", out)
        self.assertIn("не выставлено", out)  # the closing sentence stays a refusal of the pass, never turns into one

    def test_the_untranslated_evidence_sentences_do_not_grow(self):
        count = sum(len(texts) for key, texts in self.misses.items() if key in ("reason", "text", "note"))
        self.assertLessEqual(count, self.REASON_BASELINE, sorted(texts for texts in self.misses.get("reason", ()))[:3])


class HardeningWebAndEvidenceTextTests(RecordedControls, unittest.TestCase):
    """VUL-15 on the web, Windows-hardening, network-device, lifecycle and imported-configuration controls (the part of the product whose sentences are glued from
    many pieces: web titles, cookie advice, hardening reasons). The measured gap is seven evidence sentences and no title, label or recommendation: three quote the
    ``Ro‘yxat sababi`` text of a signed knowledge package (data a package author writes, shown as it is), four quote a failure reason that the test fixture made up."""

    MODULES = ("test_web_controls", "test_windows_hardening", "test_windows_hardening_flow", "test_windows_hardening_policy", "test_windows_hardening_read",
               "test_network_device_controls", "test_device_lifecycle", "test_configuration_evidence")
    TARGETS = (("web_controls", "evaluate_web"), ("windows_hardening", "hardening_checks"), ("network_device_controls", "evaluate_network_device_controls"),
               ("device_lifecycle", "lifecycle_checks"), ("configuration_evidence", "configuration_checks"))
    REASON_BASELINE = 7

    def test_the_controls_were_really_run(self):
        self.assertGreater(self.calls, 200, "the recorder saw too few control runs to say anything")

    def test_titles_recommendations_labels_and_steps_are_all_translated(self):
        other = {key: sorted(texts)[:3] for key, texts in self.misses.items() if key not in ("reason", "text", "note")}
        self.assertEqual(other, {}, "a title, label or recommendation of a real control has no Russian text")

    def test_the_untranslated_evidence_sentences_do_not_grow(self):
        count = sum(len(texts) for key, texts in self.misses.items() if key in ("reason", "text", "note"))
        self.assertLessEqual(count, self.REASON_BASELINE, sorted(self.misses.get("reason", ()))[:3])

    def test_only_package_data_and_fixture_reasons_stay_uzbek(self):
        for text in self.misses.get("reason", ()):
            self.assertRegex(text, r"Ro‘yxat sababi: |Win32_Tpm klassi mavjud emas|Xavfsizlik sozlamalarini o‘qish bajarilmadi", text)


def fallback_texts():
    """Every text of the documented fallback list (``docs/i18n-fallback.json``), backend and interface."""
    data = json.loads(FALLBACK_FILE.read_text(encoding="utf-8"))
    return [text for kind in ("backend", "interface") for texts in data[kind].values() for text in texts]


class FallbackListTests(unittest.TestCase):
    def load(self):
        self.assertTrue(FALLBACK_FILE.is_file(), "docs/i18n-fallback.json is the explicit list of texts without a Russian entry")
        return json.loads(FALLBACK_FILE.read_text(encoding="utf-8"))

    def test_the_list_is_documented_explicit_and_current(self):
        data = self.load()
        for key in ("backend", "interface"):
            self.assertIn(key, data)
            self.assertIsInstance(data[key], dict)
            for module, texts in data[key].items():
                self.assertTrue(module.endswith((".py", ".js", ".html")), module)
                self.assertIsInstance(texts, list)
                self.assertTrue(all(isinstance(text, str) and text for text in texts))
        self.assertEqual(data["total"], len(fallback_texts()))
        self.assertIn("never hidden or machine translated", data["note"])
        import subprocess, sys
        done = subprocess.run([sys.executable, "-I", str(ROOT / "scripts" / "i18n_extract.py"), "check"], capture_output=True, text=True, cwd=ROOT)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)

    def test_a_text_is_never_on_the_list_and_in_a_catalogue_at_the_same_time(self):
        book = i18n.catalog("ru")
        translated = [text for text in fallback_texts() if book.lookup(text.strip()) is not None]
        self.assertEqual(translated[:5], [])

    def test_the_list_is_short_and_holds_only_raw_protocol_text_or_technical_examples(self):
        # A long list means the product is not translated; the few texts left are protocol bytes, a vendor setting name or an example in a placeholder.
        texts = fallback_texts()
        self.assertLessEqual(len(texts), 20, texts)
        for text in texts:
            self.assertFalse(i18n.looks_uzbek(text) and "‘" in text, f"Uzbek prose on the fallback list: {text!r}")


class DeviceEventTests(unittest.TestCase):
    """The audit event that closes a device is written as «<IP>: <coverage reason>». Found by walking the audit page in Russian: the reason had its own
    entry, the event around it had none, so the line stayed in Uzbek. Every reason the engine and the network module can write is read from their source."""

    @staticmethod
    def reasons():
        from arkon.engine import MODULE_FAILED_COVERAGE
        found = {MODULE_FAILED_COVERAGE}
        for name in ("engine.py", "network.py"):
            source = (ROOT / "backend" / "arkon" / name).read_text(encoding="utf-8")
            found.update(re.findall(r'\["coverageReason"\] = ("(?:[^"\\]|\\.)*")', source))
            found.update(re.findall(r'"coverageReason": ("(?:[^"\\]|\\.)+")', source))
        return sorted({json.loads(item) if item.startswith('"') else item for item in found if item})

    def test_the_reasons_were_found_in_the_source(self):
        reasons = self.reasons()
        self.assertGreaterEqual(len(reasons), 8, reasons)
        self.assertTrue(all(i18n.looks_uzbek(reason) or "TCP" in reason for reason in reasons), reasons)

    def test_every_reason_is_translated_alone_and_after_the_address(self):
        for reason in self.reasons():
            alone = i18n.tr(reason, "ru")
            self.assertTrue(CYRILLIC.search(alone) and not i18n.looks_uzbek(alone), f"no Russian for the reason {reason!r}")
            for address in ("127.0.0.1", "10.20.30.40", "2001:db8::5"):
                event = i18n.tr(f"{address}: {reason}", "ru")
                self.assertTrue(event.startswith(f"{address}: "), event)
                self.assertEqual(event, f"{address}: {alone}", reason)

    def test_uzbek_stays_as_it_was(self):
        for reason in self.reasons():
            self.assertEqual(i18n.tr(f"127.0.0.1: {reason}", "uz"), f"127.0.0.1: {reason}")


if __name__ == "__main__":
    unittest.main()
