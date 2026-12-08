"""Check requirement table extraction and catalogue diagnostics."""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from xml.etree import ElementTree as ET
from zipfile import ZipFile

from scripts.check_requirements import read_requirement_rows, validate_catalog


SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "check_requirements.py"
NS = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"


def write_docx(path, rows, prose=()):
    document = ET.Element(f"{{{NS}}}document")
    body = ET.SubElement(document, f"{{{NS}}}body")

    def paragraph(parent, runs):
        node = ET.SubElement(parent, f"{{{NS}}}p")
        for value in runs:
            run = ET.SubElement(node, f"{{{NS}}}r")
            ET.SubElement(run, f"{{{NS}}}t").text = value

    for value in prose:
        paragraph(body, (value,))
    table = ET.SubElement(body, f"{{{NS}}}tbl")
    for row in rows:
        cells = ET.SubElement(table, f"{{{NS}}}tr")
        for value in row:
            cell = ET.SubElement(cells, f"{{{NS}}}tc")
            paragraph(cell, (value,) if isinstance(value, str) else value)

    with ZipFile(path, "w") as archive:
        archive.writestr("word/document.xml", ET.tostring(document, encoding="utf-8"))


def catalog_item(requirement_id="CAM-03", **changes):
    return {
        "id": requirement_id,
        "title": "Ishlab chiqaruvchi va model.",
        "implementation": "partial",
        "validated": False,
        **changes,
    }


class RequirementsCatalogTests(unittest.TestCase):
    def setUp(self):
        workspace = tempfile.TemporaryDirectory()
        self.addCleanup(workspace.cleanup)
        self.workspace = Path(workspace.name)
        self.docx = self.workspace / "talablar.docx"
        self.catalog = self.workspace / "katalog.json"
        self.requirements = {"CAM-03": "Ishlab chiqaruvchi va model."}

    def test_reads_only_complete_codes_in_table_code_cells(self):
        write_docx(
            self.docx,
            [
                ("Kod", "Tekshiruv"),
                ("CAM-03, AD-001", "Misol"),
                ("Sharh", "AD-002"),
                (("CAM", "-03"), ("Ishlab ", "chiqaruvchi va model.")),
            ],
            prose=("Masalan, CAM-03, AD-001.", "AD-003"),
        )
        self.assertEqual(self.requirements, read_requirement_rows(self.docx))

    def test_reads_both_code_title_pairs_under_parallel_headers(self):
        write_docx(
            self.docx,
            [
                ("Kod", "Printer tekshiruvi", "Kod", "IT IoT tekshiruvi"),
                ("PRN-01", "Ishlab chiqaruvchi.", "IOT-01", "Qurilma turi."),
                ("PRN-02", "IP va MAC.", "", ""),
            ],
        )
        self.assertEqual(
            {
                "PRN-01": "Ishlab chiqaruvchi.",
                "IOT-01": "Qurilma turi.",
                "PRN-02": "IP va MAC.",
            },
            read_requirement_rows(self.docx),
        )

    def test_source_duplicate_cannot_hide_a_conflicting_title(self):
        write_docx(
            self.docx,
            [
                ("CAM-03", "Ishlab chiqaruvchi va model."),
                ("CAM-03", "Boshqa sarlavha."),
            ],
        )
        with self.assertRaisesRegex(ValueError, "CAM-03.*takrorlangan"):
            read_requirement_rows(self.docx)

    def test_source_id_requires_a_title(self):
        for row in (("CAM-03",), ("CAM-03", " ")):
            with self.subTest(row=row):
                write_docx(self.docx, [row])
                with self.assertRaisesRegex(ValueError, "CAM-03.*sarlavha"):
                    read_requirement_rows(self.docx)

    def test_source_without_requirement_rows_is_invalid(self):
        write_docx(self.docx, [("Atama", "Izoh")], prose=("CAM-03",))
        with self.assertRaisesRegex(ValueError, "talab kodi topilmadi"):
            read_requirement_rows(self.docx)

    def test_catalog_requires_matching_unique_ids(self):
        errors = validate_catalog(
            {"items": [catalog_item("CON-01"), catalog_item("CON-01")]},
            self.requirements,
        )
        diagnostics = "\n".join(errors)
        self.assertRegex(diagnostics, "CAM-03.*yetishmaydi")
        self.assertRegex(diagnostics, "CON-01.*takrorlangan")
        self.assertRegex(diagnostics, "CON-01.*ortiqcha")

    def test_catalog_rejects_blank_or_mismatched_titles(self):
        for title in (" ", None, ","):
            with self.subTest(title=title):
                errors = validate_catalog(
                    {"items": [catalog_item(title=title)]},
                    self.requirements,
                )
                self.assertRegex("\n".join(errors), "CAM-03.*sarlavha")

    def test_catalog_rejects_unknown_or_nonstring_implementation_status(self):
        for status in ("unsupported", None, ["partial"]):
            with self.subTest(status=status):
                errors = validate_catalog(
                    {"items": [catalog_item(implementation=status)]},
                    self.requirements,
                )
                self.assertRegex("\n".join(errors), "CAM-03.*implementation")

    def test_catalog_requires_boolean_acceptance_status(self):
        for status in (0, 1, "false", None):
            with self.subTest(status=status):
                errors = validate_catalog(
                    {"items": [catalog_item(validated=status)]},
                    self.requirements,
                )
                self.assertRegex("\n".join(errors), "CAM-03.*validated")

    def test_catalog_accepts_valid_existing_statuses(self):
        for status in (
            "implemented", "partial", "not_implemented", "lab_evidence_only", "not_validated",
        ):
            with self.subTest(status=status):
                self.assertEqual(
                    [],
                    validate_catalog(
                        {"items": [catalog_item(implementation=status)]},
                        self.requirements,
                    ),
                )

    def test_catalog_rejects_invalid_container_and_item_shapes(self):
        for payload in (None, {}, {"items": {}}, {"items": [None, {"id": ["CAM-03"]}]}):
            with self.subTest(payload=payload):
                self.assertTrue(
                    validate_catalog(payload, self.requirements),
                )

    def run_cli(self):
        return subprocess.run(
            [
                sys.executable, "-B", "-X", "utf8", str(SCRIPT),
                "--source-docx", str(self.docx), "--catalog", str(self.catalog),
            ],
            cwd=self.workspace,
            capture_output=True,
            encoding="utf-8",
            timeout=10,
        )

    def test_cli_reports_success_only_for_matching_catalog(self):
        write_docx(self.docx, list(self.requirements.items()))
        self.catalog.write_text(json.dumps({"items": [catalog_item()]}), encoding="utf-8")
        result = self.run_cli()
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertIn("1", result.stdout)

    def test_cli_exits_nonzero_with_validation_diagnostics(self):
        write_docx(self.docx, list(self.requirements.items()))
        self.catalog.write_text('{"items": []}', encoding="utf-8")
        result = self.run_cli()
        self.assertNotEqual(0, result.returncode)
        self.assertRegex(result.stderr, "CAM-03.*yetishmaydi")

    def test_cli_reports_invalid_document_without_traceback(self):
        self.docx.write_bytes(b"broken archive")
        self.catalog.write_text('{"items": []}', encoding="utf-8")
        result = self.run_cli()
        self.assertNotEqual(0, result.returncode)
        self.assertIn("DOCX", result.stderr)
        self.assertNotIn("Traceback", result.stderr)

    def test_cli_reports_invalid_document_xml_encoding(self):
        with ZipFile(self.docx, "w") as archive:
            archive.writestr("word/document.xml", '<?xml version="1.0" encoding="unknown"?><doc/>')
        self.catalog.write_text('{"items": []}', encoding="utf-8")
        result = self.run_cli()
        self.assertNotEqual(0, result.returncode)
        self.assertIn("DOCX", result.stderr)
        self.assertNotIn("Traceback", result.stderr)


if __name__ == "__main__":
    unittest.main()
