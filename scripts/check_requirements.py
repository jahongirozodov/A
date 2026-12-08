"""Verify the catalogue against the requirement tables in the source DOCX."""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from xml.etree import ElementTree as ET
from zipfile import BadZipFile, ZipFile
from zlib import error as CompressionError


DEFAULT_CATALOG = Path(__file__).resolve().parents[1] / "docs" / "check-catalog.json"
WORD = {"w": "http://schemas.openxmlformats.org/wordprocessingml/2006/main"}
WORD_TEXT = f"{{{WORD['w']}}}t"
WORD_SPACING = {f"{{{WORD['w']}}}{tag}" for tag in ("br", "cr", "tab")}
DOCUMENT_PART = "word/document.xml"
REQUIREMENT_ID = re.compile(r"[A-Z]+-[0-9]{2,3}")
IMPLEMENTATION_STATUSES = {
    "implemented", "partial", "not_implemented", "lab_evidence_only", "not_validated",
}
MAX_DOCX_SIZE = 32 * 1024 * 1024
MAX_DOCUMENT_SIZE = 8 * 1024 * 1024
MAX_CATALOG_SIZE = 4 * 1024 * 1024


def _read_document(path: Path) -> ET.Element:
    try:
        with path.open("rb") as source:
            if source.seek(0, 2) > MAX_DOCX_SIZE:
                raise ValueError("DOCX hajmi 32 MiB chegarasidan oshdi.")
            source.seek(0)
            with ZipFile(source) as package:
                parts = [part for part in package.infolist() if part.filename == DOCUMENT_PART]
                if len(parts) != 1:
                    raise ValueError(f"DOCX ichida bitta {DOCUMENT_PART} bo‘lishi kerak.")
                if parts[0].file_size > MAX_DOCUMENT_SIZE:
                    raise ValueError("DOCX ichidagi hujjat XML hajmi 8 MiB chegarasidan oshdi.")
                with package.open(parts[0]) as document:
                    xml = document.read(MAX_DOCUMENT_SIZE + 1)
                if len(xml) > MAX_DOCUMENT_SIZE:
                    raise ValueError("DOCX ichidagi hujjat XML hajmi 8 MiB chegarasidan oshdi.")
            return ET.fromstring(xml)
    except (BadZipFile, CompressionError, ET.ParseError, EOFError, LookupError, OSError, RuntimeError) as error:
        raise ValueError("DOCX o‘qilmadi yoki tuzilmasi yaroqsiz.") from error


def _cell_text(cell: ET.Element) -> str:
    paragraphs = []
    for paragraph in cell.iterfind("w:p", WORD):
        runs = []
        for node in paragraph.iter():
            if node.tag == WORD_TEXT:
                runs.append(node.text or "")
            elif node.tag in WORD_SPACING:
                runs.append(" ")
        paragraphs.append("".join(runs))
    return " ".join(" ".join(paragraphs).split())


def read_requirement_rows(path: Path) -> dict[str, str]:
    """Read complete IDs in code columns and their adjacent titles."""
    document = _read_document(path)
    requirements = {}
    for table in document.iterfind("w:body//w:tbl", WORD):
        rows = table.iterfind("w:tr", WORD)
        first_row = next(rows, None)
        if first_row is None:
            continue
        header = [_cell_text(cell) for cell in first_row.iterfind("w:tc", WORD)]
        code_columns = [column for column, text in enumerate(header) if text == "Kod"]
        if not code_columns:
            rows = table.iterfind("w:tr", WORD)
            code_columns = [0]
        for row in rows:
            cells = row.findall("w:tc", WORD)
            for column in code_columns:
                if column >= len(cells):
                    continue
                code = _cell_text(cells[column])
                if not REQUIREMENT_ID.fullmatch(code):
                    continue
                if code in requirements:
                    raise ValueError(f"DOCX: {code} kodi takrorlangan.")
                title = _cell_text(cells[column + 1]) if column + 1 < len(cells) else ""
                if not title:
                    raise ValueError(f"DOCX: {code} sarlavhasi bo‘sh.")
                requirements[code] = title
    if not requirements:
        raise ValueError("DOCX jadvallarida talab kodi topilmadi.")
    return requirements


def validate_catalog(catalog: dict, requirements: dict[str, str]) -> list[str]:
    if not isinstance(catalog, dict) or not isinstance(catalog.get("items"), list):
        return ["Katalogda items ro‘yxati bo‘lishi kerak."]

    errors = []
    seen = set()
    for number, item in enumerate(catalog["items"], start=1):
        code = item.get("id") if isinstance(item, dict) else None
        if not isinstance(code, str) or not REQUIREMENT_ID.fullmatch(code):
            errors.append(f"Katalogning {number}-bandida talab kodi yaroqsiz.")
            continue
        if code in seen:
            errors.append(f"{code} kodi katalogda takrorlangan.")
        seen.add(code)

        title = item.get("title")
        if not isinstance(title, str) or not title.strip():
            errors.append(f"{code} sarlavhasi bo‘sh yoki matn emas.")
        elif code in requirements and title != requirements[code]:
            errors.append(f"{code} sarlavhasi DOCXdagi matnga mos emas.")

        status = item.get("implementation")
        if not isinstance(status, str) or status not in IMPLEMENTATION_STATUSES:
            errors.append(f"{code} uchun implementation qiymati yaroqsiz.")
        if not isinstance(item.get("validated"), bool):
            errors.append(f"{code} uchun validated qiymati true yoki false bo‘lishi kerak.")

    errors.extend(f"{code} kodi katalogda yetishmaydi." for code in sorted(requirements.keys() - seen))
    errors.extend(f"{code} kodi katalogda ortiqcha." for code in sorted(seen - requirements.keys()))
    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description="Talablar katalogini asl DOCX bilan solishtirish.")
    parser.add_argument("--source-docx", type=Path, required=True, help="Asl texnik topshiriq DOCX fayli.")
    parser.add_argument("--catalog", type=Path, default=DEFAULT_CATALOG, help="Tekshiriladigan JSON katalog.")
    args = parser.parse_args()
    try:
        requirements = read_requirement_rows(args.source_docx)
    except ValueError as error:
        print(error, file=sys.stderr)
        return 1
    try:
        with args.catalog.open("rb") as source:
            content = source.read(MAX_CATALOG_SIZE + 1)
        if len(content) > MAX_CATALOG_SIZE:
            print("Katalog hajmi 4 MiB chegarasidan oshdi.", file=sys.stderr)
            return 1
        catalog = json.loads(content)
    except (OSError, ValueError, RecursionError):
        print("Katalog o‘qilmadi yoki JSON tuzilmasi yaroqsiz.", file=sys.stderr)
        return 1

    errors = validate_catalog(catalog, requirements)
    if errors:
        print("\n".join(errors), file=sys.stderr)
        return 1
    print(f"{len(requirements)} talab kodi va sarlavhasi DOCXga mos.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
