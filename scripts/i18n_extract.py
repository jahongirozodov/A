#!/usr/bin/env python3
"""Uzbek source texts of the product (backend and interface) and how much of them the Russian catalogues cover.

``python scripts/i18n_extract.py report``    prints the coverage per module;
``python scripts/i18n_extract.py fallback``  rewrites ``docs/i18n-fallback.json`` (the explicit list of Uzbek texts that have no Russian entry yet);
``python scripts/i18n_extract.py check``     exits with 1 when the stored fallback list differs from what the sources and catalogues say now.

Backend: every string constant and every f-string of ``backend/arkon/*.py`` that reads as Uzbek prose (an f-string becomes a template with ``{0}``, ``{1}``…
for its values, the same notation the catalogue uses). Docstrings and comments are not user text and are left out. Interface: the same for the string
literals of ``src/*.js`` and the text of ``src/index.template.html``. A text counts as covered when the catalogue has it as a key, or when it is one literal
piece of a catalogue template (the interface builds many sentences from pieces: ``count + ' ta qurilma'``).
"""
from __future__ import annotations

import ast
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))

_APOSTROPHE = re.compile(r"[A-Za-z][‘’ʻʼ][A-Za-z]|[oOgG][‘’ʻʼ]")
_WORDS = re.compile(
    r"\b(?:ta|va|bilan|uchun|emas|yoki|faqat|hisob\w*|tekshir\w*|topilma\w*|qurilma\w*|audit\w*|tavsiya\w*|sabab\w*|dalil\w*|holat\w*|natija\w*|kerak|mumkin|"
    r"nomzod\w*|ruxsat\w*|xizmat\w*|tarmoq\w*|parol\w*|siyosat\w*|muddat\w*|qiymat\w*|sozlam\w*|belgilan\w*|aniqlan\w*|bor|mos|nazorat\w*|xavf\w*|"
    r"jiddiylik|hisobot\w*|yozuv\w*|bo‘lim\w*|qilin\w*|olin\w*|ochiq|yopiq|noma|tanlang|kiriting|saqlang|boshlang|yangilang|ko‘ring|ko'ring|"
    r"qo‘shish|o‘chirish|bekor|davom|tayyor|kutilmoqda|yuklan\w*|qidirish|filtr|jadval\w*|ro‘yxat\w*|sahifa\w*|ma’lumot\w*|fayl\w*|kalit\w*|"
    r"vakolat\w*|foydalanuvchi\w*|tashkilot\w*|litsenziya\w*|zaxira\w*|jurnal\w*|bildirish\w*|mavzu\w*|til|hujjat\w*|raqam\w*|sana\w*|vaqt\w*|kun\w*|soat\w*)\b", re.I)
_ENGLISH = re.compile(r"\b(the|of|and|is|are|with|from|that|this|when|not|for|to|in|be|or|if|an|it)\b")
_STRONG = re.compile(r"\b(?:ta|va|bilan|uchun|emas|yoki|faqat)\b", re.I)
_IDENTIFIER = re.compile(r"[A-Za-z0-9_.:/\\\-+#@=*%\[\]{}()<>|,;~$&!?^ ]*")


def uzbek_like(text: str) -> bool:
    """A string that reads as Uzbek prose or a label. The tool is deliberately generous: a text that is not user text costs a fallback entry, never a hidden one."""
    value = text.strip()
    if len(value) < 3 or not re.search(r"[A-Za-z]{3,}", value):
        return False
    if re.search(r"[Ѐ-ӿ]", value) and not _APOSTROPHE.search(value):
        return False
    if value.startswith(("http://", "https://", "<?xml", "SELECT ", "PRAGMA ", "#", ".", "[", "/api/")) or "<head>" in value or "<style" in value or "data-real" in value:
        return False  # markup, a CSS selector or a URL path is not user text
    if re.fullmatch(r"[a-z]+(?:[A-Z][a-z0-9]*)+|[a-z][a-z0-9_]*|[A-Za-z0-9_.\-/]+", value):
        return False  # a key, a code or an identifier, not text
    if _APOSTROPHE.search(value):
        return True
    if _ENGLISH.search(value) and not _STRONG.search(value):
        return False
    return bool(_WORDS.search(value))


_CODE_CHARS = re.compile(r"[=(){};\[\]\\$@]|^[.#/:_]|^[a-z]+[A-Z]|^[a-z0-9_]+$|^[a-z]+(?:-[a-z0-9]+)+$|^\w+\.\w+|^[A-Z0-9_.:\-\s/+·#%]+$|^[A-Za-z]+-[A-Z]*\d+")
_TECHNICAL = re.compile(r"^(?:use strict|Asia/Tashkent|\d-digit|left center|input, select, button|input, select, textarea|Escape|Enter|DOMContentLoaded|Arrow\w+|Home|End|CapsLock|"
                        r"BackendError|AbortError|Accept-Language|X-CSRF-Token|Content-Type|ARKON-[\w.\-]+|Error|Name|Origin|Known|Model|Desktop|Kerberos|Forest|"
                        r"V2Permission|panel table-panel|chip t-|text-button runtime-danger-text|required disabled)$")


def label_like(text: str) -> bool:
    """A short capitalised label or sentence that carries no Uzbek telltale (``Ulanish turi``, ``Nishon IP manzili``): the interface shows it, so it needs an entry
    exactly like prose does. Code, identifiers, headers and key names are not labels."""
    value = text.strip()
    if len(value) < 3 or not re.search(r"[A-Za-z]{3,}", value) or re.search(r"[Ѐ-ӿ]", value):
        return False
    if _CODE_CHARS.search(value) or _TECHNICAL.match(value):
        return False
    if " " not in value and not re.match(r"[A-ZÀ-ÿ‘«0-9]", value):
        return False  # a lone lower-case word is a key, a class or a value of the code
    return bool(re.match(r"[A-ZÀ-ÿ‘«0-9]", value)) or " " in value


def _template(node: ast.JoinedStr) -> str:
    out, number = [], 0
    for part in node.values:
        if isinstance(part, ast.Constant):
            out.append(str(part.value))
        else:
            out.append("{%d}" % number)
            number += 1
    return "".join(out)


def python_strings(root: Path = ROOT / "backend" / "arkon") -> dict[str, dict[str, int]]:
    result: dict[str, dict[str, int]] = {}
    for path in sorted(root.glob("*.py")):
        if path.name.startswith("i18n"):
            continue
        tree = ast.parse(path.read_text(encoding="utf-8"))
        docstrings = set()
        for node in ast.walk(tree):
            if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)) and node.body:
                first = node.body[0]
                if isinstance(first, ast.Expr) and isinstance(first.value, ast.Constant) and isinstance(first.value.value, str):
                    docstrings.add(id(first.value))
        found: dict[str, int] = {}
        # Pieces of an f-string are visited as part of the template, not as separate constants.
        inner = {id(part) for node in ast.walk(tree) if isinstance(node, ast.JoinedStr) for part in node.values}
        for node in ast.walk(tree):
            text = None
            if isinstance(node, ast.Constant) and isinstance(node.value, str) and id(node) not in docstrings and id(node) not in inner:
                text = node.value
            elif isinstance(node, ast.JoinedStr):
                text = _template(node)
            if text and uzbek_like(text):
                found[text] = found.get(text, 0) + 1
        if found:
            result[path.name] = found
    return result


def _js_literals(source: str):
    """String literals of a JavaScript source (quotes, double quotes, template literals); comments are skipped. A template keeps ``${...}`` as ``{n}``."""
    index, size, number = 0, len(source), 0
    while index < size:
        char = source[index]
        if char == "/" and source[index + 1:index + 2] == "/":
            index = source.find("\n", index)
            index = size if index < 0 else index
            continue
        if char == "/" and source[index + 1:index + 2] == "*":
            end = source.find("*/", index + 2)
            index = size if end < 0 else end + 2
            continue
        if char in "'\"":
            end, out = index + 1, []
            while end < size and source[end] != char and source[end] != "\n":
                if source[end] == "\\" and end + 1 < size:
                    out.append(source[end + 1] if source[end + 1] not in "nrt" else " ")
                    end += 2
                    continue
                out.append(source[end])
                end += 1
            yield "".join(out)
            index = end + 1
            continue
        if char == "`":
            end, out, depth, number = index + 1, [], 0, 0
            while end < size:
                current = source[end]
                if depth == 0 and current == "\\" and end + 1 < size:
                    out.append(source[end + 1])
                    end += 2
                    continue
                if depth == 0 and current == "$" and source[end + 1:end + 2] == "{":
                    depth, end = 1, end + 2
                    out.append("{%d}" % number)
                    number += 1
                    continue
                if depth:
                    depth += (current == "{") - (current == "}")
                    end += 1
                    continue
                if current == "`":
                    break
                out.append(current)
                end += 1
            yield "".join(out)
            index = end + 1
            continue
        index += 1


_HTML_TEXT = re.compile(r">([^<>{}]{3,})<")
_HTML_ATTRIBUTE = re.compile(r'(?:placeholder|title|aria-label|alt|data-tip)="([^"{}]{3,})"')
_ATTRIBUTE_FRAGMENT = re.compile(r"[\w-]+=")
_TAG = re.compile(r"<[^>]*>")


def html_pieces(literal: str) -> list[str]:
    """The text a literal that carries markup puts on the screen: the attribute values people read, and the text between the tags (one piece per text node).
    A literal is often only a fragment of HTML (``')">Audit natijalarini ochish'``, ``'Hisobot turi<select id="reportType"'``): the rest of a tag is dropped, never read as text."""
    pieces = [match.group(1) for match in _HTML_ATTRIBUTE.finditer(literal)]
    body = _TAG.sub("\x00", literal)
    head, sep, rest = body.partition(">")
    if sep and "<" not in head and (_ATTRIBUTE_FRAGMENT.search(head) or head.strip() == "" or re.search(r"[\"')]\s*$", head)):
        body = rest  # the start of the literal is the end of a tag (``')">Ko‘rish'``: a call and the end of the tag, then the text)
    open_tag = body.rfind("<")
    if open_tag >= 0 and ">" not in body[open_tag:]:
        body = body[:open_tag]  # the end of the literal is the start of a tag
    pieces += [piece for piece in body.split("\x00") if '="' not in piece and "=\\\"" not in piece]
    return pieces


def interface_strings(root: Path = ROOT / "src") -> dict[str, dict[str, int]]:
    result: dict[str, dict[str, int]] = {}
    for path in sorted(root.glob("*.js")):
        if path.name.startswith("i18n"):
            continue
        found: dict[str, int] = {}
        for literal in _js_literals(path.read_text(encoding="utf-8")):
            # A literal may be a piece of HTML: its text between tags and its labels are user text too.
            pieces = html_pieces(literal) if ("<" in literal or ">" in literal or '="' in literal) else [literal]
            for piece in pieces:
                piece = re.sub(r"\s+", " ", piece).strip()
                if piece and (uzbek_like(piece) or label_like(piece)):
                    found[piece] = found.get(piece, 0) + 1
        if found:
            result[path.name] = found
    template = root / "index.template.html"
    found = {}
    html = template.read_text(encoding="utf-8")
    for piece in [match.group(1) for match in _HTML_TEXT.finditer(html)] + [match.group(1) for match in _HTML_ATTRIBUTE.finditer(html)]:
        piece = re.sub(r"\s+", " ", piece).strip()
        if piece and uzbek_like(piece):
            found[piece] = found.get(piece, 0) + 1
    if found:
        result["index.template.html"] = found
    return result


def norm(text: str) -> str:
    """A text as the coverage check compares it: single spaces, no leading punctuation of a concatenated piece (``". Vendor xabarnomasi: "``)."""
    text = re.sub(r"\{[A-Za-z_]\w*\}", "{0}", text)  # a ``str.format`` field name is a placeholder like the numbered ones of the catalogue
    return re.sub(r"\s+", " ", text).strip().lstrip(".;,·:—- ").rstrip(" :—-").strip()


def make_checker(entries):
    """``check(text)`` is true when the interface or the reports would show ``text`` in Russian: the catalogue has it as a key, or the matching algorithm of
    ``backend/arkon/i18n.py`` (template, glued piece, sentences, list) translates it completely. Nothing is counted as covered because it merely resembles a key."""
    from arkon import i18n
    book = i18n.Catalog(dict(entries))
    exact = {norm(key) for key in entries}
    # The interface builds many sentences from pieces (``count + ' ta qurilma'``): a piece is covered when it is one literal piece of a catalogue template.
    pieces = {norm(piece) for key in entries if "{" in key for piece in re.split(r"\{\d+\}", key) if norm(piece)}
    exact |= pieces
    # A long help paragraph is written in the source as several concatenated literals; the catalogue has the whole paragraph as one key. A literal of at least
    # 24 characters is covered when it is a contiguous part of such a key (the live crawl of the interface checks that the whole paragraph is translated).
    blob = "\n".join(sorted(norm(key) for key in entries if len(key) >= 60))

    def check(text: str) -> bool:
        value = norm(text)
        if not value or value in exact or (len(value) >= 24 and value in blob):
            return True
        sample = re.sub(r"\{\d+\}", "7", value)
        return book.lookup(sample) is not None or book.lookup(value) is not None
    return check


def backend_entries():
    from arkon import i18n
    return dict(i18n.entries("ru"))


def frontend_entries():
    path = ROOT / "src" / "i18n-ru.js"
    if not path.is_file():
        return {}
    source = path.read_text(encoding="utf-8")
    start, end = source.find("/*CATALOG-START*/"), source.find("/*CATALOG-END*/")
    if start < 0 or end < 0:
        return {}
    return json.loads(source[start + len("/*CATALOG-START*/"):end])


# Sentences of the antivirus and EDR controls glue a noun into the sentence (``f"{noun[0].upper()}{noun[1:]} aniqlandi va ishlayapti: ..."``): no catalogue key can
# equal such a literal, so the static check cannot see them. They are translated at run time from the sentences that do have entries (one per noun) and the real
# output is measured by ``PlatformTextTests`` and ``test_the_sentences_glued_from_a_noun_are_translated`` in backend/tests/test_i18n.py.
COMPOSED_AT_RUN_TIME = frozenset({
    "{0}{1} aniqlandi va ishlayapti: {2}. Bu mahsulotning o‘z/Windows e’lon qilgan holati; himoya samaradorligini isbotlamaydi.{3}{4}",
    "{0}{1} aniqlandi, lekin ishlamayapti: {2}.{3}",
    "Tekshirilgan manbalarda ({0}) {1} aniqlanmadi. Bu {2} yo‘qligining isboti emas: ro‘yxatda yo‘q mahsulot yoki o‘qilmagan manba bo‘lishi mumkin.{3}{4}{5}",
    "{0}{1} aniqlandi, lekin manbalar holat bo‘yicha bir-biriga mos kelmadi yoki holat o‘qilmadi: {2}. Xulosa chiqarilmadi.{3}{4}",
    "{0}{1} ishlayotgani ko‘rindi: {2}. Lekin Windows xizmatlari ro‘yxati to‘liq emas (kesilgan yoki yaroqsiz yozuv bor), shu sababli to‘xtagan boshqa EDR xizmati yo‘qligi tasdiqlanmadi. O‘tdi deb belgilanmadi.",
})


def uncovered(strings: dict[str, dict[str, int]], entries):
    check = make_checker(entries)
    return {module: sorted(text for text in texts if text not in COMPOSED_AT_RUN_TIME and not check(text)) for module, texts in strings.items()}


def current_fallback():
    backend = uncovered(python_strings(), backend_entries())
    interface = uncovered(interface_strings(), {**backend_entries(), **frontend_entries()})  # the interface also shows the service's catalogue (``/api/i18n/catalog``)
    return {"backend": {k: v for k, v in backend.items() if v}, "interface": {k: v for k, v in interface.items() if v}}


FALLBACK_FILE = ROOT / "docs" / "i18n-fallback.json"


def main(argv):
    command = argv[1] if len(argv) > 1 else "report"
    if command == "report":
        total_all = missing_all = 0
        for kind, strings, entries in (("backend", python_strings(), backend_entries()), ("interface", interface_strings(), {**backend_entries(), **frontend_entries()})):
            missing = uncovered(strings, entries)
            print(f"== {kind}")
            for module in sorted(strings, key=lambda name: -len(missing[name])):
                print(f"{len(strings[module]) - len(missing[module]):5d} / {len(strings[module]):5d}  {module}")
                total_all += len(strings[module])
                missing_all += len(missing[module])
        print(f"missing {missing_all} of {total_all}")
        return 0
    value = current_fallback()
    counts = {kind: {module: len(texts) for module, texts in modules.items()} for kind, modules in value.items()}
    document = {"schemaVersion": 1, "language": "ru", "note": "Uzbek source texts that have no Russian entry: raw protocol text, product and policy names, and technical examples that stay as written, or texts that are not translated yet. They are shown as written, never hidden or machine translated. "
                "Generated by scripts/i18n_extract.py fallback; backend/tests/test_i18n.py fails when it is out of date.",
                "counts": counts, "total": sum(sum(item.values()) for item in counts.values()), **value}
    text = json.dumps(document, ensure_ascii=False, indent=1) + "\n"
    if command == "fallback":
        FALLBACK_FILE.write_text(text, encoding="utf-8")
        print(f"written {FALLBACK_FILE} ({document['total']} texts)")
        return 0
    if command == "check":
        stored = json.loads(FALLBACK_FILE.read_text(encoding="utf-8")) if FALLBACK_FILE.is_file() else {}
        same = stored.get("backend") == value["backend"] and stored.get("interface") == value["interface"]
        print("fallback list is current" if same else "fallback list is out of date: run scripts/i18n_extract.py fallback")
        return 0 if same else 1
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
