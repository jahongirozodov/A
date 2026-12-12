"""Test helper (REP-10): the text of a PDF that ARKON wrote with reportlab, read back without any extra dependency.

reportlab embeds the bundled OpenSans as TrueType subsets (single-byte codes) and writes a ToUnicode map for each; the page streams are ASCII85 + Flate.
This reads exactly that, so a test can see the words a person reads on the page (the footer of every page included), not only the bytes of the file."""
from __future__ import annotations

import base64
import re
import zlib

_OBJECT = re.compile(rb"(\d+) 0 obj(.*?)endobj", re.S)
_TOKEN = re.compile(rb"/(\S+)\s+[\d.]+\s+Tf|\((?:\\.|[^\\()])*\)|\bET\b|\bTd\b|\bTD\b|\bT\*|'")


def _stream(body):
    found = re.search(rb"stream\r?\n(.*?)\r?\n?endstream", body, re.S)
    if not found:
        return b""
    data = found.group(1)
    filters = re.search(rb"/Filter\s*\[?([^\]>]*)", body)
    for name in re.findall(rb"/(\w+)", filters.group(1)) if filters else []:
        if name == b"ASCII85Decode":
            data = base64.a85decode(data.strip().removeprefix(b"<~").removesuffix(b"~>"))
        elif name == b"FlateDecode":
            data = zlib.decompress(data)
    return data


def _literal(raw):
    out, index = bytearray(), 0
    while index < len(raw):
        char = raw[index]
        if char == 0x5C and index + 1 < len(raw):
            following = raw[index + 1]
            if 0x30 <= following <= 0x37:
                digits = re.match(rb"[0-7]{1,3}", raw[index + 1:]).group(0)
                out.append(int(digits, 8) & 255)
                index += 1 + len(digits)
                continue
            out.append({0x6E: 10, 0x72: 13, 0x74: 9, 0x62: 8, 0x66: 12}.get(following, following))
            index += 2
            continue
        out.append(char)
        index += 1
    return bytes(out)


def _font_maps(objects):
    fonts = {}
    for body in objects.values():
        name = re.search(rb"/Name\s*/(\S+)", body)
        unicode_ref = re.search(rb"/ToUnicode\s+(\d+) 0 R", body)
        if not (name and unicode_ref and b"/Subtype /TrueType" in body):
            continue
        cmap, table = _stream(objects[int(unicode_ref.group(1))]).decode("latin-1"), {}
        for block in re.findall(r"beginbfchar(.*?)endbfchar", cmap, re.S):
            for code, value in re.findall(r"<([0-9A-Fa-f]+)>\s*<([0-9A-Fa-f]+)>", block):
                table[int(code, 16)] = bytes.fromhex(value).decode("utf-16-be")
        for block in re.findall(r"beginbfrange(.*?)endbfrange", cmap, re.S):
            for low, high, value in re.findall(r"<([0-9A-Fa-f]+)>\s*<([0-9A-Fa-f]+)>\s*<([0-9A-Fa-f]+)>", block):
                first = bytes.fromhex(value).decode("utf-16-be")
                for step, code in enumerate(range(int(low, 16), int(high, 16) + 1)):
                    table[code] = chr(ord(first) + step)
        fonts[name.group(1).decode("latin-1")] = table
    return fonts


def pdf_pages(content):
    """One string per page: the text lines of the page, in drawing order, separated by newlines."""
    objects = {int(number): body for number, body in _OBJECT.findall(content)}
    fonts = _font_maps(objects)
    pages = []
    for number in sorted(objects):
        body = objects[number]
        if b"/Type /Page" not in body or b"/Pages" in body[:40]:
            continue
        reference = re.search(rb"/Contents\s+(\d+) 0 R", body)
        if not reference:
            continue
        font, text = None, []
        for match in _TOKEN.finditer(_stream(objects[int(reference.group(1))])):
            value = match.group(0)
            if match.group(1):
                font = match.group(1).decode("latin-1")
            elif value.startswith(b"("):
                table = fonts.get(font, {})
                text.append("".join(table.get(code, chr(code)) for code in _literal(value[1:-1])))
            else:
                text.append("\n")
        pages.append("".join(text))
    return pages


def pdf_text(content):
    return "\n".join(pdf_pages(content))
