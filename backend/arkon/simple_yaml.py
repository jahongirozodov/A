"""A deliberately small, strict YAML reader for reviewed Nuclei templates (VUL-08).

Only the plain subset that templates use is understood: block mappings and sequences, plain, single and double
quoted scalars, short flow lists, ``|`` and ``>`` block scalars and comments. Anchors, aliases, tags, merge keys,
multiple documents, tabs, duplicate keys, multi-line quoted scalars and non-empty flow mappings are rejected, so a
template that uses any of them is refused instead of being guessed at. Nothing here evaluates or imports anything.
"""
from __future__ import annotations

import re


MAX_BYTES = 64 * 1024
_MAX_DEPTH = 16
_MAX_NODES = 6000
_INT = re.compile(r"-?(?:0|[1-9][0-9]{0,15})")
_ESCAPES = {"\\": "\\", '"': '"', "n": "\n", "t": "\t", "r": "\r", "/": "/", "0": "\0"}
_BAD_START = frozenset("&*!@`%?")


class YamlError(ValueError):
    pass


def _strip_comment(text: str) -> str:
    quote = None
    for index, character in enumerate(text):
        if quote:
            if character == quote:
                quote = None
            elif character == "\\" and quote == '"':
                pass
            continue
        if character in "\"'" and (index == 0 or text[index - 1] in " [{,:-"):
            quote = character
        elif character == "#" and (index == 0 or text[index - 1] in " \t"):
            return text[:index].rstrip()
    return text.rstrip()


def _split_key(content: str):
    """Return (key, rest) when the line is ``key: value`` or ``key:``; None when it is not a mapping entry."""
    if content[0] in "\"'":
        quote = content[0]
        position = 1
        while position < len(content):
            if content[position] == "\\" and quote == '"':
                position += 2
                continue
            if content[position] == quote:
                if quote == "'" and content[position + 1:position + 2] == "'":
                    position += 2
                    continue
                break
            position += 1
        else:
            return None
        remainder = content[position + 1:]
        if not remainder.startswith(":") or (len(remainder) > 1 and remainder[1] != " "):
            return None
        return _quoted(content[:position + 1]), remainder[1:].strip()
    match = re.match(r"([^\s:\[\]{},&*!|>'\"%@`#-][^:\[\]{},]*?|-[^\s:\[\]{},][^:\[\]{},]*?)\s*:(?:\s+(.*))?$", content)
    if match is None or match.group(1) in ("<<",):
        return None
    return match.group(1), (match.group(2) or "").strip()


def _quoted(text: str) -> str:
    quote = text[0]
    if len(text) < 2 or text[-1] != quote:
        raise YamlError("Qo‘shtirnoq yopilmagan.")
    body = text[1:-1]
    if quote == "'":
        if re.search(r"'(?!')", body.replace("''", "")):
            raise YamlError("Bir qatorli matn ichida qo‘shtirnoq noto‘g‘ri.")
        return body.replace("''", "'")
    result, index = [], 0
    while index < len(body):
        character = body[index]
        if character == '"':
            raise YamlError("Qo‘sh qo‘shtirnoq matn ichida noto‘g‘ri.")
        if character == "\\":
            index += 1
            escape = body[index:index + 1]
            if escape not in _ESCAPES:
                raise YamlError("Qo‘llab-quvvatlanmaydigan escape ketma-ketligi.")
            result.append(_ESCAPES[escape])
        else:
            result.append(character)
        index += 1
    return "".join(result)


def _scalar(text: str):
    if text == "":
        return None
    if text[0] in "\"'":
        return _quoted(text)
    if text[0] in _BAD_START or text.startswith("<<") or text[0] in "|>{[":
        raise YamlError("Qo‘llab-quvvatlanmaydigan YAML qiymati.")
    if ": " in text or text.endswith(":"):
        raise YamlError("Oddiy matn ichida ikki nuqta noto‘g‘ri.")
    if text in ("true", "false"):
        return text == "true"
    if text in ("null", "~"):
        return None
    if _INT.fullmatch(text):
        return int(text)
    return text


def _flow_list(text: str):
    if not text.endswith("]"):
        raise YamlError("Kvadrat qavs yopilmagan.")
    body = text[1:-1].strip()
    if not body:
        return []
    items, current, quote = [], [], None
    for character in body:
        if quote:
            current.append(character)
            if character == quote:
                quote = None
            continue
        if character in "\"'":
            quote = character
            current.append(character)
        elif character in "[]{}":
            raise YamlError("Ichma-ich oqim ro‘yxati qo‘llanmaydi.")
        elif character == ",":
            items.append("".join(current).strip())
            current = []
        else:
            current.append(character)
    if quote:
        raise YamlError("Qo‘shtirnoq yopilmagan.")
    items.append("".join(current).strip())
    if any(item == "" for item in items):
        raise YamlError("Oqim ro‘yxatida bo‘sh element bor.")
    return [_scalar(item) for item in items]


def _inline(text: str):
    if text.startswith("["):
        return _flow_list(text)
    if text == "{}":
        return {}
    if text.startswith("{"):
        raise YamlError("Bo‘sh bo‘lmagan oqim lug‘ati qo‘llanmaydi.")
    return _scalar(text)


class _Reader:
    def __init__(self, text: str):
        self.raw = text.split("\n")
        self.position = 0
        self.nodes = 0

    def _line(self, index: int):
        raw = self.raw[index].rstrip("\r")
        stripped = raw.lstrip(" ")
        if not stripped or stripped.startswith("#"):
            return None
        if "\t" in raw[:len(raw) - len(stripped)] or stripped.startswith("\t"):
            raise YamlError("Chekinishda tabulyatsiya ishlatilmaydi.")
        if raw.strip() in ("---", "..."):
            raise YamlError("Ko‘p hujjatli YAML qo‘llanmaydi.")
        content = _strip_comment(stripped)
        return (len(raw) - len(stripped), content) if content else None

    def peek(self):
        while self.position < len(self.raw):
            line = self._line(self.position)
            if line is not None:
                return line
            self.position += 1
        return None

    def count(self):
        self.nodes += 1
        if self.nodes > _MAX_NODES:
            raise YamlError("YAML tuguni juda ko‘p.")

    def node(self, indent: int, depth: int):
        if depth > _MAX_DEPTH:
            raise YamlError("YAML ichma-ichligi chegaradan oshdi.")
        line = self.peek()
        if line is None or line[0] < indent:
            return None
        if line[1] == "-" or line[1].startswith("- "):
            return self.sequence(line[0], depth)
        if _split_key(line[1]) is not None:
            return self.mapping(line[0], depth)
        self.position += 1
        self.count()
        return _inline(line[1])

    def block_scalar(self, header: str, parent_indent: int):
        if not re.fullmatch(r"[|>][+-]?", header):
            raise YamlError("Blok matn sarlavhasi qo‘llanmaydi.")
        folded = header[0] == ">"
        lines, indent = [], None
        while self.position < len(self.raw):
            raw = self.raw[self.position].rstrip("\r")
            stripped = raw.lstrip(" ")
            if stripped:
                current = len(raw) - len(stripped)
                if indent is None:
                    if current <= parent_indent:
                        break
                    indent = current
                if current < indent:
                    break
                if "\t" in raw[:current]:
                    raise YamlError("Chekinishda tabulyatsiya ishlatilmaydi.")
                lines.append(raw[indent:])
            elif indent is not None or not stripped:
                lines.append("")
            self.position += 1
        while lines and lines[-1] == "":
            lines.pop()
        text = (" ".join(item for item in lines) if folded else "\n".join(lines))
        return text + ("" if header.endswith("-") else "\n") if text else ""

    def mapping(self, indent: int, depth: int):
        result = {}
        while True:
            line = self.peek()
            if line is None or line[0] != indent:
                if line is not None and line[0] > indent:
                    raise YamlError("Kutilmagan chuqurroq chekinish.")
                return result
            pair = _split_key(line[1])
            if pair is None:
                if line[1] == "-" or line[1].startswith("- "):
                    return result
                raise YamlError("Lug‘at yozuvi kutilgan edi.")
            key, rest = pair
            if key in result:
                raise YamlError("Lug‘atda kalit takrorlangan.")
            self.count()
            if rest == "":
                self.position += 1
                follower = self.peek()
                if follower is None:
                    result[key] = None
                elif follower[0] > indent:
                    result[key] = self.node(follower[0], depth + 1)
                elif follower[0] == indent and (follower[1] == "-" or follower[1].startswith("- ")):
                    result[key] = self.sequence(indent, depth + 1)
                else:
                    result[key] = None
            elif rest[0] in "|>":
                self.position += 1
                result[key] = self.block_scalar(rest, indent)
            else:
                self.position += 1
                result[key] = _inline(rest)

    def sequence(self, indent: int, depth: int):
        result = []
        while True:
            line = self.peek()
            if line is None or line[0] != indent or not (line[1] == "-" or line[1].startswith("- ")):
                if line is not None and line[0] > indent:
                    raise YamlError("Kutilmagan chuqurroq chekinish.")
                return result
            self.count()
            after = line[1][1:].lstrip(" ")
            offset = indent + len(line[1]) - len(after)
            if after == "":
                self.position += 1
                follower = self.peek()
                result.append(self.node(follower[0], depth + 1) if follower and follower[0] > indent else None)
            elif _split_key(after) is not None:
                # "- key: value": the mapping continues on the following lines at the column of "key".
                raw = self.raw[self.position].rstrip("\r")
                marker = len(raw) - len(raw.lstrip(" ")) + 1
                gap = len(raw[marker:]) - len(raw[marker:].lstrip(" "))
                column = marker + gap
                self.raw[self.position] = " " * column + raw[column:]
                result.append(self.mapping(column, depth + 1))
            else:
                self.position += 1
                result.append(_inline(after))


def load(data: bytes | str):
    """Parse a template document; raises YamlError (a ValueError) for anything outside the supported subset."""
    if isinstance(data, bytes):
        if len(data) > MAX_BYTES:
            raise YamlError("YAML fayli juda katta.")
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise YamlError("YAML UTF-8 bo‘lishi kerak.") from exc
    else:
        text = data
        if len(text.encode("utf-8")) > MAX_BYTES:
            raise YamlError("YAML fayli juda katta.")
    if text.startswith("\ufeff"):
        text = text[1:]
    if "\x00" in text or any(ord(character) < 32 and character not in "\n\r\t" for character in text):
        raise YamlError("YAML boshqaruv belgilarini o‘z ichiga olmasligi kerak.")
    reader = _Reader(text)
    first = reader.peek()
    if first is None:
        raise YamlError("YAML bo‘sh.")
    value = reader.node(first[0], 0)
    if reader.peek() is not None:
        raise YamlError("YAML hujjati oxirigacha tahlil qilinmadi.")
    return value
