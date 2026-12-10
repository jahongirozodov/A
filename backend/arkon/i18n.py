"""REP-10, VUL-15, QA-18: the dependency-free language layer (uz / ru).

Uzbek (Latin) is the source language and the default. Every Uzbek text of the product stays exactly as it is written in the code; the Russian
catalogue is keyed by that Uzbek text (``i18n_ru_*.py``). Nothing is translated while evidence, findings or reports are being built: the stored audit and
every Uzbek report stay byte-for-byte what they were. A language is applied at the edge, once, where a person reads the text:

* a report (``reports.py``) is built in Uzbek and its headings, labels, notes and the texts it carries are translated just before it is rendered;
* an API message (error detail, note) is translated by the ``Accept-Language`` header, else by the language of the settings;
* the user interface asks ``/api/i18n/catalog`` for the same catalogue to show check titles, reasons and recommendations in its own language.

A catalogue key is the Uzbek text. A text with a changing part uses numbered placeholders, ``"{0} ta qurilma"`` -> ``"Устройств: {0}"``: the same numbers in
the Russian value, in any order. Longer sentences are matched whole first; a text made of several sentences is also tried sentence by sentence, and it is
translated only when every sentence has an entry (a half translated sentence is never produced).

A text without an entry is never dropped, hidden or guessed: ``tr`` returns the Uzbek text and records it as a miss when it looks like Uzbek prose, and a
report that falls back says so in its own limitations. Technical identifiers (CVE, check codes, registry paths, commands, hashes) are not Uzbek prose and
pass through untouched. ``STRICT`` makes a miss an error; the tests switch it on so a missing entry fails loudly instead of showing Uzbek by accident.
"""
from __future__ import annotations

import importlib
import re
import threading

DEFAULT = "uz"
LANGUAGES = ("uz", "ru")
NAMES = {"uz": "O‘zbekcha (lotin)", "ru": "Русский"}
# Catalogue modules, in this order. A later module may only repeat a key with the same value (tested).
CATALOG_MODULES = {"ru": ("i18n_ru_reports", "i18n_ru_messages", "i18n_ru_checks", "i18n_ru_checks_more", "i18n_ru_extra")}
STRICT = False
ALLOWED_FALLBACK = None  # tests: a ``Catalog`` of the documented fallback list; a text on it may stay Uzbek even in STRICT mode

MAX_TEXT = 8000  # a text longer than this is not matched against the templates; ``tr`` shows it as it is and counts it as a miss when it reads as Uzbek prose
_PLACEHOLDER = re.compile(r"\{(\d+)\}")
_SENTENCE_SPLIT = re.compile(r"(?<=[.!?])\s+(?=[A-ZА-ЯЁO‘«\"(\d])")
_SENTENCE_RUN = 4  # the most sentences one catalogue entry may span when a text is cut at its full stops
_ENDING = re.compile(r"^(?:[ ;,·]|\.\s)")  # a catalogue key that starts with a separator is an ending the code glues to a text (``" (nomzod)"``, ``". Bunday hisob ..."``)
_UZBEK_APOSTROPHE = re.compile(r"[A-Za-z][‘’ʻʼ][A-Za-z]|[oOgG][‘’ʻʼ]")
_UZBEK_WORDS = re.compile(
    r"\b(?:ta|va|bilan|uchun|emas|yoki|faqat|hisob\w*|tekshir\w*|topilma\w*|qurilma\w*|audit\w*|tavsiya\w*|sabab\w*|dalil\w*|holat\w*|natija\w*|"
    r"kerak|mumkin|nomzod\w*|ruxsat\w*|xizmat\w*|tarmoq\w*|parol\w*|siyosat\w*|muddat\w*|qiymat\w*|sozlam\w*|belgilan\w*|aniqlan\w*|bo‘l\w*|bo'l\w*|"
    r"yo‘q|yo'q|bor|mos|noma’lum|nazorat\w*|xavf\w*|jiddiylik|hisobot\w*|yozuv\w*|ro‘yxat\w*|bo‘lim\w*|"
    # Prose without an apostrophe: common stems and the endings that turn a stem into an Uzbek word (``imzolash``, ``yaroqsiz``, ``chegarasidan``).
    r"javob\w*|xato\w*|yoqil\w*|etdi|oshdi|oshgan|talab\w*|imzo\w*|konfiguratsiya\w*|chegara\w*|ulan\w*|kuzat\w*|yaroq\w*|yetishma\w*|takror\w*|"
    r"mahsulot\w*|dastur\w*|vazifa\w*|boshqaruv\w*|himoya\w*|shifr\w*|kanal\w*|manba\w*|tizim\w*|guruh\w*|domen\w*|sarlavha\w*|sertifikat\w*|"
    r"versiya\w*|maydon\w*|shablon\w*|bilim\w*|paket\w*|oqim\w*|ehtimol\w*|kamaytir\w*|ishlat\w*|ishga|ochiq\w*|taqiq\w*|tasdiq\w*|aloqa\w*|"
    r"ogohlantir\w*|yangila\w*|foydalan\w*|mavjud\w*|noaniq|aniq\w*|qayta|hali|ham|lekin|bu|shu|har|barcha|bitta|bir|ikki|katta|kichik|juda|eski|yangi|"
    r"oldin|keyin|oxirgi|birinchi|\w{4,}(?:siz|dagi|ligi|ligini|magan|maydi|moqda|lanmagan|langan|ilmagan|ilmaydi|ning|larning|lardagi))\b", re.I)
_CYRILLIC = re.compile(r"[Ѐ-ӿ]")
_LETTERS = re.compile(r"[A-Za-z]{2,}")  # a captured part with any word in it may still be a number with a unit (``"30 kun"``): its template is tried
_CAPTURE_DEPTH = 3  # how deep a captured part is looked up inside a captured part (a sentence in a list in a glued ending); deeper Uzbek prose counts as untranslated
_CAPTURE_TEMPLATE_LIMIT = 200  # only a short part is tried that way; a long one is a text of its own and goes through ``lookup``
_WORDY = re.compile(r"[a-z]{4,}")  # a captured part with a lower-case word in it is looked up even when it has no telltale Uzbek stem (``"RSA kaliti 1024 bit"``)
_lock = threading.Lock()
_catalogs: dict[str, "Catalog"] = {}


class MissingTranslation(AssertionError):
    """Raised in ``STRICT`` mode for Uzbek prose that has no entry in the catalogue (the tests use it; the product never does)."""


def normalise(value):
    """``"ru"``, ``"ru-RU"``, ``"RU"`` -> ``"ru"``; anything that is not a supported language -> ``None``."""
    if not isinstance(value, str):
        return None
    code = value.strip().lower().replace("_", "-").split("-")[0]
    return code if code in LANGUAGES else None


def from_accept_language(header):
    """The best supported language of an ``Accept-Language`` header, or ``None``. ``q=0`` entries are not accepted; the first of equal weight wins."""
    if not isinstance(header, str) or not header.strip() or len(header) > 500:
        return None
    best, best_q = None, -1.0
    for index, part in enumerate(header.split(",")[:20]):
        pieces = part.strip().split(";")
        code = normalise(pieces[0])
        quality = 1.0
        for extra in pieces[1:]:
            name, _, number = extra.strip().partition("=")
            if name.strip().lower() == "q":
                try:
                    quality = float(number)
                except ValueError:
                    quality = 0.0
        if code and quality > 0 and quality > best_q:
            best, best_q = code, quality
    return best


def resolve(header=None, setting=None):
    """The language of an API answer: the request header, else the language of the settings, else Uzbek."""
    return from_accept_language(header) or normalise(setting) or DEFAULT


def looks_uzbek(text):
    """True for Uzbek prose (the thing that must not remain in a Russian text). Identifiers, numbers, hashes and Russian text are not Uzbek prose."""
    if not isinstance(text, str):
        return False
    value = text.strip()
    if len(value) < 3:
        return False
    if _UZBEK_APOSTROPHE.search(value):
        return True
    if _CYRILLIC.search(value):
        return False
    return bool(_UZBEK_WORDS.search(value))


def _is_label(text):
    """A text that is a word or a sentence (not a number, a code or a hash): a heading or label of a report must have a translation even when it has no
    telltale Uzbek word, so the structural calls of the reports use this instead of the prose guess."""
    value = text.strip()
    return len(value) >= 3 and bool(re.search(r"[A-Za-z]{3,}", value)) and not _CYRILLIC.search(value) and not re.fullmatch(r"[A-Z0-9_.:/\\-]+", value)


def _twin_reads_alone(key, value):
    """``True`` when the entry ``key -> value`` (both without the outer spaces) may also answer for the bare ``key``: the value has a letter or a digit and does not end
    with a closing mark (``: . ; , ! ?``) that the key does not end with. Mirrored in ``src/i18n.js``."""
    if not value or not any(char.isalnum() for char in value):
        return False
    return not (value[-1] in ".:;,!?" and key[-1:] != value[-1])


class Catalog:
    """Exact entries plus numbered-placeholder templates of one target language, built from the ``i18n_*`` modules."""

    def __init__(self, entries):
        self.exact = {}
        self.templates = []  # (specificity, prefix, suffix, regex, value, key)
        # The code glues pieces with a space (``reason = f"... ({n} ta nom). " + ...``), so a key may start or end with one; the sentence the reader gets is cut
        # at the full stop, without it. Each such key therefore also has a twin without the outer spaces; the key itself stays the glued piece.
        # A twin is only made when the bare value still reads on its own: not punctuation alone (``" maydonlari bo‘lishi mumkin."`` -> ``"."``) and not with a closing
        # mark the bare key lacks (``"server "`` -> ``"сервер: "`` must not make the plain word ``server`` read ``сервер:``).
        twins = {key.strip(): value.strip() for key, value in entries.items() if key.strip() and key.strip() != key and _twin_reads_alone(key.strip(), value.strip()) and key.strip() not in entries}
        glued = set(entries)
        entries = {**twins, **entries}
        for key, value in entries.items():
            if _PLACEHOLDER.search(key):
                parts = _PLACEHOLDER.split(key)
                literals, numbers = parts[0::2], parts[1::2]
                pattern = "^" + "(.*?)".join(re.escape(part) for part in literals) + "$"
                self.templates.append((sum(len(part) for part in literals), literals[0], literals[-1], re.compile(pattern, re.S), value, key, [int(n) for n in numbers]))
            else:
                self.exact[key] = value
        self.templates.sort(key=lambda item: -item[0])
        # A template that starts with a separator is an ending with a changing part (``" … va yana {0} ta"``): the text before it is translated on its own.
        self.ending_templates = [(item[0], re.compile("^(.*?)" + item[3].pattern[1:], re.S), item[4], item[6]) for item in self.templates if item[5] in glued and _ENDING.match(item[1]) and item[1].strip()]
        self.ending_templates.sort(key=lambda item: -item[0])
        # Pieces the code glues to a text (``" (nomzod)"``, ``"Dalil matni SHA-256 "``): an entry that starts with a space or a separator is an ending, one that ends with
        # a space is a beginning. The rest of the text is translated on its own, or kept when it is data (an address, a product name).
        self.suffixes = sorted(((key, value) for key, value in self.exact.items() if key in glued and _ENDING.match(key) and key.strip()), key=lambda item: -len(item[0]))
        self.prefixes = sorted(((key, value) for key, value in self.exact.items() if key in glued and key[-1:] in " " and key.strip() and not _ENDING.match(key)), key=lambda item: -len(item[0]))
        self._memo: dict[tuple[int, str], str | None] = {}
        self._dirty: set[str] = set()  # texts whose translation is a template with an untranslated Uzbek capture: shown, but reported as a miss

    def is_dirty(self, text):
        """``True`` when the translation of ``text`` still carries an Uzbek part that has no entry (so it is reported like any other miss)."""
        return text in self._dirty

    def lookup(self, text, depth=0):
        """The translation of ``text`` or ``None``. Whole text first; then the most specific of a template and a glued beginning or ending (the one that
        names more literal characters wins), then sentence by sentence and item by item (only when all of them are known). A template whose captured part is
        Uzbek prose that has no entry is the last resort: it is better than nothing but worse than any exact reading."""
        if text in self.exact:
            return self.exact[text]
        if len(text) > MAX_TEXT:
            return None  # a long evidence text (a member list, a configuration) is data, not a sentence of the product; matching it would stall a report
        remembered = (depth, text)  # an answer found with less room to look is not the answer for a text looked up from the top
        if remembered in self._memo:
            return self._memo[remembered]
        template = self._template(text, depth)
        clean = template if template is not None and not template[2] else None
        affix = self._affix(text, depth) if depth < 2 else None
        if clean is not None and (affix is None or clean[1] >= affix[1]):
            result = clean[0]
        elif affix is not None:
            result = affix[0]
        else:
            result = None
            if depth <= 2:
                result = self._sentences(text) or self._list(text)
            if result is None and template is not None:
                result = template[0]
                self._dirty.add(text)
        if result is None and depth <= 1 and 3 < len(text) <= 600 and text.endswith(".") and not text.endswith(".."):
            # one sentence the code closed with a full stop, while the entry names it without one (``"Audit yakunlandi."`` -> ``"Аудит завершён."``)
            inner = self.lookup(text[:-1], depth + 1)
            if inner is not None and text[:-1] not in self._dirty:
                result = inner if inner.endswith(".") else inner + "."
        if len(self._memo) < 50000:
            self._memo[remembered] = result
        return result

    def _template(self, text, depth):
        """``(translation, number of literal characters, a captured Uzbek text stayed untranslated)`` of the first template that fits completely, or ``None``. A
        more specific template whose captured part has no entry (``"Kamera / NVR · {0}"`` around ``"2 ta topilma"``) does not hide a less specific one that fits
        completely (``"{0} · {1} ta topilma"``); the first of the incomplete ones is the answer only when no template fits completely."""
        fallback = None
        for size, prefix, suffix, regex, value, _key, _numbers in self.templates:
            if not text.startswith(prefix) or not text.endswith(suffix):
                continue
            found = regex.match(text)
            if not found:
                continue
            captured = found.groups()
            if any(_SENTENCE_SPLIT.search(part) for part in captured) and not _SENTENCE_SPLIT.search(_key):
                continue  # an entry that names one sentence never swallows several sentences of the text (``"Domen {0}; forest ildizi {1}."`` around a whole paragraph)
            if _key.startswith("{") and "; " in captured[0]:
                continue  # an entry that starts with a placeholder (``"{0} ta kompyuter: ..."``) does not swallow the first items of a ``"; "`` list: the list is read item by item
            params = {}
            for slot, number in enumerate(_numbers):
                params.setdefault(number, captured[slot])
            dirty = False
            for number, part in list(params.items()):
                params[number], unknown = self._capture(part, depth)
                dirty = dirty or unknown
            answer = _PLACEHOLDER.sub(lambda m: params.get(int(m.group(1)), ""), value), size, dirty
            if not dirty:
                return answer
            if fallback is None:
                fallback = answer
        return fallback

    def _affix(self, text, depth):
        """``(translation, number of literal characters)`` of a glued ending or beginning, or ``None``."""
        for size, regex, value, numbers in self.ending_templates:
            found = regex.match(text)
            if found:
                head = self._part(found.group(1), depth)
                if head is None:
                    continue
                params, dirty = {}, False
                for slot, number in enumerate(numbers):
                    params.setdefault(number, found.group(slot + 2))
                for number, part in list(params.items()):
                    params[number], unknown = self._capture(part, depth)
                    dirty = dirty or unknown
                if dirty:
                    continue
                return head + _PLACEHOLDER.sub(lambda m: params.get(int(m.group(1)), ""), value), size
        for key, value in self.suffixes:
            if text.endswith(key) and len(text) > len(key):
                head = self._part(text[:-len(key)], depth)
                if head is not None:
                    return head + value, len(key)
        for key, value in self.prefixes:
            if text.startswith(key) and len(text) > len(key):
                tail = self._part(text[len(key):], depth)
                if tail is not None:
                    return value + tail, len(key)
        return None

    def _capture(self, part, depth):
        """``(text, untranslated)`` of a part a template or an ending captured: its entry, else the translation of the prose, else the part itself (a name, a
        number). ``untranslated`` is ``True`` when it is Uzbek prose that has no entry."""
        if not part:
            return part, False
        found = self.exact.get(part)
        if found is not None:
            return found, False
        if len(part) > 3 and part.endswith(".") and part[:-1] in self.exact:
            return self.exact[part[:-1]] + ".", False  # the last part of a sentence carries the full stop that closes it
        if depth >= _CAPTURE_DEPTH:
            return part, looks_uzbek(part)  # no room is left to look it up: Uzbek prose is reported as untranslated, never passed off as a translation
        if looks_uzbek(part):
            found = self.lookup(part, depth + 1)
            return (part, True) if found is None else (found, part in self._dirty)
        if _WORDY.search(part):
            found = self.lookup(part, depth + 1)
            if found is not None:
                return found, part in self._dirty
        if _LETTERS.search(part) and len(part) <= _CAPTURE_TEMPLATE_LIMIT:
            # a short unit or label with a number (``"30 kun"``, ``"12 ta"``) has neither a telltale Uzbek stem nor four letters, yet its template (``"{0} kun"``) applies
            template = self._template(part, depth + 1)
            if template is not None and not template[2]:
                return template[0], False
        return part, False

    def _part(self, part, depth):
        """The translation of the text in front of (or behind) a glued ending (or beginning): ``None`` when it is Uzbek prose without an entry."""
        core = part.strip()
        eligible = looks_uzbek(part) or bool(_WORDY.search(part))
        found, shown = (self.lookup(core, depth + 1) if eligible else None), core
        if found is None and eligible and len(core) > 3 and core.endswith("."):
            # the sentence the code closed with a full stop, while the entry (or the list of entries) names it without one
            inner = self.lookup(core[:-1], depth + 1)
            if inner is not None and core[:-1] not in self._dirty:
                found, shown = inner + ".", core[:-1]
        if found is not None and shown not in self._dirty:
            # the space the code glued between the text and the ending belongs to the sentence, not to the entry
            return part[:len(part) - len(part.lstrip())] + found + part[len(part.rstrip()):]
        return None if looks_uzbek(part) else part

    def _list(self, text):
        """``"Aktivlar, Nazoratlar"``, ``"imzo algoritmi SHA1; RSA kaliti 1024 bit"`` or ``"Hikvision · Server"`` -> a list whose items have an entry (labels joined by the
        product, e.g. the sections an operator left out, the problems of a certificate). ``"; "`` binds weaker than ``" · "`` and ``", "``: the items of a list may
        themselves be lists. An item that is not Uzbek prose (a product name, a number) stays as it is, but at least one item must be translated."""
        if len(text) > 600:
            return None
        for separator in ("; ", " · ", ", "):
            if separator not in text:
                continue
            parts, translated = [], 0
            for piece in text.split(separator):
                item = piece.strip()
                found = self._piece(item)
                if found is None and separator != ", " and (", " in item or " · " in item):
                    found = self._list(item)
                if found is not None:
                    translated += 1
                elif looks_uzbek(item) or not item:
                    break
                else:
                    found = item
                parts.append(found)
            else:
                if translated:
                    return separator.join(parts)
        return None

    def _piece(self, piece):
        """The translation of one sentence or list item: an entry, a template, a glued label with its data. The full stop at its end may be part of the entry or not."""
        found = self._piece_exact(piece)
        if found is None and piece.endswith(".") and len(piece) > 3:
            found = self._piece_exact(piece[:-1])
            found = found + "." if found is not None else None
        return found

    def _piece_exact(self, piece):
        found = self.exact.get(piece)
        if found is not None:
            return found
        template = self._template(piece, 1)
        if template is not None and not template[2]:
            return template[0]
        glued = self._affix(piece, 1)  # a piece that starts or ends with a glued label (``"Saytlar: " + names``)
        return glued[0] if glued is not None else None

    def _sentences(self, text):
        pieces = _SENTENCE_SPLIT.split(text.strip())
        if len(pieces) < 2:
            return None
        parts = []
        index = 0
        while index < len(pieces):
            # an entry may hold several sentences ("A. B."): the longest run of sentences that has an entry is taken first
            found = None
            for end in range(min(len(pieces), index + _SENTENCE_RUN), index, -1):
                found = self._piece(" ".join(pieces[index:end]))
                if found is None and end == index + 1:
                    found = self._list(pieces[index])  # one sentence that is a list of known parts ("A; B")
                if found is not None:
                    break
            if found is None:
                return None
            parts.append(found)
            index = end
        lead = text[:len(text) - len(text.lstrip())]
        trail = text[len(text.rstrip()):]
        return lead + " ".join(parts) + trail


def _entries(language):
    merged = {}
    for name in CATALOG_MODULES.get(language, ()):
        try:
            module = importlib.import_module(f"{__package__}.{name}")
        except ModuleNotFoundError as exc:
            if exc.name != f"{__package__}.{name}":
                raise
            continue
        for key, value in module.RU.items():
            merged[key] = value
    return merged


def catalog(language):
    """The loaded catalogue of ``language`` (``None`` for Uzbek, which is the source)."""
    if language not in CATALOG_MODULES:
        return None
    with _lock:
        if language not in _catalogs:
            _catalogs[language] = Catalog(_entries(language))
        return _catalogs[language]


def reload():
    """Forget loaded catalogues (the tests build their own)."""
    with _lock:
        _catalogs.clear()


def entries(language):
    """The raw ``{uzbek: translation}`` mapping of one language (what ``/api/i18n/catalog`` serves)."""
    return dict(_entries(language)) if language in CATALOG_MODULES else {}


def tr(text, language, *, misses=None, required=False):
    """``text`` (Uzbek) in ``language``. Uzbek, non-text values and texts without an entry come back unchanged; a miss on Uzbek prose is recorded in
    ``misses`` (a set) and raises ``MissingTranslation`` in ``STRICT`` mode. ``required`` marks a heading or label of the product itself (not evidence data):
    it must have an entry whatever it looks like."""
    if language == DEFAULT or not isinstance(text, str) or not text.strip():
        return text
    book = catalog(language)
    if book is None:
        return text
    lead = text[:len(text) - len(text.lstrip())]
    trail = text[len(text.rstrip()):]
    core = text.strip()
    found = book.lookup(core)
    dirty = found is not None and book.is_dirty(core)
    if found is not None and not dirty:
        return lead + found + trail
    if dirty or looks_uzbek(core) or required and _is_label(core):
        if misses is not None:
            misses.add(core)
        if STRICT and not (ALLOWED_FALLBACK is not None and ALLOWED_FALLBACK.lookup(core) is not None):
            raise MissingTranslation(core)
    return lead + found + trail if dirty else text


def fmt(key, language, *values, required=True, misses=None):
    """A catalogue-owned text with numbered placeholders filled in: ``fmt("Fayl: {0}", "ru", name)`` -> ``"Файл: report.pdf"``. The Uzbek key is the template
    for Uzbek. Used where a text is built from pieces on purpose (the package read-me), so its sentence order can follow the language."""
    template = tr(key, language, required=required, misses=misses) if language != DEFAULT else key
    return _PLACEHOLDER.sub(lambda m: str(values[int(m.group(1))]) if int(m.group(1)) < len(values) else m.group(0), template)


def tree(value, language, *, misses=None):
    """A copy of a JSON-like value with every string translated (dictionary keys are never touched)."""
    if language == DEFAULT:
        return value
    if isinstance(value, str):
        return tr(value, language, misses=misses)
    if isinstance(value, list):
        return [tree(item, language, misses=misses) for item in value]
    if isinstance(value, tuple):
        return tuple(tree(item, language, misses=misses) for item in value)
    if isinstance(value, dict):
        return {key: tree(item, language, misses=misses) for key, item in value.items()}
    return value


def fallback_note(count, language):
    """The honest sentence a report adds when some of its texts could only be shown in Uzbek."""
    if language == "ru":
        return (f"Ограничение перевода: часть текстов (число: {count}; в основном названия проверок, причины и рекомендации из сохранённого аудита) пока не имеет "
                "русского перевода и показана на узбекском языке. Смысл этих текстов не менялся.")
    return ""
