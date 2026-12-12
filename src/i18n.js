/* ARKON Desktop: the language layer of the interface (REP-10, VUL-15, QA-18). Dependency-free, plain ES5 like the rest of the interface code.
 *
 * Uzbek (Latin) is the source language and the default: every Uzbek text of the interface stays exactly as it is written in the code. A catalogue of
 * another language (``src/i18n-ru.js``) is keyed by that Uzbek text, the same notation as the backend catalogues (``backend/arkon/i18n_ru_*.py``): a text with
 * a changing part uses numbered placeholders, ``'{0} ta qurilma'`` -> ``'Устройств: {0}'``. Matching is the backend's, step by step (``backend/arkon/i18n.py``):
 * the whole text, then a template, then a glued piece, then sentence by sentence (only when every sentence is known), then a comma list. ``tests/i18n.test.mjs``
 * runs both implementations on the same cases (``tests/i18n-cases.json``).
 *
 *   ARKONI18N.t('Saqlash')                       -> 'Сохранить' in Russian, 'Saqlash' in Uzbek
 *   ARKONI18N.t('{0} ta qurilma', [5])           -> 'Устройств: 5'
 *   ARKONI18N.setLanguage('ru')                  -> applies at once to the page that is open and remembers the choice in this browser
 *
 * One Uzbek word can mean two things (``Tasdiqlangan`` is "confirmed" for the evidence of a finding and "approved" for a report copy). The word then has a context:
 * the element that holds the text carries ``data-i18n-ctx="approval"`` and the catalogue has a second key ``"approval::Tasdiqlangan"``. The plain key is the
 * meaning the backend catalogues use (``tests/i18n.test.mjs`` and ``backend/tests/test_i18n.py`` compare the two catalogues key by key); a context key is looked
 * up first, and only for text inside an element that names that context.
 *
 * The rendering code builds most of the page as Uzbek text, so the page is translated where it is read: a DOM translator walks the text nodes and the
 * attributes people read (placeholder, title, aria-label, alt, data-tip) once, then keeps up with a MutationObserver. The original text of every node it
 * changed is remembered, so switching back to Uzbek restores the page exactly. Nothing is hidden or invented: a text without an entry stays Uzbek (and is
 * counted in ``missing()``; ``strict`` makes that a visible failure for tests), and user data (inputs, textareas, ``pre``, ``translate="no"``) is never touched. */
(function (root) {
  'use strict';

  var DEFAULT = 'uz', LANGUAGES = ['uz', 'ru'];
  var NAMES = {uz: 'O‘zbekcha (lotin)', ru: 'Русский'};
  var STORAGE_KEY = 'arkon-lang';
  var ATTRIBUTES = ['placeholder', 'title', 'aria-label', 'alt', 'data-tip'];
  var SKIP_TAGS = {SCRIPT: 1, STYLE: 1, TEXTAREA: 1, NOSCRIPT: 1, PRE: 1};
  var PLACEHOLDER = /\{(\d+)\}/;
  var UZBEK_APOSTROPHE = /[A-Za-z][‘’ʻʼ][A-Za-z]|[oOgG][‘’ʻʼ]/;
  // Same list as backend/arkon/i18n.py: common stems and the endings that turn a stem into an Uzbek word ('imzolash', 'yaroqsiz', 'chegarasidan').
  var UZBEK_WORDS = /(^|[^A-Za-z0-9_])(?:ta|va|bilan|uchun|emas|yoki|faqat|hisob[a-z]*|tekshir[a-z]*|topilma[a-z]*|qurilma[a-z]*|audit[a-z]*|tavsiya[a-z]*|sabab[a-z]*|dalil[a-z]*|holat[a-z]*|natija[a-z]*|kerak|mumkin|nomzod[a-z]*|ruxsat[a-z]*|xizmat[a-z]*|tarmoq[a-z]*|parol[a-z]*|siyosat[a-z]*|muddat[a-z]*|qiymat[a-z]*|sozlam[a-z]*|belgilan[a-z]*|aniqlan[a-z]*|bo‘l[a-z]*|bo'l[a-z]*|yo‘q|yo'q|bor|mos|noma’lum|nazorat[a-z]*|xavf[a-z]*|jiddiylik|hisobot[a-z]*|yozuv[a-z]*|ro‘yxat[a-z]*|bo‘lim[a-z]*|javob[a-z]*|xato[a-z]*|yoqil[a-z]*|etdi|oshdi|oshgan|talab[a-z]*|imzo[a-z]*|konfiguratsiya[a-z]*|chegara[a-z]*|ulan[a-z]*|kuzat[a-z]*|yaroq[a-z]*|yetishma[a-z]*|takror[a-z]*|mahsulot[a-z]*|dastur[a-z]*|vazifa[a-z]*|boshqaruv[a-z]*|himoya[a-z]*|shifr[a-z]*|kanal[a-z]*|manba[a-z]*|tizim[a-z]*|guruh[a-z]*|domen[a-z]*|sarlavha[a-z]*|sertifikat[a-z]*|versiya[a-z]*|maydon[a-z]*|shablon[a-z]*|bilim[a-z]*|paket[a-z]*|oqim[a-z]*|ehtimol[a-z]*|kamaytir[a-z]*|ishlat[a-z]*|ishga|ochiq[a-z]*|taqiq[a-z]*|tasdiq[a-z]*|aloqa[a-z]*|ogohlantir[a-z]*|yangila[a-z]*|foydalan[a-z]*|mavjud[a-z]*|noaniq|aniq[a-z]*|qayta|hali|ham|lekin|bu|shu|har|barcha|bitta|bir|ikki|katta|kichik|juda|eski|yangi|oldin|keyin|oxirgi|birinchi|[a-z]{4,}(?:siz|dagi|ligi|ligini|magan|maydi|moqda|lanmagan|langan|ilmagan|ilmaydi|ning|larning|lardagi))(?![A-Za-z0-9_])/i;
  var CYRILLIC = /[Ѐ-ӿ]/;
  var MAX_TEXT = 8000;  // a text longer than this is not matched against the templates: it is shown as it is and counted as missing when it reads as Uzbek prose
  var LETTERS = /[A-Za-z]{2,}/;  // a captured part with any word in it may still be a number with a unit ('30 kun'): its template is tried
  var CAPTURE_DEPTH = 3;  // how deep a captured part is looked up inside a captured part; deeper Uzbek prose counts as untranslated
  var CAPTURE_TEMPLATE_LIMIT = 200;  // only a short part is tried that way
  var WORDY = /[a-z]{4,}/;  // a captured part with a lower-case word in it is looked up even when it has no telltale Uzbek stem ('RSA kaliti 1024 bit')
  var ENDING = /^(?:[ ;,·]|\.\s)/;  // a key that starts with a separator is an ending the code glues to a text (' (nomzod)', '. Bunday hisob ...')
  var SENTENCE_SPLIT = /(?<=[.!?])\s+(?=[A-ZА-ЯЁO‘«"(\d])/;
  var CONTEXT_KEY = /^([a-z][a-z0-9-]{1,30})::([\s\S]+)$/;  // ``approval::Tasdiqlangan``: the same Uzbek text with another meaning, valid only inside an element with data-i18n-ctx="approval"
  var CONTEXT_ATTRIBUTE = 'data-i18n-ctx';
  var SENTENCE_RUN = 4;  // the most sentences one catalogue entry may span when a text is cut at its full stops

  var state = {lang: DEFAULT, strict: false, sources: {}, books: {}, missing: Object.create(null), missingCount: 0};
  var textOriginal = new WeakMap(), textWritten = new WeakMap(), attrRecords = new WeakMap();
  var observer = null, hostDocument = null;

  function normalise(value) {
    if (typeof value !== 'string') return null;
    var code = value.trim().toLowerCase().replace(/_/g, '-').split('-')[0];
    return LANGUAGES.indexOf(code) >= 0 ? code : null;
  }

  function looksUzbek(text) {
    if (typeof text !== 'string') return false;
    var value = text.trim();
    if (value.length < 3) return false;
    if (UZBEK_APOSTROPHE.test(value)) return true;
    if (CYRILLIC.test(value)) return false;
    return UZBEK_WORDS.test(value);
  }

  function escapeRegExp(text) { return text.replace(/[.*+?^${}()|[\]\\\/]/g, '\\$&'); }
  function fillNumbered(value, params) { return value.replace(/\{(\d+)\}/g, function (all, number) { return params[number] !== undefined ? params[number] : ''; }); }

  /* True when the entry key -> value (both without the outer spaces) may also answer for the bare key: the value has a letter or a digit and does not end with a
     closing mark (: . ; , ! ?) that the key does not end with ('server ' -> 'сервер: ' must not make the plain word 'server' read 'сервер:'). Same rule as the backend. */
  function twinReadsAlone(key, value) {
    if (!value || !/[\p{L}\p{N}]/u.test(value)) return false;
    var last = value.charAt(value.length - 1);
    return !('.:;,!?'.indexOf(last) >= 0 && key.charAt(key.length - 1) !== last);
  }

  /* The same algorithm as ``Catalog`` in backend/arkon/i18n.py. */
  function Catalog(entries) {
    var self = this, glued = Object.create(null), all = {}, keys = Object.keys(entries), plain = {};
    this.raw = entries;
    this.contextEntries = Object.create(null);  // context name -> {Uzbek text: Russian text}, built into catalogues when first asked for
    this.contextBooks = Object.create(null);
    keys.forEach(function (key) {
      var context = CONTEXT_KEY.exec(key);
      if (context) { (self.contextEntries[context[1]] || (self.contextEntries[context[1]] = {}))[context[2]] = entries[key]; } else plain[key] = entries[key];
    });
    entries = plain; keys = Object.keys(entries);
    // The code glues pieces with a space, so a key may start or end with one while the sentence the reader gets is cut at the full stop without it: every such
    // key also has a twin without the outer spaces (the key itself stays the glued piece).
    keys.forEach(function (key) { glued[key] = true; all[key] = entries[key]; });
    keys.forEach(function (key) {
      var bare = key.trim();
      if (bare && bare !== key && !Object.prototype.hasOwnProperty.call(entries, bare) && twinReadsAlone(bare, String(entries[key]).trim())) all[bare] = String(entries[key]).trim();
    });
    entries = all; keys = Object.keys(entries);
    this.exact = Object.create(null);
    this.templates = [];
    this.memo = Object.create(null);
    this.memoSize = 0;
    this.dirtySet = Object.create(null);  // texts whose translation still carries an untranslated Uzbek capture: shown, but reported as missing
    keys.forEach(function (key) {
      var value = entries[key];
      if (PLACEHOLDER.test(key)) {
        var parts = key.split(/\{(\d+)\}/), literals = [], numbers = [];
        parts.forEach(function (part, index) { if (index % 2) numbers.push(Number(part)); else literals.push(part); });
        var length = 0; literals.forEach(function (part) { length += part.length; });
        self.templates.push({key: key, size: length, prefix: literals[0], suffix: literals[literals.length - 1], regex: new RegExp('^' + literals.map(escapeRegExp).join('(.*?)') + '$', 's'), literals: literals, value: value, numbers: numbers});
      } else self.exact[key] = value;
    });
    this.templates.sort(function (a, b) { return b.size - a.size; });
    this.endingTemplates = this.templates.filter(function (item) { return glued[item.key] === true && ENDING.test(item.prefix) && item.prefix.trim(); }).map(function (item) {
      return {size: item.size, regex: new RegExp('^(.*?)' + item.literals.map(escapeRegExp).join('(.*?)') + '$', 's'), value: item.value, numbers: item.numbers};
    });
    this.endingTemplates.sort(function (a, b) { return b.size - a.size; });
    var exactKeys = Object.keys(this.exact);
    this.suffixes = exactKeys.filter(function (key) { return glued[key] === true && ENDING.test(key) && key.trim(); }).sort(function (a, b) { return b.length - a.length; });
    this.prefixes = exactKeys.filter(function (key) { return glued[key] === true && key.charAt(key.length - 1) === ' ' && key.trim() && !ENDING.test(key); }).sort(function (a, b) { return b.length - a.length; });
  }
  /* The catalogue of one context (``null`` when no entry names it). */
  Catalog.prototype.forContext = function (name) {
    if (!name || !Object.prototype.hasOwnProperty.call(this.contextEntries, name)) return null;
    if (!this.contextBooks[name]) this.contextBooks[name] = new Catalog(this.contextEntries[name]);
    return this.contextBooks[name];
  };
  Catalog.prototype.lookup = function (text, depth) {
    depth = depth || 0;
    if (Object.prototype.hasOwnProperty.call(this.exact, text)) return this.exact[text];
    if (text.length > MAX_TEXT) return null;  // a long evidence text is data, not a sentence of the product; matching it would stall the page
    var remembered = depth + ':' + text;  // an answer found with less room to look is not the answer for a text looked up from the top
    if (Object.prototype.hasOwnProperty.call(this.memo, remembered)) return this.memo[remembered];
    // The most specific of a template and a glued beginning or ending wins (the one that names more literal characters); sentences and lists come next;
    // a template whose captured part is Uzbek prose without an entry is the last resort.
    var template = this.template(text, depth), clean = template !== null && !template.dirty ? template : null;
    var affix = depth < 2 ? this.affix(text, depth) : null, result = null;
    if (clean !== null && (affix === null || clean.size >= affix.size)) result = clean.text;
    else if (affix !== null) result = affix.text;
    else {
      if (depth <= 2) { result = this.sentences(text); if (result === null) result = this.list(text); }
      if (result === null && template !== null) { result = template.text; this.dirtySet[text] = true; }
    }
    if (result === null && depth <= 1 && text.length > 3 && text.length <= 600 && text.slice(-1) === '.' && text.slice(-2) !== '..') {
      // one sentence the code closed with a full stop, while the entry names it without one ('Audit yakunlandi.' -> 'Аудит завершён.')
      var inner = this.lookup(text.slice(0, -1), depth + 1);
      if (inner !== null && this.dirtySet[text.slice(0, -1)] !== true) result = inner.slice(-1) === '.' ? inner : inner + '.';
    }
    if (this.memoSize < 50000) { this.memo[remembered] = result; this.memoSize++; }
    return result;
  };
  /* The first template that fits completely; a more specific one whose captured part has no entry does not hide a less specific one that fits completely
     (the first incomplete one is the answer only when none fits completely). */
  Catalog.prototype.template = function (text, depth) {
    var fallback = null;
    for (var index = 0; index < this.templates.length; index++) {
      var item = this.templates[index];
      if (text.indexOf(item.prefix) !== 0 || text.length < item.suffix.length || text.lastIndexOf(item.suffix) !== text.length - item.suffix.length) continue;
      var found = item.regex.exec(text);
      if (!found) continue;
      // an entry that names one sentence never swallows several sentences of the text ('Domen {0}; forest ildizi {1}.' around a whole paragraph)
      if (found.slice(1).some(function (part) { return SENTENCE_SPLIT.test(part); }) && !SENTENCE_SPLIT.test(item.key)) continue;
      // an entry that starts with a placeholder ('{0} ta kompyuter: ...') does not swallow the first items of a '; ' list: the list is read item by item
      if (item.key.charAt(0) === '{' && found[1].indexOf('; ') !== -1) continue;
      var params = {}, dirty = false;
      for (var slot = 0; slot < item.numbers.length; slot++) if (params[item.numbers[slot]] === undefined) params[item.numbers[slot]] = found[slot + 1];
      for (var number in params) {
        var captured = this.capture(params[number], depth);
        params[number] = captured.text;
        if (captured.unknown) dirty = true;
      }
      var answer = {text: fillNumbered(item.value, params), size: item.size, dirty: dirty};
      if (!dirty) return answer;
      if (fallback === null) fallback = answer;
    }
    return fallback;
  };
  Catalog.prototype.affix = function (text, depth) {
    var index, found, head, params, slot;
    for (index = 0; index < this.endingTemplates.length; index++) {
      var item = this.endingTemplates[index];
      found = item.regex.exec(text);
      if (!found) continue;
      head = this.part(found[1], depth);
      if (head === null) continue;
      params = {};
      for (slot = 0; slot < item.numbers.length; slot++) if (params[item.numbers[slot]] === undefined) params[item.numbers[slot]] = found[slot + 2];
      var unknown = false;
      for (var number in params) {
        var captured = this.capture(params[number], depth);
        params[number] = captured.text;
        if (captured.unknown) unknown = true;
      }
      if (unknown) continue;
      return {text: head + fillNumbered(item.value, params), size: item.size};
    }
    for (index = 0; index < this.suffixes.length; index++) {
      var suffix = this.suffixes[index];
      if (text.length > suffix.length && text.slice(-suffix.length) === suffix) {
        head = this.part(text.slice(0, text.length - suffix.length), depth);
        if (head !== null) return {text: head + this.exact[suffix], size: suffix.length};
      }
    }
    for (index = 0; index < this.prefixes.length; index++) {
      var prefix = this.prefixes[index];
      if (text.length > prefix.length && text.indexOf(prefix) === 0) {
        var tail = this.part(text.slice(prefix.length), depth);
        if (tail !== null) return {text: this.exact[prefix] + tail, size: prefix.length};
      }
    }
    return null;
  };
  /* ``{text, unknown}`` of a part a template or an ending captured: its entry, else the translation of the prose, else the part itself (a name, a number).
     ``unknown`` is true when it is Uzbek prose that has no entry. */
  Catalog.prototype.capture = function (part, depth) {
    if (!part) return {text: part, unknown: false};
    if (Object.prototype.hasOwnProperty.call(this.exact, part)) return {text: this.exact[part], unknown: false};
    if (part.length > 3 && part.slice(-1) === '.' && Object.prototype.hasOwnProperty.call(this.exact, part.slice(0, -1))) return {text: this.exact[part.slice(0, -1)] + '.', unknown: false};  // the last part of a sentence carries the full stop that closes it
    if (depth >= CAPTURE_DEPTH) return {text: part, unknown: looksUzbek(part)};  // no room is left to look it up: Uzbek prose is reported as untranslated, never passed off as a translation
    var found;
    if (looksUzbek(part)) {
      found = this.lookup(part, depth + 1);
      return found === null ? {text: part, unknown: true} : {text: found, unknown: this.dirtySet[part] === true};
    }
    if (WORDY.test(part)) {
      found = this.lookup(part, depth + 1);
      if (found !== null) return {text: found, unknown: this.dirtySet[part] === true};
    }
    if (LETTERS.test(part) && part.length <= CAPTURE_TEMPLATE_LIMIT) {  // a short unit or label with a number ('30 kun', '12 ta'): its template ('{0} kun') applies
      var template = this.template(part, depth + 1);
      if (template !== null && !template.dirty) return {text: template.text, unknown: false};
    }
    return {text: part, unknown: false};
  };
  /* The translation of the text in front of (or behind) a glued ending (or beginning): null when it is Uzbek prose without an entry. */
  Catalog.prototype.part = function (part, depth) {
    var uzbek = looksUzbek(part), eligible = uzbek || WORDY.test(part), core = part.trim(), shown = core, found = eligible ? this.lookup(core, depth + 1) : null;
    if (found === null && eligible && core.length > 3 && core.slice(-1) === '.') {  // the sentence the code closed with a full stop, while the entry (or the list of entries) names it without one
      var inner = this.lookup(core.slice(0, -1), depth + 1);
      if (inner !== null && this.dirtySet[core.slice(0, -1)] !== true) { found = inner + '.'; shown = core.slice(0, -1); }
    }
    if (found !== null && this.dirtySet[shown] !== true) {  // the space the code glued between the text and the ending belongs to the sentence, not to the entry
      return part.slice(0, part.length - part.replace(/^\s+/, '').length) + found + part.slice(part.replace(/\s+$/, '').length);
    }
    return uzbek ? null : part;
  };
  /* The translation of one sentence or list item: an entry, a template, a glued label with its data. The full stop at its end may be part of the entry or not. */
  Catalog.prototype.piece = function (piece) {
    var found = this.pieceExact(piece);
    if (found === null && piece.slice(-1) === '.' && piece.length > 3) {
      found = this.pieceExact(piece.slice(0, -1));
      found = found !== null ? found + '.' : null;
    }
    return found;
  };
  Catalog.prototype.pieceExact = function (piece) {
    if (Object.prototype.hasOwnProperty.call(this.exact, piece)) return this.exact[piece];
    var template = this.template(piece, 1);
    if (template !== null && !template.dirty) return template.text;
    var glued = this.affix(piece, 1);  // a piece that starts or ends with a glued label ('Saytlar: ' + names)
    return glued === null ? null : glued.text;
  };
  Catalog.prototype.isDirty = function (text) { return this.dirtySet[text] === true; };
  Catalog.prototype.list = function (text) {
    if (text.length > 600) return null;
    var separators = ['; ', ' · ', ', '];
    for (var at = 0; at < separators.length; at++) {
      var separator = separators[at];
      if (text.indexOf(separator) < 0) continue;
      var parts = [], translated = 0, pieces = text.split(separator), complete = true;
      for (var index = 0; index < pieces.length; index++) {
        var item = pieces[index].trim(), found = this.piece(item);
        if (found === null && separator !== ', ' && (item.indexOf(', ') >= 0 || item.indexOf(' · ') >= 0)) found = this.list(item);
        if (found !== null) translated++;
        else if (looksUzbek(item) || !item) { complete = false; break; }
        else found = item;
        parts.push(found);
      }
      if (complete && translated) return parts.join(separator);
    }
    return null;
  };
  Catalog.prototype.sentences = function (text) {
    var pieces = text.trim().split(SENTENCE_SPLIT);
    if (pieces.length < 2) return null;
    var parts = [], index = 0;
    while (index < pieces.length) {
      // an entry may hold several sentences ("A. B."): the longest run of sentences that has an entry is taken first
      var found = null, end = Math.min(pieces.length, index + SENTENCE_RUN);
      for (; end > index; end--) {
        found = this.piece(pieces.slice(index, end).join(' '));
        if (found === null && end === index + 1) found = this.list(pieces[index]);  // one sentence that is a list of known parts ("A; B")
        if (found !== null) break;
      }
      if (found === null) return null;
      parts.push(found);
      index = end;
    }
    var lead = text.slice(0, text.length - text.replace(/^\s+/, '').length), trail = text.slice(text.replace(/\s+$/, '').length);
    return lead + parts.join(' ') + trail;
  };

  function book(lang) {
    if (lang === DEFAULT) return null;
    if (!state.books[lang]) {
      var merged = {}, source = state.sources[lang] || {};
      [source.backend || {}, source.ui || {}].forEach(function (entries) { Object.keys(entries).forEach(function (key) { merged[key] = entries[key]; }); });  // the interface's own entries win
      state.books[lang] = new Catalog(merged);
    }
    return state.books[lang];
  }

  function register(lang, entries, kind) {
    if (!normalise(lang) || lang === DEFAULT || !entries || typeof entries !== 'object') return false;
    var source = state.sources[lang] || (state.sources[lang] = {});
    source[kind === 'backend' ? 'backend' : 'ui'] = entries;
    delete state.books[lang];
    return true;
  }

  function noteMissing(core) {
    if (!state.missing[core]) { state.missing[core] = 1; state.missingCount++; }
    if (state.strict) {
      if (hostDocument && hostDocument.documentElement) hostDocument.documentElement.setAttribute('data-i18n-missing', String(state.missingCount));
      if (root.console && typeof root.console.error === 'function') root.console.error('i18n: no ' + state.lang + ' translation: ' + core);
    }
  }

  /* ``text`` in the current language; whitespace around it is kept. Uzbek, non-text values and texts without an entry come back unchanged. */
  function translate(text, lang, context) {
    lang = lang || state.lang;
    if (lang === DEFAULT || typeof text !== 'string' || !text.trim()) return text;
    var catalogue = book(lang);
    if (!catalogue) return text;
    var core = text.trim(), start = text.indexOf(core), found = null, special = context ? catalogue.forContext(context) : null;
    if (special) {  // the text sits in an element that names a context: that meaning first, the plain one when the context has no entry for it
      found = special.lookup(core);
      if (found !== null && special.isDirty(core)) found = null;
    }
    if (found === null) found = catalogue.lookup(core);
    if (found !== null && found !== undefined) {
      if (catalogue.isDirty(core)) noteMissing(core);
      return text.slice(0, start) + found + text.slice(start + core.length);
    }
    if (looksUzbek(core)) noteMissing(core);
    return text;
  }

  function fill(text, params) {
    if (params === undefined || params === null) return text;
    return text.replace(/\{(\w+)\}/g, function (all, name) { var value = params[name]; return value === undefined || value === null ? all : String(value); });
  }

  /* ``t('{0} ta qurilma', [5])`` or ``t('{count} ta qurilma', {count: 5})``: the key is the Uzbek text, its placeholders are filled after translation. */
  function t(key, params) {
    if (state.lang === DEFAULT || typeof key !== 'string') return fill(key, params);
    var catalogue = book(state.lang), raw = catalogue && catalogue.raw[key];
    if (typeof raw === 'string') return fill(raw, params);
    var filled = fill(key, params);
    var found = catalogue ? catalogue.lookup(filled) : null;
    if (found !== null && found !== undefined) {
      if (catalogue.isDirty(filled)) noteMissing(filled.trim());
      return found;
    }
    if (looksUzbek(key) || /[A-Za-z]{3,}/.test(key) && !CYRILLIC.test(key)) noteMissing(key.trim());
    return filled;
  }

  // ---- the DOM translator ----
  function skipped(element) {
    if (SKIP_TAGS[element.tagName] === 1) return true;
    return element.getAttribute && element.getAttribute('translate') === 'no';
  }

  function contextOf(element) {
    return element && element.nodeType === 1 && typeof element.getAttribute === 'function' ? element.getAttribute(CONTEXT_ATTRIBUTE) : null;
  }

  function writeText(node) {
    var current = node.nodeValue, known = textOriginal.get(node), source = current;
    if (known !== undefined && textWritten.get(node) === current) source = known;  // our own earlier write: translate the original again
    if (state.lang === DEFAULT) {
      if (source !== current) { node.nodeValue = source; }
      textOriginal.delete(node); textWritten.delete(node);
      return;
    }
    var out = translate(source, undefined, contextOf(node.parentNode));
    if (out !== current) { textOriginal.set(node, source); textWritten.set(node, out); node.nodeValue = out; }
  }

  function writeAttributes(element) {
    var records = attrRecords.get(element), names = ATTRIBUTES;
    var extra = element.tagName === 'INPUT' && /^(button|submit|reset)$/i.test(element.getAttribute('type') || '') ? ['value'] : [];
    names = names.concat(extra);
    for (var index = 0; index < names.length; index++) {
      var name = names[index];
      if (!element.hasAttribute(name)) continue;
      var current = element.getAttribute(name), record = records && records[name], source = current;
      if (record && record.written === current) source = record.original;
      if (state.lang === DEFAULT) {
        if (record) { if (source !== current) element.setAttribute(name, source); delete records[name]; }
        continue;
      }
      var out = translate(source, undefined, contextOf(element));
      if (out !== current) {
        if (!records) { records = {}; attrRecords.set(element, records); }
        records[name] = {original: source, written: out};
        element.setAttribute(name, out);
      }
    }
  }

  /* A textarea's own text is user data and is never touched, but its placeholder is interface text like an input's. The walker below does not go into a skipped
     element, so the placeholders of the textareas under ``start`` are translated here (a textarea marked translate="no", or inside such an element, is left alone). */
  function areaPlaceholdersShow(element) {
    if (element.tagName !== 'TEXTAREA' || element.getAttribute('translate') === 'no') return false;
    for (var parent = element.parentNode; parent && parent.nodeType === 1; parent = parent.parentNode) if (skipped(parent)) return false;
    return true;
  }

  function writeTextareaAttributes(start) {
    if (typeof start.querySelectorAll !== 'function') return;
    var areas = start.querySelectorAll('textarea');
    for (var index = 0; index < areas.length; index++) if (areaPlaceholdersShow(areas[index])) writeAttributes(areas[index]);
  }

  function walk(start) {
    if (!start || !hostDocument) return;
    if (start.nodeType === 3) { writeText(start); return; }
    if (start.nodeType === 1) {
      if (skipped(start)) { if (areaPlaceholdersShow(start)) writeAttributes(start); return; }
      writeAttributes(start);
    } else if (start.nodeType !== 9 && start.nodeType !== 11) return;
    writeTextareaAttributes(start);
    if (typeof hostDocument.createTreeWalker !== 'function') return;
    var walker = hostDocument.createTreeWalker(start, 5, {acceptNode: function (node) { return node.nodeType === 1 && skipped(node) ? 2 : 1; }});
    var node;
    while ((node = walker.nextNode())) { if (node.nodeType === 3) writeText(node); else writeAttributes(node); }
  }

  function onMutations(records) {
    for (var index = 0; index < records.length; index++) {
      var record = records[index];
      if (record.type === 'childList') {
        for (var added = 0; added < record.addedNodes.length; added++) walk(record.addedNodes[added]);
      } else if (record.type === 'characterData') {
        var parent = record.target.parentNode;
        if (!parent || parent.nodeType !== 1 || !skipped(parent)) writeText(record.target);
      } else if (record.type === 'attributes') {
        if (!skipped(record.target) || areaPlaceholdersShow(record.target)) writeAttributes(record.target);
      }
    }
  }

  function watch(on) {
    if (!hostDocument || typeof root.MutationObserver !== 'function') return;
    if (on && !observer) {
      observer = new root.MutationObserver(onMutations);
      observer.observe(hostDocument.documentElement, {childList: true, subtree: true, characterData: true, attributes: true, attributeFilter: ATTRIBUTES.concat(['value'])});
    } else if (!on && observer) { observer.disconnect(); observer = null; }
  }

  function apply() {
    if (!hostDocument || !hostDocument.documentElement) return;
    if (observer) observer.takeRecords();
    walk(hostDocument.documentElement);
    if (observer) observer.takeRecords();
  }

  function remember(lang) { try { root.localStorage.setItem(STORAGE_KEY, lang); } catch (error) { /* a private window: the choice then lives until the page is closed */ } }
  function remembered() { try { return normalise(root.localStorage.getItem(STORAGE_KEY)); } catch (error) { return null; } }
  function forget() { try { root.localStorage.removeItem(STORAGE_KEY); } catch (error) { /* nothing was stored */ } }

  /* Switch the language of the page that is open. ``persist: false`` applies a language without remembering it as this browser's own choice (the organisation's
   * default from the settings). Returns the language in force. */
  function setLanguage(value, options) {
    var lang = normalise(value);
    if (!lang) return state.lang;
    var changed = lang !== state.lang;
    state.lang = lang;
    if (!options || options.persist !== false) remember(lang);
    if (hostDocument && hostDocument.documentElement) hostDocument.documentElement.setAttribute('lang', lang);
    watch(lang !== DEFAULT);
    apply();
    if (changed && hostDocument && typeof root.CustomEvent === 'function' && typeof hostDocument.dispatchEvent === 'function') hostDocument.dispatchEvent(new root.CustomEvent('arkon:language', {detail: {language: lang}}));
    return lang;
  }

  /* Texts that came from the backend catalogue (check titles, reasons, recommendations) arrive after login: translate again what is on the page. */
  function registerBackend(lang, entries) {
    if (register(lang, entries, 'backend') && lang === state.lang) apply();
  }

  function init(doc) {
    hostDocument = doc || root.document || null;
    var chosen = remembered();
    if (chosen && chosen !== DEFAULT && hostDocument) setLanguage(chosen, {persist: false});
    else if (hostDocument && hostDocument.documentElement) hostDocument.documentElement.setAttribute('lang', state.lang);
    return state.lang;
  }

  var api = {
    DEFAULT: DEFAULT, LANGUAGES: LANGUAGES, NAMES: NAMES, STORAGE_KEY: STORAGE_KEY,
    normalise: normalise, looksUzbek: looksUzbek, Catalog: Catalog,
    register: register, registerBackend: registerBackend, translate: translate, t: t, setLanguage: setLanguage, init: init, apply: apply,
    remembered: remembered, forget: forget,
    lang: function () { return state.lang; },
    has: function (lang) { return !!(state.sources[lang] && (state.sources[lang].ui || state.sources[lang].backend)); },
    hasBackend: function (lang) { return !!(state.sources[lang] && state.sources[lang].backend); },
    missing: function () { return Object.keys(state.missing); },
    clearMissing: function () { state.missing = Object.create(null); state.missingCount = 0; },
    setStrict: function (on) { state.strict = !!on; },
    reset: function () { state.lang = DEFAULT; state.sources = {}; state.books = {}; state.missing = Object.create(null); state.missingCount = 0; watch(false); }
  };
  root.ARKONI18N = api;
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
})(typeof window !== 'undefined' ? window : globalThis);
