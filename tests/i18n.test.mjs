import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import vm from 'node:vm';

// The interface language layer (src/i18n.js + src/i18n-ru.js). It is the same algorithm as backend/arkon/i18n.py: tests/i18n-cases.json is checked by both.
const cases = JSON.parse(await readFile(new URL('./i18n-cases.json', import.meta.url), 'utf8'));
const layerSource = await readFile(new URL('../src/i18n.js', import.meta.url), 'utf8');
const catalogueSource = await readFile(new URL('../src/i18n-ru.js', import.meta.url), 'utf8');

function layer(options = {}) {
  const storage = options.storage || new Map();
  const context = {
    console,
    localStorage: { getItem: (key) => (storage.has(key) ? storage.get(key) : null), setItem: (key, value) => storage.set(key, String(value)), removeItem: (key) => storage.delete(key) },
  };
  context.globalThis = context;
  context.window = context;
  vm.createContext(context);
  vm.runInContext(layerSource, context, { filename: 'src/i18n.js' });
  if (options.catalogue !== false) vm.runInContext(catalogueSource, context, { filename: 'src/i18n-ru.js' });
  return { api: context.ARKONI18N, storage, context };
}

function ui() {
  return JSON.parse(catalogueSource.slice(catalogueSource.indexOf('/*CATALOG-START*/') + '/*CATALOG-START*/'.length, catalogueSource.indexOf('/*CATALOG-END*/')));
}

test('shared cases: the JavaScript layer gives the same answers as the Python one', () => {
  const { api } = layer({ catalogue: false });
  api.registerBackend('ru', cases.entries);
  api.setLanguage('ru', { persist: false });
  for (const item of cases.cases) {
    const missingBefore = api.missing();
    const got = api.translate(item.text, 'ru');
    const expected = item.expect === null ? item.text : item.expect;
    assert.equal(got, expected, item.name);
    if (item.dirty === true) assert.ok(api.missing().length > missingBefore.length || api.missing().indexOf(item.text) >= 0, `${item.name}: a text with an untranslated part is reported`);
    if (item.dirty === false) assert.equal(api.missing().indexOf(item.text), -1, `${item.name}: a clean translation is not reported`);
  }
});

test('Uzbek is the default and the source: nothing is changed in it', () => {
  const { api } = layer();
  assert.equal(api.lang(), 'uz');
  assert.equal(api.t('Saqlash'), 'Saqlash');
  assert.equal(api.translate('Audit boshlandi. Kutilmoqda.', 'uz'), 'Audit boshlandi. Kutilmoqda.');
});

test('every key of the interface catalogue has the same placeholders in its Russian value and a non-empty value', () => {
  const entries = ui();
  const keys = Object.keys(entries);
  assert.ok(keys.length > 2500, 'the catalogue is not small');
  const placeholders = (text) => (text.match(/\{\d+\}/g) || []).sort().join(',');
  for (const key of keys) {
    assert.ok(String(entries[key]).trim(), `empty value for ${JSON.stringify(key)}`);
    assert.equal(placeholders(entries[key]), placeholders(key), `placeholders differ for ${JSON.stringify(key)}`);
  }
});

test('a very long text is not matched (it could stall the page), is shown as it is and is counted as missing', () => {
  const { api } = layer({ catalogue: false });
  api.registerBackend('ru', { 'Audit boshlandi.': 'Аудит начат.', 'Audit tugadi.': 'Аудит завершён.', 'Audit boshlandi. Audit tugadi.': 'Аудит начат. Аудит завершён.' });
  api.setLanguage('ru', { persist: false });
  const short = 'Audit boshlandi. Audit tugadi. '.repeat(100).trim();
  assert.equal(api.translate(short, 'ru'), 'Аудит начат. Аудит завершён. '.repeat(100).trim());
  const long = 'Audit boshlandi. Audit tugadi. '.repeat(600).trim();
  const started = Date.now();
  assert.equal(api.translate(long, 'ru'), long);
  assert.ok(Date.now() - started < 2000);
  assert.ok(api.missing().indexOf(long) >= 0);
});

test('a text without an entry stays Uzbek and is recorded, never replaced with a key or an empty string', () => {
  const { api } = layer();
  api.setLanguage('ru', { persist: false });
  const text = 'Bu matn katalogda yo‘q va uchun faqat o‘zbekcha.';
  assert.equal(api.translate(text, 'ru'), text);
  assert.ok(api.missing().indexOf(text) >= 0);
  assert.equal(api.t('Bu kalit ham katalogda yo‘q va uchun'), 'Bu kalit ham katalogda yo‘q va uchun');
});

test('data that is not prose is left alone and is not reported', () => {
  const { api } = layer();
  api.setLanguage('ru', { persist: false });
  for (const value of ['192.0.2.10', 'CVE-2026-1000', 'SHA-256', 'HKLM\\SOFTWARE\\Policies', 'ssh -V']) assert.equal(api.translate(value, 'ru'), value);
  assert.equal(api.missing().length, 0);
});

test('t() fills placeholders after translation and the Uzbek text is the key', () => {
  const { api } = layer();
  api.setLanguage('ru', { persist: false });
  assert.equal(api.t('Saqlash'), 'Сохранить');
  assert.equal(api.t('{0} ta qurilma', [5]).indexOf('5') >= 0, true);
});

test('the language choice is remembered in the browser and an unknown code is refused', () => {
  const first = layer();
  assert.equal(first.api.setLanguage('ru'), 'ru');
  assert.equal(first.storage.get('arkon-lang'), 'ru');
  assert.equal(first.api.remembered(), 'ru');
  const second = layer({ storage: first.storage });
  assert.equal(second.api.remembered(), 'ru');
  assert.equal(second.api.setLanguage('de'), 'uz', 'an unknown language changes nothing');
  assert.equal(second.storage.get('arkon-lang'), 'ru');
  assert.equal(second.api.setLanguage('ru'), 'ru');
  assert.equal(second.api.setLanguage('uz'), 'uz');
  assert.equal(second.storage.get('arkon-lang'), 'uz');
  second.api.setLanguage('ru', { persist: false });
  assert.equal(second.storage.get('arkon-lang'), 'uz', 'the organisation default is applied without becoming this browser\'s own choice');
});

test('a translation never invents or drops numbers and names', () => {
  const { api } = layer();
  api.setLanguage('ru', { persist: false });
  const text = 'Mahalliy audit ilovasi · v2.0.1';
  const out = api.translate(text, 'ru');
  assert.ok(/[Ѐ-ӿ]/.test(out));
  assert.deepEqual(out.match(/\d+(?:\.\d+)*/g), text.match(/\d+(?:\.\d+)*/g));
});

// ---- the runtime's use of the layer (src/desktop-runtime.js): the function is taken from the source and run on stubs ----
const runtime = await readFile(new URL('../src/desktop-runtime.js', import.meta.url), 'utf8');
function runtimeFunction(name) {
  const start = runtime.indexOf(`function ${name}(`);
  assert.ok(start >= 0, `${name} exists in the runtime`);
  let depth = 0, index = runtime.indexOf('{', start);
  for (; index < runtime.length; index++) {
    if (runtime[index] === '{') depth++;
    else if (runtime[index] === '}' && --depth === 0) break;
  }
  return runtime.slice(start, index + 1) + `\n;(${name});`;
}

function applyLanguage({ remembered, settings, current, authenticated = true }) {
  const calls = [];
  const sandbox = {
    I18N: { remembered: () => remembered, normalise: (code) => (code === 'ru' || code === 'uz' ? code : null) },
    S: { settings, authenticated },
    uiLanguage: () => current,
    setUiLanguage: (code, persist) => calls.push(['set', code, persist]),
    loadBackendCatalog: () => calls.push(['catalogue']),
  };
  vm.createContext(sandbox);
  const apply = vm.runInContext(runtimeFunction('applyLanguageSetting'), sandbox);
  apply();
  return calls;
}

test('the service catalogue is loaded after login whether or not this browser remembered a language', () => {
  assert.deepEqual(applyLanguage({ remembered: 'ru', settings: { language: 'uz' }, current: 'ru' }), [['catalogue']], 'a remembered choice must still fetch the texts the service writes');
  assert.deepEqual(applyLanguage({ remembered: 'uz', settings: { language: 'ru' }, current: 'uz' }), [['catalogue']], 'a remembered Uzbek choice is not overridden by the organisation default');
});

test('without a choice of this browser the organisation default applies, without being remembered as the browser\'s own', () => {
  assert.deepEqual(applyLanguage({ remembered: null, settings: { language: 'ru' }, current: 'uz' }), [['set', 'ru', false]]);
  assert.deepEqual(applyLanguage({ remembered: null, settings: { language: 'uz' }, current: 'uz' }), [['catalogue']]);
  assert.deepEqual(applyLanguage({ remembered: null, settings: { language: 'de' }, current: 'uz' }), [['catalogue']], 'an unknown language is ignored');
});

test('the language selector of Settings > General and the header toggle apply at once and the runtime uses the same switch for both', () => {
  assert.match(runtime, /if \(target && target\.id === 'language' && target\.tagName === 'SELECT'\) setUiLanguage\(target\.value\);/);
  assert.match(runtime, /toggle\.addEventListener\('click', function \(\) \{ setUiLanguage\(uiLanguage\(\) === 'ru' \? 'uz' : 'ru'\); \}\);/);
});

test('every request to the service carries the language of the interface, so its messages come back in it', async () => {
  const client = await readFile(new URL('../src/backend-client.js', import.meta.url), 'utf8');
  assert.match(client, /Accept-Language/);
  assert.match(client, /ARKONI18N/);
});

// ---- a word with two meanings: the context of the element that holds it (data-i18n-ctx) ----
function fakeDocument() {
  const make = (tagName, attributes = {}, children = []) => {
    const element = { nodeType: 1, tagName, attributes: { ...attributes }, childNodes: children, parentNode: null,
      getAttribute(name) { return Object.prototype.hasOwnProperty.call(this.attributes, name) ? this.attributes[name] : null; },
      hasAttribute(name) { return Object.prototype.hasOwnProperty.call(this.attributes, name); },
      setAttribute(name, value) { this.attributes[name] = String(value); } };
    children.forEach((child) => { child.parentNode = element; });
    return element;
  };
  const text = (value) => ({ nodeType: 3, nodeValue: value, parentNode: null });
  const document = { nodeType: 9, attributes: {}, setAttribute(name, value) { this.attributes[name] = value; } };
  document.createTreeWalker = (start) => {
    const queue = [];
    (function collect(node) { (node.childNodes || []).forEach((child) => { queue.push(child); collect(child); }); })(start);
    return { nextNode: () => queue.shift() || null };
  };
  return { make, text, document };
}

test('an element with data-i18n-ctx is read in that meaning; the same word elsewhere keeps its plain meaning', () => {
  const { api } = layer();
  const { make, text, document } = fakeDocument();
  const approved = text('Tasdiqlangan'), confirmed = text('Tasdiqlangan'), confirmedChip = text('Tasdiqlangan');
  const matches = text('5 ta mos'), compliant = text('5 ta mos');
  const root = make('DIV', {}, [make('SPAN', { 'data-i18n-ctx': 'approval' }, [approved]), make('SPAN', {}, [confirmed]), make('SPAN', { class: 'confidence-chip' }, [confirmedChip]),
    make('SPAN', { 'data-i18n-ctx': 'search' }, [matches]), make('SPAN', {}, [compliant])]);
  document.documentElement = root;
  api.init(document);
  api.setLanguage('ru', { persist: false });
  assert.equal(approved.nodeValue, 'Утверждён', 'a report copy is approved');
  assert.equal(confirmed.nodeValue, 'Подтверждено', 'the confidence level is confirmed, as in the reports');
  assert.equal(confirmedChip.nodeValue, 'Подтверждено');
  assert.equal(matches.nodeValue, 'Совпадений: 5', 'a search shows how many entries matched');
  assert.equal(compliant.nodeValue, 'соответствуют: 5', 'a compliance summary shows how many requirements are met');
  api.setLanguage('uz', { persist: false });
  assert.equal(approved.nodeValue, 'Tasdiqlangan', 'Uzbek is restored exactly');
  assert.equal(matches.nodeValue, '5 ta mos');
});

test('the login screen reads Ma’lumot as data (where the data is kept), while the lowest severity of a finding keeps its own meaning', () => {
  const { api } = layer();
  const { make, text, document } = fakeDocument();
  const location = text('Ma’lumot'), severity = text('Ma’lumot');
  const root = make('DIV', {}, [make('DL', {}, [make('DT', { 'data-i18n-ctx': 'data' }, [location])]), make('TD', {}, [severity])]);
  document.documentElement = root;
  api.init(document);
  api.setLanguage('ru', { persist: false });
  assert.equal(location.nodeValue, 'Данные', 'the data-location fact of the login brand panel is not a severity level');
  assert.equal(severity.nodeValue, 'Информационная', 'the severity of a finding keeps its meaning');
  assert.equal(api.translate('Ma’lumot', 'ru'), 'Информационная');
  assert.equal(api.translate('Ma’lumot', 'ru', 'data'), 'Данные');
  api.setLanguage('uz', { persist: false });
  assert.equal(location.nodeValue, 'Ma’lumot', 'Uzbek is restored exactly');
  assert.match(runtime, /<dt data-i18n-ctx="data">Ma’lumot<\/dt><dd>shu qurilmada<\/dd>/, 'the login brand panel names its context in the code');
});

test('a context that has no entry for a text falls back to the plain meaning and an unknown context changes nothing', () => {
  const { api } = layer();
  assert.equal(api.translate('Saqlash', 'ru', 'approval'), 'Сохранить');
  assert.equal(api.translate('Tasdiqlangan', 'ru', 'no-such-context'), 'Подтверждено');
  assert.equal(api.translate('Tasdiqlangan', 'ru', 'approval'), 'Утверждён');
  assert.equal(api.translate('Tasdiqlangan', 'ru'), 'Подтверждено');
});

test('every context key has a plain key with another meaning, and the approval badges and the search count name their context in the code', async () => {
  const entries = ui();
  const contexts = Object.keys(entries).filter((key) => /^[a-z][a-z0-9-]{1,30}::/.test(key));
  assert.ok(contexts.length >= 2);
  for (const key of contexts) {
    const plain = key.split('::').slice(1).join('::');
    assert.ok(Object.prototype.hasOwnProperty.call(entries, plain), `${key}: no plain key`);
    assert.notEqual(entries[plain], entries[key], `${key}: the same meaning as the plain key`);
  }
  const panels = await readFile(new URL('../src/report-panels.js', import.meta.url), 'utf8');
  assert.equal((panels.match(/badge\('(?:complete|stopped)', 'Tasdiqlan(?:gan|magan)'\)/g) || []).length, 0, 'an approval badge without its context would read as the confidence level');
  assert.ok((panels.match(/'Tasdiqlangan', 'approval'\)/g) || []).length >= 3);
  assert.match(runtime, /id="topoMatches" class="num" data-i18n-ctx="search"/);
});

test('the note about a personal theme is translated whichever theme is chosen (found by walking Settings in Russian with the light theme)', async () => {
  const runtime = await readFile(new URL('../src/desktop-runtime.js', import.meta.url), 'utf8');
  const note = runtime.slice(runtime.indexOf('function localThemeNote'), runtime.indexOf('function resetLocalTheme'));
  assert.match(note, /'yorug‘'/);
  assert.match(note, /'qorong‘i'/);
  const { api } = layer();
  for (const [word, russian] of [['yorug‘', 'светлая'], ['qorong‘i', 'тёмная']]) {
    const sentence = `Bu kompyuterda shaxsiy mavzu tanlangan (${word}): u tashkilot tanlovidan ustun turadi.`;
    const before = api.missing().length;
    const got = api.translate(sentence, 'ru');
    assert.ok(got.includes(`(${russian})`), `${word}: ${got}`);
    assert.doesNotMatch(got, /[oOgG][‘ʻ’]|shaxsiy|tashkilot/, `${word}: Uzbek left in "${got}"`);
    assert.equal(api.missing().length, before, `${word}: reported as untranslated`);
  }
});

test('a textarea placeholder is interface text: it is translated and restored, while the text typed into the textarea is user data and stays as it is', () => {
  const { api } = layer();
  const { make, text, document } = fakeDocument();
  document.createTreeWalker = (start, what, filter) => { // like the real walker: a rejected element is skipped with everything under it
    const queue = [];
    (function collect(node) { (node.childNodes || []).forEach((child) => { if (filter && filter.acceptNode(child) === 2) return; queue.push(child); collect(child); }); })(start);
    return { nextNode: () => queue.shift() || null };
  };
  const typed = text('Masalan: 192.168.10.1');
  const area = make('TEXTAREA', { placeholder: 'Masalan: 192.168.10.1', 'aria-label': 'Audit doirasi' }, [typed]);
  const input = make('INPUT', { placeholder: 'Masalan: 192.168.10.1' });
  const fixed = make('TEXTAREA', { placeholder: 'Masalan: 192.168.10.1', translate: 'no' });
  const kept = make('PRE', {}, [make('TEXTAREA', { placeholder: 'Masalan: 192.168.10.1' })]);
  const root = make('DIV', {}, [area, input, fixed, kept]);
  const areas = [area, fixed, kept.childNodes[0]];
  root.querySelectorAll = (selector) => { assert.equal(selector, 'textarea'); return areas; };
  document.documentElement = root;
  api.init(document);
  api.setLanguage('ru', { persist: false });
  assert.equal(area.attributes.placeholder, 'Например: 192.168.10.1', 'the placeholder of a textarea is translated');
  assert.equal(area.attributes['aria-label'], 'Область аудита');
  assert.equal(input.attributes.placeholder, 'Например: 192.168.10.1', 'an input was always translated');
  assert.equal(typed.nodeValue, 'Masalan: 192.168.10.1', 'the text typed into a textarea is user data');
  assert.equal(fixed.attributes.placeholder, 'Masalan: 192.168.10.1', 'translate="no" is respected');
  assert.equal(kept.childNodes[0].attributes.placeholder, 'Masalan: 192.168.10.1', 'a textarea inside a skipped element is left alone');
  api.setLanguage('uz', { persist: false });
  assert.equal(area.attributes.placeholder, 'Masalan: 192.168.10.1', 'Uzbek is restored exactly');
  assert.equal(area.attributes['aria-label'], 'Audit doirasi');
});
