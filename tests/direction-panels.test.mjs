import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import vm from 'node:vm';

// src/direction-panels.js is pure: it gets the plain answer of GET /api/audits/{id}/directions and the interface's small helper set and returns text or plain values.
const runtime = await readFile(new URL('../src/desktop-runtime.js', import.meta.url), 'utf8');
const source = await readFile(new URL('../src/direction-panels.js', import.meta.url), 'utf8');
const oneLine = name => {
  const match = runtime.match(new RegExp('^  function ' + name + '\\(.*$', 'm'));
  assert.ok(match, name + ' exists in desktop-runtime.js');
  return match[0];
};
const context = vm.createContext({});
vm.runInContext(`
  ${['esc', 'button', 'attr'].map(oneLine).join('\n')}
  function table(headers, rows, emptyText) {
    return '<table data-headers="' + headers.join('|') + '">' + (rows.length ? rows.map(function (cells) { return '<tr>' + cells.map(function (cell) { return '<td>' + cell + '</td>'; }).join('') + '</tr>'; }).join('') : '<tr><td class="empty-state">' + esc(emptyText) + '</td></tr>') + '</table>';
  }
  this.helpers = {esc: esc, button: button, attr: attr, table: table};
`, context);
vm.runInContext(source, context);
const DP = context.ARKONDirections;
const panels = DP.create(context.helpers);
const plain = value => JSON.parse(JSON.stringify(value));
const inside = (html, text) => assert.ok(html.includes(text), 'expected «' + text + '» in: ' + html.slice(0, 700));
const outside = (html, text) => assert.ok(!html.includes(text), 'did not expect «' + text + '»');

const row = (key, extra = {}) => ({key, label: 'Yo‘nalish ' + key, section: 'TZ 9', needs: 'Kerak ' + key, devices: 0, results: 0, outcomes: {}, compliant: 0, failed: 0, observed: 0, notChecked: 0, notApplicable: 0,
  coveragePercent: null, compliancePercent: null, catalogCodes: 29, codesWithResult: 0, codesExecuted: 0, reasons: [], state: 'no_results', ...extra});
const view = (rows, extra = {}) => ({schema: 'arkon-directions-1', auditId: 'A-1', source: 'network', directions: rows, limits: ['Natijasi yo‘q yo‘nalish «mos» degani emas: u tekshirilmagan.'], ...extra});

test('the code table is the same direction map for every catalogue family', () => {
  const cases = {'AD-011': 'ad', 'AD-044': 'ad', 'WIN-04': 'windows', 'WIN-05': 'windows', 'WIN-10': 'windows', 'WIN-33': 'windows', 'WIN-06': 'endpoint_protection', 'WIN-07': 'endpoint_protection',
    'WIN-08': 'endpoint_protection', 'WIN-09': 'endpoint_protection', 'LNX-03': 'linux', 'CAM-08': 'camera', 'NET-09': 'network', 'PRN-01': 'printer_iot', 'IOT-02': 'printer_iot', 'WEB-12': 'web'};
  for (const [id, key] of Object.entries(cases)) assert.equal(DP.directionOf(id), key, id);
});

test('a raw read record, a foreign family or damaged text belongs to no direction', () => {
  for (const id of ['WIN-COMPUTER', 'AD-ROOTDSE', 'SNMP-SYSTEM', 'LIN-OS', 'ZZZ-01', 'WIN-1', 'WIN-0004', 'win-04', '', null, undefined, 5, {}, ['AD-001'], 'AD-011 ', ' AD-011']) assert.equal(DP.directionOf(id), '', String(id));
});

test('percent shows a dash for an absent number and never turns it into 0 or 100', () => {
  assert.equal(DP.percent(null), '—');
  assert.equal(DP.percent(undefined), '—');
  assert.equal(DP.percent('50'), '—');
  assert.equal(DP.percent(NaN), '—');
  assert.equal(DP.percent(0), '0%');
  assert.equal(DP.percent(100), '100%');
  assert.equal(DP.percent(66.7), '66.7%');
  assert.equal(DP.percent(50.0), '50%');
});

test('the executed codes are shown against the catalogue count only when the server gave one', () => {
  assert.equal(DP.codesText(row('ad', {codesExecuted: 12, catalogCodes: 44})), '12 / 44');
  assert.equal(DP.codesText(row('ad', {codesExecuted: 12, catalogCodes: null})), '12');
  assert.equal(DP.codesText(row('ad', {codesExecuted: 'x', catalogCodes: undefined})), '0');
});

test('rows ignores damaged entries and a missing view', () => {
  assert.deepEqual(plain(DP.rows(null)), []);
  assert.deepEqual(plain(DP.rows({directions: 'text'})), []);
  assert.equal(DP.rows({directions: [null, 5, 'x', {label: 'no key'}, row('ad')]}).length, 1);
});

test('a direction without results is shown as not checked with what it needs, never as compliant', () => {
  const html = panels.panel(view([row('camera', {state: 'no_results'})]));
  inside(html, 'Natija yo‘q');
  inside(html, 'Bu yo‘nalish bo‘yicha natija yo‘q: u tekshirilmagan. Bu «mos» degani emas.');
  inside(html, '<span>Kerak:</span> <span>Kerak camera</span>');
  outside(html, 'direction-open');
  outside(html, '100%');
});

test('coverage and compliance are two columns and an absent compliance stays a dash', () => {
  const html = panels.panel(view([row('windows', {state: 'has_results', devices: 3, results: 6, compliant: 1, failed: 1, observed: 1, notChecked: 3, coveragePercent: 50, compliancePercent: 50, codesExecuted: 3}),
    row('ad', {state: 'has_results', devices: 1, results: 1, observed: 1, coveragePercent: 100, compliancePercent: null, codesExecuted: 1})]));
  inside(html, 'Natijalar|Qamrov|Muvofiqlik');
  inside(html, '<span class="num">50%</span>');
  const ad = html.split('<tr>')[2];
  inside(ad, '<span class="num">100%</span>');
  inside(ad, '<span class="num">—</span>');
  outside(ad, '<span class="num">0%</span>');
});

test('the open button exists only for a direction with results and names the direction for assistive technology', () => {
  const html = panels.panel(view([row('ad', {state: 'has_results', results: 4, devices: 1}), row('web')]));
  assert.equal((html.match(/data-real-action="direction-open"/g) || []).length, 1);
  inside(html, 'data-key="ad"');
  inside(html, 'aria-label="Natijalarni ko‘rish: Yo‘nalish ad"');
});

test('the reasons of unread results are listed with their counts and the server text is escaped', () => {
  const html = panels.panel(view([row('windows', {state: 'has_results', results: 2, notChecked: 2, reasons: [{text: 'Hisob <b>berilmagan</b>.', count: 2}]})]));
  inside(html, 'Hisob &lt;b&gt;berilmagan&lt;/b&gt;. <span class="runtime-muted">(2 ta)</span>');
  outside(html, '<b>berilmagan</b>');
});

test('an imported audit says it is not a live check', () => {
  const html = panels.panel(view([row('ad', {state: 'imported', results: 3, notChecked: 3, coveragePercent: 0})], {source: 'import'}));
  inside(html, 'Import: jonli emas');
  inside(html, 'Bu import qilingan natija: ARKON uni jonli tekshirmagan.');
});

test('labels and notes coming from the server are escaped', () => {
  const html = panels.panel(view([row('ad', {label: '<img src=x onerror=alert(1)>', section: '"><script>x</script>', needs: '<i>kerak</i>'})]));
  outside(html, '<img');
  outside(html, '<script>');
  outside(html, '<i>kerak</i>');
});

test('the compliance filter lists only the directions that have results, with their count', () => {
  const options = panels.filterOptions(view([row('ad', {results: 4}), row('windows'), row('web', {results: 1})]));
  assert.deepEqual(plain(options), [['ad', 'Yo‘nalish ad: 4 ta natija'], ['web', 'Yo‘nalish web: 1 ta natija']]);
  assert.deepEqual(plain(panels.filterOptions(null)), []);
});

test('the page copes with a view that has no directions', () => {
  const html = panels.panel(view([]));
  inside(html, 'Yo‘nalishlar ro‘yxati bo‘sh.');
});

test('resultCounts follows the direction filter, so each result choice says how many rows the table lists', () => {
  const groupOf = check => ({fail: 'failed', ok: 'pass', na: 'na'}[check.outcome] || 'other');
  const checks = [{id: 'WIN-18', outcome: 'fail'}, {id: 'WIN-19', outcome: 'ok'}, {id: 'WIN-20', outcome: 'not_checked'}, {id: 'NET-01', outcome: 'ok'}, {id: 'NET-02', outcome: 'na'},
                  {id: 'AD-001', outcome: 'fail'}, {id: 'SNMP-SYSTEM', outcome: 'observed'}];
  assert.deepEqual(plain(DP.create(context.helpers).resultCounts(checks, '', groupOf)), {all: 7, failed: 2, other: 2, pass: 2, na: 1});
  assert.deepEqual(plain(panels.resultCounts(checks, 'windows', groupOf)), {all: 3, failed: 1, other: 1, pass: 1, na: 0});
  assert.deepEqual(plain(panels.resultCounts(checks, 'network', groupOf)), {all: 2, failed: 0, other: 0, pass: 1, na: 1});
  assert.deepEqual(plain(panels.resultCounts(checks, 'camera', groupOf)), {all: 0, failed: 0, other: 0, pass: 0, na: 0});
});

test('resultCounts counts an unknown group as other and ignores damaged rows without raising', () => {
  const counts = panels.resultCounts([{id: 'WIN-18', outcome: 'x'}, null, 'text', 5, {id: 'WIN-19'}], 'windows', () => 'surprise');
  assert.deepEqual(plain(counts), {all: 2, failed: 0, other: 2, pass: 0, na: 0});
  assert.deepEqual(plain(panels.resultCounts(null, '', () => 'pass')), {all: 0, failed: 0, other: 0, pass: 0, na: 0});
  assert.deepEqual(plain(panels.resultCounts([{id: 'WIN-18'}], '', () => 'all')), {all: 1, failed: 0, other: 1, pass: 0, na: 0}, 'the "all" total is never a group');
});

test('in Russian the direction names, the filter choices, the open-button label and the reason counts are all translated', async () => {
  const layerSource = await readFile(new URL('../src/i18n.js', import.meta.url), 'utf8');
  const catalogue = await readFile(new URL('../src/i18n-ru.js', import.meta.url), 'utf8');
  const sandbox = {console, localStorage: {getItem: () => null, setItem: () => {}, removeItem: () => {}}};
  sandbox.globalThis = sandbox; sandbox.window = sandbox;
  vm.createContext(sandbox);
  vm.runInContext(layerSource, sandbox); vm.runInContext(catalogue, sandbox);
  const i18n = sandbox.ARKONI18N;
  // the service catalogue gives the direction names (backend/arkon/i18n_ru_extra.py); the interface catalogue gives the sentences around them
  i18n.registerBackend('ru', {'Tarmoq qurilmalari va segmentlar': 'Сетевые устройства и сегменты'});
  i18n.setLanguage('ru', {persist: false});
  const live = view([row('network', {label: 'Tarmoq qurilmalari va segmentlar', results: 3, notChecked: 3, reasons: [{text: 'Hisob ma’lumoti yo‘q', count: 1}]})]);
  const [[, option]] = plain(panels.filterOptions(live));
  assert.equal(i18n.translate(option, 'ru'), 'Сетевые устройства и сегменты: результатов 3');
  assert.equal(i18n.translate('Natijalarni ko‘rish: Tarmoq qurilmalari va segmentlar', 'ru'), 'Открыть результаты: Сетевые устройства и сегменты');
  assert.equal(i18n.translate('(1 ta)', 'ru'), '(1 шт.)');
  assert.deepEqual(plain(i18n.missing()), [], 'nothing of these texts is left in Uzbek');
});
