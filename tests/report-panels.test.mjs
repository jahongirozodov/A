import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import vm from 'node:vm';

// src/report-panels.js is pure: it gets plain data and the interface's small helper set and returns text or plain objects.
// The real one-line helpers are taken from src/desktop-runtime.js by name, so a change there is seen here; nothing touches a DOM or the network.
const runtime = await readFile(new URL('../src/desktop-runtime.js', import.meta.url), 'utf8');
const panelsSource = await readFile(new URL('../src/report-panels.js', import.meta.url), 'utf8');
const settingsSource = await readFile(new URL('../src/settings-panels.js', import.meta.url), 'utf8');
const oneLine = name => {
  const match = runtime.match(new RegExp('^  function ' + name + '\\(.*$', 'm'));
  assert.ok(match, name + ' exists in desktop-runtime.js');
  return match[0];
};
const helpers = ['esc', 'button', 'attr', 'options', 'isRequired', 'field', 'input', 'select', 'textarea', 'group', 'formError', 'banner', 'formButtons'].map(oneLine).join('\n');
const context = vm.createContext({});
vm.runInContext(`
  function glyph() { return ''; }
  ${helpers}
  function table(headers, rows, emptyText) { return '<table data-headers="' + headers.join('|') + '">' + (rows.length ? rows.map(function (cells) { return '<tr>' + cells.map(function (cell) { return '<td>' + cell + '</td>'; }).join('') + '</tr>'; }).join('') : '<tr><td class="empty">' + esc(emptyText) + '</td></tr>') + '</table>'; }
  this.helpers = {esc: esc, field: field, input: input, select: select, textarea: textarea, group: group, banner: banner, button: button, attr: attr, table: table, glyph: glyph, formError: formError, formButtons: formButtons};
`, context);
vm.runInContext(panelsSource, context);
vm.runInContext(settingsSource, context);
const RP = context.ARKONReports;
const SP = context.ARKONSettings;
const panels = RP.create(context.helpers);
const plain = value => JSON.parse(JSON.stringify(value));
const inside = (html, text) => assert.ok(html.includes(text), 'expected «' + text + '» in: ' + html.slice(0, 500));
const outside = (html, text) => assert.ok(!html.includes(text), 'did not expect «' + text + '»');

const content = [['summary', 'Umumiy xulosa'], ['topRisks', 'Asosiy xavflar'], ['findings', 'Topilmalar va dalillar'], ['checks', 'Nazoratlar'], ['assets', 'Aktivlar'], ['actions', 'Bartaraf etish rejasi']]
  .map(([key, label]) => ({key, label}));
const catalogue = {
  content, markings: ['Maxfiy', 'Xizmat uchun'], noticeMax: 300,
  mandatory: [{key: 'scope', label: 'Audit doirasi'}, {key: 'coverage', label: 'Qamrov ko‘rsatkichlari'}, {key: 'methodology', label: 'Metodologiya'}, {key: 'dataDate', label: 'Ma’lumotlar sanasi'}, {key: 'limitations', label: 'Qamrov va cheklovlar'}],
  masking: [{key: 'ip', label: 'IP-manzillar'}, {key: 'hostname', label: 'Qurilma nomlari'}, {key: 'username', label: 'Foydalanuvchi nomlari'}],
  typeSections: {management: ['summary', 'topRisks', 'findings', 'actions'], technical: ['findings', 'checks', 'assets'], risk_register: []},
  types: [{key: 'management', label: 'Rahbariyat uchun'}, {key: 'technical', label: 'Texnik'}],
  formats: [{key: 'pdf', label: 'PDF hujjat'}, {key: 'json', label: 'JSON ma’lumot'}],
  requisites: [{key: 'address', label: 'Manzil', maxLength: 300}, {key: 'taxId', label: 'STIR', maxLength: 40}]
};
const template = {organizationName: 'Namuna', requisites: {address: 'Toshkent'}, confidentiality: {marking: 'Maxfiy', notice: 'Ichki'}, masking: {ip: true, hostname: false, username: false},
                  autoReport: {enabled: true, types: ['management'], formats: ['pdf']}, sectionOrder: ['checks', 'findings']};

test('REP-11: the constructor shows the usual set of the type first and everything else switched off', () => {
  const rows = RP.sectionRows(catalogue, 'technical', null);
  assert.deepEqual(plain(rows.map(row => row.key)), ['findings', 'checks', 'assets', 'summary', 'topRisks', 'actions']);
  assert.deepEqual(plain(rows.map(row => row.on)), [true, true, true, false, false, false]);
  assert.deepEqual(plain(RP.sectionRows(catalogue, 'risk_register', null).filter(row => row.on)), []);
  assert.deepEqual(plain(RP.sectionRows({}, 'technical', null)), [], 'without a catalogue nothing is invented');
});

test('REP-11: moving and switching sections changes the choice; the edge stays put', () => {
  let rows = RP.sectionRows(catalogue, 'technical', null);
  let custom = RP.moveSection(rows, 'assets', -1);
  assert.deepEqual(plain(custom.order).slice(0, 3), ['findings', 'assets', 'checks']);
  rows = RP.sectionRows(catalogue, 'technical', custom);
  assert.deepEqual(plain(rows.map(row => row.key).slice(0, 3)), ['findings', 'assets', 'checks']);
  custom = RP.moveSection(rows, 'findings', -1);
  assert.equal(plain(custom.order)[0], 'findings', 'the first one cannot go up');
  custom = RP.setSection(RP.sectionRows(catalogue, 'technical', custom), 'checks', false);
  assert.equal(RP.sectionRows(catalogue, 'technical', custom).find(row => row.key === 'checks').on, false);
  custom = RP.setSection(RP.sectionRows(catalogue, 'technical', custom), 'summary', true);
  assert.equal(RP.sectionRows(catalogue, 'technical', custom).find(row => row.key === 'summary').on, true);
});

test('REP-11: the request names the sections only when the operator changed the usual set; mandatory ones are never sent as a choice', () => {
  const base = RP.initialOptions(template);
  const usual = RP.reportParams({...base, type: 'technical', format: 'pdf'}, catalogue);
  assert.equal(usual.sections, undefined);
  const changed = RP.reportParams({...base, type: 'technical', format: 'pdf', custom: RP.setSection(RP.sectionRows(catalogue, 'technical', null), 'checks', false)}, catalogue);
  assert.equal(changed.sections, 'findings,assets');
  for (const key of ['scope', 'coverage', 'methodology', 'dataDate', 'limitations']) assert.ok(!(changed.sections || '').split(',').includes(key));
  const risk = RP.reportParams({...base, type: 'risk_register', format: 'pdf', custom: {order: ['summary'], on: {summary: true}}}, catalogue);
  assert.equal(risk.sections, undefined, 'the risk register has a fixed structure');
});

test('REP-10: the language of one export goes to the request only when the form chose one; the template default applies otherwise', () => {
  const base = RP.initialOptions(template);
  assert.equal(RP.reportParams({...base, type: 'technical', format: 'pdf'}, catalogue).language, undefined);
  assert.equal(RP.reportParams({...base, type: 'technical', format: 'pdf', language: ''}, catalogue).language, undefined);
  const ru = RP.reportParams({...base, type: 'technical', format: 'pdf', language: 'ru'}, catalogue);
  assert.equal(ru.language, 'ru');
  assert.match(RP.queryString(ru), /(^|&)language=ru(&|$)/);
});

test('REP-17: marking, notice and masking go to the request as the operator chose them', () => {
  const base = RP.initialOptions(template);
  assert.equal(base.marking, RP.PREVIEW_MARKING);
  assert.deepEqual(plain(base.mask), {ip: true, hostname: false, username: false});
  let params = RP.reportParams({...base, type: 'management', format: 'pdf'}, catalogue);
  assert.equal(params.marking, undefined, 'the template marking applies by itself');
  assert.equal(params.mask, 'ip', 'the masking is always stated, so the page and the file agree');
  params = RP.reportParams({...base, marking: '', type: 'management', format: 'pdf', mask: {ip: false, hostname: true, username: true}}, catalogue);
  assert.equal(params.marking, '');
  assert.equal(params.mask, 'hostname,username');
  params = RP.reportParams({...base, marking: 'Xizmat uchun', notice: 'Faqat bo‘lim', type: 'management', format: 'pdf'}, catalogue);
  assert.equal(params.marking, 'Xizmat uchun');
  assert.equal(params.notice, 'Faqat bo‘lim');
  params = RP.reportParams({...base, mask: {}, type: 'management', format: 'pdf'}, catalogue);
  assert.equal(params.mask, '', 'nothing masked is an explicit empty choice');
  params = RP.reportParams({...base, type: 'comparison', format: 'json', compareId: 'AUD 1/2', complianceVersion: 3}, catalogue);
  assert.equal(params.compareId, 'AUD 1/2');
  assert.equal(params.complianceVersion, '3');
  assert.match(RP.queryString(params), /compareId=AUD%201%2F2/);
});

test('REP-11: the options panel locks the five mandatory sections and offers the rest with move buttons', () => {
  const html = panels.optionsPanel({catalogue, type: 'technical', opts: RP.initialOptions(template), versions: [], open: false});
  for (const label of ['Audit doirasi', 'Qamrov ko‘rsatkichlari', 'Metodologiya', 'Ma’lumotlar sanasi', 'Qamrov va cheklovlar']) inside(html, label);
  assert.equal((html.match(/name="locked-[A-Za-z]+" checked disabled/g) || []).length, 5);
  inside(html, 'Majburiy: hisobotdan olib tashlab bo‘lmaydi');
  inside(html, 'name="section-findings" checked');
  outside(html, 'name="section-summary" checked');
  inside(html, 'data-real-action="report-section-up" data-key="assets"');
  inside(html, 'data-real-action="report-section-up" data-key="findings" data-focus-key="sec-up-findings" disabled');
  inside(html, 'aria-label="Aktivlar bo‘limini yuqoriga ko‘chirish"');
  inside(html, '<option value="__template__" selected>Shablondagi belgi («Maxfiy»)</option>');
  inside(html, 'name="mask-ip" checked');
  outside(html, 'name="mask-hostname" checked');
  inside(html, 'erkin matn ichidagi boshqa nomlar topilmasligi mumkin');
  inside(html, 'Hisob parollari va kalitlar hisobotga hech qachon kiritilmaydi');
  outside(html, 'Bu tur uchun odatdagi tartibga qaytish');
  const custom = panels.optionsPanel({catalogue, type: 'technical', opts: {...RP.initialOptions(template), custom: RP.moveSection(RP.sectionRows(catalogue, 'technical', null), 'assets', -1)}, versions: [{version: 2, savedAt: '2026-01-02T10:00:00Z'}], open: true});
  inside(custom, 'Bu tur uchun odatdagi tartibga qaytish');
  inside(custom, '<details class="runtime-details" id="reportOptions" open>');
  inside(custom, '<option value="2">v2 · 2026-01-02</option>');
  const register = panels.optionsPanel({catalogue, type: 'risk_register', opts: RP.initialOptions(template), versions: [], open: false});
  inside(register, 'qat’iy tuzilishiga ega');
  outside(register, 'report-section-up');
});

const copy = {id: 'rep-1', type: 'technical', typeLabel: 'Texnik audit hisoboti', format: 'pdf', version: 2, generatedAt: '2026-03-01T09:10:11.000Z', generatedBy: 'admin', trigger: 'auto',
              file: {size: 2048, sha256: 'ab'.repeat(32)}, signature: 'not_signed', approved: false, approval: null, confidentiality: {marking: 'Maxfiy'}, masking: {ip: true, hostname: false, username: false}};

test('REP-16, 20: stored versions list hash, signature state, approval state and the actions the role may take', () => {
  const html = panels.copiesPanel({items: [copy, {...copy, id: 'rep-2', version: 1, signature: 'signed', approved: true, approval: {by: 'auditor1', at: '2026-03-02T08:00:00Z'}}], storage: {bytes: 5000, limitBytes: 1048576}}, {catalogue, canApprove: true});
  inside(html, 'PDF · v2 · 2 KB');
  inside(html, 'abababababab');
  inside(html, 'Imzolanmagan');
  inside(html, 'Imzolangan');
  inside(html, 'Tasdiqlanmagan');
  inside(html, 'auditor1 · 2026-03-02 08:00');
  inside(html, 'avtomatik');
  inside(html, 'Belgi: Maxfiy');
  inside(html, 'Niqoblangan: ip');
  inside(html, 'data-real-action="copy-approve" data-id="rep-1"');
  inside(html, 'data-real-action="copy-revoke" data-id="rep-2"');
  inside(html, 'data-real-action="copy-verify" data-id="rep-1"');
  inside(html, 'data-real-action="copy-package" data-id="rep-1"');
  inside(html, 'Hisobotlar uchun band joy: 5 KB / 1.0 MB');
  inside(html, 'yangi hisobot rad etiladi');
  const viewer = panels.copiesPanel({items: [copy], storage: {}}, {catalogue, canApprove: false});
  outside(viewer, 'copy-approve');
  inside(viewer, 'copy-download');
  inside(panels.copiesPanel({items: [], storage: {}}, {catalogue, canApprove: true}), 'saqlangan hisobot yo‘q');
  inside(panels.copiesPanel(null, {catalogue}), 'Yuklanmoqda');
});

test('REP-01: the automatic report states what was made, what failed and why, and can be run again', () => {
  const job = {state: 'partial', stateLabel: 'Qisman', note: 'Ba’zi hisobotlar tayyorlanmadi.', finishedAt: '2026-03-01T09:11:00Z', trigger: 'auto',
               items: [{type: 'management', format: 'pdf', state: 'ok', version: 1}, {type: 'technical', format: 'pdf', state: 'failed', error: 'Disk to‘lgan'}, {type: 'comparison', format: 'json', state: 'skipped', error: 'Taqqoslash uchun audit yo‘q'}]};
  const html = panels.jobPanel(job, {catalogue, canRun: true});
  inside(html, 'Qisman');
  inside(html, 'Disk to‘lgan');
  inside(html, 'Bajarilmadi');
  inside(html, 'O‘tkazib yuborildi');
  inside(html, 'data-real-action="report-set"');
  outside(panels.jobPanel(job, {catalogue, canRun: false}), 'report-set');
  const running = panels.jobPanel({state: 'running', stateLabel: 'Bajarilmoqda', items: [], note: 'Avtomatik hisobotlar tayyorlanmoqda.'}, {catalogue, canRun: true});
  outside(running, 'data-real-action="report-set"');
  inside(running, 'tayyorlanmoqda');
  inside(panels.jobPanel({state: 'none', stateLabel: 'Hali bajarilmagan', items: []}, {catalogue, canRun: true}), 'hali tayyorlanmagan');
  assert.equal(panels.jobPanel(null, {catalogue}), '');
});

test('REP-20: approvals and exports are listed with who, when and the hash', () => {
  const html = panels.historyPanel({approvals: [{kind: 'revocation', type: 'technical', format: 'pdf', version: 1, by: 'admin', at: '2026-03-03T10:00:00Z', reason: 'Xato topildi', sha256: 'cd'.repeat(32)},
                                                {kind: 'approval', type: 'technical', format: 'pdf', version: 1, by: 'auditor1', at: '2026-03-02T08:00:00Z', comment: 'Tekshirildi', sha256: 'cd'.repeat(32)}],
                                    exports: [{at: '2026-03-02T09:00:00Z', by: 'admin', type: 'technical', format: 'pdf', version: 1, channel: 'package', approvedAtExport: true, sha256: 'cd'.repeat(32)},
                                              {at: '2026-03-01T09:00:00Z', by: 'viewer1', type: 'management', format: 'html', version: 3, channel: 'download', approvedAtExport: false, sha256: 'ef'.repeat(32)}]});
  inside(html, 'Bekor qilingan');
  inside(html, 'Xato topildi');
  inside(html, 'technical · PDF · v1');
  const named = panels.historyPanel({approvals: [{kind: 'approval', type: 'technical', format: 'pdf', version: 2, by: 'admin', at: '2026-03-02T08:00:00Z'}], exports: []}, {catalogue});
  inside(named, 'Texnik · PDF · v2');
  outside(named, 'technical');
  inside(html, 'Paket (ZIP)');
  inside(html, 'Yuklab olish');
  inside(html, 'cdcdcdcdcdcd');
  assert.ok(!/>\s*(direct|download|package)\s*</.test(html), 'no raw channel code is shown');
  inside(html, 'Tasdiqlanmagan');
  inside(panels.historyPanel({approvals: [], exports: []}), 'Hali hech bir hisobot tasdiqlanmagan');
  inside(panels.historyPanel({approvals: [], exports: []}), 'hali chiqarilmagan');
  assert.equal(panels.historyPanel(null), '');
});

test('REP-20: every export channel the server writes has an Uzbek label and an unknown one never shows its raw code', () => {
  const rowsFor = channel => panels.historyPanel({approvals: [], exports: [{at: '2026-03-02T09:00:00Z', by: 'admin', type: 'technical', format: 'pdf', version: 1, channel, approvedAtExport: false, sha256: 'cd'.repeat(32)}]}, {catalogue});
  inside(rowsFor('direct'), 'To‘g‘ridan-to‘g‘ri yuklab olish');
  inside(rowsFor('download'), '<td>Yuklab olish</td>');
  inside(rowsFor('package'), 'Paket (ZIP)');
  for (const unknown of ['cli', 'DIRECT', '__proto__', 'constructor', 'toString', '', null, undefined, 7, {}, ['direct']]) {
    const html = rowsFor(unknown);
    inside(html, 'Noma’lum yo‘l');
    outside(html, 'function');
    outside(html, 'object Object');
  }
  for (const channel of ['direct', 'download', 'package']) {
    const html = rowsFor(channel);
    assert.ok(!new RegExp('<td[^>]*>\\s*' + channel + '\\s*</td>').test(html), 'raw ' + channel + ' shown');
  }
});

test('REP-17: the signing panel says plainly when nothing is signed and never shows more than the public fingerprint', () => {
  const none = panels.signingPanel({configured: false, reason: 'Imzo kaliti sozlanmagan.'}, true);
  inside(none, 'Sozlanmagan');
  inside(none, 'data-real-action="signing-generate"');
  inside(none, 'sertifikat emas');
  outside(panels.signingPanel({configured: false}, false), 'signing-generate');
  const set = panels.signingPanel({configured: true, algorithm: 'Ed25519', fingerprint: 'aa'.repeat(32), createdAt: '2026-03-01T00:00:00Z', createdBy: 'admin', privateKeyPem: '-----BEGIN PRIVATE KEY-----'}, true);
  inside(set, 'Sozlangan');
  inside(set, 'aa'.repeat(32));
  outside(set, 'BEGIN PRIVATE KEY');
  inside(set, 'data-real-action="signing-remove"');
  outside(set, 'signing-generate');
});

test('REP-17: a verification that did not pass is shown as not passed and an unsigned file is not called signed', () => {
  const unsigned = panels.verifyView({valid: true, signature: 'not_signed', checks: [{name: 'file', ok: true, text: 'Fayl xeshi mos'}, {name: 'signature', ok: true, text: 'Hisobot imzolanmagan: kalit sozlanmagan'}]});
  inside(unsigned, 'O‘tdi: Fayl xeshi mos');
  inside(unsigned, 'Imzo holati: Hisobot imzolanmagan');
  outside(unsigned, 'O‘tdi: Hisobot imzolanmagan');
  inside(unsigned, 'Yaxlitlik tasdiqlandi');
  inside(unsigned, 'Imzolanmagan');
  inside(unsigned, 'muallifni isbotlamaydi');
  const bad = panels.verifyView({valid: false, signature: 'invalid', checks: [{ok: false, text: 'Fayl xeshi mos emas'}]});
  inside(bad, 'Yaxlitlik tasdiqlanmadi');
  inside(bad, 'Imzo YAROQSIZ');
  inside(bad, 'O‘tmadi: Fayl xeshi mos emas');
  outside(bad, 'Imzo to‘g‘ri');
  inside(panels.verifyView({valid: true, signature: 'valid', checks: []}), 'bu sertifikat emas');
});

test('REP-15: the four states, coverage and compliance are shown apart and unknown is not called compliant', () => {
  const result = {version: 3, sha256: 'ab'.repeat(32), note: 'Rasmiy xulosa emas.', summary: {byState: {compliant: 2, finding: 1, not_checked: 4, not_applicable: 1}, applicable: 7, known: 3, unknown: 4, coveragePercent: 42.9, compliancePercent: 66.7,
                  automatic: {total: 6}, manual: {total: 2}, documents: [{id: 'D1', name: 'Siyosat', number: '12', version: '2', byState: {compliant: 2, finding: 1, not_checked: 1, not_applicable: 0}, coveragePercent: 75, compliancePercent: 66.7},
                                                                      {id: '', name: 'Hujjatga bog‘lanmagan bandlar', byState: {compliant: 0, finding: 0, not_checked: 3, not_applicable: 1}, coveragePercent: 0, compliancePercent: null}]},
                  requirements: [{id: 'R1', title: 'Parol', status: 'compliant', stateLabel: 'Mos', origin: 'auto', documentName: 'Siyosat', clause: '4.1', reason: 'Barcha tekshiruvlar o‘tdi'},
                                 {id: 'R2', title: 'Zaxira', status: 'not_checked', stateLabel: 'Tekshirilmagan', origin: 'manual', documentId: 'D1', reason: 'Qo‘lda baho kiritilmagan'}]};
  const html = panels.complianceView(result, {versions: [{version: 1}, {version: 3}], chosen: ''});
  for (const label of ['Mos', 'Zid', 'Tekshirilmagan', 'Tatbiq etilmaydi']) inside(html, '<span>' + label + '</span>');
  inside(html, '<strong>2</strong>');
  inside(html, '42.9% · 3 / 7');
  inside(html, '66.7%');
  inside(html, '4 ta · «Mos» deb sanalmaydi');
  inside(html, '6 / 2');
  inside(html, 'Hujjatga bog‘lanmagan bandlar');
  inside(html, 'Qo‘lda baho');
  inside(html, 'Qo‘lda baho kiritilmagan');
  inside(html, 'Rasmiy xulosa emas.');
  inside(html, '<option value="3">v3');
  assert.deepEqual(plain(RP.stateCounts(result)), {compliant: 2, finding: 1, not_checked: 4, not_applicable: 1});
  const empty = panels.complianceView({version: 1, requirements: []}, {});
  inside(empty, 'baholanmagan yoki katalogda bandlar yo‘q');
  outside(empty, '%');
  assert.equal(RP.stateCounts({}), null);
  const noPercent = panels.complianceView({...result, summary: {...result.summary, coveragePercent: null, compliancePercent: null, known: 0, applicable: 0}}, {});
  inside(noPercent, '— · 0 / 0');
  outside(noPercent, 'NaN');
  outside(noPercent, 'undefined');
});

test('REP-13, 14: documents and clauses are entered in plain forms and read back as the API expects', () => {
  const documents = [{id: 'D1', name: 'Ichki siyosat', number: '12', date: '2026-01-01', version: '2', scope: 'Hamma serverlar'}];
  const html = panels.documentsPanel({documents, requirements: [{id: 'R1', title: 'x', documentId: 'D1'}, {id: 'R2', title: 'y'}]}, true);
  inside(html, 'Ichki siyosat');
  inside(html, 'data-real-action="document-edit" data-id="D1"');
  inside(html, 'data-real-action="document-delete" data-id="D1"');
  inside(html, 'data-real-action="document-new"');
  outside(panels.documentsPanel({documents}, false), 'document-new');
  inside(panels.documentsPanel({documents: []}, true), 'Normativ hujjat kiritilmagan');
  const form = panels.documentForm(documents[0]);
  inside(form, 'name="docId" value="D1"');
  inside(form, 'readonly');
  inside(form, 'data-editing="D1"');
  assert.deepEqual(plain(panels.collectDocument({docId: ' D2 ', docName: ' Standart ', docNumber: '', docDate: '2026-02-03', docVersion: '', docIssuer: '', docScope: ''})), {id: 'D2', name: 'Standart', date: '2026-02-03'});
  const fields = panels.requirementFields({documentId: 'D1', clause: '4.2', automation: 'manual', manual: {state: 'finding', note: 'Ko‘rildi'}}, documents);
  inside(fields, '<option value="D1" selected>Ichki siyosat (D1)</option>');
  inside(fields, '<option value="manual" selected>');
  inside(fields, 'Baho yo‘q (tekshirilmagan)');
  outside(fields, '<div id="reqManualFields" hidden>');
  inside(panels.requirementFields({}, documents), '<div id="reqManualFields" hidden>');
  assert.deepEqual(plain(panels.collectRequirementExtra({reqDocument: 'D1', reqClause: ' 4.2 ', reqAutomation: 'auto', reqReason: ''})), {automation: 'auto', documentId: 'D1', clause: '4.2'});
  assert.deepEqual(plain(panels.collectRequirementExtra({reqAutomation: 'manual', reqManualState: 'finding', reqManualNote: ' Ko‘rildi ', reqReason: 'Tegishli emas'})),
    {automation: 'manual', clause: '', notApplicableReason: 'Tegishli emas', manual: {state: 'finding', note: 'Ko‘rildi'}, checkIds: []});
  assert.deepEqual(plain(panels.collectRequirementExtra({reqAutomation: 'manual', reqManualState: ''})), {automation: 'manual', clause: '', checkIds: []}, 'no assessment stays «tekshirilmagan»');
});

test('REP-14: catalogue versions show who, when, why, the hash and what changed, newest first', () => {
  const html = panels.versionsPanel([{version: 2, kind: 'saved', current: true, at: '2026-02-01T10:00:00Z', by: 'admin', reason: 'Band qo‘shildi', sha256: 'cd'.repeat(32), previousVersion: 1, changeCount: 3, counts: {documents: 2, requirements: 4, mappings: 5}},
                                     {version: 1, kind: 'legacy', at: null, by: null, reason: null, sha256: 'ab'.repeat(32), previousVersion: null, changeCount: 0, counts: {documents: 0, requirements: 0, mappings: 0}}]);
  inside(html, '<strong>v2</strong><small class="runtime-cell-note">Amaldagi</small>');
  inside(html, 'Band qo‘shildi');
  inside(html, '2 hujjat · 4 band · 5 bog‘lanish');
  inside(html, '3 ta o‘zgarish (v1 ga nisbatan)');
  inside(html, 'cdcdcdcdcdcd');
  inside(html, 'Versiyalash joriy etilgunga qadar kiritilgan katalog');
  inside(html, 'Birinchi yozilgan versiya');
  assert.ok(html.indexOf('v2') < html.indexOf('v1'), 'newest first');
  const ascending = panels.versionsPanel([{version: 1, sha256: 'ab'.repeat(32)}, {version: 3, sha256: 'ef'.repeat(32)}]);
  assert.ok(ascending.indexOf('v3') < ascending.indexOf('v1'), 'the order does not depend on how the list arrives');
  inside(panels.versionsPanel([]), 'hali saqlanmagan');
  outside(html, 'undefined');
});

test('REP-12, 17, 01: the template form carries requisites, marking, masking, automatic report and section order', () => {
  const html = SP.create(context.helpers).templatePanel({template, catalogue: {...catalogue, sections: [], kept: ''}, logoStored: false, admin: true});
  inside(html, 'name="requisite-address" value="Toshkent"');
  inside(html, 'name="requisite-taxId" value=""');
  inside(html, '<option value="Maxfiy" selected>');
  inside(html, 'name="mask-ip" checked');
  outside(html, 'name="mask-hostname" checked');
  inside(html, 'name="auto-enabled" checked');
  inside(html, 'name="auto-type-management" checked');
  outside(html, 'name="auto-type-technical" checked');
  inside(html, 'name="auto-format-pdf" checked');
  inside(html, 'name="order-checks" value="1"');
  inside(html, 'name="order-findings" value="2"');
  inside(html, 'name="order-summary" value=""');
  inside(html, 'Majburiy bo‘limlar (Audit doirasi, Qamrov ko‘rsatkichlari, Metodologiya, Ma’lumotlar sanasi, Qamrov va cheklovlar)');
  inside(html, 'Excel, CSV va JSONda rasm o‘rniga nomi va SHA-256 qiymati yoziladi');
  const body = plain(SP.collectTemplate({templateOrganization: 'Namuna', templateLanguage: 'uz', templateType: 'technical', 'format-pdf': 'on', templateMarking: 'Xizmat uchun', templateNotice: ' Ichki ', 'requisite-address': ' Toshkent ',
                                         'mask-ip': 'on', 'mask-username': 'on', 'auto-enabled': 'on', 'auto-type-technical': 'on', 'auto-format-json': 'on', 'order-assets': '1', 'order-summary': '3', 'order-checks': '3', 'order-actions': 'x'}, {...catalogue, sections: []}));
  assert.deepEqual(body.requisites, {address: 'Toshkent', taxId: ''});
  assert.deepEqual(body.confidentiality, {marking: 'Xizmat uchun', notice: 'Ichki'});
  assert.deepEqual(body.masking, {ip: true, hostname: false, username: true});
  assert.deepEqual(body.autoReport, {enabled: true, types: ['technical'], formats: ['json']});
  assert.deepEqual(body.sectionOrder, ['assets', 'summary', 'checks'], 'position, then the usual order; a non-number is ignored');
  const off = plain(SP.collectTemplate({templateOrganization: 'X'}, {...catalogue, sections: []}));
  assert.equal(off.autoReport.enabled, false, 'switching the automatic report off is a real choice');
  assert.deepEqual(off.sectionOrder, []);
});

test('REP-02: hostile text in the data never becomes markup', () => {
  const hostile = '<img src=x onerror=alert(1)>';
  const html = [panels.copiesPanel({items: [{...copy, generatedBy: hostile, typeLabel: hostile, confidentiality: {marking: hostile}}], storage: {}}, {catalogue, canApprove: true}),
                panels.jobPanel({state: 'failed', note: hostile, items: [{type: hostile, format: 'pdf', state: 'failed', error: hostile}]}, {catalogue, canRun: true}),
                panels.historyPanel({approvals: [{kind: 'approval', by: hostile, comment: hostile, at: hostile}], exports: [{by: hostile, channel: hostile}]}),
                panels.complianceView({version: hostile, summary: {byState: {}, documents: [{id: hostile, name: hostile}]}, requirements: [{id: hostile, title: hostile, status: 'finding', reason: hostile}], note: hostile}, {}),
                panels.documentsPanel({documents: [{id: hostile, name: hostile, scope: hostile}], requirements: []}, true),
                panels.documentForm({id: hostile, name: hostile}), panels.verifyView({valid: false, signature: 'invalid', checks: [{ok: false, text: hostile}]}),
                panels.signingPanel({configured: true, fingerprint: hostile, createdBy: hostile}, true)];
  for (const value of html) assert.ok(!value.includes('<img src=x'), 'unescaped markup: ' + value.slice(value.indexOf('<img'), value.indexOf('<img') + 60));
});
