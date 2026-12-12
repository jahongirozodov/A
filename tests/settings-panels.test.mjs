import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import vm from 'node:vm';

// src/settings-panels.js is pure: it gets plain data and the interface's small helper set and returns text or plain objects.
// The real one-line helpers are taken from src/desktop-runtime.js by name, so a change there is seen here; nothing touches a DOM or the network.
const runtime = await readFile(new URL('../src/desktop-runtime.js', import.meta.url), 'utf8');
const panelsSource = await readFile(new URL('../src/settings-panels.js', import.meta.url), 'utf8');
const oneLine = name => {
  const match = runtime.match(new RegExp('^  function ' + name + '\\(.*$', 'm'));
  assert.ok(match, name + ' exists in desktop-runtime.js');
  return match[0];
};
const helpers = ['esc', 'button', 'attr', 'options', 'isRequired', 'field', 'input', 'select', 'textarea', 'group', 'formError', 'banner'].map(oneLine).join('\n');
const context = vm.createContext({});
vm.runInContext(`
  function glyph() { return ''; }
  ${helpers}
  function table(headers, rows, emptyText) { return '<table data-headers="' + headers.join('|') + '">' + (rows.length ? rows.map(function (cells) { return '<tr>' + cells.map(function (cell) { return '<td>' + cell + '</td>'; }).join('') + '</tr>'; }).join('') : '<tr><td class="empty">' + esc(emptyText) + '</td></tr>') + '</table>'; }
  this.helpers = {esc: esc, field: field, input: input, select: select, textarea: textarea, group: group, banner: banner, button: button, attr: attr, table: table, glyph: glyph, formError: formError};
`, context);
vm.runInContext(panelsSource, context);
const SP = context.ARKONSettings;
const panels = SP.create(context.helpers);
const inside = (html, text) => assert.ok(html.includes(text), 'expected «' + text + '» in: ' + html.slice(0, 400));
const outside = (html, text) => assert.ok(!html.includes(text), 'did not expect «' + text + '»');

const options = {languages: [{code: 'uz', name: 'O‘zbekcha (lotin)', available: true}, {code: 'ru', name: 'Русский', available: false}],
                 themes: [{code: 'system', name: 'Tizim tanlovi'}, {code: 'light', name: 'Yorug‘'}, {code: 'dark', name: 'Qorong‘i'}],
                 notifications: [{key: 'auditFinished', label: 'Audit tugaganda xabar berish'}, {key: 'knowledgeStale', label: 'Baza eskirganda'}]};

test('SET-01: only the available language is offered and no other is faked', () => {
  const html = panels.generalPreferences({language: 'uz', theme: 'dark', notifications: {knowledgeStale: false}}, options);
  inside(html, 'O‘zbekcha (lotin)');
  outside(html, 'Русский');
  inside(html, '<option value="dark" selected>');
  inside(html, 'name="notify-auditFinished" checked');
  outside(html, 'name="notify-knowledgeStale" checked');
  inside(html, 'Ogohlantirishlar doim ko‘rinadi.');
});

test('SET-01: preferences are read back from the form and applied', () => {
  const values = SP.collectGeneral({language: 'uz', theme: 'light', 'notify-auditFinished': 'on'}, options);
  assert.deepEqual(JSON.parse(JSON.stringify(values)), {language: 'uz', theme: 'light', notifications: {auditFinished: true, knowledgeStale: false}});
  assert.equal(SP.notificationOn({notifications: {auditFinished: false}}, 'auditFinished'), false);
  assert.equal(SP.notificationOn({notifications: {auditFinished: false}}, 'knowledgeStale'), true);
  assert.equal(SP.notificationOn({}, 'auditFinished'), true);
  assert.equal(SP.notificationOn(null, 'auditFinished'), true);
  assert.equal(SP.themeToApply('dark', null), 'dark');
  assert.equal(SP.themeToApply('dark', 'light'), 'light', 'a choice made on this computer wins');
  assert.equal(SP.themeToApply('system', null), null);
  assert.equal(SP.themeToApply('light', 'nonsense'), 'light');
});

const listing = {available: true, interfaces: [
  {name: 'eth0', state: 'up', virtual: false, isUp: true, addresses: [{family: 'IPv4', address: '192.0.2.10', prefix: 24, selectable: true, loopback: false, linkLocal: false}, {family: 'IPv6', address: 'fe80::1', prefix: 64, selectable: false, loopback: false, linkLocal: true}]},
  {name: 'lo', state: 'up', virtual: true, isUp: true, addresses: [{family: 'IPv4', address: '127.0.0.1', prefix: 8, selectable: true, loopback: true, linkLocal: false}]},
  {name: 'wlan0', state: 'down', virtual: false, isUp: false, addresses: [{family: 'IPv4', address: '198.51.100.7', prefix: 24, selectable: true, loopback: false, linkLocal: false}]}],
  selected: null, selectedState: null};

test('SET-03: the interface list is a read-only select with an automatic choice; loopback and IPv6 are not offered as sources', () => {
  const html = panels.interfacePanel({listing, admin: true});
  inside(html, '<option value="" selected>Avtomatik');
  inside(html, 'value="192.0.2.10"');
  inside(html, 'value="198.51.100.7"');
  outside(html, 'value="127.0.0.1"');
  outside(html, 'value="fe80::1"');
  inside(html, 'o‘chiq');
  inside(html, 'ARKON tizim sozlamalarini o‘zgartirmaydi');
  inside(html, 'WinRM, Nuclei va IPv6 bu tanlovga bo‘ysunmaydi.');
  inside(html, 'Nuclei');
  inside(html, 'IPv6');
});

test('SET-03: a saved choice that disappeared is shown as missing and never silently replaced', () => {
  const gone = {...listing, selected: {name: 'eth9', address: '203.0.113.5'}, selectedState: {ok: false, message: 'Tanlangan tarmoq interfeysi (eth9 · 203.0.113.5) hozir topilmadi.'}};
  const html = panels.interfacePanel({listing: gone, admin: true});
  inside(html, 'value="203.0.113.5" selected');
  inside(html, 'topilmadi');
  inside(html, 'Audit boshlanmaydi: boshqasini yoki «Avtomatik»ni tanlang.');
  const unreadable = panels.interfacePanel({listing: {available: false, interfaces: [], message: 'o‘qib bo‘lmadi', selected: null}, admin: true});
  inside(unreadable, 'o‘qib bo‘lmadi');
  inside(panels.interfacePanel({listing, admin: false}), '<fieldset disabled>');
});

test('SET-08: only the account kinds the probe can test get a Tekshirish form; the form demands the target and the confirmation', () => {
  assert.equal(panels.canTest({kind: 'windows'}), true);
  assert.equal(panels.canTest({kind: 'ssh'}), true);
  assert.equal(panels.canTest({kind: 'ad'}), true);
  for (const kind of ['snmp', 'onvif', 'restconf', undefined]) assert.equal(panels.canTest({kind}), false, String(kind));
  const html = panels.credentialTestForm({id: 'c1', name: 'Serverlar', kind: 'ssh', scopes: ['192.0.2.0/24']});
  inside(html, 'data-real-form="credential-test"');
  inside(html, 'data-id="c1"');
  inside(html, 'id="testTarget" name="testTarget" value="" required');
  inside(html, 'name="testConfirmed" required');
  inside(html, 'Faqat o‘qiladi, natija saqlanmaydi.');
  inside(html, '192.0.2.0/24');
  outside(html, 'password');
});

const probeResult = {ok: false, status: 'failed', statusLabel: 'Ulanmadi', credential: {name: 'Serverlar', kindLabel: 'Linux (SSH)'}, target: '192.0.2.20', port: 22,
  method: {id: 'password', label: 'Parol'}, accountType: {label: 'Lokal hisob'},
  failure: {label: 'Port yopiq', cause: 'Qurilma ulanishni rad etdi.', advice: 'SSH xizmatini yoqing.'}, privilege: {label: 'Noma’lum', text: 'Hech narsa o‘qilmadi.', affected: [], affectedMore: 0},
  readCounts: {error: 1}, sourceAddress: '192.0.2.10', at: '2026-12-10T08:00:00Z', note: 'Sinov faqat o‘qiydi.'};

test('SET-08: the result names method, outcome, Uzbek cause and privilege, and carries no secret fields', () => {
  const html = panels.credentialTestResult(probeResult);
  for (const text of ['Ulanmadi', 'Parol', 'Lokal hisob', 'Port yopiq', 'Qurilma ulanishni rad etdi.', 'SSH xizmatini yoqing.', 'Noma’lum', '192.0.2.20:22', '192.0.2.10', 'Sinov faqat o‘qiydi.']) inside(html, text);
  const good = panels.credentialTestResult({...probeResult, ok: true, status: 'connected', statusLabel: 'Ulandi', failure: null,
    privilege: {label: 'Cheklangan', text: 'Ba’zi o‘qishlar rad etildi.', affected: [{id: 'LNX-05', title: 'sudoers', outcome: 'no_access', reason: 'ruxsat yo‘q'}], affectedMore: 2}});
  inside(good, 'Ulandi');
  inside(good, 'Ulanish o‘rnatildi');
  inside(good, 'LNX-05');
  inside(good, '(3)');
  const refused = panels.credentialTestResult({...probeResult, status: 'not_attempted', statusLabel: 'Sinab ko‘rilmadi', failure: null, reason: 'Bu qurilma ruxsat etilgan doiradan tashqarida.'});
  inside(refused, 'tarmoqqa hech narsa yuborilmadi');
  inside(refused, 'doiradan tashqarida');
});

const catalogue = {sections: [{key: 'assets', label: 'Aktivlar'}, {key: 'comparison', label: 'Taqqoslash'}], formats: [{key: 'pdf', label: 'PDF'}, {key: 'docx', label: 'Word (DOCX)'}],
  types: [{key: 'technical', label: 'Texnik'}, {key: 'management', label: 'Rahbariyat uchun'}], languages: [{code: 'uz', name: 'O‘zbekcha (lotin)', available: true}],
  logo: {maxBytes: 2097152, types: ['PNG', 'JPEG'], minSide: 16, maxSide: 3000}, kept: 'Xulosa, topilmalar, istisnolar, qamrov va cheklovlar hamda SHA-256 yozuvi shablon bilan yashirilmaydi.'};
const template = {organizationName: 'Namuna Bank', logo: null, defaultLanguage: 'uz', defaultType: 'management', defaultFormats: ['pdf'], sections: {assets: true, comparison: false}};

test('SET-17: the template form shows saved values, states what is always kept and what a hidden table costs', () => {
  const html = panels.templatePanel({template, catalogue, logoStored: false, admin: true});
  inside(html, 'value="Namuna Bank"');
  inside(html, '<option value="management" selected>');
  inside(html, 'name="format-pdf" checked');
  outside(html, 'name="format-docx" checked');
  inside(html, 'name="section-assets" checked');
  outside(html, 'name="section-comparison" checked');
  inside(html, 'Cheklovlar');
  inside(html, 'SHA-256 yozuvi shablon bilan yashirilmaydi');
  inside(html, 'Logotip yuklanmagan');
  inside(html, 'accept=".png,.jpg,.jpeg,image/png,image/jpeg"');
  const viewer = panels.templatePanel({template, catalogue, logoStored: false, admin: false});
  inside(viewer, '<fieldset disabled>');
  outside(viewer, 'data-real-form="report-logo"');
});

test('SET-17: a stored logo is previewed from the local API with its hash and can be removed', () => {
  const logo = {name: 'logo.png', width: 200, height: 80, sha256: 'ab'.repeat(32)};
  const html = panels.templatePanel({template: {...template, logo}, catalogue, logoStored: true, admin: true});
  inside(html, 'src="/api/report-template/logo?v=' + 'ab'.repeat(32) + '"');
  inside(html, 'width="200" height="80"');
  inside(html, 'data-real-action="report-logo-remove"');
  inside(html, '200×80');
});

test('SET-17: form values become the template the API validates', () => {
  const body = SP.collectTemplate({templateOrganization: '  Namuna  ', templateLanguage: 'uz', templateType: 'technical', 'format-pdf': 'on', 'format-docx': 'on', 'section-assets': 'on'}, catalogue);
  assert.deepEqual(JSON.parse(JSON.stringify(body)), {organizationName: 'Namuna', defaultLanguage: 'uz', defaultType: 'technical', defaultFormats: ['pdf', 'docx'], sections: {assets: true, comparison: false}});
});

const plan = {asOf: '2026-12-10T08:00:00Z', periods: {auditDays: 365, evidenceDays: 365, logDays: 730}, selected: ['audits', 'evidence'], archiveSha256: 'cd'.repeat(32),
  classes: {audits: {class: 'audits', label: 'Tarmoq auditlari', days: 365, olderCount: 3, shownCount: 3, moreCount: 0, deletableCount: 2, blockedByHold: 1, needsWorkflowConfirmation: 1, workflowRecords: 4,
    retainedRunning: 0, retainedRecent: 5, retainedUndated: 0, items: [
      {id: 'AUD-1', finishedAt: '2025-01-01T00:00:00Z', scope: '192.0.2.0/24', findingCount: 3, workflowCount: 4, legalHold: false, blocked: null},
      {id: 'AUD-2', finishedAt: '2025-01-02T00:00:00Z', scope: '192.0.2.0/24', findingCount: 1, workflowCount: 0, legalHold: true, blocked: 'legal_hold'}]},
    evidence: {class: 'evidence', label: 'Import qilingan dalillar', days: 365, olderCount: 0, shownCount: 0, moreCount: 0, deletableCount: 0, blockedByHold: 0, needsWorkflowConfirmation: 0, workflowRecords: 0,
      retainedRunning: 0, retainedRecent: 0, retainedUndated: 0, items: []}},
  logs: {days: 730, eventCount: 900, olderCount: 12, note: 'Jurnal yozuvlari o‘chirilmaydi.'}};

test('SET-19: the dry-run says nothing was deleted, names legal holds and workflow records, and the log is never deletable', () => {
  const html = panels.retentionPlanView(plan, {});
  inside(html, 'hech narsa o‘chirilmadi');
  inside(html, 'AUD-1');
  inside(html, 'Ushlab turilgan');
  inside(html, 'Yuridik ushlab turilgan');
  inside(html, 'Jurnal yozuvlari o‘chirilmaydi.');
  inside(html, 'name="retentionWorkflow"');
  inside(html, 'id="retentionBlockers"');
  outside(html, 'name="retentionLogs"');
});

test('SET-19: deleting stays blocked until archive-or-explicit-skip, workflow and final confirmations are all given', () => {
  assert.equal(SP.retentionBlockers(null, {}).length, 1);
  assert.deepEqual(Array.from(SP.retentionBlockers(plan, {})), ['Arxiv faylini oling yoki «arxivsiz o‘chirish»ni tanlang.', 'Topilma jarayoni yozuvlari ham o‘chirilishini tasdiqlang.', 'O‘chirishni tasdiqlang.']);
  assert.deepEqual(Array.from(SP.retentionBlockers(plan, {archived: true, confirmWorkflow: true, confirmed: true})), []);
  assert.deepEqual(Array.from(SP.retentionBlockers(plan, {withoutArchive: true, confirmWorkflow: true, confirmed: true})), []);
  assert.equal(SP.retentionBlockers(plan, {archived: true, confirmed: true}).length, 1, 'workflow records need their own confirmation');
  const empty = {...plan, classes: {audits: {...plan.classes.audits, deletableCount: 0, needsWorkflowConfirmation: 0}}};
  assert.ok(Array.from(SP.retentionBlockers(empty, {withoutArchive: true, confirmed: true})).includes('O‘chiriladigan audit yo‘q.'));
  const html = panels.retentionPlanView(plan, {archived: true, archiveSha256: plan.archiveSha256, confirmWorkflow: true, confirmed: true});
  inside(html, 'Arxiv olindi');
  inside(html, 'id="retentionBlockers" class="runtime-list runtime-blockers" aria-live="polite" hidden');
});

test('SET-19: the apply body binds the archive to the plan, or says plainly that there is none', () => {
  const withArchive = SP.retentionApplyBody(plan, {confirmed: true, archived: true, archiveSha256: plan.archiveSha256, confirmWorkflow: true});
  assert.equal(withArchive.archiveSha256, plan.archiveSha256);
  assert.equal(withArchive.withoutArchive, undefined);
  assert.deepEqual(Array.from(withArchive.classes), ['audits', 'evidence']);
  assert.equal(withArchive.auditDays, 365);
  const without = SP.retentionApplyBody(plan, {confirmed: true, withoutArchive: true});
  assert.equal(without.archiveSha256, undefined);
  assert.equal(without.withoutArchive, true);
  assert.equal(without.confirmWorkflow, false);
  const unconfirmed = SP.retentionApplyBody(plan, {});
  assert.equal(unconfirmed.confirmed, false);
  assert.equal(unconfirmed.withoutArchive, false);
});

test('SET-19: periods, holds and the hold form are shown for the administrator only', () => {
  const model = {periods: {auditDays: 365, evidenceDays: 400, logDays: 730}, holds: [{auditId: 'AUD-9', reason: 'tergov', by: 'admin', at: '2026-12-01T00:00:00Z'}], audits: [{id: 'AUD-9', scope: 'x'}, {id: 'AUD-8', scope: '192.0.2.0/24', finishedAt: '2026-11-01'}], admin: true};
  const html = panels.retentionPanel(model);
  inside(html, 'id="retentionEvidenceDays" name="retentionEvidenceDays" value="400"');
  inside(html, 'AUD-9');
  inside(html, 'data-real-action="hold-release"');
  inside(html, 'AUD-8 ·');
  assert.ok(!/<option value="AUD-9"/.test(html), 'an audit that is already held cannot be held twice');
  inside(html, 'Jurnal o‘chirilmaydi');
  const viewer = panels.retentionPanel({...model, admin: false});
  outside(viewer, 'data-real-action="hold-release"');
  outside(viewer, 'data-real-form="hold-set"');
});

test('SET-19: a released legal hold is history only: no release button, and the audit can be held again', () => {
  const holds = [{auditId: 'AUD-A', reason: 'tergov', by: 'admin', at: '2026-12-01T00:00:00Z', releasedAt: null},
                 {auditId: 'AUD-B', reason: 'eski tergov', by: 'admin', at: '2026-11-01T00:00:00Z', releasedAt: '2026-11-20T00:00:00Z', releasedBy: 'boshqa-admin', releaseReason: 'yopildi'}];
  const audits = [{id: 'AUD-A', scope: 'a'}, {id: 'AUD-B', scope: 'b', finishedAt: '2026-10-01'}, {id: 'AUD-C', scope: 'c', finishedAt: '2026-10-02'}];
  const html = panels.retentionPanel({periods: {auditDays: 365, evidenceDays: 400, logDays: 730}, holds, audits, admin: true});
  assert.equal((html.match(/data-real-action="hold-release"/g) || []).length, 1, 'only the active hold can be released');
  inside(html, 'data-real-action="hold-release" data-id="AUD-A"');
  outside(html, 'hold-release" data-id="AUD-B"');
  inside(html, 'Olib tashlangan ushlab turishlar');
  inside(html, 'boshqa-admin');
  inside(html, 'endi himoyalanmagan');
  assert.ok(!/<option value="AUD-A"/.test(html), 'an actively held audit cannot be held twice');
  assert.ok(/<option value="AUD-B"/.test(html), 'a released audit can be held again');
  assert.ok(/<option value="AUD-C"/.test(html));
  const onlyReleased = panels.retentionPanel({periods: {auditDays: 365, evidenceDays: 400, logDays: 730}, holds: [holds[1]], audits, admin: true});
  inside(onlyReleased, 'Ushlab turilgan audit yo‘q.');
  outside(onlyReleased, 'data-real-action="hold-release"');
  const viewer = panels.retentionPanel({periods: {auditDays: 365, evidenceDays: 400, logDays: 730}, holds, audits, admin: false});
  outside(viewer, 'data-real-action="hold-release"');
  const none = panels.retentionPanel({periods: {auditDays: 365, evidenceDays: 400, logDays: 730}, holds: [holds[0]], audits, admin: true});
  outside(none, 'Olib tashlangan ushlab turishlar');
});

const license = (changes = {}) => ({state: 'valid', valid: true, label: 'Litsenziya amalda', message: 'Imzo tekshirildi.', holder: 'Namuna Bank', licenseId: 'lic-1', issuedAt: '2026-01-01T00:00:00Z',
  expiresAt: '2027-01-01T00:00:00Z', daysLeft: 22, features: ['audit'], deviceBound: true, sha256: 'ef'.repeat(32), offline: 'Tarmoqqa chiqilmaydi.',
  limits: {ipLimit: null, auditLimit: null, text: 'Litsenziya IP yoki auditlar soniga chegara qo‘ymaydi.', technical: {maxHosts: 65536, concurrency: 64}},
  behaviour: {text: 'Tarix va eksport doim ochiq.'}, ...changes});

test('SET-21: a valid licence shows holder, expiry, features and limits without inventing a count limit', () => {
  const html = panels.licensePanel(license());
  for (const text of ['Namuna Bank', '01.01.2027'.slice(0, 0) + '2027-01-01', '22 kun qoldi', 'audit', 'Litsenziya chegara qo‘ymaydi', '65536', '64 parallel', 'Tarix va eksport doim ochiq', 'Tarmoqqa chiqilmaydi.']) inside(html, text);
  inside(html, 'Ha');
});

test('SET-21: expired, tampered and wrong-holder licences say so in Uzbek and tampered content stays hidden', () => {
  const expired = panels.licensePanel(license({state: 'expired', valid: false, label: 'Litsenziya muddati tugagan', message: 'Muddati tugagan.', daysLeft: -3}));
  inside(expired, 'runtime-banner error');
  inside(expired, '3 kun oldin tugagan');
  inside(expired, 'Namuna Bank');
  const tampered = panels.licensePanel(license({state: 'invalid', valid: false, label: 'Litsenziya yaroqsiz', message: 'Imzo tasdiqlanmadi.', holder: null, licenseId: null, issuedAt: null, expiresAt: null, daysLeft: null, features: null, deviceBound: null}));
  inside(tampered, 'Imzo tasdiqlanmadi.');
  outside(tampered, 'Namuna Bank');
  outside(tampered, 'Litsenziya egasi');
  const expiring = panels.licensePanel(license({state: 'expiring', label: 'Litsenziya amalda, muddati yaqin', message: '22 kun qoldi.'}));
  inside(expiring, 'runtime-banner warn');
  inside(panels.licensePanel(null), 'olinmadi');
  inside(panels.licensePanel({}), 'olinmadi');
});

test('SET-09: versions list author, date, reason, source and offers diff for each and restore for old ones to the administrator', () => {
  const items = [{version: 3, at: '2026-12-09T10:00:00Z', by: 'admin', reason: 'muddat qisqartirildi', changeCount: 2, current: true, source: {type: 'manual'}},
                 {version: 2, at: '2026-12-01T10:00:00Z', by: 'admin', reason: null, changeCount: 5, source: {type: 'baseline', title: 'Windows', version: '1.0'}},
                 {version: 1, at: null, by: null, reason: null, changeCount: 0, source: {type: 'legacy'}, legacy: true}];
  const html = panels.versionsPanel({items, admin: true});
  for (const text of ['muddat qisqartirildi', '2026-12-09 10:00', 'Andoza: Windows 1.0', 'Versiyalar yozilishidan oldin saqlangan', 'noma’lum']) inside(html, text);
  const section = panels.versionsPanel({items: [{version: 4, by: 'admin', reason: 'x', changeCount: 1, current: true, source: {type: 'section', section: 'riskSettings', sectionLabel: 'Xavf dvigateli sozlamalari'}}], admin: true});
  inside(section, 'Bo‘lim: Xavf dvigateli sozlamalari');
  outside(section, 'riskSettings');
  inside(html, 'data-older="2" data-newer="3"');
  inside(html, 'data-real-action="policy-view" data-version="1"');
  inside(html, 'data-real-action="policy-restore" data-version="2"');
  assert.ok(!/policy-restore" data-version="3"/.test(html), 'the current version is not restored onto itself');
  outside(panels.versionsPanel({items, admin: false}), 'policy-restore');
});

test('SET-09: the diff names fields, kinds and both values; the first version says there is nothing to compare', () => {
  const diff = {from: {version: 2, at: '2026-12-01T10:00:00Z'}, to: {version: 3, at: '2026-12-09T10:00:00Z', reason: 'muddat'},
    changes: [{path: 'remediationDays.Kritik', sectionLabel: 'Tuzatish muddatlari', change: 'changed', before: 7, after: 3}, {path: 'webAccess.allowedPorts', change: 'added', before: null, after: [443]}]};
  const html = panels.diffView(diff);
  for (const text of ['remediationDays.Kritik', 'O‘zgardi', 'Qo‘shildi', '[443]', 'Tuzatish muddatlari', 'muddat']) inside(html, text);
  inside(panels.diffView({from: {version: 1}, to: {version: 1}, changes: []}), 'oldingi versiya yo‘q');
  inside(panels.diffView({from: {version: 1}, to: {version: 2}, changes: []}), 'farq yo‘q');
  inside(panels.restoreForm('2'), 'yangi versiya');
  inside(panels.restoreForm('2'), 'minlength="5"');
});

test('SET-09: a list change shows the removed entries under «Oldin» and the added ones under «Keyin», one per line, and says when it was cut', () => {
  const diff = {from: {version: 4, at: '2026-12-01T10:00:00Z'}, to: {version: 5, at: '2026-12-09T10:00:00Z'}, changeCount: 6,
    changes: [{path: 'softwareLists.entries', sectionLabel: 'Dasturlar ro‘yxatlari', change: 'changed', addedCount: 2, removedCount: 1,
               added: ['{"list":"prohibited","name":"UltraVNC"}', '{"list":"special","name":"TeamViewer"}'], removed: ['{"list":"allowed","name":"7-Zip"}']},
              {path: 'webAccess.allowedPorts', change: 'changed', addedCount: 1, removedCount: 0, added: [8443], removed: []},
              {path: 'serviceAllowlist.cut', change: 'changed', addedCount: 53, removedCount: 0, added: ['a', 'b'], removed: []},
              {path: 'zones', change: 'changed', before: '3 ta yozuv', after: '3 ta yozuv (tartibi o‘zgargan)'},
              {path: 'windowsPolicy.newKey', change: 'added', before: null, after: 14}, {path: 'windowsPolicy.oldKey', change: 'removed', before: 'x', after: null}]};
  const html = panels.diffView(diff);
  const rows = html.split('<tr>').slice(1);
  const cells = row => row.split('<td>').slice(1).map(cell => cell.replace(/<\/td>.*$/s, ''));
  const [software, ports, cut, reorder, added, removed] = rows.map(cells);
  assert.ok(software[1].includes('Ro‘yxat o‘zgardi') && software[1].includes('Qo‘shildi: 2') && software[1].includes('olib tashlandi: 1'), software[1]);
  assert.ok(software[2].includes('7-Zip') && !software[2].includes('UltraVNC'), 'removed entries are under Oldin: ' + software[2]);
  assert.ok(software[3].includes('UltraVNC') && software[3].includes('TeamViewer') && software[3].includes('<br>') && !software[3].includes('7-Zip'), 'added entries are under Keyin, one per line: ' + software[3]);
  assert.equal(ports[2], '—', 'nothing was removed from the port list');
  assert.ok(ports[3].includes('8443'), 'a list of numbers is shown too: ' + ports[3]);
  assert.ok(cut[3].includes('va yana 51 ta yozuv'), 'the 51 entries that were not listed are counted, not hidden: ' + cut[3]);
  assert.ok(reorder[1].includes('O‘zgardi') && reorder[3].includes('tartibi o‘zgargan'), 'a reorder keeps the before/after text');
  assert.ok(added[1].includes('Qo‘shildi') && added[3].includes('14') && added[2] === '—');
  assert.ok(removed[1].includes('Olib tashlandi') && removed[2].includes('x') && removed[3] === '—');
  outside(html, 'o‘zgarish bor');  // all six of six changes are shown
  assert.ok(!/O‘zgardi<\/td><td>—<\/td><td>—/.test(html), 'a list change is never an empty «— —» row');
  const cutChanges = panels.diffView({from: {version: 1}, to: {version: 2}, changeCount: 340, changes: diff.changes.slice(0, 2)});
  inside(cutChanges, 'Jami 340 ta o‘zgarish bor, birinchi 2 tasi ko‘rsatilgan');
  const onlyCounts = panels.diffView({from: {version: 1}, to: {version: 2}, changes: [{path: 'l', change: 'changed', addedCount: 4, removedCount: 0, added: [], removed: []}]});
  inside(onlyCounts, '4 ta yozuv (ro‘yxat qisqartirilgan)');
});

test('SET-09: an old version can be read whole: every section with its name, long values cut, nothing editable, hostile text escaped', () => {
  const record = {version: 2, at: '2026-12-01T10:00:00Z', by: 'admin', reason: 'muddat', sha256: 'a'.repeat(64),
    policy: {version: 2, windowsPolicy: {passwordMinLength: 12}, notes: '<img src=x onerror=alert(1)>', riskSettings: {epssStaleAfterDays: 30}, long: 'x'.repeat(4000)}};
  const html = panels.versionView(record, {windowsPolicy: 'Windows siyosati', riskSettings: 'Xavf dvigateli sozlamalari'});
  for (const text of ['Versiya <strong>2</strong>', '2026-12-01 10:00', 'Windows siyosati', 'Xavf dvigateli sozlamalari', '{&quot;passwordMinLength&quot;:12}', 'qisqartirildi', 'SHA-256: <code>']) inside(html, text);
  outside(html, '<img');
  outside(html, '<input');
  outside(html, 'x'.repeat(1600));
  inside(panels.versionView({version: 1, policy: {}}, null), 'versiyada mazmun yo‘q');
  inside(panels.versionView(null, null), 'Versiya');
});

const baseline = {id: 'windows', title: 'Windows andozasi', summary: 'Boshlang‘ich chegaralar.', notice: 'CIS sertifikati emas.', platform: 'Windows', version: '1.0', date: '2026-12-09', fieldCount: 9};
const preview = {mode: 'fill_missing', willChange: true, counts: {add: 2, keep: 1}, rows: [{path: 'windowsPolicy.passwordMinLength', sectionLabel: 'Windows siyosati', current: null, baseline: 14, action: 'add', why: 'Uzunroq parol'}, {path: 'windowsPolicy.lockout', current: 5, baseline: 10, action: 'keep', why: null}]};

test('SET-10: baselines are described as starting points, never as certified, and preview rows say what would happen', () => {
  const html = panels.baselinesPanel({items: [baseline], problems: []});
  inside(html, 'CIS sertifikati emas');
  inside(html, 'data-real-action="baseline-open" data-id="windows"');
  const view = panels.baselinePreview(baseline, preview, [{id: 'fill_missing', label: 'Faqat yo‘q maydonlarni to‘ldirish'}, {id: 'replace_fields', label: 'Almashtirish'}], true);
  for (const text of ['CIS sertifikati emas.', 'windowsPolicy.passwordMinLength', 'Qo‘shiladi', 'Joriysi saqlanadi', 'Windows siyosati', 'Uzunroq parol', 'Yangi versiya sifatida qo‘llash']) inside(view, text);
  inside(view, '<option value="fill_missing" selected>');
  const same = panels.baselinePreview(baseline, {...preview, willChange: false, rows: [], counts: {}}, [], true);
  inside(same, 'allaqachon mos');
  outside(same, 'Yangi versiya sifatida qo‘llash');
  outside(panels.baselinePreview(baseline, preview, [], false), 'Yangi versiya sifatida qo‘llash');
});

const riskView = {effective: {epssStaleAfterDays: 30, epssBands: {veryHigh: 0.5, high: 0.1, medium: 0.01}, defaultLikelihood: 'O‘rta', exposureSteps: 1, mitigationSteps: 1, criticalityDefaults: {server: 3}},
  fields: [{field: 'epssStaleAfterDays', help: 'Eskirish.', min: 1, max: 365, default: 30}, {field: 'defaultLikelihood', help: 'Ehtimol.', choices: ['O‘rta', 'Yuqori'], default: 'O‘rta'}], policyVersion: 5, note: 'Formula o‘zgarmaydi.'};
const categories = ['server', 'workstation'];

test('SET-13: the risk form shows the effective numbers with ranges and never offers a likelihood below the default', () => {
  const html = panels.riskPanel(riskView, categories, {server: 'Serverlar', workstation: 'Ish stansiyalari'}, true);
  inside(html, 'id="riskStaleDays" name="riskStaleDays" value="30" type="number" required min="1" max="365"');
  inside(html, 'value="0.5"');
  inside(html, '<option value="O‘rta" selected>');
  assert.ok(!html.includes('<option value="Past"'), 'Past is not offered as the no-data likelihood');
  inside(html, '<option value="3" selected>Yuqori</option>');
  inside(html, 'Siyosat versiyasi: 5');
  inside(panels.riskPanel(riskView, categories, {}, false), '<fieldset disabled>');
});

test('SET-13: form values become the settings object with unset categories left out', () => {
  const body = SP.collectRisk({riskStaleDays: '45', riskBandVeryHigh: '0.6', riskBandHigh: '0.2', riskBandMedium: '0.02', riskLikelihood: 'Yuqori', riskExposure: '2', riskMitigation: '0', 'riskCriticality-server': '4', 'riskCriticality-workstation': ''}, categories);
  assert.deepEqual(JSON.parse(JSON.stringify(body)), {epssStaleAfterDays: 45, epssBands: {veryHigh: 0.6, high: 0.2, medium: 0.02}, defaultLikelihood: 'Yuqori', exposureSteps: 2, mitigationSteps: 0, criticalityDefaults: {server: 4}});
});

const software = {value: {mode: 'deny_only', entries: [
  {id: 'pro-torrent', list: 'prohibited', name: 'uTorrent', platform: 'windows', reason: 'taqiqlangan', owner: 'Aliyev'},
  {id: 'spe-tool', list: 'special', name: 'Wireshark', platform: 'any', reason: 'tarmoq guruhi', owner: 'Valiyev', expiresAt: '2026-01-01', devices: ['192.0.2.5']},
  {id: 'all-office', list: 'allowed', name: 'Office', platform: 'any'}]},
  summary: {text: '3 ta yozuv.'}, listLabels: {allowed: 'Ruxsat etilgan', prohibited: 'Taqiqlangan', special: 'Maxsus ruxsatli'}, modeLabels: {deny_only: 'Faqat taqiqlanganlar', allow_list: 'Ro‘yxatdan tashqari hammasi'}, now: '2026-12-10T00:00:00Z'};

test('SET-11: three lists, owner and expiry visible, an expired special permission is marked, nothing is shown as allowed by omission', () => {
  const html = panels.softwarePanel(software, true);
  for (const text of ['Taqiqlangan (1)', 'Ruxsat etilgan (1)', 'Maxsus ruxsatli (1)', 'uTorrent', 'Mas’ul: Aliyev', 'Muddati tugagan', '192.0.2.5', 'Ro‘yxatda yo‘q dastur ruxsatli hisoblanmaydi.']) inside(html, text);
  inside(html, 'data-real-action="software-remove" data-id="pro-torrent"');
  inside(html, '<option value="deny_only" selected>');
  const viewer = panels.softwarePanel(software, false);
  outside(viewer, 'software-remove');
  outside(viewer, 'software-add');
  inside(viewer, '<fieldset disabled>');
});

test('SET-11: a new entry gets a readable unique identifier and the special-only fields only for special permissions', () => {
  const first = SP.softwareEntry({softwareList: 'prohibited', softwareName: ' Sinov Dasturi ', softwarePlatform: 'linux', softwareReason: 'sabab bor', softwareExpires: '2027-01-01'}, []);
  assert.equal(first.id, 'pro-sinov-dasturi');
  assert.equal(first.name, 'Sinov Dasturi');
  assert.equal(first.expiresAt, undefined, 'expiry is only for special permissions');
  const second = SP.softwareEntry({softwareList: 'prohibited', softwareName: 'Sinov Dasturi', softwareReason: 'yana'}, [first]);
  assert.equal(second.id, 'pro-sinov-dasturi-2');
  const special = SP.softwareEntry({softwareList: 'special', softwareName: 'Tool', softwareOwner: 'A', softwareReason: 'sabab', softwareExpires: '2027-03-01', softwareDevices: '192.0.2.5\n192.0.2.6, host-a'}, []);
  assert.equal(special.list, 'special');
  assert.equal(special.expiresAt, '2027-03-01');
  assert.deepEqual(Array.from(special.devices), ['192.0.2.5', '192.0.2.6', 'host-a']);
  assert.equal(SP.softwareEntry({softwareList: 'allowed', softwareName: '???'}, []).id, 'all-dastur');
  const form = panels.softwareForm(software);
  inside(form, 'id="softwareSpecial" hidden');
  inside(form, 'data-real-change="software-list"');
  // The backend matches the whole name, or the beginning when the pattern ends in one «*»: the hint must say exactly that, never "a part of the name".
  inside(form, 'To‘liq nom; boshi bo‘yicha: «TeamViewer*».');
  inside(form, '«TeamViewer*»');
  outside(form, 'bir qismi ham mos keladi');
  outside(form, 'belgisi ishlatilmaydi');
});

test('SET-12: exceptions show object, reason, owner, expiry and state; only active ones can be revoked, only by who may', () => {
  const items = [{id: 'e1', object: {checkId: 'WIN-POLICY-SOFTWARE-DENIED', device: '192.0.2.5', port: 445}, reason: 'biznes qarori', owner: 'Aliyev', expiresAt: '2027-06-30', state: 'active', stateLabel: 'Amalda', createdBy: 'admin', createdAt: '2026-12-09T00:00:00Z'},
                 {id: 'e2', object: {checkId: 'NET-1', device: '*'}, reason: 'eski', owner: 'Valiyev', expiresAt: '2026-01-01', state: 'expired', stateLabel: 'Muddati tugagan', createdBy: 'admin'},
                 {id: 'e3', object: {checkId: 'NET-2', device: '*'}, reason: 'bekor', owner: 'V', expiresAt: '2027-01-01', state: 'revoked', stateLabel: 'Bekor qilingan', revokeReason: 'kerak emas', createdBy: 'admin'}];
  const html = panels.exceptionsPanel({items, admin: true, canRevoke: true});
  for (const text of ['WIN-POLICY-SOFTWARE-DENIED', 'port 445', 'biznes qarori', 'Aliyev', '2027-06-30', 'Amalda', 'Muddati tugagan', 'Bekor qilingan', 'kerak emas', 'qo‘llanishdan to‘xtaydi']) inside(html, text);
  inside(html, 'data-real-action="exception-revoke" data-id="e1"');
  assert.ok(!html.includes('exception-revoke" data-id="e2"') && !html.includes('exception-revoke" data-id="e3"'));
  outside(panels.exceptionsPanel({items, admin: false, canRevoke: false}), 'exception-add');
  inside(panels.exceptionsPanel({items: [], admin: true, canRevoke: true}), 'Istisno qo‘shilmagan');
  const form = panels.exceptionForm({maxDays: 730});
  for (const text of ['Ko‘pi bilan 730 kun.', 'id="exceptionCheck"', 'id="exceptionOwner"', 'id="exceptionExpires"', 'minlength="5"']) inside(form, text);
  inside(panels.revokeForm('e1'), 'data-id="e1"');
  inside(panels.holdReleaseForm('AUD-1'), 'AUD-1');
});

test('every text that reaches the page is escaped', () => {
  const hostile = '<img src=x onerror=alert(1)>';
  const bundle = [
    panels.versionsPanel({items: [{version: 1, by: hostile, reason: hostile, source: {type: 'manual'}, changeCount: 0, current: true}], admin: true}),
    panels.exceptionsPanel({items: [{id: 'e', object: {checkId: hostile, device: hostile}, reason: hostile, owner: hostile, expiresAt: hostile, state: 'active', stateLabel: hostile, createdBy: hostile}], admin: true, canRevoke: true}),
    panels.softwarePanel({value: {mode: 'deny_only', entries: [{id: 'x', list: 'prohibited', name: hostile, publisher: hostile, reason: hostile, owner: hostile, platform: 'any'}]}, listLabels: {prohibited: 'T'}, modeLabels: {}}, true),
    panels.credentialTestResult({...probeResult, target: hostile, failure: {label: hostile, cause: hostile, advice: hostile}, credential: {name: hostile}}),
    panels.licensePanel(license({holder: hostile, label: hostile, message: hostile})),
    panels.diffView({from: {version: 1}, to: {version: 2, reason: hostile}, changes: [{path: hostile, change: 'changed', before: hostile, after: hostile}, {path: hostile, change: 'changed', addedCount: 1, removedCount: 1, added: [hostile], removed: [hostile]}]}),
    panels.retentionPlanView({...plan, classes: {audits: {...plan.classes.audits, items: [{id: hostile, scope: hostile, finishedAt: hostile, findingCount: 0, workflowCount: 0}]}}}, {}),
    panels.templatePanel({template: {...template, organizationName: hostile}, catalogue, logoStored: false, admin: true})];
  for (const html of bundle) assert.ok(!html.includes('<img src=x'), 'unescaped markup: ' + html.slice(html.indexOf('<img'), html.indexOf('<img') + 60));
});

test('SET-17: a file over the limit is refused with a limit the operator can read (256 KiB must not read as «0 MB»)', async () => {
  const client = await readFile(new URL('../src/backend-client.js', import.meta.url), 'utf8');
  const window = {};
  vm.runInNewContext(client, {window, URL, FileReader: function () {}});
  const refuse = async (size, limit) => {
    try { await window.ARKONBackend.readFile({size, name: 'logo.png'}, limit); } catch (error) { return error.message; }
    return null;
  };
  const small = await refuse(300 * 1024, 256 * 1024);
  assert.ok(small.includes('ko‘pi bilan 256 KB'), small);
  assert.ok(!small.includes('0 MB'), small);
  const big = await refuse(130 * 1024 * 1024, 128 * 1024 * 1024);
  assert.ok(big.includes('ko‘pi bilan 128 MB'), big);
  assert.ok((await refuse(0, 256 * 1024)).includes('bo‘sh'), 'an empty file is refused too');
});
