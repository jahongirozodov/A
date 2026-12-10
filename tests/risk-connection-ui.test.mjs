import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import vm from 'node:vm';

// Risk (RISK-01…16) and connection (CON-02…09) panels of src/desktop-runtime.js.
// The block is cut out by its markers and evaluated without a DOM; the helpers it needs are the runtime's own one-line helpers
// or small recorders. Nothing here touches the network, and every number shown comes from the fixtures below, never from the browser.
const source = await readFile(new URL('../src/desktop-runtime.js', import.meta.url), 'utf8');
const css = await readFile(new URL('../src/desktop-runtime.css', import.meta.url), 'utf8');
const built = await readFile(new URL('../index.html', import.meta.url), 'utf8');
const begin = source.indexOf('  // ---- Risk (RISK-01…16) and connection (CON-02…09) panels.');
const end = source.indexOf('  function showDevice(device, auditId, trigger) {');
assert.ok(begin > 0 && end > begin, 'the risk and connection block is present');
const block = source.slice(begin, end);
const oneLine = name => {
  const match = source.match(new RegExp('^  function ' + name + '\\(.*$', 'm'));
  assert.ok(match, name + ' exists');
  return match[0];
};
const helpers = ['esc', 'list', 'attr', 'options', 'field', 'input', 'select', 'textarea', 'button', 'isRequired', 'localInputDate', 'shortHash', 'formButtons'].map(oneLine).join('\n');

function sandbox(role = 'admin') {
  const calls = [];
  const context = vm.createContext({
    calls, role, encodeURIComponent, Promise, Date, Object, Array, Number, String, JSON, Math, Event: class {},
    FormData: class { constructor(form) { this.map = form.values; } get(key) { const v = this.map[key]; return Array.isArray(v) ? v[0] ?? null : v ?? null; } has(key) { return key in this.map; } getAll(key) { const v = this.map[key]; return v === undefined ? [] : Array.isArray(v) ? v : [v]; } },
  });
  const stubs = `
    var S = {snapshot: {auditId: 'audit-1'}, selectedId: 'audit-1'};
    var enc = encodeURIComponent;
    var checkNames = {permission_denied: 'Ruxsat yetarli emas', error: 'Xatolik'};
    function glyph(name) { return ''; }
    function canWrite() { return role !== 'viewer'; }
    function isAdmin() { return role === 'admin'; }
    function date(value) { var d = new Date(value); return isNaN(d) ? String(value) : String(d.getUTCDate()).padStart(2, '0') + '.' + String(d.getUTCMonth() + 1).padStart(2, '0') + '.' + d.getUTCFullYear() + ' 00:00'; }
    function severity(value) { return '<span class="severity">' + esc(value) + '</span>'; }
    function status(value, names) { return '<span class="status-badge">' + esc((names || {})[value] || value) + '</span>'; }
    function table(headers, rows, emptyMessage) { return '<table data-headers="' + esc(headers.map(function (h) { return Array.isArray(h) ? h[0] : h; }).join('|')) + '">' + (rows.length ? rows.map(function (r) { return '<tr>' + r.map(function (c) { return '<td>' + c + '</td>'; }).join('') + '</tr>'; }).join('') : '<tr><td class="empty">' + esc(emptyMessage || 'Yozuv topilmadi.') + '</td></tr>') + '</table>'; }
    function banner(message, kind) { return '<div class="runtime-banner ' + esc(kind || '') + '">' + esc(message) + '</div>'; }
    function notify(message) { calls.push(['notify', message]); }
    function closeDialog() { calls.push(['close']); }
    function setDialog(title, html) { calls.push(['dialog', title, html]); }
    function decorateForms() {}
    function el() { return null; }
    var api = {
      get: function (path) { calls.push(['get', path]); return Promise.resolve({}); },
      put: function (path, body) { calls.push(['put', path, body]); return Promise.resolve({}); },
      post: function (path, body) { calls.push(['post', path, body]); return Promise.resolve({version: 2}); }
    };
  `;
  vm.runInContext(stubs + helpers + block + `
    function loadRiskRegister() { calls.push(['reload-register']); return Promise.resolve(); }
    this.api2 = {riskSvg, riskChartBox, riskChartInner, riskCharts, connectionCard, connectionPanel, connectionNote, connectionSettings, riskFactorTable, riskFactorsHtml,
      riskLevelCell, riskAssetForm, riskRegisterHtml, riskFormulaHtml, mitigationForm, mitigationTable, saveRiskAsset, saveMitigation, privilegeBadge, failureBanner,
      windowsConnectionFields, sshConnectionFields, riskSuggestionHtml, riskRegisterShell, riskPoints};`, context);
  return context;
}

const counts = (c, h, m, l) => ({ 'Kritik': c, 'Yuqori': h, 'O‘rta': m, 'Past': l });
const point = (auditId, at, c, extra = {}) => ({ auditId, at, counts: c, highest: 'Yuqori', algorithm: 'arkon-matrix-2.0', partial: false, provisional: false, mitigated: 0, ...extra });
const history = {
  series: {
    live: [point('a1', '2026-01-10T08:00:00Z', counts(0, 2, 1, 0)), point('a2', '2026-02-10T08:00:00Z', counts(1, 3, 1, 0), { partial: true }), point('a3', '2026-03-10T08:00:00Z', counts(0, 1, 1, 1))],
    import: [point('i1', '2026-02-20T08:00:00Z', counts(0, 0, 2, 0))], offline_config: []
  },
  devices: [{ assetId: 'asset-1', ip: '192.0.2.4', name: 'host-1', origins: { live: [point('a1', '2026-01-10T08:00:00Z', counts(0, 2, 1, 0)), point('a3', '2026-03-10T08:00:00Z', counts(0, 1, 1, 1))], import: [], offline_config: [] } }],
  note: 'Tarix saqlangan audit snapshotlaridagi baholardan olinadi.'
};

test('the credential form offers only the allowed Windows methods, Negotiate checked, and never Basic, Digest, CredSSP or HTTP', () => {
  for (const text of [source, built]) {
    assert.match(text, /name="credentialMethod" value="kerberos"/);
    assert.match(text, /name="credentialMethod" value="negotiate" checked/);
    assert.match(text, /name="credentialMethod" value="ntlm"/);
    assert.match(text, /name="credentialSshMethod" value="publickey"/);
    assert.match(text, /name="credentialSshMethod" value="password"/);
  }
  const html = sandbox().api2.windowsConnectionFields();
  const refused = /value="(basic|digest|credssp|http|ldap|anonymous|keyboard-interactive|agent|none)"/;
  assert.doesNotMatch(html, refused);
  assert.doesNotMatch(sandbox().api2.sshConnectionFields(), refused);
  assert.match(html, /Basic, Digest, CredSSP va shifrlanmagan HTTP hech qachon ishlatilmaydi/);
  assert.match(sandbox().api2.sshConnectionFields(), /Klaviatura-interaktiv, SSH agent va autentifikatsiyasiz kirish hech qachon ishlatilmaydi/);
  assert.match(source, /Active Directory hisobi har doim domen hisobi bo‘lib, tekshirilgan LDAPS orqali ulanadi/);
});

test('the saved account sends the allowed methods, HTTPS only for Windows and the account type only when chosen', () => {
  const { connectionSettings } = sandbox().api2;
  const FD = sandbox();
  const make = values => new FD.FormData({ values });
  const windows = {};
  connectionSettings(make({ credentialMethod: ['kerberos', 'negotiate'], credentialWinAccountType: 'domain' }), 'windows', windows, { password: 'x', privateKey: '' });
  assert.deepEqual(JSON.parse(JSON.stringify(windows)), { allowedMethods: ['kerberos', 'negotiate'], transport: 'https', accountType: 'domain' });
  const plain = {};
  connectionSettings(make({ credentialMethod: ['ntlm'], credentialWinAccountType: '' }), 'windows', plain, { password: 'x', privateKey: '' });
  assert.deepEqual(JSON.parse(JSON.stringify(plain)), { allowedMethods: ['ntlm'], transport: 'https' });
  assert.throws(() => connectionSettings(make({}), 'windows', {}, { password: 'x', privateKey: '' }), /Kamida bitta WinRM autentifikatsiya usulini belgilang/);
});

test('SSH methods are optional, and a method without its secret is refused before anything is saved', () => {
  const box = sandbox();
  const { connectionSettings } = box.api2;
  const make = values => new box.FormData({ values });
  const none = {};
  connectionSettings(make({}), 'ssh', none, { password: 'p', privateKey: '' });
  assert.deepEqual(JSON.parse(JSON.stringify(none)), {}, 'nothing chosen: the server applies its default (stored secrets only)');
  assert.throws(() => connectionSettings(make({ credentialSshMethod: ['publickey'] }), 'ssh', {}, { password: 'p', privateKey: '' }), /Ochiq kalit/);
  assert.throws(() => connectionSettings(make({ credentialSshMethod: ['password'] }), 'ssh', {}, { password: '', privateKey: 'KEY' }), /«Parol» usuli uchun parol kiriting/);
  const both = {};
  connectionSettings(make({ credentialSshMethod: ['publickey', 'password'], credentialSshAccountType: 'local' }), 'ssh', both, { password: 'p', privateKey: 'KEY' });
  assert.deepEqual(JSON.parse(JSON.stringify(both)), { allowedMethods: ['publickey', 'password'], accountType: 'local' });
  const ad = {};
  connectionSettings(make({ credentialMethod: ['kerberos'] }), 'ad', ad, { password: 'p', privateKey: '' });
  assert.deepEqual(JSON.parse(JSON.stringify(ad)), {}, 'an AD account carries no method choice');
});

test('the vault table names the allowed methods, the account type and the transport without any secret', () => {
  const { connectionNote } = sandbox().api2;
  assert.match(connectionNote({ kind: 'windows', allowedMethods: ['kerberos', 'ntlm'], accountType: 'local', password: 'must-not-print' }), /Usullar: Kerberos, NTLM · Lokal hisob · faqat HTTPS/);
  assert.doesNotMatch(connectionNote({ kind: 'windows', password: 'must-not-print' }), /must-not-print/);
  assert.match(connectionNote({ kind: 'windows' }), /Usul: Negotiate \(standart\)/);
  assert.match(connectionNote({ kind: 'ssh' }), /saqlangan maxfiy qiymatga mos/);
  assert.match(connectionNote({ kind: 'ad' }), /LDAPS · domen hisobi/);
  assert.equal(connectionNote({ kind: 'snmp' }), '');
});

const connected = {
  kind: 'windows', protocol: 'WinRM HTTPS · CIM', port: 5986, status: 'connected', method: 'negotiate', methodLabel: 'Negotiate (Kerberos yoki NTLM)', allowedMethods: ['negotiate', 'ntlm'],
  allowedByDefault: false, refusedMethods: [{ id: 'basic', reason: 'Basic: parol deyarli ochiq shaklda uzatiladi.' }], neverUsed: ['basic', 'credssp', 'digest', 'http'], noDowngrade: true,
  accountType: 'domain', accountTypeLabel: 'Domen hisobi', accountTypeSource: 'username_form', environment: { kind: 'domain', label: 'Domen a’zosi', name: 'example.local', controller: false },
  privilege: { level: 'limited', label: 'Cheklangan', text: '1 ta o‘qish huquq yetishmagani sabab rad etildi.', answered: 5, denied: 1, undecided: 0, note: 'Huquq oshirilmaydi.',
    affected: [{ id: 'WIN-HARD-09', title: 'Xavfsizlik siyosati', outcome: 'permission_denied', reason: 'Kirish rad etildi' }] },
  evidence: { sha256: 'a'.repeat(64) }, username: 'leaky-user', password: 'leaky-secret', privateKey: 'leaky-key'
};

test('the connection card shows the chosen method, account type, environment, privilege and the checks it limited, and never a user name or secret', () => {
  const html = sandbox().api2.connectionCard(connected);
  assert.match(html, /WinRM HTTPS · CIM/);
  assert.match(html, /port 5986/);
  assert.match(html, /Negotiate \(Kerberos yoki NTLM\)/);
  assert.match(html, /Negotiate \(Kerberos yoki NTLM\), NTLM/);
  assert.match(html, /basic, credssp, digest, http/);
  assert.match(html, /Domen hisobi · foydalanuvchi nomi shaklidan/);
  assert.match(html, /Domen a’zosi · example\.local/);
  assert.match(html, /status-badge paused">Cheklangan/);
  assert.match(html, /WIN-HARD-09/);
  assert.match(html, /huquq yetishmagani sabab rad etildi/);
  assert.match(html, /muvaffaqiyatsiz urinishdan keyin zaifroq usulga, boshqa hisobga yoki ikkinchi parolga o‘tilmaydi/);
  assert.match(html, /aaaaaaaaaaaa…/);
  assert.doesNotMatch(html, /leaky-/);
});

test('a failed connection shows the stored Uzbek label, cause and advice, and says so when the cause could not be determined', () => {
  const { connectionCard } = sandbox().api2;
  const failed = { kind: 'ssh', protocol: 'SSH', port: 22, status: 'failed', method: 'password', allowedMethods: ['password'], neverUsed: [], accountType: 'unknown', accountTypeSource: 'unresolved',
    failure: { code: 'host_key_mismatch', label: 'Host kaliti mos kelmadi', cause: 'Server kaliti known_hosts dagi kalitdan farq qiladi.', advice: 'Kalitni administrator bilan tekshiring.', determinable: true, stage: 'host_key', port: 22, observedBy: 'audit_tcp_probe' },
    privilege: { level: 'unknown', label: 'Noma’lum', text: 'Ulanish bajarilmadi, hech narsa o‘qilmadi: hisob huquqlari baholanmadi.', affected: [] } };
  const html = connectionCard(failed);
  assert.match(html, /runtime-banner error/);
  assert.match(html, /Host kaliti mos kelmadi/);
  assert.match(html, /Server kaliti known_hosts dagi kalitdan farq qiladi\./);
  assert.match(html, /Tavsiya:<\/em> Kalitni administrator bilan tekshiring\./);
  assert.match(html, /bosqich: host kaliti · port 22 · manba: audit paytidagi TCP tekshiruvi/);
  assert.doesNotMatch(html, /host_key|audit_tcp_probe/, 'no stored token is shown to the operator');
  const odd = connectionCard({ ...failed, failure: { ...failed.failure, stage: 'yangi_bosqich', observedBy: 'yangi_manba' } });
  assert.match(odd, /bosqich: noma’lum · port 22 · manba: noma’lum/);
  assert.doesNotMatch(odd, /yangi_bosqich|yangi_manba/);
  assert.doesNotMatch(html, /Sabab aniq aniqlanmadi/);
  const unknown = connectionCard({ ...failed, failure: { ...failed.failure, determinable: false, label: 'Sabab aniqlanmadi' } });
  assert.match(unknown, /Sabab aniq aniqlanmadi; taxmin qilinmaydi/);
  assert.match(html, /huquqni oshirishga urinmaydi|ARKON huquqni oshirishga urinmaydi/);
  assert.match(html, /status-badge stopped">Ulanmadi/);
});

test('a device without a connection record says why, and the panel keeps the no-downgrade rule visible', () => {
  const { connectionPanel } = sandbox().api2;
  const empty = connectionPanel({});
  assert.match(empty, /ulanish urinishi qayd etilmagan/);
  assert.match(empty, /zaifroq usulga, boshqa hisobga yoki himoyasi pasaytirilgan sozlamaga o‘tilmaydi/);
  assert.match(connectionPanel({ connections: [connected] }), /runtime-connection/);
});

test('the factor table lists every factor with its state and weight, including unknown ones that never lower the risk', () => {
  const { riskFactorTable, riskLevelCell } = sandbox().api2;
  const risk = { version: 'arkon-matrix-2.0', level: 'Yuqori', priority: 'P1', provisional: true, mitigated: true, unmitigatedLevel: 'Kritik', factors: [
    { id: 'severity', label: 'Texnik jiddiylik', state: 'used', mode: 'base', weight: 3, text: 'Topilma jiddiyligi: Yuqori.' },
    { id: 'epss', label: 'EPSS', state: 'stale', mode: 'set', weight: 0, text: 'EPSS qiymati 30 kundan eski: hisobga olinmadi.' },
    { id: 'exposure', label: 'Tarmoqqa ochiqlik', state: 'internet', mode: 'add', weight: 1, text: 'Operator belgilagan.' },
    { id: 'mitigation', label: 'Tasdiqlangan himoya chorasi', state: 'active', mode: 'add', weight: -1, text: 'Amalda.' }] };
  const html = riskFactorTable(risk);
  assert.match(html, /Eskirgan \(hisobga olinmadi\)/);
  assert.match(html, /<td>\+1<\/td>/);
  assert.match(html, /<td>-1<\/td>/);
  assert.match(html, /EPSS qiymati 30 kundan eski/);
  const cell = riskLevelCell(risk);
  assert.match(cell, /Ustuvorlik P1/);
  assert.match(cell, /himoya bilan \(himoyasiz: Kritik\)/);
  assert.match(cell, /dastlabki baho/);
  assert.equal(riskFactorTable({}), '');
  assert.match(riskLevelCell(null), /Baholanmagan/);
});

test('the device form sets criticality and exposure, needs a reason only when a value is set, and is read-only for a viewer', () => {
  const admin = sandbox('admin').api2;
  const html = admin.riskAssetForm('device', 'asset-1', { level: '', internet: '' });
  assert.match(html, /<option value="" selected>Belgilanmagan<\/option>/);
  assert.match(html, /name="riskInternet"/);
  assert.match(html, /Noma’lum qiymat xavfni pasaytirmaydi/);
  assert.match(html, /Qiymat belgilanganda majburiy \(5–500 belgi\)/);
  assert.doesNotMatch(html, /<fieldset disabled>/);
  assert.doesNotMatch(admin.riskAssetForm('group', 'server', { level: 'Yuqori', internet: '' }), /riskInternet/);
  const viewer = sandbox('viewer').api2.riskAssetForm('device', 'asset-1', { level: '', internet: '' });
  assert.match(viewer, /<fieldset disabled>/);
  assert.doesNotMatch(viewer, /type="submit"/);
  assert.match(viewer, /Ko‘ruvchi roli muhimlik va ochiqlikni o‘zgartirmaydi/);
});

test('a suggestion is only shown and copied into the field by the operator, never saved by the page', () => {
  const { riskSuggestionHtml } = sandbox().api2;
  const html = riskSuggestionHtml({ level: 4, name: 'Kritik', text: 'Domen kontrolleri. Bu faqat taklif: muhimlikni mas’ul shaxs tasdiqlaguncha hisobga olinmaydi.' });
  assert.match(html, /Taklif: Kritik/);
  assert.match(html, /data-real-action="risk-suggest"/);
  assert.match(html, /\(saqlanmaydi\)/);
  assert.equal(riskSuggestionHtml(null), '');
  assert.match(source, /case 'risk-suggest': \{[^\n]*levelField\.value = node\.dataset\.level;[^\n]*\} break; \}/);
  assert.doesNotMatch(source.match(/case 'risk-suggest'[^\n]*/)[0], /api\.(put|post)/, 'applying the suggestion does not save anything');
});

test('saving a criticality sends only what changed, requires a reason for a set value and none for clearing', async () => {
  const box = sandbox();
  const { saveRiskAsset } = box.api2;
  const form = (values, dataset) => ({ values, dataset: { kind: 'device', key: 'asset-1', initialCriticality: '', initialInternet: '', ...dataset } });
  const run = (values, dataset) => saveRiskAsset(form(values, dataset));
  await assert.rejects(() => run({ riskCriticality: '', riskInternet: '', riskReason: '' }), /O‘zgarish yo‘q/);
  await assert.rejects(() => run({ riskCriticality: 'Kritik', riskInternet: '', riskReason: 'abc' }), /sababini 5–500 belgi bilan yozing/);
  assert.equal(box.calls.filter(call => call[0] === 'put').length, 0, 'nothing is saved before it validates');
  await run({ riskCriticality: 'Kritik', riskInternet: '', riskReason: 'Domen kontrolleri' });
  await run({ riskCriticality: 'Yuqori', riskInternet: 'true', riskReason: 'Tashqi xizmat' }, { initialCriticality: 'Yuqori', initialInternet: 'false' });
  await run({ riskCriticality: '', riskInternet: '', riskReason: '' }, { initialCriticality: 'Kritik', initialInternet: 'true' });
  const puts = box.calls.filter(call => call[0] === 'put').map(call => [call[1], JSON.parse(JSON.stringify(call[2]))]);
  assert.deepEqual(puts[0], ['/api/risk/assets/device/asset-1', { criticality: 'Kritik', reason: 'Domen kontrolleri' }]);
  assert.deepEqual(puts[1], ['/api/risk/assets/device/asset-1', { internetFacing: true, reason: 'Tashqi xizmat' }]);
  assert.deepEqual(puts[2], ['/api/risk/assets/device/asset-1', { criticality: null, internetFacing: null }]);
  const group = sandbox();
  await group.api2.saveRiskAsset({ values: { riskCriticality: 'Past', riskReason: 'Ikkilamchi tizimlar' }, dataset: { kind: 'group', key: 'printer', initialCriticality: '', initialInternet: '' } });
  assert.deepEqual(group.calls.filter(call => call[0] === 'put').map(call => [call[1], JSON.parse(JSON.stringify(call[2]))]), [['/api/risk/assets/group/printer', { criticality: 'Past', reason: 'Ikkilamchi tizimlar' }]]);
  assert.ok(group.calls.some(call => call[0] === 'close') && group.calls.some(call => call[0] === 'reload-register'));
});

test('a mitigation needs a description, an evidence reference and a future expiry within a year, and is posted for the record only', async () => {
  const html = sandbox().api2.mitigationForm('audit-1', 'vuln-1');
  assert.match(html, /minlength="10" maxlength="1000"/);
  assert.match(html, /name="mitigationEvidence"[^>]*required minlength="3"/);
  assert.match(html, /type="date" required min="\d{4}-\d{2}-\d{2}" max="\d{4}-\d{2}-\d{2}"/);
  assert.match(html, /Ko‘pi bilan 366 kun/);
  const box = sandbox();
  const make = (day, extra = {}) => ({ values: { mitigationDescription: 'Xizmat xavfsizlik devori ortiga yopildi', mitigationEvidence: 'JIRA-42', mitigationExpiry: day, ...extra }, dataset: { auditId: 'audit-1', recordId: 'vuln-1' } });
  await assert.rejects(() => box.api2.saveMitigation(make('2020-01-01')), /kelajakdagi sana/);
  await assert.rejects(() => box.api2.saveMitigation(make('')), /kelajakdagi sana/);
  assert.equal(box.calls.filter(call => call[0] === 'post').length, 0);
  const future = new Date(Date.now() + 30 * 86400000), day = future.getFullYear() + '-' + String(future.getMonth() + 1).padStart(2, '0') + '-' + String(future.getDate()).padStart(2, '0');
  await box.api2.saveMitigation(make(day));
  const post = box.calls.find(call => call[0] === 'post');
  assert.equal(post[1], '/api/risk/mitigations');
  assert.deepEqual(Object.keys(post[2]).sort(), ['auditId', 'description', 'evidenceRef', 'expiresAt', 'recordId']);
  assert.equal(post[2].recordId, 'vuln-1');
  assert.ok(new Date(post[2].expiresAt).getTime() > Date.now());
});

test('mitigations list their state and offer revoking only while they can still lower a risk', () => {
  const { mitigationTable } = sandbox().api2;
  const rows = [
    { id: 'm1', state: 'active', description: 'Yopildi', evidenceRef: 'T-1', by: 'admin', createdAt: '2026-05-01T00:00:00Z', expiresAt: '2026-08-01T00:00:00Z' },
    { id: 'm2', state: 'expired', description: 'Eski', evidenceRef: 'T-0', by: 'admin', createdAt: '2025-05-01T00:00:00Z', expiresAt: '2025-06-01T00:00:00Z' },
    { id: 'm3', state: 'revoked', description: 'Bekor', evidenceRef: 'T-2', by: 'admin', createdAt: '2026-01-01T00:00:00Z', expiresAt: '2026-09-01T00:00:00Z', revokedAt: '2026-02-01T00:00:00Z', revokedBy: 'auditor', revokeReason: 'Chora olib tashlandi' }];
  const html = mitigationTable(rows, 'audit-1');
  assert.match(html, /Amalda/);
  assert.match(html, /Muddati o‘tgan/);
  assert.match(html, /Bekor qilingan/);
  assert.match(html, /Chora olib tashlandi/);
  assert.equal((html.match(/data-real-action="risk-revoke"/g) || []).length, 1, 'only the active mitigation can be revoked');
});

test('the history chart draws only stored points: a gap breaks the line, one point draws no line, a partial audit is hollow', () => {
  const { riskSvg } = sandbox().api2;
  const cats = history.series.live;
  const full = riskSvg(cats, cat => cat);
  assert.match(full, /role="img"/);
  assert.equal((full.match(/<polyline/g) || []).length, 4, 'one line per level over three consecutive audits');
  assert.equal((full.match(/class="mk c-critical hollow"/g) || []).length, 1, 'the partial audit is a hollow marker');
  assert.match(full, /qisman audit/);
  assert.match(full, /Audit sanasi/);
  const gap = riskSvg(cats, cat => cat.auditId === 'a2' ? null : cat);
  assert.equal((gap.match(/<polyline/g) || []).length, 0, 'two isolated points are not joined across the missing audit');
  assert.equal((gap.match(/<circle class="mk c-critical/g) || []).length, 2);
  const single = riskSvg([cats[0]], cat => cat);
  assert.equal((single.match(/<polyline/g) || []).length, 0);
  assert.equal((single.match(/<g>/g) || []).length, 4, 'a single audit still shows its four values');
  const dashes = [...full.matchAll(/<polyline class="line (c-\w+)"( stroke-dasharray="[^"]+")?/g)].map(m => m[1] + (m[2] || ''));
  assert.equal(new Set(dashes).size, 4);
  assert.ok(dashes.filter(d => d.includes('stroke-dasharray')).length === 3, 'levels differ by dash and marker shape as well as colour');
});

test('the chart box shows one origin at a time, warns about mixed algorithms and keeps a table with every number', () => {
  const box = sandbox();
  const html = box.api2.riskChartBox('riskHistoryBox', history, '');
  assert.match(html, /data-real-change="risk-origin" data-chart="riskHistoryBox"/);
  assert.match(html, /Jonli audit/);
  assert.match(html, /Import qilingan natija/);
  assert.doesNotMatch(html, /Oflayn konfiguratsiya<\/option>/, 'an origin without points is not offered');
  assert.match(html, /Jadval ko‘rinishi/);
  assert.match(html, /data-headers="Sana\|Audit\|Kritik\|Yuqori\|O‘rta\|Past\|Eng yuqori\|Izoh"/);
  assert.match(html, /qisman audit/);
  assert.match(html, /Tarix saqlangan audit snapshotlaridagi baholardan olinadi/);
  assert.doesNotMatch(html, /Nuqtalar turli baholash algoritmlari/);
  const mixed = JSON.parse(JSON.stringify(history));
  mixed.series.live[1].algorithm = 'arkon-matrix-1.0';
  assert.match(box.api2.riskChartBox('mixed', mixed, ''), /Nuqtalar turli baholash algoritmlari bilan olingan \(arkon-matrix-2\.0, arkon-matrix-1\.0\)/);
  box.api2.riskCharts.riskHistoryBox.origin = 'import';
  const imported = box.api2.riskChartInner('riskHistoryBox');
  assert.match(imported, /Faqat bitta nuqta bor: yo‘nalishni ko‘rsatish uchun kamida ikkita audit kerak/);
  assert.doesNotMatch(imported, /<polyline/);
});

test('the device chart leaves a gap for an audit that did not list the device and says so in the table', () => {
  const box = sandbox();
  const html = box.api2.riskChartBox('deviceRiskHistory', history, 'asset-1');
  assert.match(html, /Bu auditda qurilma ro‘yxatga olinmagan: nuqta yo‘q/);
  assert.equal((html.match(/<polyline/g) || []).length, 0, 'the two device points are separated by an audit that did not list it');
  assert.doesNotMatch(html, /data-real-change="risk-origin"/, 'the device only has live points: no selector');
  const none = box.api2.riskChartBox('other', history, 'asset-unknown');
  assert.match(none, /Bu qurilma uchun saqlangan audit tarixi yo‘q/);
  assert.match(box.api2.riskChartBox('emptyBox', { series: {}, devices: [] }, ''), /Tarix uchun saqlangan audit yo‘q/);
});

test('the device chart works on the real /api/risk/history?assetId= answer: the audit list stays whole and only the devices are narrowed', () => {
  // The shape the backend returns for ?assetId=asset-1 (backend/tests/test_risk_api.py pins it): the audits of the organisation are in `series`,
  // `devices` holds only the requested device, with the audits that listed it.
  const filtered = JSON.parse(JSON.stringify(history));
  filtered.devices = filtered.devices.filter(item => item.assetId === 'asset-1');
  assert.ok(filtered.series.live.length === 3 && filtered.devices.length === 1);
  const box = sandbox();
  const html = box.api2.riskChartBox('deviceRiskHistory', filtered, 'asset-1');
  assert.match(html, /<svg class="runtime-chart"/, 'the device panel draws the chart');
  assert.doesNotMatch(html, /Tanlangan manba uchun nuqta yo‘q/);
  assert.doesNotMatch(html, /Bu qurilma uchun saqlangan audit tarixi yo‘q/);
  const rows = html.match(/<tr>/g) || [];
  assert.equal(rows.length, 3, 'one table row per stored audit of the origin');
  assert.match(html, /Bu auditda qurilma ro‘yxatga olinmagan: nuqta yo‘q/, 'the audit that did not list the device is a gap');
  assert.equal(((html.match(/<g><(circle|rect|polygon) class="mk c-critical/g)) || []).length, 2, 'two stored points for the device, none invented for the gap');
});

test('the device chart still shows the device points when the answer carries no audit list (table rows and svg from devices[].origins)', () => {
  const bare = JSON.parse(JSON.stringify(history));
  bare.series = { live: [], import: [], offline_config: [] };
  bare.devices = bare.devices.filter(item => item.assetId === 'asset-1');
  const html = sandbox().api2.riskChartBox('deviceRiskHistory', bare, 'asset-1');
  assert.match(html, /<svg class="runtime-chart"/);
  assert.doesNotMatch(html, /Tanlangan manba uchun nuqta yo‘q/);
  assert.equal((html.match(/<tr>/g) || []).length, 2, 'both stored points of the device are in the table');
  assert.doesNotMatch(html, /nuqta yo‘q<\/td>/, 'no gap row is invented');
  const model = sandbox().api2.riskPoints({ history: bare, assetId: 'asset-1', origin: '' });
  assert.deepEqual(JSON.parse(JSON.stringify(model.origins)), ['live']);
  assert.deepEqual(model.cats.map(cat => cat.auditId), ['a1', 'a3']);
  assert.ok(model.cats.every(cat => model.valueOf(cat)));
});

test('the device panel loads its risk view and history through the real calls and draws the chart from the answers', async () => {
  // loadDeviceRisk is the code the device dialog runs when its "Xavf" tab opens. The two answers are the shapes the backend returns.
  const filtered = JSON.parse(JSON.stringify(history));
  filtered.devices = filtered.devices.filter(item => item.assetId === 'asset-1');
  const view = { devices: [{ assetId: 'asset-1', deviceId: 'host-1', ip: '192.0.2.4', criticality: { level: null, name: 'belgilanmagan' }, internetFacing: null, suggestion: null }] };
  const context = sandbox();
  const box = { dataset: { auditId: 'audit-1', deviceId: 'host-1', assetId: 'asset-1', ip: '192.0.2.4' }, innerHTML: '', className: 'runtime-muted', textContent: '' };
  vm.runInContext('globalThis.__box = null;', context);
  context.__box = box;
  vm.runInContext(`el = function (id) { return id === 'deviceRisk' ? globalThis.__box : null; };
    api.get = function (path) { calls.push(['get', path]); return Promise.resolve(path.indexOf('/api/risk/history') === 0 ? globalThis.__history : globalThis.__view); };`, context);
  context.__history = filtered;
  context.__view = view;
  await vm.runInContext('loadDeviceRisk()', context);
  assert.deepEqual(context.calls.filter(call => call[0] === 'get').map(call => call[1]), ['/api/audits/audit-1/risk', '/api/risk/history?assetId=asset-1']);
  assert.match(box.innerHTML, /Xavf tarixi/);
  assert.match(box.innerHTML, /<svg class="runtime-chart"/, 'the chart is drawn in the device panel');
  assert.doesNotMatch(box.innerHTML, /Tanlangan manba uchun nuqta yo‘q|Bu qurilma uchun saqlangan audit tarixi yo‘q/);
  assert.match(box.innerHTML, /Muhimlik belgilanmagan: ARKON uni taxmin qilmaydi/);
  assert.equal(box.dataset.loaded, '1');
});

test('the register shows candidates as unconfirmed, provisional scores as provisional and an honest empty state', () => {
  const { riskRegisterHtml } = sandbox().api2;
  const data = {
    register: { audit: { auditId: 'audit-1', origin: 'live', startedAt: '2026-05-30T08:00:00Z', scope: '192.0.2.0/24' }, asOf: '2026-05-31T12:14:24Z', note: 'Yozuvning yo‘qligi uning tuzatilganini isbotlamaydi.',
      summary: { total: 2, findings: 1, candidates: 1, openByLevel: { 'Past': 0, 'O‘rta': 0, 'Yuqori': 1, 'Kritik': 0 }, provisional: 2, mitigated: 1, mitigatedLowered: 0, accepted: 0, ownerMissing: 2, overdue: 0 },
      items: [
        { recordId: 'v1', title: 'Sinov topilmasi', issueId: 'CVE-2026-99001', device: 'host-1', ip: '192.0.2.4', candidateOnly: false, statusLabel: 'Ochiq', status: 'open', owner: null, dueDate: null, mitigations: [], workflowId: 'f-1', riskBasis: 'current',
          risk: { level: 'Yuqori', priority: 'P1', provisional: true, mitigated: false } },
        { recordId: 'v2', title: 'Nomzod', issueId: 'CVE-2026-99002', device: 'host-2', ip: '192.0.2.5', candidateOnly: true, statusLabel: 'Ochiq', status: 'open', owner: 'Ali', dueDate: '2026-07-01T00:00:00Z', mitigations: [{ state: 'active' }], workflowId: 'f-2', riskBasis: 'stored',
          risk: { level: 'O‘rta', priority: 'P2', provisional: false, mitigated: true, unmitigatedLevel: 'Yuqori' } }] },
    view: { algorithm: { id: 'arkon-matrix-2.0' }, policyVersion: 1, note: 'Joriy ko‘rinish.', terminal: true, differsFromStored: 1, versions: [{ version: 1, at: '2026-06-01T00:00:00Z', by: 'admin', reason: 'Muhimlik belgilandi', algorithm: 'arkon-matrix-2.0', changeCount: 3, summary: { highest: 'Kritik' } }] },
    model: { id: 'arkon-matrix-2.0', summary: 'Matritsa.', levels: ['Past'], likelihoods: ['Past'], matrix: [['Past']], factors: [], steps: ['1. Ta’sir.'], categories: [{ id: 'server', name: 'Server' }, { id: 'printer', name: 'Printer' }], fingerprint: 'f'.repeat(64) },
    assets: { items: [{ kind: 'group', key: 'server', criticality: { name: 'Yuqori', by: 'admin', at: '2026-05-01T00:00:00Z', reason: 'Asosiy xizmat' } }] },
    history: history
  };
  const html = riskRegisterHtml(data, 'audit-1');
  assert.match(html, /CVE nomzodi \(tasdiqlanmagan\)/);
  assert.match(html, /Registr shu audit uchun:<\/strong> <span class="mono">audit-1<\/span> · boshlangan 30\.05\.2026 00:00 · doira 192\.0\.2\.0\/24/, 'the register says which audit it is for');
  assert.match(html, /boshqa auditlardagi topilmalarni ham o‘z ichiga olishi mumkin/);
  assert.match(html, /<dt>Ochiq va himoyalangan \(joriy daraja\): Kritik · Yuqori · O‘rta · Past<\/dt><dd>0 · 1 · 0 · 0<\/dd>/);
  assert.match(html, /<dt>Himoya chorasi amalda<\/dt><dd>1<\/dd>/);
  assert.match(html, /<dt>Himoya bilan darajasi pasaygan<\/dt><dd>0<\/dd>/, 'a mitigation that did not lower the level is counted apart from one that did');
  assert.match(html, /audit paytidagi baho/);
  assert.match(html, /dastlabki baho/);
  assert.match(html, /himoya bilan \(himoyasiz: Yuqori\)/);
  assert.match(html, /Biriktirilmagan/);
  assert.match(html, /1 ta amalda/);
  assert.match(html, /Hozirgi operator yozuvlari bilan 1 ta topilmaning bahosi/);
  assert.match(html, /data-real-action="risk-reassess"/);
  assert.match(html, /data-real-action="risk-group" data-key="server"/);
  assert.match(html, /Belgilanmagan<\/td>/, 'a group without a stored value is «Belgilanmagan», never a guessed level');
  assert.match(html, /Muhimlik belgilandi/);
  assert.match(html, /Yozuvning yo‘qligi uning tuzatilganini isbotlamaydi/);
  const pending = riskRegisterHtml({ ...data, view: { ...data.view, terminal: false }, register: { ...data.register, items: [] } }, 'audit-1');
  assert.doesNotMatch(pending, /data-real-action="risk-reassess"/);
  assert.match(pending, /Qayta baholash faqat yakunlangan audit uchun/);
  assert.match(pending, /Yozuvning yo‘qligi qurilma xavfsiz ekanini isbotlamaydi/);
});

test('re-assessment, revoking and group criticality are admin or auditor actions wired to the stored endpoints', () => {
  for (const text of [source, built]) {
    assert.match(text, /case 'risk-asset': await saveRiskAsset\(form\); break;/);
    assert.match(text, /case 'risk-mitigation': await saveMitigation\(form\); break;/);
    assert.match(text, /case 'risk-revoke': await revokeMitigation\(form\); break;/);
    assert.match(text, /case 'risk-reassess': await submitReassess\(form\); break;/);
    assert.match(text, /case 'risk-origin': \{/);
    assert.match(text, /'\/api\/audits\/' \+ enc\(form\.dataset\.auditId\) \+ '\/reassessments'/);
    assert.match(text, /'\/api\/risk\/mitigations\/' \+ enc\(form\.dataset\.id\) \+ '\/revoke'/);
    assert.match(text, /\['risk_register', 'Xavf registri'\]/);
    assert.match(text, /loadRiskRegister\(false\);/);
    assert.match(text, /if \(node\.dataset\.tab === 'risk'\) loadDeviceRisk\(\);/);
    assert.match(text, /tabs\.push\(\['connection', 'Ulanish'/);
    assert.match(text, /tabs\.push\(\['risk', 'Xavf', null, deviceRiskShell\(d, auditId\)\]\)/);
  }
  assert.match(source, /resetRiskCache\(\); openRisk = null;/, 'the cached register is dropped when the session ends');
  const { riskRegisterShell } = sandbox().api2;
  assert.match(riskRegisterShell(), /id="riskRegister"[^>]*data-audit-id="audit-1"/);
});

test('the block loads nothing from outside, keeps text readable and keeps the secrets out of the page', () => {
  assert.doesNotMatch(block, /https?:\/\/|fetch\(|XMLHttpRequest|localStorage|sessionStorage/);
  assert.doesNotMatch(block, /\b(item|v|check|failure|privilege|environment)\.(username|password|privateKey|privateKeyPassphrase)\b/, 'a stored account or connection record is never printed with a secret or user name');
  const added = css.slice(css.indexOf('.runtime-connection{'));
  for (const size of added.matchAll(/font-size:\s*(\d+(?:\.\d+)?)px/g)) assert.ok(Number(size[1]) >= 12, 'font-size ' + size[1] + 'px is at least 12px');
  assert.match(added, /\.runtime-chart\{[^}]*min-width:640px/, 'the chart keeps its scale so its 12px labels stay 12px or larger');
  assert.match(added, /\.runtime-chart-legend li\{[^}]*min-height:24px/);
  assert.doesNotMatch(added, /#[0-9a-fA-F]{3,8}\b/, 'colours come from the theme tokens, so dark and light both apply');
});
