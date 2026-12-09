import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import vm from 'node:vm';

// Pure helpers of the usability pass in src/desktop-runtime.js: the policy and compliance form builders,
// the Uzbek validation wording, the port and token pickers and the plain-language mappers.
// They are extracted by marker and evaluated without a DOM; nothing here touches the network.
const source = await readFile(new URL('../src/desktop-runtime.js', import.meta.url), 'utf8');
const between = (from, to) => {
  const begin = source.indexOf(from), end = source.indexOf(to, begin);
  assert.ok(begin > 0 && end > begin, from + ' is present');
  return source.slice(begin, end);
};
const oneLine = name => {
  const match = source.match(new RegExp('^  function ' + name + '\\(.*$', 'm'));
  assert.ok(match, name + ' exists');
  return match[0];
};
const code = [
  oneLine('list'), oneLine('esc'),
  between('  // Policy and compliance form builders', '  // End of policy form builders.'),
  between('  function validationText(', '  function showFieldError('),
  between('  // Active Directory panel model', '  // End of Active Directory panel model.'),
  between('  var adPatternNames', '  function adPanelHtml('),
  oneLine('portList'), oneLine('togglePortList'), oneLine('checkGroup'),
  between('  var logActions =', '  var plainTerms ='),
  between('  var plainTerms =', '  var confidenceNames ='),
  'this.api = {list, parseApprovedInventory, formatApprovedInventory, parseServiceAllowlist, formatServiceAllowlist, parseSegmentation, formatZones, formatForbidden, buildPolicyDocument, parseWindowsPolicy, formatWindowsList, parseLinuxPolicy, linuxListFields, linuxNumberFields, linuxFlags, windowsListFields, windowsNumberFields, windowsHardeningListFields, windowsHardeningNumberFields, windowsHardeningFlags, windowsUsbChoices, parseAdPolicy, adLevelRows, adLevelChoices, adLevelFields, adListFields, adPrivilegedFields, adEdgeDays, adEdgeFields, adNumberFields, adPanelModel, adControlOrder, upsertRequirement, removeRequirement, parseTokens, toggleToken, filterCatalog, validationText, togglePortList, portList, logDetails, plain, checkGroup, policyThresholds, remediationLevels, catalogStatusNames, logActions};'
].join('\n');
const context = vm.createContext({});
vm.runInContext(code, context);
const api = context.api;
// The AD security view renders its tables through the runtime's ``table``; here it is replaced by a plain recorder so the cells can be inspected.
vm.runInContext('function table(headers, rows, emptyText) { return JSON.stringify({headers: headers, rows: rows, empty: emptyText}); }', context);

const base = () => ({
  version: 3, name: 'ARKON asosiy siyosati', remediationDays: { Kritik: 3, Yuqori: 7, 'O‘rta': 30, Past: 90 },
  assetCriticality: { 'dev-1': 4 }, allowedServices: ['ssh'], forbiddenSoftware: ['x'], platformThresholds: { adPasswordLengthMin: 12 },
  webAccess: { allowedPorts: [443], httpPolicy: 'redirect_only' }, exclusions: ['10.0.0.1'], notes: 'eski izoh', futureField: { keep: true }
});
const values = (over = {}) => ({ version: '4', name: ' Yangi nom ', notes: '', days: { Kritik: '2', Yuqori: '7', 'O‘rta': '30', Past: '90' }, thresholds: {}, ...over });

test('policy form keeps every field it does not show', () => {
  const doc = api.buildPolicyDocument(base(), values());
  assert.deepEqual(JSON.parse(JSON.stringify(doc.assetCriticality)), { 'dev-1': 4 });
  assert.deepEqual(JSON.parse(JSON.stringify(doc.allowedServices)), ['ssh']);
  assert.deepEqual(JSON.parse(JSON.stringify(doc.forbiddenSoftware)), ['x']);
  assert.deepEqual(JSON.parse(JSON.stringify(doc.exclusions)), ['10.0.0.1']);
  assert.deepEqual(JSON.parse(JSON.stringify(doc.webAccess)), { allowedPorts: [443], httpPolicy: 'redirect_only' });
  assert.deepEqual(JSON.parse(JSON.stringify(doc.futureField)), { keep: true });
  assert.equal(doc.version, 4);
  assert.equal(doc.name, 'Yangi nom');
  assert.equal(doc.remediationDays.Kritik, 2);
});

test('policy form does not modify the document it was given', () => {
  const original = base();
  api.buildPolicyDocument(original, values({ thresholds: { adPasswordLengthMin: '' } }));
  assert.equal(original.platformThresholds.adPasswordLengthMin, 12);
  assert.equal(original.remediationDays.Kritik, 3);
});

test('empty threshold removes the limit, a number sets it, unrelated limits stay', () => {
  const doc = api.buildPolicyDocument(base(), values({ thresholds: { adPasswordLengthMin: '', linuxSshAuthTriesMax: '4' } }));
  assert.equal('adPasswordLengthMin' in doc.platformThresholds, false);
  assert.equal(doc.platformThresholds.linuxSshAuthTriesMax, 4);
  const kept = api.buildPolicyDocument(base(), values({ thresholds: {} }));
  assert.equal(kept.platformThresholds.adPasswordLengthMin, 12);
});

test('notes are written only when typed or already present', () => {
  const without = base(); delete without.notes;
  assert.equal('notes' in api.buildPolicyDocument(without, values()), false);
  assert.equal(api.buildPolicyDocument(without, values({ notes: ' sabab ' })).notes, 'sabab');
  assert.equal(api.buildPolicyDocument(base(), values()).notes, '');
});

test('form ranges equal the ranges the service enforces', () => {
  const ranges = Object.fromEntries(api.policyThresholds.map(rule => [rule[0], [rule[2], rule[3]]]));
  assert.deepEqual(ranges, {
    windowsDefenderSignatureAgeMaxDays: [1, 3650], linuxSshAuthTriesMax: [1, 65535], linuxSshLoginGraceMaxSeconds: [1, 2147483647],
    adPasswordLengthMin: [1, 65535], adPasswordHistoryMin: [0, 65535], adLockoutThresholdMax: [1, 65535],
    webCertificateExpiryMinDays: [1, 3650], webHstsMaxAgeMinDays: [1, 3650],
    cameraRetentionMinDays: [1, 3650], cameraAdminAccountsMax: [1, 1000]
  });
  assert.deepEqual(Array.from(api.remediationLevels), ['Kritik', 'Yuqori', 'O‘rta', 'Past']);
});

test('Windows policy form builds the document the service validates', () => {
  const rules = api.parseWindowsPolicy({
    deniedSoftware: ' Torrent* \n\nUTorrent|3 ', allowedSoftware: 'Office\nMozilla Firefox', specialSoftware: 'Notepad++@10.1.0.5',
    allowedAdministrators: 'Administrator\nDOM\\it-admin', inactiveAccountDays: '90', passwordMinLength: '12',
    passwordMaxAgeDays: '', passwordHistoryMin: '0', lockoutThresholdMax: ' 5 ', passwordComplexityRequired: true
  });
  assert.deepEqual(JSON.parse(JSON.stringify(rules)), {
    deniedSoftware: ['Torrent*', 'UTorrent|3'], allowedSoftware: ['Office', 'Mozilla Firefox'], specialSoftware: ['Notepad++@10.1.0.5'],
    allowedAdministrators: ['Administrator', 'DOM\\it-admin'], inactiveAccountDays: 90, passwordMinLength: 12,
    passwordHistoryMin: 0, lockoutThresholdMax: 5, passwordComplexityRequired: true
  });
  const doc = api.buildPolicyDocument(base(), values({ windows: { deniedSoftware: 'Torrent*' } }));
  assert.deepEqual(JSON.parse(JSON.stringify(doc.windowsPolicy)), { deniedSoftware: ['Torrent*'] });
  assert.deepEqual(JSON.parse(JSON.stringify(doc.futureField)), { keep: true }, 'other fields stay');
});

test('empty Windows policy removes the rules and a missing form keeps them', () => {
  const stored = { ...base(), windowsPolicy: { deniedSoftware: ['x'], passwordMinLength: 8 } };
  const cleared = api.buildPolicyDocument(stored, values({ windows: { deniedSoftware: '', passwordMinLength: '', passwordComplexityRequired: false } }));
  assert.equal('windowsPolicy' in cleared, false, 'no rule means no judgement');
  const untouched = api.buildPolicyDocument(stored, values());
  assert.deepEqual(JSON.parse(JSON.stringify(untouched.windowsPolicy)), { deniedSoftware: ['x'], passwordMinLength: 8 });
  assert.deepEqual(Object.keys(stored.windowsPolicy), ['deniedSoftware', 'passwordMinLength'], 'input is not mutated');
  assert.equal(api.formatWindowsList(['A', 'B']), 'A\nB');
  assert.equal(api.formatWindowsList(undefined), '');
});

test('Windows policy form rejects what the service would reject, with a plain message', () => {
  assert.throws(() => api.parseWindowsPolicy({ deniedSoftware: 'Torrent\ntorrent' }), /takrorlangan/);
  assert.throws(() => api.parseWindowsPolicy({ specialSoftware: 'Notepad++' }), /Dastur@qurilma/);
  assert.throws(() => api.parseWindowsPolicy({ allowedAdministrators: 'x'.repeat(129) }), /128 belgidan/);
  assert.throws(() => api.parseWindowsPolicy({ inactiveAccountDays: '0' }), /1–3650/);
  assert.throws(() => api.parseWindowsPolicy({ passwordMinLength: '129' }), /1–128/);
  assert.throws(() => api.parseWindowsPolicy({ passwordHistoryMin: '2.5' }), /butun son/);
  assert.throws(() => api.parseWindowsPolicy({ lockoutThresholdMax: '1e2' }), /butun son/);
  assert.doesNotThrow(() => api.parseWindowsPolicy({ passwordHistoryMin: '0' }));
});

test('Windows form ranges equal the ranges the service enforces', () => {
  const ranges = Object.fromEntries(api.windowsNumberFields.map(rule => [rule[0], [rule[2], rule[3]]]));
  assert.deepEqual(ranges, { inactiveAccountDays: [1, 3650], passwordMinLength: [1, 128], passwordMaxAgeDays: [1, 999], passwordHistoryMin: [0, 24], lockoutThresholdMax: [1, 999] });
  assert.deepEqual(Array.from(api.windowsListFields, rule => rule[0]), ['deniedSoftware', 'allowedSoftware', 'specialSoftware', 'allowedAdministrators']);
});

test('Windows hardening criteria (WIN-19 ... WIN-32) build the document the service validates', () => {
  const rules = api.parseWindowsPolicy({
    usbStoragePolicy: 'readOnly', requiredGpos: ' Default Domain Policy \n\nSecurity Baseline', requiredAuditSettings: 'Logon=Success and Failure\nProcess Creation=Success',
    forbiddenServices: 'RemoteRegistry\nTlntSvr', allowedServices: 'Spooler', allowedAutoruns: 'C:\\Program Files\\Vendor\\*', allowedScheduledTasks: '\\Vendor\\Backup',
    screenLockMaxSeconds: '600', securityLogMinMB: ' 128 ', backupMaxAgeDays: '7', tpmRequired: true, credentialGuardRequired: false
  });
  assert.deepEqual(JSON.parse(JSON.stringify(rules)), {
    requiredGpos: ['Default Domain Policy', 'Security Baseline'], requiredAuditSettings: ['Logon=Success and Failure', 'Process Creation=Success'],
    forbiddenServices: ['RemoteRegistry', 'TlntSvr'], allowedServices: ['Spooler'], allowedAutoruns: ['C:\\Program Files\\Vendor\\*'], allowedScheduledTasks: ['\\Vendor\\Backup'],
    screenLockMaxSeconds: 600, securityLogMinMB: 128, backupMaxAgeDays: 7, tpmRequired: true, usbStoragePolicy: 'readOnly'
  });
  assert.deepEqual(JSON.parse(JSON.stringify(api.parseWindowsPolicy({ usbStoragePolicy: '', tpmRequired: false, screenLockMaxSeconds: '' }))), {}, 'empty means not judged');
  const doc = api.buildPolicyDocument(base(), values({ windows: { tpmRequired: true, deniedSoftware: 'Torrent*' } }));
  assert.deepEqual(JSON.parse(JSON.stringify(doc.windowsPolicy)), { deniedSoftware: ['Torrent*'], tpmRequired: true });
});

test('Windows hardening form rejects what the service would reject, with a plain message', () => {
  assert.throws(() => api.parseWindowsPolicy({ usbStoragePolicy: 'allow' }), /USB saqlash/);
  assert.throws(() => api.parseWindowsPolicy({ screenLockMaxSeconds: '10' }), /30–86400/);
  assert.throws(() => api.parseWindowsPolicy({ screenLockMaxSeconds: '86401' }), /30–86400/);
  assert.throws(() => api.parseWindowsPolicy({ securityLogMinMB: '0' }), /1–4096/);
  assert.throws(() => api.parseWindowsPolicy({ backupMaxAgeDays: '366' }), /1–365/);
  assert.throws(() => api.parseWindowsPolicy({ backupMaxAgeDays: '1.5' }), /butun son/);
  assert.throws(() => api.parseWindowsPolicy({ requiredAuditSettings: 'Logon' }), /Success and Failure/);
  assert.throws(() => api.parseWindowsPolicy({ requiredAuditSettings: 'Logon=Maybe' }), /Success and Failure/);
  assert.throws(() => api.parseWindowsPolicy({ forbiddenServices: 'RemoteRegistry\nremoteregistry' }), /takrorlangan/);
  assert.throws(() => api.parseWindowsPolicy({ forbiddenServices: 'x'.repeat(129) }), /128 belgidan/);
  assert.throws(() => api.parseWindowsPolicy({ forbiddenServices: Array.from({ length: 201 }, (_, i) => 's' + i).join('\n') }), /ko‘pi bilan 200/);
  assert.doesNotThrow(() => api.parseWindowsPolicy({ allowedAutoruns: 'C:\\' + 'a'.repeat(200) }));
  assert.throws(() => api.parseWindowsPolicy({ allowedAutoruns: 'x'.repeat(261) }), /260 belgidan/);
  assert.doesNotThrow(() => api.parseWindowsPolicy({ requiredAuditSettings: 'Logon=success' }), 'the service compares case-insensitively');
});

test('Windows hardening form fields equal the fields and ranges the service enforces', () => {
  const ranges = Object.fromEntries(api.windowsHardeningNumberFields.map(rule => [rule[0], [rule[2], rule[3]]]));
  assert.deepEqual(ranges, { screenLockMaxSeconds: [30, 86400], securityLogMinMB: [1, 4096], backupMaxAgeDays: [1, 365] });
  assert.deepEqual(Array.from(api.windowsHardeningListFields, rule => [rule[0], rule[3], rule[4]]),
    [['forbiddenServices', 200, 128], ['allowedServices', 200, 128], ['allowedAutoruns', 500, 260], ['allowedScheduledTasks', 500, 260], ['requiredGpos', 200, 128], ['requiredAuditSettings', 100, 128]]);
  assert.deepEqual(Array.from(api.windowsHardeningFlags, rule => rule[0]), ['tpmRequired', 'credentialGuardRequired']);
  assert.deepEqual(Array.from(api.windowsUsbChoices, rule => rule[0]), ['', 'block', 'readOnly']);
  for (const rule of [...api.windowsHardeningListFields, ...api.windowsHardeningNumberFields, ...api.windowsHardeningFlags]) {
    assert.ok(rule[1].length > 0 && rule[1].length <= 80, rule[0] + ' has a label');
    assert.ok(String(rule[2]).length > 0 || rule[4], rule[0] + ' has a hint');
  }
});

test('requirements are added, updated in place and removed without losing the rest', () => {
  const doc = { version: 2, documents: [{ title: 'Qaror' }], requirements: [{ id: 'A', title: 'Birinchi', checkIds: ['X'], deviceIds: ['d1'] }] };
  const added = api.upsertRequirement(doc, { id: 'B', title: 'Ikkinchi', checkIds: [] });
  assert.equal(added.requirements.length, 2);
  assert.equal(doc.requirements.length, 1, 'input is not mutated');
  assert.deepEqual(JSON.parse(JSON.stringify(added.documents)), [{ title: 'Qaror' }]);
  const edited = api.upsertRequirement(added, { id: 'A', title: 'O‘zgargan', checkIds: ['Y'] });
  assert.equal(edited.requirements[0].title, 'O‘zgargan');
  assert.deepEqual(JSON.parse(JSON.stringify(edited.requirements[0].deviceIds)), ['d1'], 'fields the form does not show are kept');
  const removed = api.removeRequirement(edited, 'A');
  assert.deepEqual(removed.requirements.map(item => item.id), ['B']);
  assert.equal(removed.version, 2);
});

test('check codes are split, de-duplicated and toggled', () => {
  assert.deepEqual(Array.from(api.parseTokens(' A, B;C  A\nD ')), ['A', 'B', 'C', 'D']);
  assert.equal(api.toggleToken('A, B', 'C'), 'A, B, C');
  assert.equal(api.toggleToken('A, B, C', 'B'), 'A, C');
  assert.equal(api.toggleToken('', 'Z'), 'Z');
});

test('port picker keeps a sorted unique list and ignores invalid entries', () => {
  assert.equal(api.togglePortList('443, 22', '80'), '22, 80, 443');
  assert.equal(api.togglePortList('22, 80, 443', '80'), '22, 443');
  assert.equal(api.togglePortList('', '8080'), '8080');
  assert.equal(api.togglePortList('22, abc, 99999, 0, 22', '443'), '22, 443');
  assert.deepEqual(Array.from(api.portList('22 80;443,abc')), [22, 80, 443]);
});

test('catalog filter matches code or title and never changes the status words', () => {
  const items = [{ id: 'CAM-03', title: 'Ishlab chiqaruvchi va model.', implementation: 'partial', validated: false }, { id: 'CON-01', title: 'Agentless arxitektura', implementation: 'implemented', validated: false }];
  assert.equal(api.filterCatalog(items, 'cam', '').length, 1);
  assert.equal(api.filterCatalog(items, 'agentless', '')[0].id, 'CON-01');
  assert.equal(api.filterCatalog(items, '', 'implemented').length, 1);
  assert.equal(api.filterCatalog(items, '', '').length, 2);
  assert.equal(api.filterCatalog(null, '', '').length, 0);
  assert.equal(api.catalogStatusNames.implemented, 'Amalga oshirilgan');
  assert.notEqual(api.catalogStatusNames.not_implemented, api.catalogStatusNames.implemented);
});

test('validation wording is Uzbek for every constraint', () => {
  const node = over => ({ type: 'text', tagName: 'INPUT', value: '', minLength: -1, maxLength: -1, min: '', max: '', title: '', validationMessage: '', validity: {}, ...over });
  assert.equal(api.validationText(node({ validity: { valueMissing: true } })), 'Bu maydonni to‘ldiring.');
  assert.equal(api.validationText(node({ type: 'checkbox', validity: { valueMissing: true } })), 'Davom etish uchun belgilang.');
  assert.equal(api.validationText(node({ type: 'file', validity: { valueMissing: true } })), 'Faylni tanlang.');
  assert.equal(api.validationText(node({ tagName: 'SELECT', validity: { valueMissing: true } })), 'Variantni tanlang.');
  assert.equal(api.validationText(node({ validity: { tooShort: true }, minLength: 12, value: 'abc' })), 'Kamida 12 ta belgi kerak (hozir 3 ta).');
  assert.equal(api.validationText(node({ validity: { tooLong: true }, maxLength: 5 })), 'Ko‘pi bilan 5 ta belgi mumkin.');
  assert.equal(api.validationText(node({ validity: { rangeOverflow: true }, min: '1', max: '64' })), 'Qiymat 1 va 64 orasida bo‘lishi kerak.');
  assert.equal(api.validationText(node({ validity: { rangeUnderflow: true }, min: '100' })), 'Qiymat 100 dan kichik bo‘lmasligi kerak.');
  assert.equal(api.validationText(node({ validity: { customError: true }, validationMessage: 'Parollar bir xil emas.' })), 'Parollar bir xil emas.');
  assert.equal(api.validationText(node({ validity: { badInput: true } })), 'To‘g‘ri qiymat kiriting.');
  assert.doesNotMatch(api.validationText(node({ validity: { typeMismatch: true } })), /Please|Enter|valid/i);
});

test('log actions are translated, empty details are not shown as braces', () => {
  assert.equal(api.logActions['auth.succeeded'], 'Tizimga kirildi');
  assert.equal(api.logDetails({}), '—');
  assert.equal(api.logDetails(null), '—');
  assert.equal(api.logDetails({ file: 'a.csv', sha256: 'x'.repeat(64) }), 'file: a.csv, sha256: ' + 'x'.repeat(28) + '…');
  assert.equal(api.logDetails('matn'), 'matn');
});

test('English jargon from the service is shown in plain Uzbek', () => {
  assert.equal(api.plain('Offline advisory mosligi'), 'Oflayn bilim bazasi bilan solishtirish');
  assert.equal(api.plain('Scope va vakolat'), 'Doira va ruxsat');
  assert.equal(api.plain('Scope tasdiqlandi. Faqat IP va portlarga read-only ulanishlar.'), 'Doira tasdiqlandi. Faqat IP va portlarga faqat o‘qish uchun ulanishlar.');
  assert.equal(api.plain('Ishonchli public key kiritilmagan'), 'Ishonchli ochiq kalit kiritilmagan');
  assert.equal(api.plain(undefined), undefined);
});

test('compliance groups: only an exact pass is a pass; not applicable and unknown stay apart', () => {
  for (const value of ['pass', 'passed', 'compliant']) assert.equal(api.checkGroup({ outcome: value }), 'pass');
  for (const value of ['finding', 'fail', 'failed', 'non_compliant']) assert.equal(api.checkGroup({ status: value }), 'failed');
  assert.equal(api.checkGroup({ outcome: 'not_applicable' }), 'na');
  for (const value of ['unknown', 'PASS', 'passed ', 'permission_denied', 'truncated', 'duplicate', 'invalid', 'observed', 'not_checked', 'error', undefined, null, ''])
    assert.equal(api.checkGroup({ outcome: value }), 'other', String(value));
});

// The inline-validation focus handler is evaluated against a tiny fake document. The browser fires one `invalid`
// event per bad control in document order and runs a microtask checkpoint after every listener, so the test awaits
// a microtask between events and only flushes the timer queue afterwards.
function invalidHarness() {
  const block = between('    var focusTimer = 0;', "    document.addEventListener('input', function (event) {");
  const listeners = {}, timers = [], shown = [];
  const sandbox = {
    S: { enabled: true }, document: { addEventListener(name, fn) { listeners[name] = fn; } },
    showFieldError: (node, message) => shown.push(node.id + ':' + message), validationText: () => 'xato',
    setTimeout: fn => { timers.push(fn); return timers.length; }
  };
  vm.runInNewContext(block, sandbox);
  const focused = [];
  const control = (id, details = []) => ({
    id, form: {}, isConnected: true, preventDefault: false,
    closest(selector) { return selector === 'details' ? details[0] || null : null; },
    focus() { focused.push(id); }, scrollIntoView() {}
  });
  const fire = async node => { let prevented = false; listeners.invalid({ target: node, preventDefault() { prevented = true; } }); await Promise.resolve(); return prevented; };
  return { control, fire, timers, shown, focused, flush: () => timers.splice(0).forEach(fn => fn()) };
}

test('inline validation focuses the first invalid control, not the last', async () => {
  const h = invalidHarness();
  const first = h.control('authUsername'), second = h.control('authPassword'), third = h.control('authConfirm');
  assert.equal(await h.fire(first), true);
  await h.fire(second); await h.fire(third);
  assert.deepEqual(h.shown, ['authUsername:xato', 'authPassword:xato', 'authConfirm:xato']);
  assert.deepEqual(h.focused, [], 'focus is deferred until every invalid event of the submit has fired');
  h.flush();
  assert.deepEqual(h.focused, ['authUsername']);
  // A later submit starts a fresh round and focuses its own first invalid control.
  await h.fire(second); h.flush();
  assert.deepEqual(h.focused, ['authUsername', 'authPassword']);
});

test('an invalid control inside collapsed groups is revealed before it is focused', async () => {
  const h = invalidHarness();
  const outer = { open: false, parentElement: null };
  const inner = { open: false, parentElement: { closest: selector => selector === 'details' ? outer : null } };
  const hidden = h.control('auditTimeout', [inner]);
  await h.fire(hidden); h.flush();
  assert.equal(inner.open, true);
  assert.equal(outer.open, true);
  assert.deepEqual(h.focused, ['auditTimeout']);
});

test('inline validation ignores controls outside forms and a disabled runtime', async () => {
  const h = invalidHarness();
  const loose = h.control('loose'); loose.form = null;
  assert.equal(await h.fire(loose), false);
  h.flush();
  assert.deepEqual(h.focused, []);
  assert.deepEqual(h.shown, []);
});

const plain = value => JSON.parse(JSON.stringify(value));

test('approved inventory lines become entries and back without losing the owner', () => {
  const entries = api.parseApprovedInventory('10.1.0.5; aa:bb:cc:00:11:22; Asosiy switch; IT bo‘limi\n\n10.1.0.6\n; 00:11:22:33:44:55');
  assert.deepEqual(plain(entries), [{ ip: '10.1.0.5', mac: 'aa:bb:cc:00:11:22', name: 'Asosiy switch', owner: 'IT bo‘limi' }, { ip: '10.1.0.6' }, { mac: '00:11:22:33:44:55' }]);
  assert.deepEqual(plain(api.parseApprovedInventory(api.formatApprovedInventory(entries))), plain(entries));
  assert.deepEqual(plain(api.parseApprovedInventory('')), []);
  assert.throws(() => api.parseApprovedInventory('a; b; c; d; e'), /1-qator/);
  assert.throws(() => api.parseApprovedInventory(';;Nom'), /IP yoki MAC/);
});

test('service allowlist lines map to default and per-type port lists', () => {
  const parsed = api.parseServiceAllowlist('default: 22, 443\nprinter: 631 9100');
  assert.deepEqual(plain(parsed), { default: [22, 443], byCategory: { printer: [631, 9100] } });
  assert.equal(api.formatServiceAllowlist(parsed), 'default: 22, 443\nprinter: 631, 9100');
  assert.deepEqual(plain(api.parseServiceAllowlist('')), {});
  for (const bad of ['toaster: 80', 'server 80', 'server: ', 'server: 0', 'server: 70000', 'server: abc']) assert.throws(() => api.parseServiceAllowlist(bad), /qator/, bad);
});

test('segmentation zones and forbidden ports are parsed and formatted symmetrically', () => {
  const parsed = api.parseSegmentation('ofis: 10.1.0.0/24, 10.1.1.0/24\nserver: 10.2.0.0/24', 'ofis -> server: 3389, 445');
  assert.deepEqual(plain(parsed), { zones: [{ name: 'ofis', cidrs: ['10.1.0.0/24', '10.1.1.0/24'] }, { name: 'server', cidrs: ['10.2.0.0/24'] }], forbidden: [{ from: 'ofis', to: 'server', ports: [3389, 445] }] });
  assert.equal(api.formatZones(parsed), 'ofis: 10.1.0.0/24, 10.1.1.0/24\nserver: 10.2.0.0/24');
  assert.equal(api.formatForbidden(parsed), 'ofis -> server: 3389, 445');
  assert.deepEqual(plain(api.parseSegmentation('', '')), {});
  assert.throws(() => api.parseSegmentation('zona 10.0.0.0/8', ''), /zonalar/);
  assert.throws(() => api.parseSegmentation('a: 10.0.0.0/8', 'a b: 22'), /taqiqlar/);
});

test('policy form writes the network policy only when the form supplied it', () => {
  const untouched = api.buildPolicyDocument(Object.assign(base(), { approvedInventory: [{ ip: '10.0.0.1' }] }), values());
  assert.deepEqual(plain(untouched.approvedInventory), [{ ip: '10.0.0.1' }]);
  const written = api.buildPolicyDocument(base(), values({ network: { approved: '10.0.0.9', services: 'default: 22', zones: '', rules: '' } }));
  assert.deepEqual(plain(written.approvedInventory), [{ ip: '10.0.0.9' }]);
  assert.deepEqual(plain(written.serviceAllowlist), { default: [22] });
  assert.deepEqual(plain(written.segmentation), {});
  const cleared = api.buildPolicyDocument(Object.assign(base(), { approvedInventory: [{ ip: '10.0.0.1' }] }), values({ network: { approved: '', services: '', zones: '', rules: '' } }));
  assert.deepEqual(plain(cleared.approvedInventory), []);
});

// Every result a check can carry has a plain Uzbek label; none is shown to the administrator as an English keyword.
test('every check outcome the service emits has an Uzbek label', () => {
  const names = source.match(/^  var checkNames = .*$/m);
  assert.ok(names, 'checkNames exists');
  const labels = vm.createContext({});
  vm.runInContext([oneLine('esc'), names[0], oneLine('status'), 'this.api = {checkNames, status};'].join('\n'), labels);
  for (const outcome of ['observed', 'finding', 'not_checked', 'tentative', 'permission_denied', 'unreachable', 'not_applicable', 'error', 'pass']) {
    const html = labels.api.status(outcome, labels.api.checkNames);
    assert.ok(!html.includes('>' + outcome + '<'), outcome + ' is not shown as a keyword: ' + html);
  }
  assert.match(labels.api.status('tentative', labels.api.checkNames), />Taxminiy</);
});

test('Linux policy form (LNX-07 ... LNX-20) builds the document the service validates', () => {
  const rules = api.parseLinuxPolicy({
    allowedSudoUsers: ' admin \n\ndeploy ', forbiddenServices: 'telnet\nrsh*', allowedServices: 'ssh\ncron', allowedTimeServers: 'ntp.example.local',
    allowedPrivilegedContainers: 'node-exporter', passwordMinLength: '12', passwordMaxAgeDays: '', passwordHistoryMin: '0', lockoutThresholdMax: ' 5 ',
    backupMaxAgeDays: '7', diskEncryptionRequired: true, auditdRequired: false, remoteLoggingRequired: true
  });
  assert.deepEqual(JSON.parse(JSON.stringify(rules)), {
    allowedSudoUsers: ['admin', 'deploy'], forbiddenServices: ['telnet', 'rsh*'], allowedServices: ['ssh', 'cron'], allowedTimeServers: ['ntp.example.local'],
    allowedPrivilegedContainers: ['node-exporter'], passwordMinLength: 12, passwordHistoryMin: 0, lockoutThresholdMax: 5, backupMaxAgeDays: 7,
    diskEncryptionRequired: true, remoteLoggingRequired: true
  });
  assert.deepEqual(JSON.parse(JSON.stringify(api.parseLinuxPolicy({ passwordMinLength: '', auditdRequired: false, forbiddenServices: '' }))), {}, 'empty means not judged');
  const doc = api.buildPolicyDocument(base(), values({ linux: { forbiddenServices: 'telnet', auditdRequired: true } }));
  assert.deepEqual(JSON.parse(JSON.stringify(doc.linuxPolicy)), { forbiddenServices: ['telnet'], auditdRequired: true });
  assert.deepEqual(JSON.parse(JSON.stringify(doc.futureField)), { keep: true }, 'other fields stay');
});

test('empty Linux policy removes the rules and a missing form keeps them', () => {
  const stored = { ...base(), linuxPolicy: { forbiddenServices: ['x'], passwordMinLength: 8 } };
  const cleared = api.buildPolicyDocument(stored, values({ linux: { forbiddenServices: '', passwordMinLength: '', auditdRequired: false } }));
  assert.equal('linuxPolicy' in cleared, false, 'no rule means no judgement');
  const untouched = api.buildPolicyDocument(stored, values());
  assert.deepEqual(JSON.parse(JSON.stringify(untouched.linuxPolicy)), { forbiddenServices: ['x'], passwordMinLength: 8 });
  assert.deepEqual(Object.keys(stored.linuxPolicy), ['forbiddenServices', 'passwordMinLength'], 'input is not mutated');
});

test('Linux policy form rejects what the service would reject, with a plain message', () => {
  assert.throws(() => api.parseLinuxPolicy({ forbiddenServices: 'telnet\nTELNET' }), /takrorlangan/);
  assert.throws(() => api.parseLinuxPolicy({ forbiddenServices: 'telnet.socket' }), /faqat xizmat nomini/);
  assert.throws(() => api.parseLinuxPolicy({ allowedServices: 'ssh\nfoo.timer' }), /2-qator: faqat xizmat nomini/);
  assert.deepEqual(JSON.parse(JSON.stringify(api.parseLinuxPolicy({ forbiddenServices: 'telnet.service\nrsh*' }))), { forbiddenServices: ['telnet.service', 'rsh*'] }, 'bare and .service names are accepted');
  assert.throws(() => api.parseLinuxPolicy({ allowedSudoUsers: 'x'.repeat(129) }), /128 belgidan/);
  assert.throws(() => api.parseLinuxPolicy({ allowedSudoUsers: 'DOM\\admin' }), /ishlatmang/);
  assert.throws(() => api.parseLinuxPolicy({ allowedServices: 'a|b' }), /ishlatmang/);
  assert.throws(() => api.parseLinuxPolicy({ allowedTimeServers: Array.from({ length: 51 }, (_, i) => 'ntp' + i).join('\n') }), /ko‘pi bilan 50/);
  assert.throws(() => api.parseLinuxPolicy({ passwordMinLength: '0' }), /1–128/);
  assert.throws(() => api.parseLinuxPolicy({ passwordHistoryMin: '25' }), /0–24/);
  assert.throws(() => api.parseLinuxPolicy({ backupMaxAgeDays: '366' }), /1–365/);
  assert.throws(() => api.parseLinuxPolicy({ lockoutThresholdMax: '2.5' }), /butun son/);
  assert.throws(() => api.parseLinuxPolicy({ passwordMaxAgeDays: '1e2' }), /butun son/);
  assert.doesNotThrow(() => api.parseLinuxPolicy({ passwordHistoryMin: '0' }));
});

test('Linux form fields equal the fields and ranges the service enforces', () => {
  const ranges = Object.fromEntries(api.linuxNumberFields.map(rule => [rule[0], [rule[2], rule[3]]]));
  assert.deepEqual(ranges, { passwordMinLength: [1, 128], passwordMaxAgeDays: [1, 999], passwordHistoryMin: [0, 24], lockoutThresholdMax: [1, 999], backupMaxAgeDays: [1, 365] });
  assert.deepEqual(Array.from(api.linuxListFields, rule => [rule[0], rule[3]]),
    [['allowedSudoUsers', 200], ['forbiddenServices', 200], ['allowedServices', 500], ['allowedTimeServers', 50], ['allowedPrivilegedContainers', 200]]);
  assert.deepEqual(Array.from(api.linuxFlags, rule => rule[0]), ['diskEncryptionRequired', 'auditdRequired', 'remoteLoggingRequired']);
  for (const rule of [...api.linuxListFields, ...api.linuxNumberFields, ...api.linuxFlags]) {
    assert.ok(rule[1].length > 0 && rule[1].length <= 80, rule[0] + ' has a label');
    assert.ok(String(rule[rule.length === 5 ? 4 : 2]).length > 0, rule[0] + ' has a hint');
  }
});

test('Active Directory policy form (AD-002 ... AD-024) builds the document the service validates', () => {
  const rules = api.parseAdPolicy({
    minDomainLevel: '7', minForestLevel: '', approvedDomainControllers: ' dc01 \n\ndc02.corp.example', approvedTrusts: 'partner.example.com', approvedDelegates: 'Helpdesk\nDOMEN\\ou-admin',
    priv: { domainAdmins: 'Administrator\nalice', enterpriseAdmins: '', schemaAdmins: '', builtin: '', any: '' }, privNone: { enterpriseAdmins: true, schemaAdmins: true, domainAdmins: false },
    inactiveUserDays: '90', inactiveComputerDays: '', inactiveAdminDays: ' 60 ', maxPrivilegedAccounts: '12'
  });
  assert.deepEqual(JSON.parse(JSON.stringify(rules)), {
    approvedDomainControllers: ['dc01', 'dc02.corp.example'], approvedTrusts: ['partner.example.com'], approvedDelegates: ['Helpdesk', 'DOMEN\\ou-admin'],
    approvedPrivileged: { domainAdmins: ['Administrator', 'alice'], enterpriseAdmins: [], schemaAdmins: [] }, minDomainLevel: 7, inactiveUserDays: 90, inactiveAdminDays: 60, maxPrivilegedAccounts: 12
  });
  assert.deepEqual(JSON.parse(JSON.stringify(api.parseAdPolicy({ minDomainLevel: '', approvedTrusts: '', priv: { any: '' }, privNone: { any: false } }))), {}, 'empty means not judged');
  assert.deepEqual(JSON.parse(JSON.stringify(api.parseAdPolicy({ minForestLevel: '0' }))), { minForestLevel: 0 }, 'level 0 is a value, not an empty field');
  const doc = api.buildPolicyDocument(base(), values({ ad: { approvedTrusts: 'partner.example.com' } }));
  assert.deepEqual(JSON.parse(JSON.stringify(doc.adPolicy)), { approvedTrusts: ['partner.example.com'] });
  assert.deepEqual(JSON.parse(JSON.stringify(doc.futureField)), { keep: true }, 'other fields stay');
});

test('an empty privileged list is written only through the explicit "hech kimga" check box', () => {
  const nobody = api.parseAdPolicy({ priv: { schemaAdmins: '' }, privNone: { schemaAdmins: true } });
  assert.deepEqual(JSON.parse(JSON.stringify(nobody)), { approvedPrivileged: { schemaAdmins: [] } });
  assert.equal('approvedPrivileged' in api.parseAdPolicy({ priv: { schemaAdmins: '  \n ' }, privNone: {} }), false, 'a blank text field approves nobody only by an explicit choice');
  assert.throws(() => api.parseAdPolicy({ priv: { schemaAdmins: 'alice' }, privNone: { schemaAdmins: true } }), /hech kimga/);
});

test('empty Active Directory policy removes the rules and a missing form keeps them', () => {
  const stored = { ...base(), adPolicy: { approvedTrusts: ['x'], inactiveAdminDays: 90 } };
  const cleared = api.buildPolicyDocument(stored, values({ ad: { approvedTrusts: '', inactiveAdminDays: '', priv: {}, privNone: {} } }));
  assert.equal('adPolicy' in cleared, false, 'no rule means no judgement');
  const untouched = api.buildPolicyDocument(stored, values());
  assert.deepEqual(JSON.parse(JSON.stringify(untouched.adPolicy)), { approvedTrusts: ['x'], inactiveAdminDays: 90 });
  assert.deepEqual(Object.keys(stored.adPolicy), ['approvedTrusts', 'inactiveAdminDays'], 'input is not mutated');
});

test('Active Directory policy form rejects what the service would reject, with a plain message', () => {
  assert.throws(() => api.parseAdPolicy({ approvedTrusts: 'a.example\nA.EXAMPLE' }), /takrorlangan/);
  assert.throws(() => api.parseAdPolicy({ approvedDomainControllers: 'x'.repeat(257) }), /256 belgidan/);
  assert.throws(() => api.parseAdPolicy({ approvedDelegates: 'Help\u0007desk' }), /oddiy matn/);
  assert.throws(() => api.parseAdPolicy({ approvedDomainControllers: Array.from({ length: 201 }, (_, i) => 'dc' + i).join('\n') }), /ko‘pi bilan 200/);
  assert.throws(() => api.parseAdPolicy({ approvedDelegates: Array.from({ length: 501 }, (_, i) => 'u' + i).join('\n') }), /ko‘pi bilan 500/);
  assert.throws(() => api.parseAdPolicy({ priv: { any: Array.from({ length: 501 }, (_, i) => 'u' + i).join('\n') } }), /ko‘pi bilan 500/);
  assert.throws(() => api.parseAdPolicy({ minDomainLevel: '11' }), /0–10/);
  assert.throws(() => api.parseAdPolicy({ minForestLevel: '7.5' }), /0–10/);
  assert.throws(() => api.parseAdPolicy({ inactiveUserDays: '100' }), /30, 45, 60/);
  assert.throws(() => api.parseAdPolicy({ inactiveComputerDays: '14' }), /ro‘yxatdagi/);
  assert.throws(() => api.parseAdPolicy({ inactiveAdminDays: '29' }), /30–3650/);
  assert.throws(() => api.parseAdPolicy({ inactiveAdminDays: '3651' }), /30–3650/);
  assert.throws(() => api.parseAdPolicy({ maxPrivilegedAccounts: '0' }), /1–10000/);
  assert.throws(() => api.parseAdPolicy({ maxPrivilegedAccounts: '1e2' }), /butun son/);
  assert.doesNotThrow(() => api.parseAdPolicy({ inactiveAdminDays: '3650', maxPrivilegedAccounts: '10000', inactiveUserDays: '730' }));
});

test('the password, lockout, Kerberos, NTLM, LAPS and GPO rules are accepted only inside the ranges the service enforces', () => {
  const ok = { maxPasswordAgeDays: '3650', minPasswordAgeDays: '998', lockoutDurationMinutes: '99999', krbtgtMaxAgeDays: '30', lmCompatibilityMin: '0', lapsCoverageMinPercent: '100' };
  assert.deepEqual(JSON.parse(JSON.stringify(api.parseAdPolicy(ok))), { maxPasswordAgeDays: 3650, minPasswordAgeDays: 998, lockoutDurationMinutes: 99999, krbtgtMaxAgeDays: 30, lmCompatibilityMin: 0, lapsCoverageMinPercent: 100 });
  assert.deepEqual(JSON.parse(JSON.stringify(api.parseAdPolicy({ lmCompatibilityMin: '5', lapsCoverageMinPercent: '1', minPasswordAgeDays: '1' }))), { lmCompatibilityMin: 5, lapsCoverageMinPercent: 1, minPasswordAgeDays: 1 });
  for (const [name, bad] of [['maxPasswordAgeDays', '0'], ['maxPasswordAgeDays', '3651'], ['minPasswordAgeDays', '999'], ['lockoutDurationMinutes', '0'], ['lockoutDurationMinutes', '100000'],
    ['krbtgtMaxAgeDays', '29'], ['krbtgtMaxAgeDays', '3651'], ['lmCompatibilityMin', '6'], ['lmCompatibilityMin', '-1'], ['lapsCoverageMinPercent', '0'], ['lapsCoverageMinPercent', '101'],
    ['lapsCoverageMinPercent', '50.5'], ['maxPasswordAgeDays', '1e2']]) {
    assert.throws(() => api.parseAdPolicy({ [name]: bad }), /oralig‘idagi butun son/, name + '=' + bad);
  }
  assert.deepEqual(JSON.parse(JSON.stringify(api.parseAdPolicy({ requiredGpos: 'Default Domain Policy\nDomain Controllers Baseline' }))), { requiredGpos: ['Default Domain Policy', 'Domain Controllers Baseline'] });
  assert.throws(() => api.parseAdPolicy({ requiredGpos: 'A\na' }), /takrorlangan/);
  assert.throws(() => api.parseAdPolicy({ requiredGpos: Array.from({ length: 201 }, (_, i) => 'GPO ' + i).join('\n') }), /ko‘pi bilan 200/);
  assert.equal('requiredGpos' in api.parseAdPolicy({ requiredGpos: ' \n ' }), false, 'a blank list is no rule');
});

test('Active Directory form fields equal the fields and ranges the service enforces', () => {
  assert.deepEqual(Array.from(api.adNumberFields, rule => [rule[0], rule[2], rule[3]]), [['inactiveAdminDays', 30, 3650], ['maxPrivilegedAccounts', 1, 10000], ['maxPasswordAgeDays', 1, 3650],
    ['minPasswordAgeDays', 1, 998], ['lockoutDurationMinutes', 1, 99999], ['krbtgtMaxAgeDays', 30, 3650], ['lmCompatibilityMin', 0, 5], ['lapsCoverageMinPercent', 1, 100]]);
  assert.deepEqual(Array.from(api.adListFields, rule => [rule[0], rule[3]]), [['approvedDomainControllers', 200], ['approvedTrusts', 200], ['approvedDelegates', 500], ['requiredGpos', 200]]);
  assert.deepEqual(Array.from(api.adPrivilegedFields, rule => rule[0]), ['domainAdmins', 'enterpriseAdmins', 'schemaAdmins', 'builtin', 'any']);
  assert.deepEqual(Array.from(api.adEdgeDays), [30, 45, 60, 90, 120, 180, 270, 365, 730]);
  assert.deepEqual(Array.from(api.adEdgeFields, rule => rule[0]), ['inactiveUserDays', 'inactiveComputerDays']);
  assert.deepEqual(Array.from(api.adLevelFields, rule => rule[0]), ['minDomainLevel', 'minForestLevel']);
  assert.deepEqual(Array.from(api.adLevelChoices, row => row[0]), ['', '2', '3', '4', '5', '6', '7', '10']);
  for (const rule of [...api.adLevelFields, ...api.adListFields, ...api.adPrivilegedFields, ...api.adEdgeFields, ...api.adNumberFields]) {
    assert.ok(rule[1].length > 0 && rule[1].length <= 80, rule[0] + ' has a label');
    assert.ok(String(rule[rule.length === 5 ? 4 : rule.length === 4 ? 2 : 2]).length > 0, rule[0] + ' has a hint');
  }
});

test('a stored level the form does not name is kept as an option so saving never drops it', () => {
  assert.equal(api.adLevelRows(null), api.adLevelChoices);
  assert.equal(api.adLevelRows(7), api.adLevelChoices);
  const rows = api.adLevelRows(8);
  assert.deepEqual(Array.from(rows[rows.length - 1]), ['8', 'Daraja 8']);
  assert.equal(rows.length, api.adLevelChoices.length + 1);
});

const adDevice = (over = {}) => ({
  inventory: { activeDirectory: { domain: 'corp.example.test', forestRoot: 'corp.example.test', domainControllers: 2, sites: 2, trusts: 2, users: 12, enabledUsers: 11, computers: 7, groups: 12,
    serviceAccounts: 1, privilegedAccounts: 5, privilegedGroups: [{ label: 'Domain Admins', members: 5, complete: true }, { label: 'Schema Admins', members: null, complete: false }] } },
  checks: [
    { id: 'AD-015', title: 'Bilvosita', outcome: 'observed', reason: 'zanjir', evidence: { details: { complete: true, chainCount: 1, chains: [{ account: 'bob.ops', group: 'Domain Admins', depth: 3, chain: ['bob.ops', 'Helpdesk', 'IT-Staff', 'Domain Admins'] }] } } },
    { id: 'AD-003', title: 'DC', outcome: 'observed', reason: '', evidence: { details: { dcs: [{ name: 'dc01.corp.example.test', site: 'Default-First-Site-Name', gc: true, os: 'Windows Server 2022', rodc: false }] } } },
    { id: 'AD-009', title: 'Vaqt', outcome: 'not_checked', reason: 'Windows tekshiruvi yo‘q', evidence: null }
  ], ...over
});

test('the Active Directory panel shows only numbers the audit stored and "null" for what it did not read', () => {
  const model = api.adPanelModel(adDevice());
  const stats = Object.fromEntries(model.stats);
  assert.deepEqual([stats['Domen'], stats['Domen kontrollerlari'], stats['Foydalanuvchi hisoblari'], stats['Shundan yoqilgan'], stats['Imtiyozli hisoblar']], ['corp.example.test', 2, 12, 11, 5]);
  assert.deepEqual(Array.from(model.groups, row => [row.label, row.members, row.complete]), [['Domain Admins', 5, true], ['Schema Admins', null, false]]);
  assert.deepEqual(Array.from(model.chains.rows, row => row.chain.join(' > ')), ['bob.ops > Helpdesk > IT-Staff > Domain Admins']);
  assert.equal(model.chains.complete, true);
  assert.equal(model.controllers[0].name, 'dc01.corp.example.test');
  assert.deepEqual(Array.from(model.controls, row => [row.id, row.outcome]), [['AD-003', 'observed'], ['AD-009', 'not_checked'], ['AD-015', 'observed']]);
  const missing = api.adPanelModel(adDevice({ inventory: { activeDirectory: { domain: 'corp.example.test', users: null, computers: 'many', groups: -4 } } }));
  const gaps = Object.fromEntries(missing.stats);
  assert.deepEqual([gaps['Foydalanuvchi hisoblari'], gaps['Kompyuter hisoblari'], gaps['Guruhlar'], gaps['Trustlar'], gaps['Imtiyozli hisoblar']], [null, null, null, null, null], 'invalid or absent values are never shown as numbers');
});

test('a device without directory evidence has no Active Directory panel, and damaged evidence is ignored', () => {
  assert.equal(api.adPanelModel({ checks: [{ id: 'WIN-02', outcome: 'pass' }], inventory: {} }), null);
  assert.equal(api.adPanelModel(null), null);
  assert.equal(api.adPanelModel({}), null);
  const twice = adDevice();
  twice.checks.push({ ...twice.checks[0] });
  assert.equal(api.adPanelModel(twice).chains.rows.length, 0, 'two checks with one id are not trusted');
  const damaged = adDevice({ checks: [{ id: 'AD-015', outcome: 'observed', evidence: { details: { chains: [{ chain: 'not a list' }, null, { chain: ['only one'] }] } } }, { id: 'AD-003', evidence: { details: { dcs: 'x' } } }] });
  const model = api.adPanelModel(damaged);
  assert.deepEqual([model.chains.rows.length, model.chains.complete, model.controllers.length], [0, false, 0]);
});

test('the directory security figures come only from stored checks, and an unread control keeps its reason with no rows or numbers', () => {
  const detail = (id, details, outcome = 'observed', reason = '') => ({ id, title: id, outcome, reason, evidence: details === null ? null : { details } });
  const full = api.adPanelModel(adDevice({ checks: [
    detail('AD-031', { psos: [{ name: 'Admins-PSO', precedence: 1, minLength: 16, appliesCount: 2, maxAgeSeconds: 7776000, maxAgeNever: false }], effective: { read: true, total: 5, withPso: 2, accounts: [{ sam: 'admin1', resultantPso: 'CN=Admins-PSO' }, { sam: 'admin2', resultantPso: null }] } }),
    detail('AD-035', { krbtgtAgeDays: 400, krbtgtDisabled: false, controllers: [{ sam: 'DC01$', class: 'rc4_only' }], desOnlyFlag: { users: 1, computers: 0 }, noPreauth: { users: null, computers: 2 } }),
    detail('AD-039', { caCount: 1, templateCount: 9, published: 4, undecided: 2, candidates: [{ name: 'WebServer', patterns: ['esc1'], published: true }] }),
    detail('AD-040', { eligible: 10, covered: 7, coveragePercent: 70, overdue: 1, unreadable: 0, uncovered: 3, windowsSchema: true, legacySchema: false }),
    detail('AD-042', { count: 3, gpos: [{ name: 'Default Domain Policy', linkCount: 1, linkedEnabled: true }], linkPoints: [{ container: 'DC=corp', kind: 'domain', links: [] }], unlinked: ['Old'], brokenLinks: [], listTruncated: false })
  ] })).security;
  assert.deepEqual([full.pso.rows.length, full.pso.effectiveRead, full.pso.total, full.pso.withPso, full.pso.accounts.length], [1, true, 5, 2, 1], 'only accounts with a resultant PSO are listed');
  assert.deepEqual([full.kerberos.age, full.kerberos.disabled, full.kerberos.controllers.length, full.kerberos.desOnly.users, full.kerberos.noPreauth.users], [400, false, 1, 1, null]);
  assert.deepEqual([full.adcs.cas, full.adcs.templates, full.adcs.undecided, full.adcs.candidates[0].patterns[0]], [1, 9, 2, 'esc1']);
  assert.deepEqual([full.laps.eligible, full.laps.covered, full.laps.percent, full.laps.windows, full.laps.legacy], [10, 7, 70, true, false]);
  assert.deepEqual([full.gpo.count, full.gpo.rows.length, full.gpo.points.length, full.gpo.unlinked.length, full.gpo.truncated], [3, 1, 1, 1, false]);
  const unread = api.adPanelModel(adDevice({ checks: [detail('AD-040', null, 'not_checked', 'Kompyuter atributlari o‘qilmadi'), detail('AD-042', { count: 'many', gpos: 'x' }, 'permission_denied', 'GPO konteyneri o‘qilmadi')] })).security;
  assert.deepEqual([unread.laps.eligible, unread.laps.covered, unread.laps.percent, unread.laps.control.reason], [null, null, null, 'Kompyuter atributlari o‘qilmadi']);
  assert.deepEqual([unread.gpo.count, unread.gpo.rows.length, unread.gpo.control.outcome], [null, 0, 'permission_denied']);
  assert.deepEqual([unread.pso.control, unread.kerberos.age, unread.adcs.cas], [null, null, null], 'a control the audit never stored is absent, not empty');
});

test('the AD control list covers every directory control AD-001 to AD-044', () => {
  assert.equal(api.adControlOrder.length, 44);
  assert.deepEqual([api.adControlOrder[0], api.adControlOrder[24], api.adControlOrder[43]], ['AD-001', 'AD-025', 'AD-044']);
});

test('an unread chain list gives its reason instead of an empty "no chains" claim', () => {
  const model = api.adPanelModel(adDevice({ checks: [{ id: 'AD-015', title: 'Bilvosita', outcome: 'permission_denied', reason: 'Guruhlar o‘qilmadi', evidence: null }] }));
  assert.deepEqual([model.chains.rows.length, model.chains.outcome, model.chains.reason], [0, 'permission_denied', 'Guruhlar o‘qilmadi']);
});

// ---- AD CS table of the AD security view (AD-039): who may request or change a template ----------------------------------------------------------------
const adcsView = (candidates, outcome = 'observed') => {
  const model = api.adPanelModel(adDevice({ checks: [{ id: 'AD-039', title: 'AD CS', outcome, reason: 'Sabab matni', evidence: { details: { caCount: 1, templateCount: 3, published: 2, undecided: 0, candidates } } }] }));
  const rendered = context.adSecurityHtml(model.security, (title, body) => '\n' + title + '\n' + body + '\n', (rows, render, headers, emptyText) => context.table(headers, rows.map(render), emptyText), value => value === true ? 'Ha' : value === false ? 'Yo‘q' : '—');
  const line = rendered.split('\n').find(text => text.includes('{"headers":["Shablon"'));
  assert.ok(line, 'the AD CS table is rendered');
  return JSON.parse(line.slice(line.indexOf('{"headers":["Shablon"')));  // the table is the last thing of its section body
};
const DOMAIN = 'S-1-5-21-1111111111-2222222222-3333333333';

test('the AD CS table names the broad trustees the DACL grants request and change rights to instead of a yes/no that the data never carries', () => {
  const view = adcsView([{ name: 'WebServer', patterns: ['esc1', 'esc4'], published: true, ekuClass: 'client_auth', enrolleeSuppliesSubject: true,
    broadEnroll: ['S-1-1-0', DOMAIN + '-513'], broadWrite: ['S-1-5-11'], otherEnroll: 2, otherWrite: 0 }]);
  const cell = view.rows[0][4];
  assert.match(cell, /So‘rash: Everyone: barcha foydalanuvchilar; Domain Users: barcha domen foydalanuvchilari \(…-513\); boshqa 2 ta hisob yoki guruh/);
  assert.match(cell, /O‘zgartirish: Authenticated Users: tizimga kirgan har bir hisob<\/small>/);
  assert.doesNotMatch(cell, /—/, 'a read list is never shown as "not read"');
  assert.doesNotMatch(cell, /: Ha|: Yo‘q/);
  assert.equal(view.rows[0][1], 'ESC1, ESC4');
});

test('an empty trustee list reads "Yo‘q" and only a missing or damaged one reads "—"', () => {
  const none = adcsView([{ name: 'A', patterns: ['esc4'], broadEnroll: [], broadWrite: [] }]).rows[0][4];
  assert.match(none, /^So‘rash: Yo‘q<small[^>]*>O‘zgartirish: Yo‘q<\/small>$/);
  const unread = adcsView([{ name: 'B', patterns: ['esc4'] }, { name: 'C', patterns: ['esc4'], broadEnroll: null, broadWrite: null }, { name: 'D', patterns: ['esc4'], broadEnroll: 'S-1-1-0', broadWrite: { sid: 'S-1-1-0' } }]).rows;
  for (const row of unread) assert.match(row[4], /^So‘rash: —<small[^>]*>O‘zgartirish: —<\/small>$/, row[0]);
  const damaged = adcsView([{ name: 'E', patterns: ['esc4'], broadEnroll: [null, 5, '<b>x</b>'], broadWrite: ['not-a-sid'] }]).rows[0][4];
  assert.match(damaged, /^So‘rash: —<small[^>]*>O‘zgartirish: —<\/small>$/, 'a list with no valid SID is not read');
  assert.doesNotMatch(damaged, /<b>/);
  const others = adcsView([{ name: 'F', patterns: ['esc4'], broadEnroll: [], broadWrite: [], otherEnroll: 3, otherWrite: 1 }]).rows[0][4];
  assert.match(others, /So‘rash: Yo‘q; boshqa 3 ta hisob yoki guruh<small[^>]*>O‘zgartirish: Yo‘q; boshqa 1 ta hisob yoki guruh/);
});

test('trustees are escaped, an unknown SID is shown as written and long lists are cut with a count', () => {
  const many = Array.from({ length: 9 }, (_, index) => DOMAIN + '-' + (2000 + index));
  const text = context.adTrusteeText(many, undefined);
  assert.equal(text.split('; ').length, 6);
  assert.match(text, new RegExp(DOMAIN + '-2005 va yana 3 ta$'));
  assert.equal(context.adTrusteeText(['S-1-5-32-546'], 0), 'Guests: mehmon guruhi');
  assert.equal(context.adTrusteeText([DOMAIN + '-515'], null), 'Domain Computers: barcha domen kompyuterlari (…-515)');
  assert.equal(context.adTrusteeText(['S-1-5-32-' + '515'], null), 'S-1-5-32-515', 'a RID name is only given to a domain SID');
});

test('the AD CS table labels the certificate purpose in Uzbek and keeps an unknown class as read', () => {
  const rows = adcsView([{ name: 'A', patterns: ['esc2'], ekuClass: 'any_purpose' }, { name: 'B', patterns: ['esc2'], ekuClass: 'no_eku' }, { name: 'C', patterns: ['esc1'], ekuClass: 'client_auth' },
    { name: 'D', patterns: ['esc1'], ekuClass: 'other' }, { name: 'E', patterns: ['esc1'], ekuClass: 'new_class' }, { name: 'F', patterns: ['esc1'] }]).rows;
  assert.match(rows[0][0], /Maqsad \(EKU\): istalgan maqsad</);
  assert.match(rows[1][0], /Maqsad \(EKU\): belgilanmagan \(istalgan maqsad\)</);
  assert.match(rows[2][0], /Maqsad \(EKU\): mijoz kirishi</);
  assert.match(rows[3][0], /Maqsad \(EKU\): boshqa maqsad</);
  assert.match(rows[4][0], /: new_class</);
  assert.match(rows[5][0], /: —</);
  for (const row of rows) assert.doesNotMatch(row[0], /EKU sinfi/);
});

test('the AD CS table without candidates shows the control reason and not an empty claim', () => {
  const view = adcsView([], 'permission_denied');
  assert.deepEqual(view.rows, []);
  assert.equal(view.empty, 'Sabab matni');
  assert.equal(adcsView([], 'observed').empty, 'Nomzod naqsh topilmadi (bu xavfsizlik isboti emas).');
  assert.deepEqual(adcsView([{ name: 'Z', patterns: ['esc1'] }]).headers.slice(3), ['Nomni so‘rovchi beradi', 'Keng doira huquqi']);
});

// ---- PSO table and krbtgt row of the AD security view (AD-031, AD-035) -----------------------------------------------------------------------------------
const securityHtml = checks => {
  const model = api.adPanelModel(adDevice({ checks }));
  return context.adSecurityHtml(model.security, (title, body) => '\n' + title + '\n' + body + '\n', (rows, render, headers, emptyText) => context.table(headers, rows.map(render), emptyText), value => value === true ? 'Ha' : value === false ? 'Yo‘q' : '—');
};
const psoRows = unknown => {
  const rendered = securityHtml([{ id: 'AD-031', title: 'PSO', outcome: 'observed', reason: 'Sabab', evidence: { details: { psos: [{ name: 'Admins-PSO', precedence: 1, minLength: 16, history: 24, appliesCount: 2, maxAgeSeconds: 7776000, maxAgeNever: false, lockoutThreshold: 5, unknown }] } } }]);
  const line = rendered.split('\n').find(text => text.includes('{"headers":["PSO"'));
  assert.ok(line, 'the PSO table is rendered');
  const start = line.indexOf('{"headers":["PSO"'), end = line.indexOf('}<p class="runtime-muted">', start);  // a note about the effective PSO follows the table on the same line
  return JSON.parse(line.slice(start, end + 1)).rows;
};

test('the PSO table says some values were not read only when the audit listed unread values, never for an empty list', () => {
  const note = /Ba’zi qiymatlar o‘qilmadi/;
  assert.doesNotMatch(psoRows([])[0][4], note, 'an empty list of unread values is a fully read PSO');
  assert.doesNotMatch(psoRows(undefined)[0][4], note);
  assert.doesNotMatch(psoRows(null)[0][4], note);
  assert.doesNotMatch(psoRows('maxAge')[0][4], note, 'a damaged (non-list) value is not trusted as a note');
  assert.match(psoRows(['maxAge'])[0][4], note);
  assert.match(psoRows(['maxAge', 'history'])[0][4], note);
  assert.equal(psoRows([])[0][4], '2', 'a fully read PSO shows only the number of objects it applies to');
  assert.match(psoRows(['maxAge'])[0][4], /^2<small/, 'the number of objects the PSO applies to is still shown next to the note');
});

test('the krbtgt row names the account state in words instead of an ambiguous yes/no', () => {
  const view = (disabled) => securityHtml([{ id: 'AD-035', title: 'Kerberos', outcome: 'observed', reason: 'Sabab', evidence: { details: { krbtgtAgeDays: 90, krbtgtDisabled: disabled, controllers: [] } } }]);
  assert.match(view(true), /krbtgt hisobi holati<\/dt><dd>O‘chirilgan \(bu odatiy holat\)/);
  assert.match(view(false), /krbtgt hisobi holati<\/dt><dd>Yoqilgan/);
  assert.match(view(null), /krbtgt hisobi holati<\/dt><dd class="runtime-muted">O‘qilmadi/);
  assert.doesNotMatch(view(true), /o‘chirilganmi/);
});
