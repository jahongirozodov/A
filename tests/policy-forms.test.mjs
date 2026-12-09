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
  oneLine('portList'), oneLine('togglePortList'), oneLine('checkGroup'),
  between('  var logActions =', '  var plainTerms ='),
  between('  var plainTerms =', '  var confidenceNames ='),
  'this.api = {list, parseApprovedInventory, formatApprovedInventory, parseServiceAllowlist, formatServiceAllowlist, parseSegmentation, formatZones, formatForbidden, buildPolicyDocument, parseWindowsPolicy, formatWindowsList, parseLinuxPolicy, linuxListFields, linuxNumberFields, linuxFlags, windowsListFields, windowsNumberFields, windowsHardeningListFields, windowsHardeningNumberFields, windowsHardeningFlags, windowsUsbChoices, upsertRequirement, removeRequirement, parseTokens, toggleToken, filterCatalog, validationText, togglePortList, portList, logDetails, plain, checkGroup, policyThresholds, remediationLevels, catalogStatusNames, logActions};'
].join('\n');
const context = vm.createContext({});
vm.runInContext(code, context);
const api = context.api;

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
