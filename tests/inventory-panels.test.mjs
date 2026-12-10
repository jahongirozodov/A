import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import vm from 'node:vm';

// src/inventory-panels.js is pure: it gets the plain answer of GET /api/inventory/changes and the interface's small helper set and returns text or plain objects.
const runtime = await readFile(new URL('../src/desktop-runtime.js', import.meta.url), 'utf8');
const source = await readFile(new URL('../src/inventory-panels.js', import.meta.url), 'utf8');
const oneLine = name => {
  const match = runtime.match(new RegExp('^  function ' + name + '\\(.*$', 'm'));
  assert.ok(match, name + ' exists in desktop-runtime.js');
  return match[0];
};
const context = vm.createContext({});
vm.runInContext(`
  ${['esc', 'button', 'attr', 'isRequired', 'field', 'input'].map(oneLine).join('\n')}
  function table(headers, rows, emptyText) {
    return '<table data-headers="' + headers.join('|') + '">' + (rows.length ? rows.map(function (cells) { return '<tr>' + cells.map(function (cell) { return '<td>' + cell + '</td>'; }).join('') + '</tr>'; }).join('') : '<tr><td class="empty-state">' + esc(emptyText) + '</td></tr>') + '</table>';
  }
  this.helpers = {esc: esc, button: button, attr: attr, table: table, field: field, input: input, glyph: function () { return ''; }};
`, context);
vm.runInContext(source, context);
const IP = context.ARKONInventory;
const panels = IP.create(context.helpers);
const inside = (html, text) => assert.ok(html.includes(text), 'expected «' + text + '» in: ' + html.slice(0, 600));
const outside = (html, text) => assert.ok(!html.includes(text), 'did not expect «' + text + '»');

const KINDS = ['new_asset', 'reappeared', 'not_observed', 'ip_changed', 'mac_on_several_addresses', 'service_opened', 'service_closed', 'version_changed'];
const LABELS = {new_asset: 'Yangi aktiv', reappeared: 'Qayta paydo bo‘ldi', not_observed: 'Kuzatilmadi', ip_changed: 'IP o‘zgargan bo‘lishi mumkin', mac_on_several_addresses: 'Bir MAC bir nechta manzilda',
                service_opened: 'Xizmat ochildi', service_closed: 'Xizmat yopildi', version_changed: 'Versiya o‘zgardi'};
const row = (kind, extra = {}) => ({kind, label: LABELS[kind], reason: 'Sabab ' + kind, ip: '10.1.0.2', mac: null, name: 'sw-core', auditId: 'A2', fromAuditId: 'A1', at: '2026-12-02T10:00:00Z', details: {}, evidence: [], ...extra});
const view = (rows, extra = {}) => ({schema: 'arkon-inventory-changes-1', origin: 'live', audits: ['A1', 'A2'], kinds: KINDS.map(kind => ({kind, label: LABELS[kind]})),
  counts: Object.fromEntries(KINDS.map(kind => [kind, rows.filter(r => r.kind === kind).length])), total: rows.length, rows, limits: ['Faqat jonli tarmoq auditlari taqqoslanadi.'], ...extra});

test('detailText says what differs for each kind and nothing for a lifecycle row', () => {
  assert.equal(IP.detailText(row('service_opened', {details: {service: 'tcp/3389'}})), 'tcp/3389');
  assert.equal(IP.detailText(row('version_changed', {details: {subject: 'os', before: 'Win 2019', after: 'Win 2022'}})), 'OS: Win 2019 → Win 2022');
  assert.equal(IP.detailText(row('version_changed', {details: {subject: 'tcp/443', before: 'nginx 1.24', after: 'nginx 1.26'}})), 'tcp/443: nginx 1.24 → nginx 1.26');
  assert.equal(IP.detailText(row('ip_changed', {details: {fromIp: '10.1.0.2', toIp: '10.1.0.9', mac: 'aa:bb:cc:00:00:01'}})), '10.1.0.2 → 10.1.0.9 · aa:bb:cc:00:00:01');
  assert.equal(IP.detailText(row('new_asset')), '');
  assert.equal(IP.detailText({kind: 'version_changed'}), ': — → —');
});

test('visibleRows drops the kinds that are switched off and survives a damaged view', () => {
  const v = view([row('new_asset'), row('service_opened'), row('service_closed')]);
  assert.deepEqual(IP.visibleRows(v, {}).map(r => r.kind), ['new_asset', 'service_opened', 'service_closed']);
  assert.deepEqual(IP.visibleRows(v, {service_opened: true}).map(r => r.kind), ['new_asset', 'service_closed']);
  assert.equal(IP.visibleRows(null, {}).length, 0);
  assert.equal(IP.visibleRows({rows: 'x'}, {}).length, 0);
  assert.equal(IP.visibleRows({rows: [null, 5, row('new_asset')]}, {}).length, 1);
});

test('the change table shows each row with its own reason, the evidence hash and the audits compared; the limits stay visible', () => {
  const html = panels.changesPanel(view([row('service_opened', {details: {service: 'tcp/3389'}, evidence: [{checkId: 'NET-REACHABILITY', sha256: 'e'.repeat(64)}]}), row('not_observed', {fromAuditId: null})]), {});
  inside(html, 'data-headers="Vaqt|Tur|Qurilma|Tafsilot|Asos|Dalil"');
  inside(html, '2026-12-02 10:00');
  inside(html, 'Xizmat ochildi');
  inside(html, 'tcp/3389');
  inside(html, 'Sabab service_opened');
  inside(html, 'A1 → A2');
  inside(html, 'eeeeeeeeeeee');
  inside(html, 'sw-core <span class="mono">10.1.0.2</span>');
  inside(html, 'Faqat jonli tarmoq auditlari taqqoslanadi.');
  inside(html, 'Kuzatilmadi');
  assert.equal(panels.changesPanel(null, {}), '', 'nothing is drawn before the server answered');
});

test('a MAC after the addresses goes on its own line in the detail cell', () => {
  const html = panels.changesPanel(view([row('ip_changed', {details: {fromIp: '10.1.0.2', toIp: '10.1.0.9', mac: 'aa:bb:cc:00:00:01'}})]), {});
  inside(html, '10.1.0.2 → 10.1.0.9<br><span class="mono">aa:bb:cc:00:00:01</span>');
});

test('hostile device names and values are escaped as text', () => {
  const html = panels.changesPanel(view([row('version_changed', {name: '<img src=x onerror=alert(1)>', details: {subject: '<b>', before: '<i>', after: '</i>'}})]), {});
  outside(html, '<img src=x');
  outside(html, '<b>:');
  inside(html, '&lt;img src=x onerror=alert(1)&gt;');
  inside(html, '&lt;b&gt;: &lt;i&gt; → &lt;/i&gt;');
});

test('empty states are honest: fewer than two live audits, no difference, or a filter with no match', () => {
  inside(panels.changesPanel(view([], {audits: ['A1']}), {}), 'Taqqoslash uchun kamida ikkita jonli audit kerak.');
  inside(panels.changesPanel(view([], {audits: []}), {}), 'Taqqoslash uchun kamida ikkita jonli audit kerak.');
  inside(panels.changesPanel(view([], {audits: ['A1', 'A2']}), {}), 'Jonli auditlar orasida o‘zgarish kuzatilmadi.');
  inside(panels.changesPanel(view([row('new_asset')]), {hidden: {new_asset: true}}), 'Tanlangan filtrga mos o‘zgarish yo‘q.');
});

test('with the interface formatter the change time is shown in the office zone; without it the stored text is cut', () => {
  const zoned = IP.create({...context.helpers, date: value => 'D[' + value + ']'});
  const rows = view([row('service_opened', {details: {service: 'tcp/3389'}})]);
  inside(zoned.changesPanel(rows, {}), 'D[2026-12-02T10:00:00Z]');
  outside(zoned.changesPanel(rows, {}), '2026-12-02 10:00');
  inside(panels.changesPanel(rows, {}), '2026-12-02 10:00');
  assert.ok(zoned.changesPanel(view([row('new_asset', {at: null})]), {}).includes('—'), 'a missing time stays a dash');
});

test('kind chips are toggles with the counts the server gave and a text label', () => {
  const html = panels.kindChips(view([row('new_asset'), row('new_asset'), row('service_closed')]), {service_closed: true});
  inside(html, 'role="group" aria-label="O‘zgarish turi bo‘yicha filtr"');
  inside(html, 'data-real-action="change-kind" data-kind="new_asset" data-focus-key="change-kind-new_asset" aria-pressed="true"');
  inside(html, 'Yangi aktiv<i>2</i>');
  inside(html, 'data-kind="service_closed" data-focus-key="change-kind-service_closed" aria-pressed="false"');
  assert.equal((html.match(/<button/g) || []).length, KINDS.length);
});

test('long tables are cut with an honest count and a show-more button; nothing is drawn when everything is shown', () => {
  const rows = Array.from({length: 120}, (_, i) => row('new_asset', {ip: '10.1.0.' + (i + 1)}));
  const first = panels.changesPanel(view(rows), {limit: 50});
  assert.equal((first.match(/<tr>/g) || []).length, 50);
  inside(first, '50 / 120 ko‘rsatilmoqda.');
  inside(first, 'data-real-action="change-more"');
  inside(first, 'Yana 50 ta ko‘rsatish');
  inside(panels.changesPanel(view(rows), {limit: 100}), 'Yana 20 ta ko‘rsatish');
  outside(panels.changesPanel(view(rows), {limit: 150}), 'change-more');
  const footer = panels.more(100, 450, 'inventory-more', 100);
  inside(footer, '100 / 450 ko‘rsatilmoqda.');
  inside(footer, 'data-real-action="inventory-more"');
  inside(footer, 'Yana 100 ta ko‘rsatish');
  assert.equal(panels.more(40, 40, 'inventory-more', 100), '');
  assert.equal(panels.more(0, 0, 'inventory-more', 100), '');
});

// ---- LAN-06: the inventory card ----
const plain = value => JSON.parse(JSON.stringify(value));
const tlsService = (port, tls) => ({port, transport: 'tcp', name: 'HTTPS', tls});
const certificate = (extra = {}) => ({subject: 'CN=srv.local', issuer: 'CN=Mahalliy CA', notBefore: '2026-01-01T00:00:00+00:00', notAfter: '2027-01-01T00:00:00+00:00', daysRemaining: 21, expired: false, sha256Fingerprint: 'ab'.repeat(32), ...extra});

test('certificateRows reports only what the probe recorded, with the chain state it recorded', () => {
  const rows = plain(IP.certificateRows([
    tlsService(443, {verified: true, certificate: certificate()}),
    tlsService(8443, {verified: false, validationError: 'untrusted_chain', certificateObservationOnly: true, certificate: certificate({expired: true, daysRemaining: -3})}),
    tlsService(9443, {verified: false, validationError: 'something_new', certificate: certificate({notYetValid: true})}),
    tlsService(10443, {verified: false, certificate: certificate()}),
    {port: 80, transport: 'tcp', name: 'HTTP'}, tlsService(7000, {protocolError: 'ConnectionResetError'}), null, 'x',
  ]));
  assert.deepEqual(rows.map(r => r.port), ['443/tcp', '8443/tcp', '9443/tcp', '10443/tcp']);
  assert.equal(rows[0].chain, 'Zanjir va nom tasdiqlangan');
  assert.equal(rows[0].validity, 'Yana 21 kun');
  assert.equal(rows[1].chain, 'Zanjir ishonchli emas');
  assert.equal(rows[1].validity, 'Muddati tugagan');
  assert.equal(rows[1].observedOnly, true);
  assert.equal(rows[2].chain, 'Sertifikat tekshiruvdan o‘tmadi', 'an unknown error code is a failed check, never a pass');
  assert.equal(rows[2].validity, 'Hali kuchga kirmagan');
  assert.equal(rows[3].chain, 'Zanjir tekshiruvi natijasi noma’lum', 'no verdict recorded is shown as unknown, never as verified');
  assert.deepEqual(plain(IP.certificateRows(null)), []);
});

test('the certificate panel is honest when nothing was observed and escapes certificate text', () => {
  inside(panels.certificatePanel([]), 'Sertifikat kuzatilmagan');
  inside(panels.certificatePanel([{port: 80, name: 'HTTP'}]), 'Sertifikat kuzatilmagan');
  const html = panels.certificatePanel([tlsService(443, {verified: true, certificate: certificate({subject: '<img src=x onerror=alert(1)>'})})]);
  inside(html, 'data-headers="Port|Sertifikat|Amal qilish|Holat"');
  inside(html, '&lt;img src=x onerror=alert(1)&gt;');
  outside(html, '<img src=x');
  inside(html, 'abababababab');
  inside(html, 'Beruvchi:</span> <span translate="no">CN=Mahalliy CA</span>');
});

test('observed-only certificates say that nothing was sent after the handshake', () => {
  inside(panels.certificatePanel([tlsService(443, {verified: false, validationError: 'untrusted_chain', certificateObservationOnly: true, certificate: certificate()})]), 'Faqat kuzatildi: ulanishdan keyin hech narsa yuborilmagan.');
});

test('the interface panel lists SNMP interfaces and says so plainly when there are none', () => {
  inside(panels.interfacePanel({}), 'Interfeys ro‘yxati o‘qilmagan');
  inside(panels.interfacePanel(null), 'Interfeys ro‘yxati o‘qilmagan');
  const html = panels.interfacePanel({snmpInterfaces: [{ifIndex: 1, ifName: 'Gi0/1', ifHighSpeedMbps: 1000, ifAlias: '<b>uplink</b>'}, {ifIndex: 2}, null, 7]});
  inside(html, 'data-headers="Interfeys|Tezlik (Mbit/s)|Izoh"');
  inside(html, 'Gi0/1');
  inside(html, '1000');
  inside(html, '&lt;b&gt;uplink&lt;/b&gt;');
  inside(html, '#2');
  assert.equal(IP.interfaceRows({snmpInterfaces: 'x'}).length, 0);
});

const profile = (extra = {}) => ({owner: {value: 'IT bo‘limi', source: 'operator', by: 'admin', at: '2026-12-10T10:00:00Z', evidenceValue: null}, location: {value: null, source: null, by: null, at: null, evidenceValue: null}, criticality: null, history: [], ...extra});

test('the profile group shows owner, location and criticality with their source, and an edit form only for writers', () => {
  const writer = panels.profileGroup(profile(), 'asset-abc', true);
  inside(writer, 'Mas’ul va joylashuv');
  inside(writer, '<span translate="no">IT bo‘limi</span>');
  inside(writer, '<span>operator kiritgan</span><span translate="no">: admin, 2026-12-10 10:00</span>');
  inside(writer, 'Kiritilmagan');
  inside(writer, 'Qurilma darajasida belgilanmagan');
  inside(writer, 'data-real-form="asset-profile" data-asset-id="asset-abc"');
  inside(writer, 'id="assetOwner"');
  inside(writer, 'value="IT bo‘limi"');
  inside(writer, 'maxlength="120"');
  inside(writer, '<label for="assetLocation">Joy</label>');
  const reader = panels.profileGroup(profile(), 'asset-abc', false);
  inside(reader, 'IT bo‘limi');
  outside(reader, 'data-real-form');
  outside(reader, '<input');
  assert.equal(panels.profileGroup(null, 'asset-abc', true), '');
});

test('an imported value is shown as evidence and stays visible beside the operator value; the form starts from the operator value only', () => {
  const evidenceOnly = panels.profileGroup(profile({owner: {value: 'Import egasi', source: 'evidence', by: null, at: null, evidenceValue: null}}), 'asset-abc', true);
  inside(evidenceOnly, 'Import egasi');
  inside(evidenceOnly, 'dalildan (import yoki audit)');
  outside(evidenceOnly, 'value="Import egasi"');
  const both = panels.profileGroup(profile({owner: {value: 'Operator', source: 'operator', by: 'admin', at: '2026-12-10T10:00:00Z', evidenceValue: 'Import egasi'}}), 'asset-abc', true);
  inside(both, 'Dalildagi qiymat: <span translate="no">Import egasi</span>');
  inside(both, 'value="Operator"');
});

test('profile text and the criticality line are escaped as text', () => {
  const html = panels.profileGroup(profile({owner: {value: '<script>alert(1)</script>', source: 'operator', by: '<i>x</i>', at: null, evidenceValue: '"><b>'}, criticality: {level: 4, name: 'Juda yuqori', by: '<u>u</u>', at: '2026-12-09T08:00:00Z'}}), 'asset-"x', true);
  outside(html, '<script>');
  inside(html, '&lt;script&gt;alert(1)&lt;/script&gt;');
  outside(html, '<i>x</i>');
  outside(html, '<u>u</u>');
  inside(html, 'Juda yuqori');
  outside(html, 'asset-"x');
});

// ---- The "Dasturlar" tab of the device dialog (TZ 20 software_inventory): the view is shown as the server returned it, with its state and reasons. ----
const program = (name, extra = {}) => ({name, version: '1.0', publisher: 'Vendor', arch: '64', origin: 'windows', repeats: 0, ...extra});
const sourceRow = (state, extra = {}) => ({kind: 'windows', label: 'Windows reyestri (Uninstall)', state, reason: null, evidence: {checkId: 'WIN-SOFTWARE', sha256: 'ab'.repeat(32), observedAt: '2026-12-10T08:00:00Z'}, rows: 3, ...extra});
const softwareView = (items, extra = {}) => ({schema: 'arkon-software-1', deviceId: '10.0.0.5', sources: [sourceRow('read')], items, total: items.length, repeated: 0, viewLimited: false, complete: true,
  limits: ['Reyestrga yozilmagan (portativ) dasturlar va paket menejeridan tashqari o‘rnatilgan dasturlar ro‘yxatda yo‘q.'], ...extra});

test('a complete list shows its source, evidence reference, every program and what the list leaves out', () => {
  const html = panels.softwarePanel(softwareView([program('7-Zip'), program('Notepad++', {arch: '32', version: null, publisher: null})]), {});
  inside(html, '2 ta dastur to‘liq o‘qildi.');
  inside(html, 'To‘liq o‘qildi');
  inside(html, 'Windows reyestri (Uninstall)');
  inside(html, 'WIN-SOFTWARE');
  inside(html, '<span>3 qator o‘qildi</span>');
  inside(html, 'abababababab');
  inside(html, '<span translate="no">7-Zip</span>');
  inside(html, '64-bit');
  inside(html, '32-bit');
  inside(html, 'Noma’lum');
  inside(html, 'portativ');
  inside(html, 'data-real-input="software-query"');
  outside(html, 'software-more');
  outside(html, 'zaif');
});

test('a partial list says it is incomplete and a list with a failed source never reads as complete', () => {
  const partial = panels.softwarePanel(softwareView([program('7-Zip')], {sources: [sourceRow('partial', {reason: 'Dasturlar ro‘yxati to‘liq emas.'})], complete: false}), {});
  inside(partial, 'ro‘yxat to‘liq emas, qolgan dasturlar noma’lum');
  inside(partial, 'Qisman o‘qildi');
  inside(partial, 'Dasturlar ro‘yxati to‘liq emas.');
  outside(partial, 'to‘liq o‘qildi.');
});

test('a list that was not read says so: no program rows are invented and an empty list is not "no programs"', () => {
  const notRead = panels.softwarePanel(softwareView([], {sources: [sourceRow('not_read', {reason: 'Dasturlar ro‘yxati o‘qilmadi: hisobda ruxsat yo‘q.', rows: 0})], complete: false}), {});
  inside(notRead, 'Dasturlar ro‘yxati olinmadi. Ro‘yxat yo‘qligi dasturlar yo‘qligini bildirmaydi.');
  inside(notRead, 'O‘qilmadi');
  inside(notRead, 'hisobda ruxsat yo‘q');
  inside(notRead, 'Ko‘rsatish uchun dastur qatori yo‘q.');
  outside(notRead, 'ta dastur to‘liq o‘qildi');
  outside(notRead, 'To‘liq o‘qildi');
  const na = panels.softwarePanel(softwareView([], {sources: [sourceRow('not_applicable', {kind: 'linux', label: 'Linux paket menejeri', reason: 'Paket menejeri yo‘q.', rows: 0})], complete: false}), {});
  inside(na, 'Taalluqli emas');
  outside(na, '0 qator o‘qildi');
  const invalid = panels.softwarePanel(softwareView([], {sources: [sourceRow('invalid', {reason: 'Dalil takroriy.', rows: 0})], complete: false}), {});
  inside(invalid, 'Yaroqsiz dalil');
});

test('no source at all (no Windows or Linux read) gives the plain "not read" note and still lists the limits', () => {
  const none = panels.softwarePanel({schema: 'arkon-software-1', sources: [], items: [], total: 0, limits: ['Cheklov matni.']}, {});
  inside(none, 'dasturlar ro‘yxati o‘qilmagan');
  inside(none, 'dasturlar yo‘qligini bildirmaydi');
  inside(none, 'Cheklov matni.');
  outside(none, 'data-real-input');
  inside(panels.softwarePanel(null, {}), 'o‘qilmagan');
  inside(panels.softwarePanel('x', {}), 'o‘qilmagan');
});

test('repeated rows are shown once with the number of repeats, and a cut view is announced', () => {
  const html = panels.softwarePanel(softwareView([program('Dup', {repeats: 2})], {repeated: 2, viewLimited: true}), {});
  inside(html, 'Ro‘yxatda 3 marta uchradi; bir marta ko‘rsatildi.');
  inside(html, 'jami 2 ta takror');
  inside(html, 'Ko‘rinish 1 qatorgacha cheklangan');
});

test('the list is cut at the page size and a "show more" button asks for the next page', () => {
  const items = Array.from({length: 250}, (_, i) => program('App ' + String(i).padStart(3, '0')));
  const first = panels.softwarePanel(softwareView(items), {});
  inside(first, 'App 099');
  outside(first, 'App 100');
  inside(first, '100 / 250 ko‘rsatilmoqda.');
  inside(first, 'data-real-action="software-more"');
  inside(first, 'Yana 100 ta ko‘rsatish');
  const second = panels.softwareList(softwareView(items), {limit: 200});
  inside(second, 'App 199');
  outside(second, 'App 200');
  inside(second, 'Yana 50 ta ko‘rsatish');
  outside(panels.softwareList(softwareView(items), {limit: 250}), 'software-more');
});

test('the search filters by name, version and publisher without changing the list, and finds nothing honestly', () => {
  const v = softwareView([program('7-Zip', {version: '23.01', publisher: 'Igor Pavlov'}), program('Chrome', {version: '120.0', publisher: 'Google LLC'}), program('NoVersion', {version: null, publisher: null})]);
  assert.deepEqual(plain(IP.softwareRows(v, '').map(r => r.name)), ['7-Zip', 'Chrome', 'NoVersion']);
  assert.deepEqual(plain(IP.softwareRows(v, 'zip').map(r => r.name)), ['7-Zip']);
  assert.deepEqual(plain(IP.softwareRows(v, 'GOOGLE').map(r => r.name)), ['Chrome']);
  assert.deepEqual(plain(IP.softwareRows(v, '120.').map(r => r.name)), ['Chrome']);
  assert.deepEqual(plain(IP.softwareRows(v, '  ').map(r => r.name)), ['7-Zip', 'Chrome', 'NoVersion']);
  assert.equal(IP.softwareRows(v, 'yoq-dastur').length, 0);
  inside(panels.softwareList(v, {query: 'yoq-dastur'}), 'Qidiruvga mos dastur topilmadi.');
  assert.equal(v.items.length, 3);
});

test('program, version and publisher text is escaped; a damaged row is skipped, not shown', () => {
  const html = panels.softwarePanel(softwareView([program('<script>alert(1)</script>', {version: '"><b>', publisher: '<i>p</i>'}), null, {name: 5}, 'x']), {});
  outside(html, '<script>');
  outside(html, '<i>p</i>');
  outside(html, '"><b>');
  inside(html, '&lt;script&gt;alert(1)&lt;/script&gt;');
  const reason = panels.softwarePanel(softwareView([], {sources: [sourceRow('not_read', {reason: '<img src=x>', label: '<b>L</b>'})], complete: false}), {});
  outside(reason, '<img');
  outside(reason, '<b>L</b>');
});

test('the device dialog loads the list only when its tab is opened and from the audit endpoint of that device', () => {
  inside(runtime, "tabs.push(['software', 'Dasturlar', null, softwareShell(d, auditId)])");
  inside(runtime, "if (node.dataset.tab === 'software') loadDeviceSoftware();");
  inside(runtime, "'/api/audits/' + enc(box.dataset.auditId) + '/devices/' + enc(box.dataset.deviceId) + '/software'");
  inside(runtime, "case 'software-more':");
  inside(runtime, "kind === 'software-query'");
});

test('classificationRows: the stored «Turi» is explained only while the evidence-based class is unknown', () => {
  const known = IP.classificationRows({type: 'Server', classification: {role: 'domain_controller', label: 'Domen kontrolleri', confidence: 'confirmed', confidenceLabel: 'Tasdiqlangan', reasons: ['Sabab 1', 'Sabab 2']}});
  assert.deepEqual(JSON.parse(JSON.stringify(known)).filter(pair => pair[1]), [['Aniqlangan tur', 'Domen kontrolleri · Tasdiqlangan'], ['Sabab', 'Sabab 1 Sabab 2']]);
  const unknown = {role: 'unknown', label: 'Noma’lum', confidence: 'unknown', confidenceLabel: 'Noma’lum', reasons: ['Yetarli dalil yo‘q.'], computedOnRead: true};
  const rows = JSON.parse(JSON.stringify(IP.classificationRows({type: 'Router', classification: unknown}))).filter(pair => pair[1]);
  assert.deepEqual(rows.map(pair => pair[0]), ['Aniqlangan tur', 'Sabab', '«Turi» haqida', 'Hisoblash']);
  assert.equal(rows[0][1], 'Noma’lum', 'an unknown class shows no confidence word');
  assert.ok(rows[2][1].includes('dalil asosidagi tasnif deb hisoblamaydi'));
  for (const type of ['Noma’lum', 'Boshqa', '', null, undefined, 5]) {
    const plain = JSON.parse(JSON.stringify(IP.classificationRows({type, classification: unknown}))).filter(pair => pair[1]);
    assert.deepEqual(plain.map(pair => pair[0]), ['Aniqlangan tur', 'Sabab', 'Hisoblash'], 'no stored type to explain: ' + String(type));
  }
});

test('classificationRows: nothing is invented for a missing or damaged classification', () => {
  for (const device of [null, undefined, {}, {type: 'Router'}, {classification: null}, {classification: 'x'}, {classification: {}}, {classification: {label: ''}}]) {
    assert.deepEqual(JSON.parse(JSON.stringify(IP.classificationRows(device))), [], JSON.stringify(device));
  }
});
