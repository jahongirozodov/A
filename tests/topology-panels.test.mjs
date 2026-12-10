import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import vm from 'node:vm';

// src/topology-panels.js is pure: it gets the plain answer of GET /api/audits/{id}/topology and the interface's small helper set and returns text or plain objects.
// The real one-line helpers are taken from src/desktop-runtime.js by name, so a change there is seen here; nothing touches a DOM or the network.
const runtime = await readFile(new URL('../src/desktop-runtime.js', import.meta.url), 'utf8');
const source = await readFile(new URL('../src/topology-panels.js', import.meta.url), 'utf8');
const oneLine = name => {
  const match = runtime.match(new RegExp('^  function ' + name + '\\(.*$', 'm'));
  assert.ok(match, name + ' exists in desktop-runtime.js');
  return match[0];
};
const context = vm.createContext({});
vm.runInContext(`
  ${['esc', 'button', 'attr'].map(oneLine).join('\n')}
  function table(headers, rows, emptyText) {
    return '<table data-headers="' + headers.map(function (v) { return Array.isArray(v) ? v[0] + '#' + v[1] : v; }).join('|') + '">' + (rows.length ? rows.map(function (cells) { return '<tr>' + cells.map(function (cell) { return '<td>' + cell + '</td>'; }).join('') + '</tr>'; }).join('') : '<tr><td class="empty-state">' + esc(emptyText) + '</td></tr>') + '</table>';
  }
  this.helpers = {esc: esc, button: button, attr: attr, table: table, glyph: function () { return ''; }};
`, context);
vm.runInContext(source, context);
const TP = context.ARKONTopology;
const panels = TP.create(context.helpers);
const plain = value => JSON.parse(JSON.stringify(value));
const inside = (html, text) => assert.ok(html.includes(text), 'expected «' + text + '» in: ' + html.slice(0, 600));
const outside = (html, text, why) => assert.ok(!html.includes(text), 'did not expect «' + text + '»' + (why ? ' (' + why + ')' : ''));

const evidence = (check, sha) => [{checkId: check, deviceId: 'a', sha256: sha, observedAt: '2026-12-01T10:00:00+00:00', source: 'network'}];
const view = (extra = {}) => ({
  schema: 'arkon-topology-1', auditId: 'T-1', source: 'network',
  observer: {id: 'observer', kind: 'observer', name: 'pc', defaultRoute: 'present', defaultGateway: '10.1.0.1', adapters: []},
  segments: [{id: 'adapter:10.1.0.0/24', kind: 'adapter', certainty: 'confirmed', label: '10.1.0.0/24', cidrs: ['10.1.0.0/24'], deviceIds: ['a', 'b'], deviceCount: 2},
             {id: 'prefix:10.2.0.0/24', kind: 'prefix', certainty: 'estimated', label: '10.2.0.0/24', cidrs: ['10.2.0.0/24'], deviceIds: ['c'], deviceCount: 1},
             {id: 'zone:Bo‘sh', kind: 'zone', certainty: 'policy', label: 'Bo‘sh', cidrs: ['10.9.0.0/24'], deviceIds: [], deviceCount: 0}],
  nodes: [{id: 'a', kind: 'device', ip: '10.1.0.2', name: 'sw-a', segmentIds: ['adapter:10.1.0.0/24'], roleLabel: 'Switch', confidence: 'likely', confidenceLabel: 'Ehtimoliy', reasons: ['sysServices = 2: ...'], vlans: [{id: 10, name: 'ofis'}]},
          {id: 'b', kind: 'device', ip: '10.1.0.3', name: 'sw-b', segmentIds: ['adapter:10.1.0.0/24']},
          {id: 'c', kind: 'device', ip: '10.2.0.5', name: '10.2.0.5', segmentIds: ['prefix:10.2.0.0/24']}],
  unresolved: [{id: 'unresolved:abc', kind: 'unresolved', name: '<img src=x onerror=alert(1)>', ip: null, segmentIds: []}],
  links: [
    {id: 'l1', kind: 'physical', basis: 'lldp_cdp_reciprocal', basisText: 'Ikkala qurilma ham bir-birini LLDP yoki CDP orqali qo‘shni deb e’lon qildi.', a: 'a', b: 'b', portA: 'Gi0/1', portB: 'Gi0/2', evidence: evidence('SNMP-LLDP', 'f'.repeat(64))},
    {id: 'l2', kind: 'logical', basis: 'default_route', basisText: 'Marshrut.', a: 'observer', b: 'a', portA: null, portB: null, evidence: [{checkId: null, source: 'preflight', field: 'defaultGateway', observedAt: '2026-12-01T10:00:00+00:00'}]},
    {id: 'l3', kind: 'estimated', basis: 'import_declared', basisText: 'Import.', a: 'b', b: 'c', portA: null, portB: null, evidence: [{checkId: null, source: 'import'}], directed: true},
    {id: 'l4', kind: 'unknown', basis: 'neighbor_unresolved', basisText: 'Noma’lum qo‘shni.', a: 'a', b: 'unresolved:abc', portA: null, portB: null, evidence: evidence('SNMP-LLDP', 'e'.repeat(64))}],
  matrix: {zones: [], cells: [], defined: false, states: [], compliant: {available: false, reason: 'Mos berilmaydi.'}, blocked: {available: false, reason: 'Bloklangan berilmaydi.'}},
  limits: ['Bog‘lanish topilmagan joyda «ulanmagan» deyilmaydi: u shunchaki ma’lum emas.'],
  ...extra
});

test('nodeIndex holds devices, unresolved neighbour texts and the audit computer; endpointName reads each honestly', () => {
  const index = TP.nodeIndex(view());
  assert.deepEqual(Object.keys(index).sort(), ['a', 'b', 'c', 'observer', 'unresolved:abc']);
  assert.equal(TP.endpointName(index, 'a'), 'sw-a (10.1.0.2)');
  assert.equal(TP.endpointName(index, 'c'), '10.2.0.5');
  assert.equal(TP.endpointName(index, 'observer'), 'Audit kompyuteri');
  assert.match(TP.endpointName(index, 'unresolved:abc'), /\(auditda yo‘q\)$/);
  assert.equal(TP.endpointName(index, 'missing'), 'missing');
  assert.deepEqual(plain(TP.nodeIndex(null)), {});
});

test('kindCounts counts only what the server listed; a damaged view gives zeros, not a guess', () => {
  assert.deepEqual(plain(TP.kindCounts(view())), {physical: 1, logical: 1, estimated: 1, unknown: 1});
  assert.deepEqual(plain(TP.kindCounts(null)), {physical: 0, logical: 0, estimated: 0, unknown: 0});
  assert.deepEqual(plain(TP.kindCounts({links: 'x'})), {physical: 0, logical: 0, estimated: 0, unknown: 0});
  assert.equal(TP.kindCounts({links: [{kind: 'invented'}]}).unknown, 1, 'an unrecognised kind is never shown as a better one');
});

test('selectLinks drops hidden kinds and links with a hidden end; the audit computer is always there and an unresolved neighbour follows its owner', () => {
  const v = view();
  assert.deepEqual(TP.selectLinks(v, {}, null).map(l => l.id), ['l1', 'l2', 'l3', 'l4']);
  assert.deepEqual(TP.selectLinks(v, {physical: true}, null).map(l => l.id), ['l2', 'l3', 'l4']);
  assert.deepEqual(TP.selectLinks(v, {}, {a: true, b: true}).map(l => l.id), ['l1', 'l2', 'l4']);
  assert.deepEqual(TP.selectLinks(v, {}, {b: true, c: true}).map(l => l.id), ['l3'], 'a hidden device takes its links, and the neighbour text it named, with it');
  assert.deepEqual(plain(TP.selectLinks(v, {physical: true, logical: true, estimated: true, unknown: true}, null)), []);
  assert.deepEqual(plain(TP.selectLinks(null, {}, null)), []);
});

test('segmentOf and segmentMembers follow the server segments; no member is invented for an empty or unknown segment', () => {
  const v = view();
  assert.equal(TP.segmentOf(v, v.nodes[0]).certainty, 'confirmed');
  assert.equal(TP.segmentOf(v, v.nodes[2]).certainty, 'estimated');
  assert.equal(TP.segmentOf(v, {segmentIds: ['nope']}), null);
  assert.equal(TP.segmentOf(v, null), null);
  assert.deepEqual(plain(TP.segmentMembers(v, 'adapter:10.1.0.0/24')), {a: true, b: true});
  assert.deepEqual(plain(TP.segmentMembers(v, 'zone:Bo‘sh')), {});
  assert.deepEqual(plain(TP.segmentMembers(v, 'nope')), {});
  assert.equal(TP.segmentMembers(v, ''), null);
});

test('linksOf lists the links of one node with the name of the other end', () => {
  const rows = TP.linksOf(view(), 'a');
  assert.deepEqual(rows.map(r => [r.kind, r.otherName]), [['physical', 'sw-b (10.1.0.3)'], ['logical', 'Audit kompyuteri'], ['unknown', '<img src=x onerror=alert(1)> (auditda yo‘q)']]);
  assert.deepEqual(TP.linksOf(view(), 'c').map(r => r.kind), ['estimated']);
  assert.deepEqual(plain(TP.linksOf(view(), 'zzz')), []);
});

test('linkPaths draws physical, logical and estimated links only between placed ends; unknown links are listed, never drawn', () => {
  const positions = {a: {x: 100, y: 100}, b: {x: 100, y: 200}, c: {x: 400, y: 100}, observer: {x: 0, y: 100}};
  const paths = TP.linkPaths(view(), {}, null, positions);
  assert.deepEqual(paths.map(p => [p.id, p.kind]), [['l1', 'physical'], ['l2', 'logical'], ['l3', 'estimated']]);
  assert.ok(paths.every(p => /^M[\d.]+ [\d.]+ Q[-\d.]+ [-\d.]+ [\d.]+ [\d.]+$/.test(p.d)), paths.map(p => p.d).join(' '));
  assert.deepEqual(TP.linkPaths(view(), {}, null, {a: positions.a}).map(p => p.id), [], 'an end with no place on the map draws nothing');
  assert.deepEqual(TP.linkPaths(view(), {logical: true}, null, positions).map(p => p.id), ['l1', 'l3']);
  assert.ok(TP.curve({x: 0, y: 0}, {x: 0, y: 0}).startsWith('M0.0 0.0 Q'), 'two equal points do not divide by zero');
});

test('segment select shows the certainty of each segment in words and hides segments with no device', () => {
  const html = panels.segmentSelect(view(), 'prefix:10.2.0.0/24');
  inside(html, '<label class="topo-segment"><span>Segment</span><select id="topoSegment" data-topo-segment>');
  inside(html, '<option value="">Barcha segmentlar</option>');
  inside(html, '10.1.0.0/24 · tasdiqlangan · 2');
  inside(html, '<option value="prefix:10.2.0.0/24" selected>10.2.0.0/24 · taxminiy · 1</option>');
  outside(html, 'Bo‘sh');
  assert.equal(panels.segmentSelect({segments: []}, ''), '');
  assert.equal(panels.segmentSelect(null, ''), '');
});

test('kind chips are toggles with counts and a text label; a switched-off kind says so with aria-pressed', () => {
  const html = panels.kindChips(view(), {estimated: true});
  inside(html, 'role="group" aria-label="Bog‘lanish turi bo‘yicha filtr"');
  for (const label of ['Tasdiqlangan fizik', 'Mantiqiy', 'Taxminiy', 'Noma’lum']) inside(html, label);
  inside(html, 'data-real-action="topo-link-kind" data-kind="physical" data-focus-key="topo-kind-physical" aria-pressed="true"');
  inside(html, 'data-kind="estimated" data-focus-key="topo-kind-estimated" aria-pressed="false"');
  assert.equal((html.match(/aria-pressed="false"/g) || []).length, 1);
});

test('links table: sortable headers, device buttons, evidence cell, escaped hostile neighbour text, honest kind words', () => {
  const html = panels.linksPanel(view(), {});
  inside(html, 'data-headers="Tur#kind|Qurilma A#a|Port A|Qurilma B#b|Port B|Asos#basis|Dalil"');
  inside(html, 'data-real-action="topo-select" data-id="a"');
  inside(html, '<span class="mono">SNMP-LLDP</span> <span class="mono" title="SHA-256">ffffffffffff</span>');
  inside(html, '2026-12-01 10:00');
  inside(html, 'Audit kompyuterining marshrut jadvali');
  inside(html, 'Import fayli');
  inside(html, 'A → B');
  inside(html, 'Gi0/1');
  outside(html, '<img src=x');
  inside(html, '&lt;img src=x onerror=alert(1)&gt; (auditda yo‘q)');
  // The unresolved neighbour text is not a device: it is plain text, never a button that selects something.
  assert.ok(!/data-id="unresolved/.test(html));
  inside(html, 'Ro‘yxatda yo‘q juftlik «ulanmagan» degani emas');
});

test('with the interface formatter the evidence time is shown in the office zone; without it the stored text is cut, never invented', () => {
  const zoned = TP.create({...context.helpers, date: value => 'D[' + value + ']'});
  inside(zoned.linksPanel(view(), {}), 'D[2026-12-01T10:00:00+00:00]');
  outside(zoned.linksPanel(view(), {}), '2026-12-01 10:00');
  inside(panels.linksPanel(view(), {}), '2026-12-01 10:00');
});

test('links table: an audit with no link evidence says "not read", not "not connected"; a filter with no match says so', () => {
  const none = panels.linksPanel(view({links: []}), {});
  inside(none, 'Bu auditda bog‘lanish dalili o‘qilmagan.');
  outside(none, 'ulanmagan deb');
  const filtered = panels.linksPanel(view(), {hidden: {physical: true, logical: true, estimated: true, unknown: true}});
  inside(filtered, 'Tanlangan filtrga mos bog‘lanish yo‘q.');
  inside(panels.linksPanel(null, {}), 'Bu auditda bog‘lanish dalili o‘qilmagan.');
});

test('links table pages by 50 with an honest count and a more button; sorting uses the interface sorter', () => {
  const links = Array.from({length: 120}, (_, i) => ({id: 'x' + i, kind: 'estimated', basis: 'import_declared', basisText: 'Import.', a: 'a', b: 'b', evidence: []}));
  const html = panels.linksPanel(view({links}), {limit: 50});
  assert.equal((html.match(/<tr>/g) || []).length, 50);
  inside(html, '50 / 120 ko‘rsatilmoqda.');
  inside(html, 'data-real-action="topo-more"');
  inside(html, 'Yana 50 ta ko‘rsatish');
  const more = panels.linksPanel(view({links}), {limit: 100});
  inside(more, '100 / 120 ko‘rsatilmoqda.');
  inside(more, 'Yana 20 ta ko‘rsatish');
  outside(panels.linksPanel(view({links}), {limit: 150}), 'topo-more');
  const seen = [];
  const sorting = TP.create({...context.helpers, sortRows: (rows, getters) => { seen.push(Object.keys(getters).sort().join(',')); return rows.slice().reverse(); }});
  const first = sorting.linksPanel(view(), {});
  assert.deepEqual(seen, ['a,b,basis,kind']);
  const body = first.slice(first.indexOf('<table'));
  assert.ok(body.indexOf('Import.') < body.indexOf('Ikkala qurilma'), 'rows come back in the sorter order');
});

test('matrix: no zones is said plainly; with cells each state is a word, and «Mos» / «Bloklangan» are explained as not given', () => {
  const none = panels.matrixPanel(view());
  inside(none, 'Tashkilot siyosatida zonalar belgilanmagan');
  inside(none, 'Mos berilmaydi.');
  inside(none, 'Bloklangan berilmaydi.');
  const cells = ['violation', 'observed_clean', 'not_checked', 'out_of_scope'].map((state, i) => ({from: 'ofis', to: 'server', port: 445 + i, service: 'TCP/' + (445 + i), serviceHint: i ? null : 'SMB', state, reason: 'Sabab ' + state}));
  const html = panels.matrixPanel(view({matrix: {zones: ['ofis', 'server'], cells, defined: true, compliant: {available: false, reason: 'Mos berilmaydi.'}, blocked: {available: false, reason: 'Bloklangan berilmaydi.'}}}));
  for (const label of ['Zid', 'Ochiq kuzatilmadi', 'Tekshirilmagan', 'Qamrovdan tashqari']) inside(html, '>' + label + '</span>');
  assert.ok(!html.includes('>Mos<') && !html.includes('>Bloklangan<'), 'compliant and blocked are never a cell state');
  inside(html, 'TCP/445');
  inside(html, 'SMB');
  const empty = panels.matrixPanel(view({matrix: {zones: ['ofis'], cells: [], defined: true, compliant: {}, blocked: {}}}));
  inside(empty, 'taqiqlangan yo‘nalish ko‘rsatilmagan');
});

test('selection card rows: classification with its level and reasons, the links of the device, VLAN names; nothing for a missing node', () => {
  const v = view();
  const rows = panels.cardRows(v, v.nodes[0]);
  inside(rows, '<dt>Tasnif</dt><dd>Switch <span class="topo-conf conf-likely">Ehtimoliy</span></dd>');
  inside(rows, 'sysServices = 2: ...');
  inside(rows, 'Tasdiqlangan fizik');
  inside(rows, 'sw-b (10.1.0.3)');
  inside(rows, 'VLAN nomlari');
  inside(rows, '10 ofis');
  outside(rows, '<img src=x');
  inside(rows, '&lt;img src=x onerror=alert(1)&gt;');
  const lone = panels.cardRows(v, {id: 'zzz'});
  inside(lone, 'Dalili bor bog‘lanish yo‘q (ma’lum emas).');
  outside(lone, 'Tasnif');
  assert.equal(panels.cardRows(v, null), '');
});

test('limits: the server wording is shown as written, escaped; nothing when there is none', () => {
  inside(panels.limitsNote(view({limits: ['<b>x</b>']})), '&lt;b&gt;x&lt;/b&gt;');
  assert.equal(panels.limitsNote({limits: []}), '');
  assert.equal(panels.limitsNote(null), '');
});

test('an unknown classification is said once, as a word, not as a confidence chip next to the same word', () => {
  const rows = panels.cardRows(view(), {id: 'a', roleLabel: 'Noma’lum', confidence: 'unknown', confidenceLabel: 'Noma’lum', reasons: ['Yetarli dalil yo‘q.']});
  inside(rows, '<dt>Tasnif</dt><dd>Noma’lum</dd>');
  outside(rows, 'topo-conf');
});

test('a stored «Turi» next to an unknown class is explained as a stored value, not as a finding; a known class or no stored type adds no line', () => {
  const unknown = {id: 'a', role: 'unknown', roleLabel: 'Noma’lum', confidence: 'unknown', confidenceLabel: 'Noma’lum', reasons: ['Yetarli dalil yo‘q.']};
  inside(panels.cardRows(view(), {...unknown, type: 'Switch'}), '<dt>«Turi» haqida</dt><dd>Yuqoridagi «Turi» yozuvda saqlangan qiymat; ARKON uni dalil asosidagi tasnif deb hisoblamaydi.</dd>');
  for (const type of ['Noma’lum', 'Boshqa', '', null, undefined, 5]) outside(panels.cardRows(view(), {...unknown, type}), '«Turi» haqida');
  outside(panels.cardRows(view(), {...unknown, role: 'switch', roleLabel: 'Switch', confidence: 'likely', confidenceLabel: 'Ehtimoliy', type: 'Switch'}), '«Turi» haqida');
  outside(panels.cardRows(view(), {...unknown, type: '<img src=x>'}), '<img', 'the stored type text itself is never repeated in the line');
});

// ---- LAN-06: the placement rows of the inventory card ----
test('placementRows names the segment with how sure the server is and lists only evidenced links', () => {
  const v = view();
  const confirmed = panels.placementRows(v, v.nodes[0]);
  inside(confirmed, '<dt>Segment</dt><dd><span translate="no">10.1.0.0/24</span> <span class="runtime-muted"><span aria-hidden="true">· </span><span>tasdiqlangan</span></span></dd>');
  inside(confirmed, 'Bog‘lanishlar');
  const estimated = panels.placementRows(v, v.nodes[2]);
  inside(estimated, '<span translate="no">10.2.0.0/24</span> <span class="runtime-muted"><span aria-hidden="true">· </span><span>taxminiy</span></span>');
  const lone = panels.placementRows(v, {id: 'zzz', segmentIds: []});
  inside(lone, '<dt>Segment</dt><dd>Aniqlanmagan</dd>');
  inside(lone, 'Dalili bor bog‘lanish yo‘q (ma’lum emas).');
  assert.equal(panels.placementRows(v, null), '');
  outside(panels.placementRows(null, v.nodes[1]), 'undefined');
});

test('placementRows escapes a hostile segment label', () => {
  const v = view({segments: [{id: 's', kind: 'zone', certainty: 'policy', label: '<img src=x onerror=1>', cidrs: [], deviceIds: ['a'], deviceCount: 1}]});
  const html = panels.placementRows(v, {id: 'a', segmentIds: ['s']});
  outside(html, '<img src=x');
  inside(html, '<span translate="no">&lt;img src=x onerror=1&gt;</span> <span class="runtime-muted"><span aria-hidden="true">· </span><span>siyosat</span></span>');
});

test('the help text of the link kinds never suggests that a shared subnet or address makes a link', () => {
  const html = panels.linksPanel(view(), {});
  inside(html, 'Marshrut yoki NVR kanali asosida.');
  for (const word of ['subnet', 'prefiks', 'bir xil manzil', 'bir xil tarmoq']) outside(html.slice(html.indexOf('topo-kind-help'), html.indexOf('</ul>', html.indexOf('topo-kind-help'))), word);
});
