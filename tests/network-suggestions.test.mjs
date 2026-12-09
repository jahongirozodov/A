import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import vm from 'node:vm';

// The local-network suggestion block of src/desktop-runtime.js is exercised with minimal DOM doubles.
// Detection only suggests: these tests pin that nothing is written to a field that already has a value,
// that nothing but one read-only GET is made, that failures leave the dialog usable, and that text is escaped.
const source = await readFile(new URL('../src/desktop-runtime.js', import.meta.url), 'utf8');
const begin = source.indexOf('// Local network detection: suggestions only');
const end = source.indexOf('// End of local network detection.');
assert.ok(begin > 0 && end > begin, 'suggestion block markers are present');
const helper = name => {
  const match = source.match(new RegExp('^  function ' + name + '\\(.*$', 'm'));
  assert.ok(match, name + ' helper exists');
  return match[0];
};

function field(value = '') {
  const handlers = [];
  return {
    value, focused: false, handlers,
    addEventListener(type, handler) { if (type === 'input') handlers.push(handler); },
    removeEventListener(type, handler) { const i = handlers.indexOf(handler); if (i >= 0) handlers.splice(i, 1); },
    dispatchEvent(event) { for (const handler of [...handlers]) handler(event); return true; },
    focus() { this.focused = true; }
  };
}

function setup({ response, fail = false, value = '', autofill = true, label = 'Audit doirasi', connected = true }) {
  const calls = [], notes = [], target = field(value);
  const box = {
    dataset: { netTarget: 'scopeField', netLabel: label, ...(autofill ? { netAutofill: 'true' } : {}) },
    innerHTML: 'loading', isConnected: connected,
    querySelector: selector => selector === '.runtime-net-lead' ? lead : null
  };
  const lead = { textContent: '' };
  const root = { querySelector: selector => selector === '.runtime-netsuggest' ? box : null };
  const context = {
    api: { async get(path) { calls.push(path); if (fail) throw new Error('network down'); return response; } },
    el: id => id === 'scopeField' ? target : null,
    notify: message => notes.push(message),
    Event: class { constructor(type, init) { this.type = type; Object.assign(this, init); } }
  };
  vm.runInNewContext([helper('esc'), helper('list'), source.slice(begin, end)].join('\n'), context);
  return { context, root, box, target, calls, notes, lead };
}

const lan = { interface: 'Wi-Fi', address: '192.168.1.37', cidr: '192.168.1.0/24', prefix: 24, hostCount: 254, tooLarge: false, scope: '192.168.1.0/24', scopeHostCount: 254, virtual: false, preferred: true };
const payload = (items, extra = {}) => ({ items, maxHosts: 4096, available: true, message: '', ...extra });

test('one clear network pre-fills an empty field, says so, and only reads', async () => {
  const t = setup({ response: payload([lan]) });
  await t.context.loadNetworkSuggestions(t.root);
  assert.equal(t.target.value, '192.168.1.0/24');
  assert.deepEqual(t.calls, ['/api/network/local']);
  assert.match(t.box.innerHTML, /avtomatik aniqlandi/);
  assert.match(t.box.innerHTML, /audit o‘zi boshlanmaydi/);
  assert.match(t.box.innerHTML, /data-real-action="use-network"/);
  assert.match(t.box.innerHTML, /192\.168\.1\.0\/24/);
  assert.match(t.box.innerHTML, /Wi-Fi · 254 ta manzil/);
});

test('a field that already has a value is never overwritten and the text does not claim it was detected', async () => {
  const t = setup({ response: payload([lan]), value: '10.1.2.0/24' });
  await t.context.loadNetworkSuggestions(t.root);
  assert.equal(t.target.value, '10.1.2.0/24');
  assert.doesNotMatch(t.box.innerHTML, /avtomatik aniqlandi/);
  assert.match(t.box.innerHTML, /Bosilsa «Audit doirasi» maydoniga yoziladi/);
});

test('Settings style box (no auto-fill) only offers the chip and names its field', async () => {
  const t = setup({ response: payload([lan]), autofill: false, label: 'Boshlang‘ich audit doirasi' });
  await t.context.loadNetworkSuggestions(t.root);
  assert.equal(t.target.value, '');
  assert.match(t.box.innerHTML, /«Boshlang‘ich audit doirasi» maydoniga yoziladi/);
});

test('several networks or a virtual-only network are listed but never pre-filled', async () => {
  const other = { ...lan, interface: 'Ethernet', cidr: '10.0.5.0/24', scope: '10.0.5.0/24', preferred: false };
  const two = setup({ response: payload([{ ...lan, preferred: false }, other]) });
  await two.context.loadNetworkSuggestions(two.root);
  assert.equal(two.target.value, '');
  assert.equal((two.box.innerHTML.match(/runtime-net-pick/g) || []).length, 2);
  const virtual = setup({ response: payload([{ ...lan, interface: 'docker0', virtual: true, preferred: false }]) });
  await virtual.context.loadNetworkSuggestions(virtual.root);
  assert.equal(virtual.target.value, '');
  assert.match(virtual.box.innerHTML, /virtual yoki VPN/);
});

test('failures and malformed answers give one plain message and leave the field alone', async () => {
  for (const response of [undefined, null, 'garbage', { items: 'nope' }, { message: 'x' }]) {
    const t = setup({ response });
    await t.context.loadNetworkSuggestions(t.root);
    assert.equal(t.target.value, '');
    assert.match(t.box.innerHTML, /Tarmoqni aniqlab bo‘lmadi\. Doirani qo‘lda kiriting\./);
  }
  const thrown = setup({ fail: true, value: '172.16.0.0/24' });
  await thrown.context.loadNetworkSuggestions(thrown.root);
  assert.equal(thrown.target.value, '172.16.0.0/24');
  assert.match(thrown.box.innerHTML, /Tarmoqni aniqlab bo‘lmadi/);
});

test('nothing found uses the server note or a plain default', async () => {
  const withNote = setup({ response: payload([], { message: 'Bu kompyuterning tarmoq interfeyslarini o‘qib bo‘lmadi. Doirani qo‘lda kiriting.', available: false }) });
  await withNote.context.loadNetworkSuggestions(withNote.root);
  assert.match(withNote.box.innerHTML, /o‘qib bo‘lmadi/);
  const bare = setup({ response: payload([]) });
  await bare.context.loadNetworkSuggestions(bare.root);
  assert.match(bare.box.innerHTML, /Mahalliy tarmoq aniqlanmadi/);
  assert.equal(bare.target.value, '');
});

test('interface names and other values are escaped, never injected as markup', async () => {
  const evil = { ...lan, interface: '<img src=x onerror=alert(1)>"\'', preferred: true };
  const t = setup({ response: payload([evil]) });
  await t.context.loadNetworkSuggestions(t.root);
  assert.doesNotMatch(t.box.innerHTML, /<img/);
  assert.match(t.box.innerHTML, /&lt;img src=x onerror=alert\(1\)&gt;/);
});

test('too-large network is warned about and only the narrowed block can be applied', async () => {
  const big = { interface: 'Core', address: '10.44.7.21', cidr: '10.0.0.0/8', prefix: 8, hostCount: 16777214, tooLarge: true, scope: '10.44.7.0/24', scopeHostCount: 254, virtual: false, preferred: false };
  const t = setup({ response: payload([big]) });
  await t.context.loadNetworkSuggestions(t.root);
  assert.equal(t.target.value, '');
  assert.match(t.box.innerHTML, /Tarmoq juda katta: 10\.0\.0\.0\/8 · Core · 16 777 214 ta manzil/);
  assert.match(t.box.innerHTML, /Toraytirilgan taklif/);
  assert.match(t.box.innerHTML, /data-scope="10\.44\.7\.0\/24"/);
  assert.doesNotMatch(t.box.innerHTML, /data-scope="10\.0\.0\.0\/8"/);
  const none = setup({ response: payload([{ ...big, scope: null, scopeHostCount: 0 }], { maxHosts: 1 }) });
  await none.context.loadNetworkSuggestions(none.root);
  assert.doesNotMatch(none.box.innerHTML, /data-real-action/);
  assert.match(none.box.innerHTML, /sig‘adigan blok topilmadi/);
});

test('a dialog closed before the answer arrives is not written to', async () => {
  const t = setup({ response: payload([lan]), connected: false });
  await t.context.loadNetworkSuggestions(t.root);
  assert.equal(t.target.value, '');
  assert.equal(t.box.innerHTML, 'loading');
});

test('editing an auto-filled field drops the claim that the value was detected', async () => {
  const t = setup({ response: payload([lan]) });
  await t.context.loadNetworkSuggestions(t.root);
  t.lead.textContent = 'detected';
  t.target.value = '192.168.1.0/24 ';
  t.target.dispatchEvent({ type: 'input' });
  assert.equal(t.lead.textContent, 'detected', 'same value keeps the sentence');
  t.target.value = '192.168.1.0/25';
  t.target.dispatchEvent({ type: 'input' });
  assert.match(t.lead.textContent, /Bosilsa «Audit doirasi» maydoniga yoziladi/);
  assert.equal(t.target.handlers.length, 0);
});

test('choosing a chip writes only the chosen scope, focuses the field and announces it', async () => {
  const t = setup({ response: payload([lan]), value: 'old' });
  const events = [];
  t.target.handlers.push(event => events.push(event.type));
  t.context.useNetwork({ dataset: { target: 'scopeField', scope: '10.44.7.0/24' } });
  assert.equal(t.target.value, '10.44.7.0/24');
  assert.equal(t.target.focused, true);
  assert.deepEqual(events, ['input']);
  assert.match(t.notes[0], /o‘zingiz tasdiqlang/);
  t.context.useNetwork({ dataset: { target: 'scopeField', scope: '' } });
  t.context.useNetwork({ dataset: { target: 'missing', scope: '1.2.3.0/24' } });
  assert.equal(t.target.value, '10.44.7.0/24');
});

test('host counts are grouped for reading and a single address is not pluralised', () => {
  const t = setup({ response: payload([]) });
  assert.equal(t.context.netCount(16777214), '16 777 214');
  assert.equal(t.context.netCount(254), '254');
  assert.equal(t.context.netCount('x'), '—');
  assert.equal(t.context.netHosts(1), '1 ta manzil');
});
