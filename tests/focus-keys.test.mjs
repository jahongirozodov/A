import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import vm from 'node:vm';

// After a toggle the panel is drawn again and the interface puts the keyboard focus back on "the same" control. It finds that control by focusKey()
// of src/desktop-runtime.js. Every control of one row (the four link kinds, the eight change kinds, the segment select) must therefore have its own
// key, otherwise the focus jumps to the first chip of the row and a keyboard user cannot press the second one. The real focusKey() and the real
// markup of the three panels are used; nothing here touches a DOM, a browser or the network.
const runtime = await readFile(new URL('../src/desktop-runtime.js', import.meta.url), 'utf8');
const oneLine = name => {
  const match = runtime.match(new RegExp('^  function ' + name + '\\(.*$', 'm'));
  assert.ok(match, name + ' exists in desktop-runtime.js');
  return match[0];
};
const focusKeySource = (() => {
  const start = runtime.indexOf('  function focusKey(node) {');
  assert.ok(start >= 0, 'focusKey exists in desktop-runtime.js');
  const end = runtime.indexOf('\n  }\n', start);
  return runtime.slice(start, end + 4);
})();
const targetsMatch = runtime.match(/^  var focusTargets = '([^']*)';$/m);
assert.ok(targetsMatch, 'focusTargets exists in desktop-runtime.js');

const context = vm.createContext({});
vm.runInContext(`
  ${['esc', 'button', 'attr'].map(oneLine).join('\n')}
  ${focusKeySource}
  function table(headers, rows, emptyText) { return '<table>' + rows.map(function (cells) { return '<tr>' + cells.map(function (cell) { return '<td>' + cell + '</td>'; }).join('') + '</tr>'; }).join('') + '</table>'; }
  this.helpers = {esc: esc, button: button, attr: attr, table: table, glyph: function () { return ''; }, field: function () { return ''; }, input: function () { return ''; }};
  this.focusKey = focusKey;
`, context);
for (const name of ['topology-panels', 'inventory-panels', 'direction-panels']) {
  vm.runInContext(await readFile(new URL('../src/' + name + '.js', import.meta.url), 'utf8'), context);
}
const topology = context.ARKONTopology.create(context.helpers);
const inventory = context.ARKONInventory.create(context.helpers);
const directions = context.ARKONDirections.create(context.helpers);

/** The focus targets of a markup text as the runtime sees them: ``{id, dataset, matches}`` per element that matches ``focusTargets`` (no DOM). */
function targets(html) {
  const found = [];
  for (const match of html.matchAll(/<(button|select|input|textarea|a)\b([^>]*)>/g)) {
    const attributes = {};
    for (const pair of match[2].matchAll(/([a-zA-Z][\w:-]*)(?:="([^"]*)")?/g)) attributes[pair[1]] = pair[2] === undefined ? '' : pair[2].replace(/&quot;/g, '"').replace(/&amp;/g, '&');
    const dataset = {};
    for (const [name, value] of Object.entries(attributes)) {
      if (name.startsWith('data-')) dataset[name.slice(5).replace(/-([a-z])/g, (_, letter) => letter.toUpperCase())] = value;
    }
    const isTarget = !!attributes.id || 'data-focus-key' in attributes || 'data-real-action' in attributes;
    if (isTarget) found.push({tag: match[1], id: attributes.id || '', dataset, matches: selector => selector === 'h1[tabindex]' && false});
  }
  return found;
}
const keysOf = html => targets(html).map(node => context.focusKey(node));
const assertDistinct = (keys, what) => {
  assert.ok(keys.length > 1, what + ': more than one control');
  assert.ok(keys.every(Boolean), what + ': every control has a key');
  assert.equal(new Set(keys).size, keys.length, what + ': ' + keys.join(' | '));
};

test('the focus targets of the runtime still include the attributes the chips are told apart by', () => {
  assert.ok(targetsMatch[1].includes('[data-focus-key]') && targetsMatch[1].includes('[data-real-action]') && targetsMatch[1].includes('[id]'));
});

test('the four link-kind chips of the topology toolbar have four different focus keys, on and off', () => {
  const view = {links: [{kind: 'physical'}, {kind: 'logical'}, {kind: 'estimated'}, {kind: 'unknown'}]};
  assertDistinct(keysOf(topology.kindChips(view, {})), 'topology chips');
  assertDistinct(keysOf(topology.kindChips(view, {estimated: true})), 'topology chips with one switched off');
  // The key of one chip does not change when the chip is switched off, so the focus finds the same chip again after the redraw.
  const before = keysOf(topology.kindChips(view, {})), after = keysOf(topology.kindChips(view, {physical: true, estimated: true}));
  assert.deepEqual(after, before);
});

test('the change-kind chips of Devices > Changes have one focus key each', () => {
  const kinds = ['new_asset', 'reappeared', 'not_observed', 'ip_changed', 'mac_on_several_addresses', 'service_opened', 'service_closed', 'version_changed'];
  const view = {kinds: kinds.map(kind => ({kind, label: kind})), counts: {}, rows: []};
  assertDistinct(keysOf(inventory.kindChips(view, {})), 'change chips');
  assert.deepEqual(keysOf(inventory.kindChips(view, {service_closed: true})), keysOf(inventory.kindChips(view, {})));
});

test('the segment select has its own key so the focus stays on it after a change', () => {
  const view = {segments: [{id: 'adapter:10.1.0.0/24', kind: 'adapter', certainty: 'confirmed', label: '10.1.0.0/24', deviceCount: 2}]};
  const keys = keysOf(topology.segmentSelect(view, ''));
  assert.deepEqual(keys, ['id:topoSegment']);
  assert.deepEqual(keysOf(topology.segmentSelect(view, 'adapter:10.1.0.0/24')), keys);
});

test('the open buttons of the direction table have one focus key per direction', () => {
  const row = key => ({key, label: 'Yo‘nalish ' + key, section: 'TZ', needs: '', devices: 1, results: 3, outcomes: {}, compliant: 1, failed: 1, observed: 1, notChecked: 0, notApplicable: 0, coveragePercent: 50, compliancePercent: 50, catalogCodes: 29, codesWithResult: 1, codesExecuted: 1, reasons: [], state: 'partial'});
  const html = directions.table({directions: [row('windows'), row('linux'), row('network')]});
  const open = targets(html).filter(node => node.dataset.realAction === 'direction-open').map(node => context.focusKey(node));
  assertDistinct(open, 'direction buttons');
});
