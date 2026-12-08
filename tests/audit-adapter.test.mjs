import test from 'node:test';
import assert from 'node:assert/strict';
import vm from 'node:vm';
import { readFile } from 'node:fs/promises';

const source = await readFile(new URL('../src/audit-adapter.js', import.meta.url), 'utf8');
const forbidden = () => { throw new Error('Fixture attempted network or timer access'); };
const window = {};
vm.runInNewContext(source, { window, fetch: forbidden, XMLHttpRequest: forbidden, WebSocket: forbidden,
  setTimeout: forbidden, setInterval: forbidden }, { filename: 'audit-adapter.js' });
const adapter = window.ARKONAudit;
const plain = value => JSON.parse(JSON.stringify(value));
const create = scope => adapter.createDemoRun({ scope, id: 'AUD-DEMO-TEST', startedAt: '2026-12-08T09:20:00Z' });

test('scope validation distinguishes host, CIDR and range without accepting ambiguous or executable input', () => {
  for (const scope of ['192.168.0.10', '192.168.1.15/24', '10.0.0.2 - 10.0.1.2', '0.0.0.0/0']) {
    assert.equal(adapter.validateScope(scope).valid, true, scope);
  }
  for (const scope of ['', null, {}, '192.168.000.10', '192.168.0.256', '192.168.0.1/33', '192.168.0.1/01',
    '192.168.0.1/24/2', '192.168.0.3 - 192.168.0.2', '192.168.0.1 - 192.168.0.2 - 192.168.0.3',
    '192.168.0.1;alert(1)', '<img src=x>', '2001:db8::1', 'example.com']) {
    assert.equal(adapter.validateScope(scope).valid, false, String(scope));
    assert.throws(() => create(scope));
  }
  assert.throws(() => adapter.createDemoRun({ scope: '10.0.0.1', id: '<svg>' }));
  assert.throws(() => adapter.createDemoRun({ scope: '10.0.0.1', startedAt: 'bad-date' }));
});

test('fixture enumeration stays in scope with no duplicates and handles /31, /32, /0 and cross-octet ranges', () => {
  const cases = [
    ['192.168.5.200/24', ['192.168.5.1', '192.168.5.8'], 8],
    ['192.168.5.3/31', ['192.168.5.2', '192.168.5.3'], 2],
    ['192.168.5.3/32', ['192.168.5.3', '192.168.5.3'], 1],
    ['192.168.5.3', ['192.168.5.3', '192.168.5.3'], 1],
    ['192.168.5.254 - 192.168.6.1', ['192.168.5.254', '192.168.6.1'], 4],
    ['0.0.0.0/0', ['0.0.0.1', '0.0.0.8'], 8],
    ['255.255.255.255/32', ['255.255.255.255', '255.255.255.255'], 1],
    ['255.255.255.254/31', ['255.255.255.254', '255.255.255.255'], 2]
  ];
  for (const [scope, ends, count] of cases) {
    const result = create(scope).snapshot(24000);
    const ips = result.devices.map(device => device.ip);
    assert.equal(ips.length, count, scope);
    assert.equal(new Set(ips).size, count);
    assert.equal(ips[0], ends[0]);
    assert.equal(ips[ips.length - 1], ends[1]);
    const parsed = adapter.validateScope(scope);
    for (const ip of ips) {
      const numeric = ip.split('.').reduce((sum, part) => sum * 256 + Number(part), 0);
      assert.ok(numeric >= parsed.firstHost && numeric <= parsed.lastHost);
    }
  }
});

test('discovery, checks and findings progress monotonically at deterministic elapsed times', () => {
  const run = create('192.168.0.0/24');
  assert.equal(run.snapshot(0).phase.key, 'preflight');
  assert.equal(run.snapshot(0).devices.length, 0);
  assert.equal(run.snapshot(1800).devices[0].status, 'waiting');
  assert.equal(run.snapshot(7800).devices[0].status, 'checking');
  assert.equal(run.snapshot(10600).devices[0].status, 'checked');
  assert.equal(run.snapshot(10600).findings.length, 1);
  assert.equal(run.snapshot(21500).phase.key, 'reporting');
  assert.equal(run.snapshot(24000).phase.key, 'complete');
  let last = run.snapshot(0);
  for (let elapsed = 200; elapsed <= 24000; elapsed += 200) {
    const next = run.snapshot(elapsed);
    assert.ok(next.progress >= last.progress);
    assert.ok(next.devices.length >= last.devices.length);
    assert.ok(next.findings.length >= last.findings.length);
    assert.ok(next.events.length >= last.events.length);
    assert.ok(next.coverage.pending <= last.coverage.pending);
    assert.equal(next.coverage.checked + next.coverage.limited + next.coverage.unreachable + next.coverage.pending, next.coverage.planned);
    assert.ok(next.events.every(event => event.atMs <= elapsed));
    assert.equal(new Set(next.events.map(event => event.id)).size, next.events.length);
    last = next;
  }
  assert.deepEqual(plain(run.snapshot(13000)), plain(run.snapshot(13000)));
  assert.deepEqual(plain(run.exportSnapshot(13000)), plain(run.snapshot(13000)));
  assert.equal(run.snapshot(-1).elapsedMs, 0);
  assert.equal(run.snapshot(NaN).elapsedMs, 0);
  assert.equal(run.snapshot(50000).elapsedMs, 24000);
});

test('limited and unreachable devices are never counted as checked or assigned findings', () => {
  const final = create('10.1.1.0/24').snapshot(24000);
  assert.deepEqual(plain(final.coverage), { planned: 8, discovered: 8, checked: 6, limited: 1, unreachable: 1, pending: 0 });
  const limited = final.devices.find(device => device.status === 'limited');
  const unreachable = final.devices.find(device => device.status === 'unreachable');
  assert.equal(limited.findings.length, 0);
  assert.equal(unreachable.findings.length, 0);
  assert.match(limited.coverageReason, /ruxsat yo‘q/);
  assert.match(unreachable.coverageReason, /isbotlamaydi/);
  assert.equal(final.findings.length, 4);
  assert.ok(final.findings.every(finding => finding.demo && finding.source === 'fixture' && finding.evidence.startsWith('Namuna:')));
  assert.equal(final.modules.find(module => module.id === 'device-checks').status, 'limited');
  assert.equal(final.complete, true);
  assert.equal(final.partial, false);
  assert.equal(create('10.1.1.0/24').snapshot(17000).partial, true);
});

test('DomainAdmin setting does not fabricate privilege or alter fixture outcomes', () => {
  const base = { scope: '10.1.1.0/24', id: 'AUD-DEMO-DA', startedAt: '2026-12-08T09:20:00Z' };
  const without = adapter.createDemoRun({ ...base, domainAdmin: false }).snapshot(24000);
  const withFlag = adapter.createDemoRun({ ...base, domainAdmin: true }).snapshot(24000);
  assert.deepEqual(plain(without.coverage), plain(withFlag.coverage));
  assert.deepEqual(plain(without.findings), plain(withFlag.findings));
  for (const result of [without, withFlag]) {
    const module = result.modules.find(item => item.id === 'advanced-ad');
    assert.equal(module.status, 'limited');
    assert.match(module.reason, /bajarmaydi|bajarilmagan/);
  }
  assert.match(withFlag.modules.find(item => item.id === 'advanced-ad').reason, /Hisob yoki parol berilmagan/);
});

test('snapshots are isolated, fixture links use numeric scoped addresses, and adapter runs without network or timers', () => {
  const run = create('172.16.4.0/24');
  const original = plain(run.snapshot(24000));
  const edited = run.snapshot(24000);
  edited.devices[0].name = 'changed';
  edited.devices[0].findings[0].remediation[0] = 'changed';
  edited.findings[0].evidence = 'changed';
  edited.events.push({ id: 'bad', atMs: 0 });
  edited.coverage.checked = 1000;
  edited.modules[0].status = 'changed';
  assert.deepEqual(plain(run.snapshot(24000)), original);
  assert.equal(original.demo, true);
  assert.equal(original.networkRequests, false);
  assert.equal(original.source, 'fixture');
  for (const device of original.devices) {
    for (const service of device.services) {
      if (!service.url) continue;
      const url = new URL(service.url);
      assert.ok(['http:', 'https:'].includes(url.protocol));
      assert.equal(url.hostname, device.ip);
      assert.equal(url.username, '');
      assert.equal(url.password, '');
    }
  }
});
