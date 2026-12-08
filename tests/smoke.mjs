import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import vm from 'node:vm';

// Exercise the application logic without packages, browser downloads, or network access.
// These minimal DOM doubles do not attempt to validate layout or HTML rendering.
const source = await readFile(new URL('../src/app.js', import.meta.url), 'utf8');
const script = new vm.Script(source, { filename: 'src/app.js' });
const adapterSource = await readFile(new URL('../src/audit-adapter.js', import.meta.url), 'utf8');
const adapterScript = new vm.Script(adapterSource, { filename: 'src/audit-adapter.js' });

function createApp(options = {}) {
  let now = 0;
  let nextTimer = 1;
  const epoch = Date.parse('2026-12-08T09:20:00Z');
  const timers = new Map();
  const elements = new Map();
  const listeners = new Map();
  const blobs = new Map();
  const downloads = [];
  const networkCalls = [];
  const storage = options.storage || new Map();
  const viewCalls = [];
  let document;

  class Element {
    constructor(id = '', tagName = 'DIV') {
      this.id = id;
      this.tagName = tagName;
      this.textContent = '';
      this.innerHTML = '';
      this.dataset = {};
      this.attributes = new Map();
      this.listeners = new Map();
      this.children = [];
      this.hidden = false;
      this.open = false;
      this.isConnected = true;
      this.parentElement = null;
      this.style = { setProperty(name, value) { this[name] = value; } };
      const classes = new Set();
      this.classList = {
        add: name => classes.add(name),
        remove: name => classes.delete(name),
        contains: name => classes.has(name),
        toggle(name, force = !classes.has(name)) {
          if (force) classes.add(name);
          else classes.delete(name);
          return force;
        }
      };
    }
    setAttribute(name, value) { this.attributes.set(name, String(value)); }
    getAttribute(name) { return this.attributes.get(name) ?? null; }
    removeAttribute(name) { this.attributes.delete(name); }
    addEventListener(name, handler) {
      if (!this.listeners.has(name)) this.listeners.set(name, []);
      this.listeners.get(name).push(handler);
    }
    dispatchEvent(event) {
      for (const handler of this.listeners.get(event.type) || []) handler(event);
      return true;
    }
    appendChild(child) {
      this.children.push(child);
      child.parentElement = this;
      return child;
    }
    closest(selector) {
      for (let element = this; element; element = element.parentElement) {
        if (selector === '[role="progressbar"]' && element.getAttribute('role') === 'progressbar') return element;
        if (selector === '[hidden]' && element.hidden) return element;
      }
      return null;
    }
    querySelector() { return null; }
    querySelectorAll() { return []; }
    focus() { document.activeElement = this; }
    showModal() { this.open = true; }
    close() {
      this.open = false;
      this.dispatchEvent({ type: 'close' });
    }
    click() {
      if (this.tagName === 'A') {
        downloads.push({ filename: this.download, blob: blobs.get(this.href), href: this.href });
      }
    }
    remove() {
      this.isConnected = false;
      if (this.parentElement) this.parentElement.children = this.parentElement.children.filter(child => child !== this);
    }
  }
  function mount(id, tagName) {
    const element = new Element(id, tagName);
    elements.set(id, element);
    return element;
  }
  for (const id of [
    'home', 'detail', 'stage', 'viewport', 'latestAuditTitle', 'latestAuditScope',
    'stageTools', 'stageZoom', 'stageZoomLabel', 'stagePanHint', 'stageScroll',
    'latestAuditDate', 'latestAuditDuration', 'latestAuditProgress', 'modal',
    'modalContent', 'toast', 'dateText', 'timeText'
  ]) mount(id);
  // Deliberately omit #history: the approved home page uses only the latest-audit card.
  const progressMeter = new Element('latestAuditMeter');
  progressMeter.setAttribute('role', 'progressbar');
  progressMeter.appendChild(elements.get('latestAuditProgress'));
  const nav = ['home', 'history', 'devices', 'topology', 'findings', 'compliance', 'reports', 'settings'].map(page => {
    const button = new Element(page + 'Nav', 'BUTTON');
    button.dataset.page = page;
    return button;
  });
  const meta = new Element('viewportMeta', 'META');
  document = {
    readyState: 'loading', hidden: false, fullscreenElement: null,
    body: new Element('body', 'BODY'), documentElement: new Element('html', 'HTML'),
    activeElement: nav[0],
    getElementById: id => elements.get(id) || null,
    createElement: tagName => new Element('', tagName.toUpperCase()),
    querySelectorAll: selector => selector === '#nav [data-page]' ? nav : [],
    querySelector(selector) {
      if (selector === 'meta[name="viewport"]') return meta;
      if (selector === '#nav [aria-current="page"]') return nav.find(button => button.getAttribute('aria-current') === 'page') || null;
      return null;
    },
    addEventListener(name, handler) {
      if (!listeners.has(name)) listeners.set(name, []);
      listeners.get(name).push(handler);
    }
  };
  if (options.nativeFrame) document.documentElement.dataset.windowFrame = 'native';
  Object.defineProperty(elements.get('stage'), 'offsetHeight', {
    get() {
      const extraHeight = parseFloat(document.documentElement.style['--shell-extra-height'] || '0');
      return Math.round((options.nativeFrame ? 905 : 941) + extraHeight);
    }
  });
  const window = {
    innerWidth: 1672, innerHeight: 941,
    localStorage: {
      getItem: key => {
        if (options.storageUnavailable) throw new Error('Storage unavailable');
        return storage.get(key) ?? null;
      },
      setItem: (key, value) => {
        if (options.storageUnavailable) throw new Error('Storage unavailable');
        storage.set(key, String(value));
      },
      removeItem: key => storage.delete(key)
    },
    ARKONAuditView: {
      markup(snapshot, viewOptions) {
        viewCalls.push({ method: 'markup', snapshot, options: viewOptions });
        return '<section>Audit workspace test double</section>';
      },
      update(snapshot, viewOptions) {
        viewCalls.push({ method: 'update', snapshot, options: viewOptions });
      }
    },
    matchMedia: () => ({ matches: false, addEventListener() {}, addListener() {} }),
    addEventListener() {}, dispatchEvent() {}
  };
  function schedule(handler, delay, repeating) {
    const id = nextTimer++;
    timers.set(id, { handler, delay: Math.max(1, Number(delay) || 1), next: now + Math.max(1, Number(delay) || 1), repeating });
    return id;
  }
  function advance(milliseconds) {
    const end = now + milliseconds;
    let calls = 0;
    while (true) {
      let nextId;
      let nextAt = Infinity;
      for (const [id, timer] of timers) {
        if (timer.next < nextAt) { nextId = id; nextAt = timer.next; }
      }
      if (nextAt > end) break;
      assert.ok(++calls < 10000, 'Timer loop must remain bounded');
      now = nextAt;
      const timer = timers.get(nextId);
      if (timer.repeating) timer.next += timer.delay;
      else timers.delete(nextId);
      timer.handler();
    }
    now = end;
  }
  class ClockDate extends Date {
    constructor(...args) { super(...(args.length ? args : [epoch + now])); }
    static now() { return epoch + now; }
  }
  const noNetwork = (...args) => {
    networkCalls.push(args);
    throw new Error('The offline prototype attempted a network request');
  };
  Object.assign(window, { fetch: noNetwork, XMLHttpRequest: noNetwork, WebSocket: noNetwork });
  class BrowserURL extends URL {
    static createObjectURL(blob) {
      const url = 'blob:arkon-test/' + (blobs.size + 1);
      blobs.set(url, blob);
      return url;
    }
    static revokeObjectURL(url) { blobs.delete(url); }
  }
  window.URL = BrowserURL;
  const context = vm.createContext({
    window, document, console, Intl, Date: ClockDate, Blob,
    performance: { now: () => now },
    setInterval: (handler, delay) => schedule(handler, delay, true),
    setTimeout: (handler, delay) => schedule(handler, delay, false),
    clearInterval: id => timers.delete(id), clearTimeout: id => timers.delete(id),
    CustomEvent: class { constructor(type, options = {}) { this.type = type; this.detail = options.detail; } },
    URL: BrowserURL,
    fetch: noNetwork, XMLHttpRequest: noNetwork, WebSocket: noNetwork
  });
  adapterScript.runInContext(context);
  script.runInContext(context);
  for (const initialize of listeners.get('DOMContentLoaded') || []) initialize();
  return {
    api: window, state: () => window.ARKON.getState(),
    element: id => elements.get(id), mount, nav, advance, downloads, progressMeter,
    storage, viewCalls, networkCalls
  };
}

test('scope validation accepts supported formats and rejects malformed or ambiguous input', () => {
  const { api, state } = createApp();
  const validate = api.ARKON.validateScope;
  for (const scope of [
    '192.168.0.10', '192.168.0.0/24', '0.0.0.0/0', '255.255.255.255/32',
    '192.168.0.1 - 192.168.0.254'
  ]) assert.equal(validate(scope).valid, true, scope);
  for (const scope of [
    '', '999.1.1.1', '192.168.1', '192.168.0.0/33', '192.168.0.0/-1',
    '01.2.3.4', '192.168.0.5 - 192.168.0.1', '192.168.0.0/24/5',
    '<img src=x onerror=alert(1)>'
  ]) assert.equal(validate(scope).valid, false, scope);
  assert.equal(validate(' 10.0.0.1–10.0.0.9 ').scope, '10.0.0.1 - 10.0.0.9');
  api.startAudit('999.1.1.1');
  assert.equal(state().running, false);
  assert.equal(state().history.length, 3, 'Invalid input must not create an audit');
});

test('initial latest-audit card renders correctly without a history table', () => {
  const app = createApp();
  assert.equal(app.element('history'), undefined);
  assert.equal(app.element('latestAuditTitle').textContent, 'Oxirgi audit yakunlandi');
  assert.equal(app.element('latestAuditScope').textContent, '192.168.0.0/24');
  assert.equal(app.element('latestAuditDate').textContent, '07.12.2026 14:20');
  assert.equal(app.element('latestAuditDuration').textContent, '04:32');
  assert.equal(app.progressMeter.getAttribute('aria-valuenow'), '100');
  assert.equal(app.element('timeText').textContent, '14:20', 'Clock must use Asia/Tashkent');
});

test('narrow view zooms the same artboard and resets to fit', () => {
  const { api, element } = createApp();
  const viewport = element('viewport');
  const tools = element('stageTools');
  const zoom = element('stageZoom');
  const label = element('stageZoomLabel');
  const scroller = element('stageScroll');

  assert.equal(tools.hidden, true);
  assert.equal(viewport.style.width, '1672px');
  api.innerWidth = 390;
  scroller.clientWidth = 390;
  api.scaleStage();
  assert.equal(tools.hidden, false);
  assert.equal(viewport.style.width, '390px');
  assert.equal(label.textContent, 'Kattalashtirish');

  zoom.dispatchEvent({ type: 'click' });
  assert.equal(viewport.style.width, '1672px');
  assert.equal(viewport.style.height, '941px');
  assert.equal(label.textContent, 'Ekranga sig‘dirish');
  assert.equal(scroller.getAttribute('role'), 'region');

  scroller.scrollLeft = 230;
  zoom.dispatchEvent({ type: 'click' });
  assert.equal(viewport.style.width, '390px');
  assert.equal(scroller.scrollLeft, 0);
  assert.equal(scroller.getAttribute('role'), null);

  zoom.dispatchEvent({ type: 'click' });
  api.innerWidth = 1440;
  api.scaleStage();
  assert.equal(tools.hidden, true);
  assert.equal(viewport.style.width, '1440px');
});

test('native view fits the content without reserving space for the internal title bar', () => {
  const { api, element } = createApp({ nativeFrame: true });
  const viewport = element('viewport');
  assert.equal(viewport.style.height, '941px');
  assert.equal(viewport.style.width, '1672px');
  assert.equal(element('stageTools').hidden, true);

  api.innerHeight = 600;
  api.scaleStage();
  assert.equal(Math.round(parseFloat(viewport.style.height)), 600);
  assert.equal(Math.round(parseFloat(viewport.style.width)), Math.round(1672 * 600 / 905));

  api.innerHeight = 990;
  api.scaleStage();
  assert.equal(viewport.style.height, '990px');
  assert.equal(viewport.style.width, '1672px');
});

test('audit start, pause, resume and completion preserve scope and count only active time', () => {
  const app = createApp();
  app.api.startAudit('10.2.3.0/24');
  assert.equal(app.state().running, true);
  assert.equal(app.state().history.length, 4);
  assert.equal(app.nav.find(button => button.dataset.page === 'history').getAttribute('aria-current'), 'page');
  assert.equal(app.element('latestAuditScope').textContent, '10.2.3.0/24');
  app.api.startAudit('10.9.9.0/24');
  assert.equal(app.state().scope, '10.2.3.0/24', 'A second start must not replace the running audit');
  assert.equal(app.state().history.length, 4);
  app.advance(12000);
  assert.equal(app.state().progress, 50);
  app.api.pauseAudit();
  assert.equal(app.state().paused, true);
  assert.equal(app.state().history[0].status, 'Pauzada');
  assert.equal(app.element('latestAuditTitle').textContent, 'Demo audit pauzada');
  app.advance(8000);
  assert.equal(app.state().progress, 50);
  assert.equal(app.element('latestAuditDuration').textContent, '00:12');
  app.api.pauseAudit();
  app.advance(11999);
  assert.equal(app.state().running, true, 'Audit must not finish before 24 active seconds');
  assert.ok(app.state().progress < 100);
  app.advance(1);
  assert.equal(app.state().running, false);
  assert.equal(app.state().paused, false);
  assert.equal(app.state().progress, 100);
  assert.equal(app.state().history[0].scope, '10.2.3.0/24');
  assert.equal(app.state().history[0].status, 'Yakunlangan');
  assert.equal(app.state().history[0].duration, '00:24');
  assert.equal(app.element('latestAuditTitle').textContent, 'Oxirgi demo audit yakunlandi');
  assert.equal(app.progressMeter.getAttribute('aria-valuenow'), '100');
});

test('stopping a paused audit freezes its duration and records the submitted IP range', () => {
  const app = createApp();
  app.api.startAudit('192.168.0.1 - 192.168.0.9');
  app.advance(6000);
  app.api.pauseAudit();
  app.advance(2000);
  app.api.stopAudit();
  assert.equal(app.state().running, false);
  assert.equal(app.state().paused, false);
  assert.equal(app.state().history[0].scope, '192.168.0.1 - 192.168.0.9');
  assert.equal(app.state().history[0].status, 'To‘xtatilgan');
  assert.equal(app.state().history[0].duration, '00:06');
  assert.equal(app.element('latestAuditTitle').textContent, 'Demo audit to‘xtatildi');
  app.advance(30000);
  assert.equal(app.state().progress, 25);
  assert.equal(app.element('latestAuditDuration').textContent, '00:06');
  app.api.startAudit('10.0.0.1');
  assert.equal(app.state().progress, 0, 'A subsequent audit must start fresh');
  assert.equal(app.state().scope, '10.0.0.1');
});

test('selected finding opens its own evidence and remediation in an accessible dialog', () => {
  const app = createApp();
  app.api.openFinding(1);
  const html = app.element('modalContent').innerHTML;
  assert.equal(app.element('modal').open, true);
  assert.equal(app.element('modal').getAttribute('aria-labelledby'), 'modalTitle');
  assert.ok(html.includes('Antivirus faol emas (WS-118)'));
  assert.ok(html.includes('<h3>Dalil</h3>'));
  assert.ok(html.includes('Tavsiya etilgan choralar'));
  assert.ok(html.includes('Namunaviy topilma'));
  assert.equal(html.includes('Ortiqcha administrator huquqi (DC-01)'), false);
  app.api.openFinding(999);
  assert.equal(app.element('modalContent').innerHTML, html, 'Unknown findings must leave the dialog intact');
  app.api.closeModal();
  assert.equal(app.element('modal').open, false);
});

test('reference export includes the selected report, v1.4 demo metadata and correct coverage meanings before any run', async () => {
  const app = createApp();
  app.api.navigate('reports');
  app.mount('reportType', 'SELECT').value = 'Muvofiqlik';
  app.api.exportData();
  assert.equal(app.downloads.length, 1);
  const download = app.downloads[0];
  assert.ok(download.filename.endsWith('.json'));
  assert.ok(download.blob.type.startsWith('application/json'));
  const payload = JSON.parse(await download.blob.text());
  assert.equal(payload.product, 'ARKON Desktop');
  assert.equal(payload.version, '1.4');
  assert.equal(payload.demo, true);
  assert.equal(payload.networkRequests, false);
  assert.equal(payload.reportType, 'Muvofiqlik');
  assert.equal(payload.timeZone, 'Asia/Tashkent');
  assert.equal(payload.summary.totalDevices, 254);
  assert.equal(payload.summary.auditedDevices, 236);
  assert.equal(payload.summary.permissionRestrictedDevices, 11);
  assert.equal(payload.summary.unreachableDevices, 7);
  assert.equal(payload.summary.coveragePercent, 93);
  assert.equal(payload.history[0].scope, '192.168.0.0/24');
  assert.equal(payload.history[0].status, 'Yakunlangan');
});

function plain(value) { return JSON.parse(JSON.stringify(value)); }
async function downloadedPayload(app) {
  assert.ok(app.downloads.length > 0, 'An export must create a downloadable file');
  return JSON.parse(await app.downloads.at(-1).blob.text());
}

test('live discovery stays within the submitted scope and new runs never reuse the dashboard inventory', () => {
  const app = createApp();
  app.api.startAudit('10.52.8.40 - 10.52.8.47');
  const initial = plain(app.state().liveSnapshot);
  assert.equal(initial.devices.length, 0);
  app.advance(4000);
  const early = plain(app.state().liveSnapshot);
  assert.ok(early.devices.length > 0, 'Devices should appear before audit completion');
  assert.ok(early.devices.length < early.coverage.planned, 'The entire inventory must not appear at once');
  app.advance(8000);
  const later = plain(app.state().liveSnapshot);
  assert.ok(later.devices.length >= early.devices.length);
  assert.ok(early.devices.every(device => later.devices.some(next => next.id === device.id)));
  for (const device of later.devices) {
    assert.ok(device.ip.startsWith('10.52.8.'));
    const lastOctet = Number(device.ip.split('.').at(-1));
    assert.ok(lastOctet >= 40 && lastOctet <= 47);
  }
  assert.equal(later.source, 'fixture');
  assert.equal(later.demo, true);
  assert.equal(later.networkRequests, false);
  assert.equal(app.networkCalls.length, 0);
  app.api.stopAudit();
  app.api.startAudit('10.52.9.19');
  app.advance(24000);
  assert.deepEqual(plain(app.state().liveSnapshot.devices).map(device => device.ip), ['10.52.9.19']);
});

test('pause and stop freeze the whole partial result and reject a replacement audit while paused', () => {
  const app = createApp();
  app.api.startAudit('10.60.0.0/24');
  app.advance(12000);
  app.api.pauseAudit();
  const auditId = app.state().auditId;
  const paused = plain(app.state().liveSnapshot);
  assert.ok(paused.coverage.pending > 0, 'This audit should still contain unfinished checks');
  app.api.startAudit('10.99.0.0/24');
  app.advance(15000);
  assert.equal(app.state().auditId, auditId);
  assert.equal(app.state().scope, '10.60.0.0/24');
  assert.deepEqual(plain(app.state().liveSnapshot), paused);
  app.api.stopAudit();
  const stopped = plain(app.state().liveSnapshot);
  app.advance(30000);
  assert.deepEqual(plain(app.state().liveSnapshot), stopped);
  assert.equal(app.state().outcome, 'stopped');
  assert.ok(stopped.coverage.pending > 0, 'Stopping must preserve unfinished coverage');
});

test('a completed run preserves limited and unreachable outcomes in its exported result', async () => {
  const app = createApp();
  app.api.startAudit('10.61.0.0/24');
  app.advance(24000);
  const completed = plain(app.state().liveSnapshot);
  assert.equal(app.state().outcome, 'complete');
  assert.equal(completed.coverage.pending, 0);
  assert.ok(completed.coverage.limited > 0);
  assert.ok(completed.coverage.unreachable > 0);
  assert.equal(completed.coverage.checked + completed.coverage.limited + completed.coverage.unreachable,
    completed.coverage.discovered);
  app.api.exportCurrentAudit();
  const payload = await downloadedPayload(app);
  assert.equal(payload.audit.scope, '10.61.0.0/24');
  assert.equal(payload.partial, false, 'Completed execution differs from complete coverage');
  assert.equal(payload.coverageComplete, false);
  assert.deepEqual(payload.coverage, completed.coverage);
  assert.deepEqual(payload.devices, completed.devices);
  assert.deepEqual(payload.findings, completed.findings);
  assert.equal(payload.summary.totalFindings, completed.findings.length);
  assert.equal(payload.source, 'fixture');
  assert.equal(payload.demo, true);
  assert.equal(payload.networkRequests, false);
});

test('selecting and exporting a historical run does not alter another active audit', async () => {
  const app = createApp();
  app.api.startAudit('10.62.0.0/24');
  app.advance(12000);
  app.api.stopAudit();
  const historicalId = app.state().auditId;
  const historical = plain(app.state().liveSnapshot);
  app.api.startAudit('10.63.0.0/24');
  app.advance(2000);
  const activeId = app.state().auditId;
  assert.notEqual(activeId, historicalId);
  app.api.viewAuditRun(historicalId);
  assert.equal(app.state().selectedAuditId, historicalId);
  assert.equal(app.state().auditId, activeId);
  assert.equal(app.state().running, true);
  assert.deepEqual(plain(app.state().currentSnapshot), historical);
  app.advance(4000);
  assert.ok(app.state().liveSnapshot.elapsedMs > 2000);
  assert.deepEqual(plain(app.state().currentSnapshot), historical);
  app.api.exportCurrentAudit();
  const payload = await downloadedPayload(app);
  assert.equal(payload.audit.id, historicalId);
  assert.equal(payload.audit.scope, '10.62.0.0/24');
  assert.equal(payload.audit.outcome, 'stopped');
  assert.equal(payload.partial, true);
  assert.deepEqual(payload.devices, historical.devices);
  assert.deepEqual(payload.findings, historical.findings);
  assert.deepEqual(payload.coverage, historical.coverage);
  assert.equal(app.state().auditId, activeId);
  assert.equal(app.state().running, true);
});

test('saved unfinished runs reload as interrupted frozen results without restarting', () => {
  const first = createApp();
  first.api.startAudit('10.64.0.0/24');
  first.advance(12000);
  first.api.pauseAudit();
  const before = plain(first.state());
  assert.ok(first.storage.has('arkon-audit-history-v1'));
  const restored = createApp({ storage: new Map(first.storage) });
  assert.equal(restored.state().running, false);
  assert.equal(restored.state().paused, false);
  assert.equal(restored.state().outcome, 'interrupted');
  assert.equal(restored.state().history.find(record => record.id === before.auditId).status, 'To‘xtatilgan');
  assert.equal(restored.state().currentSnapshot.scope, '10.64.0.0/24');
  assert.deepEqual(plain(restored.state().currentSnapshot.devices), before.currentSnapshot.devices);
  assert.deepEqual(plain(restored.state().currentSnapshot.coverage), before.currentSnapshot.coverage);
  const frozen = plain(restored.state().currentSnapshot);
  restored.advance(60000);
  assert.deepEqual(plain(restored.state().currentSnapshot), frozen);
  assert.equal(restored.networkCalls.length, 0);
});

test('storage failures and malformed history do not prevent a new offline audit', () => {
  const broken = createApp({ storage: new Map([['arkon-audit-history-v1', '{bad json']]) });
  assert.equal(broken.state().running, false);
  assert.equal(broken.state().history.length, 3);
  broken.api.startAudit('10.65.0.1');
  broken.advance(24000);
  assert.equal(broken.state().outcome, 'complete');
  const unavailable = createApp({ storageUnavailable: true });
  unavailable.api.startAudit('10.65.0.2');
  unavailable.advance(24000);
  assert.equal(unavailable.state().outcome, 'complete');
  assert.equal(unavailable.state().storageAvailable, false);
});

test('state snapshots are isolated from consumers and generated history remains bounded', () => {
  const app = createApp();
  app.api.startAudit('10.66.0.0/24');
  app.advance(12000);
  const stateCopy = app.state();
  const originalName = stateCopy.liveSnapshot.devices[0].name;
  stateCopy.liveSnapshot.devices[0].name = 'tampered';
  stateCopy.currentSnapshot.coverage.checked = 999999;
  stateCopy.history[0].scope = '1.1.1.1';
  assert.equal(app.state().liveSnapshot.devices[0].name, originalName);
  assert.notEqual(app.state().currentSnapshot.coverage.checked, 999999);
  assert.equal(app.state().history[0].scope, '10.66.0.0/24');
  app.api.stopAudit();
  for (let i = 0; i < 24; i++) {
    app.api.startAudit('10.67.0.' + (i + 1));
    app.api.stopAudit();
  }
  const generated = app.state().history.filter(record => record.startedAt);
  assert.ok(generated.length <= 20, 'Generated history must remain bounded');
  assert.equal(new Set(generated.map(record => record.id)).size, generated.length,
    'Rapid consecutive runs must receive distinct stable IDs');
});

test('optional Domain Admin explanation is captured per run and never pretends to grant advanced access', async () => {
  const app = createApp();
  app.api.setDomainAdmin(true);
  app.api.startAudit('10.68.0.0/24');
  app.api.setDomainAdmin(false);
  app.advance(24000);
  const snapshot = plain(app.state().liveSnapshot);
  assert.equal(snapshot.domainAdminRequested, true, 'An in-flight setting change must not rewrite the run context');
  const advanced = snapshot.modules.find(module => module.id === 'advanced-ad');
  assert.ok(advanced);
  assert.equal(advanced.status, 'limited');
  assert.ok(advanced.reason);
  app.api.exportCurrentAudit();
  const payload = await downloadedPayload(app);
  assert.equal(payload.audit.domainAdminExplanation, true);
  assert.equal(payload.networkRequests, false);
  assert.equal(app.networkCalls.length, 0);
});
