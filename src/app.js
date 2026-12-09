/* ARKON Desktop — offline demonstration interactions. No network access. */
(function () {
  'use strict';

  var COMPACT_LAYOUT_WIDTH = 1200;
  var MOBILE_LAYOUT_WIDTH = 760;
  var NETWORK_WIDTH = 700;
  var AUDIT_DURATION = 24000;
  var TIME_ZONE = 'Asia/Tashkent';
  var VERSION = '1.4';
  var HISTORY_KEY = 'arkon-audit-history-v1';
  var HISTORY_LIMIT = 20;
  var runSequence = 0;
  var pageNames = {
    home: 'Bosh sahifa', audit: 'Audit', history: 'Auditlar',
    devices: 'Qurilmalar', topology: 'Topologiya', findings: 'Topilmalar',
    risk: 'Xavf va risk', compliance: 'Muvofiqlik',
    reports: 'Hisobotlar', settings: 'Sozlamalar'
  };
  var levels = [
    { name: 'Kritik', count: 12, color: '#ff394f', className: 'critical' },
    { name: 'Yuqori', count: 36, color: '#ff941a', className: 'high' },
    { name: 'O‘rta', count: 57, color: '#ffe51c', className: 'medium' },
    { name: 'Past', count: 62, color: '#00b9f6', className: 'low' }
  ];
  var devices = [
    { name: 'DC-01', ip: '192.168.0.10', type: 'Server / AD', category: 'server', risk: 'Kritik' },
    { name: 'FILE-SRV', ip: '192.168.0.25', type: 'Windows Server', category: 'server', risk: 'Yuqori' },
    { name: 'WS-118', ip: '192.168.0.45', type: 'Ishchi stansiya', category: 'workstation', risk: 'Yuqori' },
    { name: 'SW-CORE', ip: '192.168.0.2', type: 'Tarmoq qurilmasi', category: 'network', risk: 'Past' },
    { name: 'NVR-02', ip: '192.168.0.52', type: 'Kamera / NVR', category: 'camera', risk: 'O‘rta' },
    { name: 'PRN-01', ip: '192.168.0.70', type: 'Printer / IoT', category: 'printer', risk: 'Past' }
  ];
  var findings = [
    {
      title: 'Ortiqcha administrator huquqi (DC-01)', device: 'DC-01',
      severity: 'Kritik', className: 'critical', checkedAt: null,
      evidence: 'Namuna yozuvida DC-01 qurilmasidagi kundalik ish hisobi administrator guruhiga kiritilgan deb belgilangan.',
      impact: 'Kundalik hisob buzilsa, ortiqcha huquqlar tizim sozlamalari va ma’lumotlariga kengroq kirish imkonini berishi mumkin.',
      remediation: [
        'Administrator guruhidagi hisoblar va ularning vazifalarini mas’ul xodim bilan tekshiring.',
        'Keraksiz a’zoliklarni tasdiqlangan o‘zgarish tartibida olib tashlang; zarur eng kam huquqlarni qoldiring.',
        'Kundalik ish va ma’muriy vazifalar uchun alohida hisob ishlating, so‘ng natijani qayta tekshiring.'
      ]
    },
    {
      title: 'Antivirus faol emas (WS-118)', device: 'WS-118',
      severity: 'Yuqori', className: 'high', checkedAt: null,
      evidence: 'Namuna holat yozuvida WS-118 uchun antivirusning real vaqtdagi himoyasi faol emas deb ko‘rsatilgan.',
      impact: 'Zararli fayllarni aniqlash va to‘xtatish imkoniyati kamayishi mumkin.',
      remediation: [
        'Qurilmaning antivirus boshqaruv oynasida xizmat, litsenziya va himoya siyosati holatini tekshiring.',
        'Tashkilot siyosatiga muvofiq himoyani tiklang va aniqlash bazasini yangilang.',
        'To‘liq tekshiruvni rejalashtiring va himoya faol ekanini qayta tasdiqlang.'
      ]
    },
    {
      title: 'Xavfsizlik yangilanishlari eskirgan (FILE-SRV)', device: 'FILE-SRV',
      severity: 'O‘rta', className: 'medium', checkedAt: null,
      evidence: 'Namuna inventarida FILE-SRV uchun o‘rnatilishi kutilayotgan xavfsizlik yangilanishlari mavjud deb belgilangan.',
      impact: 'Tuzatilgan zaifliklar yangilanishlar o‘rnatilmaguncha qurilmada qolishi mumkin.',
      remediation: [
        'Kutilayotgan yangilanishlar, moslik talablari va zaxira nusxasi holatini tekshiring.',
        'Yangilanishlarni tasdiqlangan xizmat ko‘rsatish vaqtida o‘rnating; zarur qayta ishga tushirishni rejalashtiring.',
        'Xizmatlar ishlashini va yangilanishlar holatini tekshirib, auditni takrorlang.'
      ]
    }
  ];
  var records = [
    { id: 'AUD-026', name: 'Yagona avtomatik audit', scope: '192.168.0.0/24', started: '07.12.2026 14:20', duration: '04:32', progress: 100, status: 'Yakunlangan', demo: true },
    { id: 'AUD-025', name: 'Yagona avtomatik audit', scope: '192.168.1.0/24', started: '06.12.2026 10:21', status: 'Yakunlangan', demo: true },
    { id: 'AUD-024', name: 'Yagona avtomatik audit', scope: '192.168.0.0/24', started: '05.12.2026 15:37', status: 'To‘xtatilgan', demo: true }
  ];
  var reportTypes = ['Rahbariyat uchun', 'Texnik', 'Inventar', 'Muvofiqlik', 'Taqqoslash', 'Chora-tadbirlar'];
  var categories = [
    ['', 'Barcha turlar'], ['server', 'Serverlar'],
    ['workstation', 'Ishchi stansiyalar'], ['network', 'Tarmoq qurilmalari'],
    ['camera', 'Kamera / NVR'], ['printer', 'Printer / IoT'], ['other', 'Boshqa']
  ];
  var state = {
    page: 'home', query: '', category: '', domainAdmin: false,
    running: false, paused: false, progress: 0, elapsed: 0,
    lastTick: 0, timer: null, auditRecord: null, outcome: 'ready',
    reportType: reportTypes[0], returnFocus: null, toastTimer: null,
    auditRun: null, auditSnapshot: null, selectedRecordId: null,
    lastPersistSecond: -1, storageAvailable: true
  };
  var reducedMotion = window.matchMedia('(prefers-reduced-motion: reduce)');
  var motionEnabled = !reducedMotion.matches;
  try {
    if (window.localStorage.getItem('arkon-motion') === 'off') motionEnabled = false;
  } catch (_) { /* Storage may be unavailable for a local file. */ }

  function byId(id) { return document.getElementById(id); }
  function escapeHTML(value) {
    return String(value == null ? '' : value).replace(/[&<>"']/g, function (character) {
      return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[character];
    });
  }
  function glyph(name) { return typeof icon === 'function' ? icon(name) : ''; }
  function rich(html) { return { html: html }; }
  function cell(value) { return value && typeof value === 'object' && 'html' in value ? value.html : escapeHTML(value); }
  function table(headers, rows, emptyMessage) {
    return '<div class="table-scroll"><table class="data-table"><thead><tr>' +
      headers.map(function (heading) { return '<th scope="col">' + escapeHTML(heading) + '</th>'; }).join('') +
      '</tr></thead><tbody>' +
      (rows.length ? rows.map(function (row) {
        return '<tr>' + row.map(function (value) { return '<td>' + cell(value) + '</td>'; }).join('') + '</tr>';
      }).join('') : '<tr><td colspan="' + headers.length + '" class="empty-state">' +
        escapeHTML(emptyMessage || 'Ma’lumot topilmadi.') + '</td></tr>') +
      '</tbody></table></div>';
  }
  function severityBadge(name) {
    var level = levels.find(function (item) { return item.name === name; });
    return '<span class="severity ' + (level ? level.className : 'low') + '">' + escapeHTML(name) + '</span>';
  }
  function statusBadge(status) {
    var className = status === 'Yakunlangan' ? 'complete' :
      status === 'To‘xtatilgan' ? 'stopped' : status === 'Pauzada' ? 'paused' : 'running';
    var symbol = status === 'Yakunlangan' ? 'checkmark' : status === 'To‘xtatilgan' ? 'play' : 'clock';
    return '<span class="status-badge ' + className + '">' + glyph(symbol) + escapeHTML(status) + '</span>';
  }
  function tashkentStamp(date) {
    return new Intl.DateTimeFormat('en-GB', {
      timeZone: TIME_ZONE, day: '2-digit', month: '2-digit', year: 'numeric',
      hour: '2-digit', minute: '2-digit', hourCycle: 'h23'
    }).format(date).replace(/\//g, '.').replace(',', '');
  }
  function durationStamp(milliseconds) {
    var seconds = Math.floor(Math.max(0, milliseconds) / 1000);
    return String(Math.floor(seconds / 60)).padStart(2, '0') + ':' + String(seconds % 60).padStart(2, '0');
  }
  function copy(value) { return value == null ? value : JSON.parse(JSON.stringify(value)); }
  function jsArgument(value) { return escapeHTML(JSON.stringify(String(value))); }
  function selectedRecord() {
    return state.selectedRecordId ? records.find(function (record) { return record.id === state.selectedRecordId; }) || state.auditRecord : state.auditRecord;
  }
  function selectedSnapshot() {
    var record = selectedRecord();
    return record ? record === state.auditRecord ? state.auditSnapshot : record.snapshot || null : null;
  }
  function auditViewOptions() {
    var record = selectedRecord(), current = record === state.auditRecord;
    return {
      record: record, running: current && state.running, paused: current && state.paused,
      elapsed: record ? current ? state.elapsed : record.durationMs || 0 : 0,
      outcome: record ? current ? state.outcome : record.outcome || 'complete' : 'ready',
      viewingHistory: Boolean(record && !current), storageAvailable: state.storageAvailable,
      statusText: record ? record.status : 'Boshlashga tayyor'
    };
  }
  function captureAuditSnapshot() {
    if (!state.auditRun || !state.auditRecord) return;
    state.auditSnapshot = state.auditRun.snapshot(state.elapsed);
    state.auditSnapshot.partial = state.outcome !== 'complete';
    state.auditSnapshot.resultStatus = state.outcome;
    state.auditRecord.snapshot = copy(state.auditSnapshot);
    state.auditRecord.outcome = state.outcome;
  }
  function saveAuditHistory() {
    try {
      var saved = records.filter(function (record) { return record.source === 'fixture'; }).slice(0, HISTORY_LIMIT).map(function (record) {
        return {
          id: record.id, scope: record.scope, startedAt: record.startedAt,
          finishedAt: record.finishedAt || null, elapsedMs: record.durationMs || 0,
          outcome: record.outcome || 'running', status: record.status,
          domainAdminExplanation: Boolean(record.domainAdminExplanation)
        };
      });
      window.localStorage.setItem(HISTORY_KEY, JSON.stringify({ schemaVersion: 1, fixtureVersion: '1.0', records: saved }));
      state.storageAvailable = true;
    } catch (_) { state.storageAvailable = false; }
  }
  function restoreAuditHistory() {
    if (!window.ARKONAudit) return;
    try {
      var raw = window.localStorage.getItem(HISTORY_KEY);
      if (!raw) return;
      if (raw.length > 200000) return;
      var saved = JSON.parse(raw);
      if (!saved || saved.schemaVersion !== 1 || saved.fixtureVersion !== '1.0' || !Array.isArray(saved.records)) return;
      var known = {};
      var restored = saved.records.slice(0, HISTORY_LIMIT).map(function (entry) {
        if (!entry || typeof entry.id !== 'string' || !/^[A-Za-z0-9_-]{1,90}$/.test(entry.id) || known[entry.id] ||
            typeof entry.scope !== 'string' || !validateScope(entry.scope).valid ||
            typeof entry.startedAt !== 'string' || !Number.isFinite(Date.parse(entry.startedAt)) ||
            typeof entry.elapsedMs !== 'number' || !Number.isFinite(entry.elapsedMs) || entry.elapsedMs < 0 || entry.elapsedMs > AUDIT_DURATION ||
            !['running','complete','stopped','interrupted'].includes(entry.outcome)) return null;
        known[entry.id] = true;
        var complete = entry.outcome === 'complete' && entry.elapsedMs === AUDIT_DURATION;
        var outcome = complete ? 'complete' : entry.outcome === 'stopped' ? 'stopped' : 'interrupted';
        var run = window.ARKONAudit.createDemoRun({ scope: entry.scope, id: entry.id, startedAt: entry.startedAt, domainAdmin: entry.domainAdminExplanation === true });
        var snapshot = run.snapshot(entry.elapsedMs);
        snapshot.partial = !complete;
        snapshot.resultStatus = outcome;
        return {
          id: entry.id, name: 'Yagona avtomatik audit — demo', scope: entry.scope,
          startedAt: entry.startedAt, started: tashkentStamp(new Date(entry.startedAt)),
          finishedAt: typeof entry.finishedAt === 'string' && Number.isFinite(Date.parse(entry.finishedAt)) ? entry.finishedAt : null,
          status: complete ? 'Yakunlangan' : 'To‘xtatilgan', outcome: outcome,
          durationMs: entry.elapsedMs, duration: durationStamp(entry.elapsedMs), progress: snapshot.progress,
          demo: true, source: 'fixture', domainAdminExplanation: entry.domainAdminExplanation === true,
          snapshot: snapshot, restored: true
        };
      }).filter(Boolean);
      records = restored.concat(records.filter(function (record) { return !known[record.id]; }));
      if (restored.length) {
        state.auditRecord = restored[0];
        state.auditSnapshot = copy(restored[0].snapshot);
        state.elapsed = restored[0].durationMs;
        state.progress = restored[0].progress;
        state.outcome = restored[0].outcome;
        saveAuditHistory();
      }
    } catch (_) { /* Malformed or unavailable storage must never break the offline interface. */ }
  }
  function viewAuditRun(id) {
    var record = records.find(function (entry) { return entry.id === String(id); });
    if (!record) { notify('Audit yozuvi topilmadi.'); return; }
    if (!record.snapshot) { showAuditDetails(id); return; }
    closeModal();
    state.selectedRecordId = record === state.auditRecord ? null : record.id;
    navigate('audit');
  }
  function renderLatestAudit() {
    var record = records[0];
    if (!record) return;
    var isCurrent = record === state.auditRecord;
    var progress = isCurrent ? state.progress : record.progress == null ?
      (record.status === 'Yakunlangan' ? 100 : 0) : record.progress;
    var status = record.status === 'Yakunlangan' ? 'complete' :
      record.status === 'Pauzada' ? 'paused' : record.status === 'To‘xtatilgan' ? 'stopped' : 'running';
    var title = isCurrent ? {
      complete: 'Oxirgi demo audit yakunlandi', paused: 'Demo audit pauzada',
      stopped: 'Demo audit to‘xtatildi', running: 'Demo audit bajarilmoqda'
    }[status] : 'Oxirgi audit yakunlandi';
    var values = {
      latestAuditTitle: title, latestAuditScope: record.scope,
      latestAuditDate: record.started,
      latestAuditDuration: isCurrent ? durationStamp(state.elapsed) : record.duration || '—'
    };
    Object.keys(values).forEach(function (id) {
      var element = byId(id);
      if (element && element.textContent !== values[id]) element.textContent = values[id];
      if (element && id === 'latestAuditScope') element.title = values[id];
    });
    var heading = byId('latestAuditTitle');
    if (heading) heading.dataset.status = status;
    var fill = byId('latestAuditProgress');
    if (fill) {
      fill.style.transformOrigin = 'left center';
      fill.style.transform = 'scaleX(' + (progress / 100) + ')';
      fill.dataset.status = status;
      var meter = fill.closest('[role="progressbar"]') || fill;
      meter.setAttribute('role', 'progressbar');
      meter.setAttribute('aria-label', 'Oxirgi audit jarayoni');
      meter.setAttribute('aria-valuemin', '0');
      meter.setAttribute('aria-valuemax', '100');
      meter.setAttribute('aria-valuenow', String(progress));
      meter.setAttribute('aria-valuetext', progress + '% — ' + record.status);
    }
  }
  function notify(message) {
    var toast = byId('toast');
    if (!toast) return;
    toast.textContent = message;
    toast.hidden = false;
    toast.style.display = '';
    toast.classList.remove('visible');
    void toast.offsetWidth;
    toast.classList.add('visible');
    clearTimeout(state.toastTimer);
    state.toastTimer = setTimeout(function () {
      toast.classList.remove('visible');
      toast.style.display = 'none';
      toast.hidden = true;
    }, 4200);
  }

  function renderHistory() {
    renderLatestAudit();
    var target = byId('history');
    if (!target) return;
    target.innerHTML = records.slice(0, 3).map(function (record, index) {
      return '<tr><td>' + (index + 1) + '</td><td>' + escapeHTML(record.name) +
        '</td><td>' + escapeHTML(record.scope) + '</td><td>' + escapeHTML(record.started) +
        '</td><td>' + statusBadge(record.status) + '</td><td><button class="icon-button history-more" type="button" ' +
        'aria-label="' + escapeHTML(record.name + ' tafsilotlari') +
        '" onclick="showAuditDetails(' + jsArgument(record.id) + ')">' + glyph('more') + '</button></td></tr>';
    }).join('');
  }
  function historyTable() {
    return table(['#', 'Audit nomi', 'Qamrov', 'Boshlangan', 'Davomiylik', 'Holat', 'Tafsilotlar'],
      records.map(function (record, index) {
        return [index + 1, record.name, record.scope, record.started, record.duration || '—', rich(statusBadge(record.status)),
          rich('<button type="button" id="audit-history-' + escapeHTML(record.id) + '" onclick="' + (record.snapshot ? 'viewAuditRun' : 'showAuditDetails') + '(' + jsArgument(record.id) + ')">Ko‘rish</button>')];
      }));
  }
  function refreshHistoryViews() {
    renderHistory();
    var fullTable = byId('historyTable');
    if (fullTable) {
      var focusedId = document.activeElement && document.activeElement.id;
      fullTable.innerHTML = historyTable();
      if (focusedId && focusedId.indexOf('audit-history-') === 0 && byId(focusedId)) byId(focusedId).focus({ preventScroll: true });
    }
  }
  function findCategory(value) {
    var aliases = { servers: 'server', devices: '', workstations: 'workstation', topology: 'network', cameras: 'camera', printers: 'printer', boshqa: 'other' };
    value = String(value || '').toLowerCase();
    value = Object.prototype.hasOwnProperty.call(aliases, value) ? aliases[value] : value;
    return categories.some(function (item) { return item[0] === value; }) ? value : '';
  }
  function devicesBody() {
    return '<section class="panel detail-panel"><div class="toolbar"><label class="search-field">' +
      glyph('search') + '<span class="sr-only">Qurilma yoki IP bo‘yicha qidirish</span>' +
      '<input id="deviceSearch" type="search" placeholder="Qurilma yoki IP bo‘yicha qidiring" ' +
      'value="' + escapeHTML(state.query) + '" oninput="filterRows(this.value)"></label>' +
      '<label><span class="sr-only">Qurilma turi</span><select id="deviceCategory" onchange="setDeviceCategory(this.value)">' +
      categories.map(function (category) {
        return '<option value="' + category[0] + '"' + (state.category === category[0] ? ' selected' : '') + '>' +
          escapeHTML(category[1]) + '</option>';
      }).join('') + '</select></label></div>' +
      '<p class="muted">254 qurilmadan iborat namuna inventari. Bu yerda 6 ta namunaviy yozuv mavjud.</p>' +
      '<p id="deviceCount" class="muted" aria-live="polite"></p><div id="dataTable"></div></section>';
  }
  function renderDevices() {
    var target = byId('dataTable');
    if (!target) return;
    var query = state.query.trim().toLocaleLowerCase('uz');
    var filtered = devices.filter(function (device) {
      var matchesCategory = !state.category || device.category === state.category;
      return matchesCategory && [device.name, device.ip, device.type, device.risk].join(' ').toLocaleLowerCase('uz').includes(query);
    });
    target.innerHTML = table(['Qurilma', 'IP manzil', 'Turi', 'Xavf'], filtered.map(function (device) {
      return [device.name, device.ip, device.type, rich(severityBadge(device.risk))];
    }), 'Qidiruvga mos qurilma topilmadi. Qidiruv yoki tur filtrini o‘zgartiring.');
    var count = byId('deviceCount');
    if (count) count.textContent = filtered.length + ' ta yozuv ko‘rsatilmoqda';
  }
  function filterRows(query) { state.query = String(query || '').slice(0, 200); renderDevices(); }
  function setDeviceCategory(value) { state.category = findCategory(value); renderDevices(); }
  function showDeviceGroup(value) { state.query = ''; state.category = findCategory(value); navigate('devices'); }
  function findingsBody() {
    return '<section class="panel detail-panel"><h2>So‘nggi aniqlangan topilmalar</h2>' +
      table(['Kamchilik', 'Qurilma', 'Xavf', 'Tekshiruv', 'Amal'],
        findings.map(function (finding, index) {
          return [rich('<button type="button" class="text-button" onclick="openFinding(' + index + ')">' + escapeHTML(finding.title) + '</button>'), finding.device, rich(severityBadge(finding.severity)),
            finding.checkedAt ? tashkentStamp(new Date(finding.checkedAt)) : 'Tekshirilmagan',
            rich('<button type="button" onclick="recheckFinding(' + index + ')">Qayta tekshirish</button>')];
        })) + '<p class="muted">Jami 167 ta namunaviy topilma. Jadvalda uchta misol keltirilgan.</p></section>';
  }
  function reportsBody() {
    var record = selectedRecord();
    var context = record ? 'Tanlangan audit: ' + record.scope + ' · ' + record.status + '. Faqat shu auditning qurilmalari va topilmalari eksport qilinadi.' :
      'Bosh sahifadagi namuna to‘plami eksport qilinadi. Yangi auditni boshlagandan keyin uning natijalarini alohida olish mumkin.';
    return '<section class="panel detail-panel"><h2>Hisobot shakllantirish</h2>' +
      '<p class="muted">' + escapeHTML(context) + '</p><p class="muted">Barcha natijalar namoyish uchun; haqiqiy tarmoq tekshirilmagan.</p>' +
      '<div class="toolbar"><label for="reportType">Hisobot turi</label><select id="reportType" ' +
      'onchange="setReportType(this.value)">' + reportTypes.map(function (type) {
        return '<option' + (type === state.reportType ? ' selected' : '') + '>' + escapeHTML(type) + '</option>';
      }).join('') + '</select><button type="button" class="primary" onclick="exportData()">' +
      glyph('download') + ' Hisobotni yuklab olish</button></div></section>';
  }
  function settingsBody() {
    return '<section class="panel detail-panel"><h2>Umumiy sozlamalar</h2><p>Interfeys tili: O‘zbekcha</p>' +
      '<div class="setting-row"><div><h3>Interfeys animatsiyasi</h3>' +
      '<p class="muted">Tizimning kamaytirilgan harakat sozlamasi hisobga olinadi.</p></div>' +
      '<button type="button" id="settingsMotion" data-motion onclick="toggleMotion()" aria-pressed="' + motionEnabled + '">' +
      (motionEnabled ? 'Animatsiyani o‘chirish' : 'Animatsiyani yoqish') + '</button></div>' +
      '<div class="setting-row"><div><h3>Domain Admin — ixtiyoriy</h3>' +
      '<p class="muted">Yuqori huquqli tekshiruvlar uchun tushuntirishni ko‘rsatish. Bu namuna haqiqiy hisob yoki parol qabul qilmaydi.</p></div>' +
      '<label class="toggle-control"><input id="domainAdminToggle" type="checkbox"' +
      (state.domainAdmin ? ' checked' : '') + ' onchange="setDomainAdmin(this.checked)"> Tushuntirish</label></div>' +
      '<p id="domainAdminInfo" class="muted"' + (state.domainAdmin ? '' : ' hidden') +
      '>Domain Admin majburiy emas. Haqiqiy tizimda faqat tekshiruv uchun zarur eng kam huquqlar tanlanadi. ' +
      'Ushbu namuna hisob ma’lumotlarini so‘ramaydi yoki saqlamaydi.</p>' +
      '<h3>Bilimlar bazasi</h3><p>Oflayn paket · 2026.11.26 (namuna)</p>' +
      '<button type="button" onclick="showLicense()">Litsenziya tafsilotlari</button></section>';
  }
  function navigate(id, category) {
    if (!Object.prototype.hasOwnProperty.call(pageNames, id)) { notify('Bu sahifa topilmadi.'); return; }
    if (id === 'devices' && category !== undefined) {
      state.category = findCategory(category);
      state.query = '';
    }
    state.page = id;
    document.querySelectorAll('#nav [data-page]').forEach(function (button) {
      var active = button.dataset.page === (id === 'audit' ? 'history' : id);
      button.classList.toggle('active', active);
      if (active) button.setAttribute('aria-current', 'page');
      else button.removeAttribute('aria-current');
    });
    var home = byId('home'), detail = byId('detail');
    if (home) { home.classList.toggle('active', id === 'home'); home.hidden = id !== 'home'; }
    if (detail) { detail.classList.toggle('active', id !== 'home'); detail.hidden = id === 'home'; }
    var crumb = byId('crumb'); if (crumb) crumb.textContent = pageNames[id];
    enterPage(id === 'home' ? home : detail);
    if (id === 'home' || !detail) { fitNetwork(); return; }
    var body = '';
    if (id === 'audit') {
      body = window.ARKONAuditView ? window.ARKONAuditView.markup(selectedSnapshot(), auditViewOptions()) : '<section class="panel detail-panel"><h2>Yagona avtomatik audit</h2>' +
        '<p class="muted">24 soniyalik demo. Tarmoqqa hech qanday so‘rov yuborilmaydi.</p>' +
        '<div id="auditStatus">' + auditStatus() + '</div></section>';
    } else if (id === 'devices') {
      body = devicesBody();
    } else if (id === 'topology') {
      body = '<section class="panel detail-panel detail-topology"><h2>Qurilmalar o‘rtasidagi bog‘lanishlar</h2>' +
        '<p class="muted">Inventarni ochish uchun qurilma turini tanlang.</p>' +
        '<div class="detail-network">' + (typeof renderTopology === 'function' ? renderTopology() : '') + '</div></section>';
    } else if (id === 'findings') {
      body = findingsBody();
    } else if (id === 'history') {
      body = '<section class="panel detail-panel"><div class="toolbar"><button type="button" class="primary" onclick="openAudit()">' + glyph('plus') + ' Yangi audit</button>' +
        (state.running ? '<button type="button" onclick="viewAuditRun(' + jsArgument(state.auditRecord.id) + ')">Faol auditga qaytish</button>' : '') +
        '</div><p class="muted">Brauzer ruxsat bersa, so‘nggi 20 ta demo audit shu yerda saqlanadi. Sahifa yopilganda tugallanmagan audit davom etmaydi; qisman natijasi qoladi.</p>' +
        '<div id="historyTable">' + historyTable() + '</div></section>';
    } else if (id === 'risk') {
      body = '<section class="panel detail-panel"><h2>Umumiy xavf: 74 / 100 — Yuqori</h2>' +
        table(['Daraja', 'Topilmalar', 'Ulush'], levels.map(function (level) {
          return [rich(severityBadge(level.name)), level.count, (100 * level.count / 167).toFixed(1) + '%'];
        })) + '<p class="muted">Jami 167 ta namunaviy topilma.</p></section>';
    } else if (id === 'compliance') {
      body = '<section class="panel detail-panel"><h2>Muvofiqlik — 82%</h2>' +
        table(['Talab', 'Holat'], [
          ['Firewall', 'Mos'], ['Antivirus', 'Qisman mos'], ['SMBv1', 'Mos emas'],
          ['Parol siyosati', 'Mos emas'], ['Zaxira nusxasi', 'Tekshirilmagan']
        ]) + '<p class="muted">Mos emas: 12% · Baholanmagan: 6%.</p></section>';
    } else if (id === 'reports') {
      body = reportsBody();
    } else if (id === 'settings') {
      body = settingsBody();
    }
    detail.classList.toggle('audit-detail', id === 'audit');
    detail.innerHTML = '<div class="detail-head"><div><h1>' + escapeHTML(pageNames[id]) +
      '</h1><p class="muted">Interaktiv namuna · haqiqiy audit natijalari emas</p></div>' +
      '<button type="button" onclick="navigate(\'home\')">' + glyph('home') + ' Bosh sahifa</button></div>' + body;
    detail.scrollTop = 0;
    if (id === 'devices') renderDevices();
    if (id === 'audit') updateAuditUI();
    if (id === 'settings') applyMotion();
    fitNetwork();
  }

  function showDialog(title, body) {
    var modal = byId('modal'), content = byId('modalContent');
    if (!modal || !content) return;
    if (!modal.open) state.returnFocus = document.activeElement;
    content.innerHTML = '<div class="modal-head"><h2 id="modalTitle">' + escapeHTML(title) +
      '</h2><button type="button" class="icon-button" onclick="closeModal()" aria-label="Oynani yopish">' +
      glyph('close') + '</button></div>' + body;
    modal.setAttribute('aria-labelledby', 'modalTitle');
    if (!modal.open) modal.showModal();
    var focusTarget = content.querySelector('[autofocus]') || content.querySelector('input, select, button');
    if (focusTarget) focusTarget.focus({ preventScroll: true });
  }
  function closeModal() { var modal = byId('modal'); if (modal && modal.open) modal.close(); }
  function dialogCloseButton() {
    return '<div class="buttons"><button type="button" onclick="closeModal()">Yopish</button></div>';
  }
  function showLicense() {
    showDialog('Litsenziya tafsilotlari',
      '<div class="license-details"><p><strong>Demo tashkilot</strong></p><p>Holat: <span class="green">Faol</span></p>' +
      '<p>Qurilma limiti: <strong>Cheklanmagan</strong></p><p>Amal qilish: 31.12.2026</p>' +
      '<p class="muted">Bu interfeysdagi litsenziya namunaviy.</p></div>' + dialogCloseButton());
  }
  function showHelp() {
    showDialog('ARKON Desktop — yordam',
      '<p>Bu mustaqil ishlaydigan interaktiv namuna. Barcha qurilmalar va topilmalar namuna ma’lumotlaridir.</p>' +
      '<h3>Desktop ko‘rinishi</h3><p>1672 × 941 o‘lchamli interfeys ekran kengligiga mos ravishda bir butun sifatida kichrayadi. ' +
      'Telefonda ikki barmoq bilan kattalashtiring. Ekranni yon tomonga aylantirsangiz, interfeys kattaroq ko‘rinadi.</p>' +
      '<h3>Audit namoyishi</h3><p>IPv4 manzil, CIDR yoki IP oralig‘ini kiriting. Demo 24 soniya davom etadi; ' +
      'uni pauza qilish, davom ettirish va to‘xtatish mumkin. Tarmoqqa so‘rov yuborilmaydi.</p>' +
      '<h3>Animatsiya</h3><p>Sozlamalarda animatsiyani o‘chirish mumkin. Kamaytirilgan harakat tanlovi va ' +
      'sahifaning ko‘rinmas holati hisobga olinadi.</p>' + dialogCloseButton());
  }
  function showNotifications() {
    showDialog('Bildirishnomalar · 3 ta',
      '<div class="notification-list">' + findings.map(function (finding, index) {
        return '<button type="button" class="notification-item" onclick="openFinding(' + index + ')">' +
          severityBadge(finding.severity) + '<span>' + escapeHTML(finding.title) + '</span><small>' +
          [2, 7, 12][index] + ' daqiqa oldin · namuna</small></button>';
      }).join('') + '</div>' + dialogCloseButton());
  }
  function openFinding(index) {
    index = Number(index);
    var finding = findings[index];
    if (!finding) return;
    showDialog(finding.title,
      '<p>' + severityBadge(finding.severity) + ' <strong>' + escapeHTML(finding.device) + '</strong></p>' +
      '<p class="muted">Namunaviy topilma. Qurilma tekshirilmagan; quyidagi dalil demo ssenariysiga tegishli.</p>' +
      '<h3>Dalil</h3><p>' + escapeHTML(finding.evidence) + '</p>' +
      '<h3>Ta’siri</h3><p>' + escapeHTML(finding.impact) + '</p>' +
      '<h3>Tavsiya etilgan choralar</h3><ol class="finding-remediation">' +
      finding.remediation.map(function (step) { return '<li>' + escapeHTML(step) + '</li>'; }).join('') + '</ol>' +
      '<p class="muted">So‘nggi demo qayta tekshiruv: ' +
      (finding.checkedAt ? escapeHTML(tashkentStamp(new Date(finding.checkedAt))) : 'belgilanmagan') + '</p>' +
      '<div class="buttons"><button type="button" onclick="closeModal()">Yopish</button>' +
      '<button type="button" class="primary" onclick="recheckFinding(' + index + ');openFinding(' + index +
      ')">Demo qayta tekshiruv</button></div>');
  }
  function safeServiceURL(service, ip) {
    if (!service || ipv4Number(String(ip)) === null || typeof service.url !== 'string') return null;
    var match = /^(https?):\/\/([0-9.]+)(?::([0-9]{1,5}))?\/?$/.exec(service.url);
    if (!match || match[2] !== ip) return null;
    var port = match[3] ? Number(match[3]) : match[1] === 'https' ? 443 : 80;
    if (port < 1 || port > 65535 || port !== Number(service.port)) return null;
    return match[1] + '://' + ip + ':' + port + '/';
  }
  function openAuditDevice(id) {
    var snapshot = selectedSnapshot();
    if (!snapshot) return;
    var device = snapshot.devices.find(function (entry) { return entry.id === String(id); });
    if (!device) return;
    var labels = { waiting: 'Navbatda', checking: 'Tekshirilmoqda', checked: 'Tekshirildi', limited: 'Huquq cheklangan', unreachable: 'Javob olinmadi' };
    var context = auditViewOptions();
    if (context.paused) labels.checking = 'Pauzada';
    if (context.outcome === 'stopped' || context.outcome === 'interrupted') { labels.waiting = 'Tekshirilmagan'; labels.checking = 'Tekshirilmagan'; }
    var serviceHTML = device.services.length ? '<ul>' + device.services.map(function (service) {
      var url = safeServiceURL(service, device.ip);
      return '<li>' + (url ? '<a class="service-link" href="' + escapeHTML(url) + '" target="_blank" rel="noopener noreferrer">' + escapeHTML(service.name + ' · ' + service.port) + glyph('arrow') + '</a>' : escapeHTML(service.name + ' · ' + service.port)) + '</li>';
    }).join('') + '</ul>' : '<p>Ushbu natijada xizmat ma’lumoti yo‘q.</p>';
    var findingHTML = device.findings.length ? '<ul>' + device.findings.map(function (finding) {
      return '<li><button type="button" class="text-button" onclick="openAuditFinding(' + jsArgument(finding.id) + ')">' + escapeHTML(finding.title) + '</button></li>';
    }).join('') + '</ul>' : '<p>Hozircha topilma qayd etilmagan. Bu qurilma xavfsiz degani emas.</p>';
    showDialog(device.name + ' · ' + device.ip,
      '<p class="muted">Tanlangan auditdagi namuna yozuvi. Haqiqiy qurilma tekshirilmagan.</p>' +
      '<dl class="audit-details"><dt>Qurilma turi</dt><dd>' + escapeHTML(device.type) +
      '</dd><dt>MAC manzil · ishlab chiqaruvchi</dt><dd>' + escapeHTML((device.mac || '—') + ' · ' + (device.vendor || '—')) +
      '</dd><dt>Holat</dt><dd>' + escapeHTML(labels[device.status] || device.status) +
      '</dd><dt>Qamrov izohi</dt><dd>' + escapeHTML(device.coverageReason || 'Faqat namuna doirasida.') + '</dd></dl>' +
      '<h3>Xizmatlar</h3>' + serviceHTML + '<p class="muted">Havola faqat siz bosganingizda ochiladi. Manzilning mavjudligi va xizmatning ishlashi bu prototipda tekshirilmagan.</p>' +
      '<h3>Topilmalar</h3>' + findingHTML + dialogCloseButton());
  }
  function openAuditFinding(id) {
    var snapshot = selectedSnapshot();
    if (!snapshot) return;
    var finding = snapshot.findings.find(function (entry) { return entry.id === String(id); });
    if (!finding) return;
    var device = snapshot.devices.find(function (entry) { return entry.findings.some(function (item) { return item.id === finding.id; }); });
    showDialog(finding.title,
      '<p>' + severityBadge(finding.severity) + ' <strong>' + escapeHTML(device ? device.name + ' · ' + device.ip : '') + '</strong></p>' +
      '<p class="muted">Ushbu dalil tanlangan demo auditga tegishli. Haqiqiy tekshiruv natijasi emas.</p>' +
      '<h3>Dalil</h3><p>' + escapeHTML(finding.evidence) + '</p>' +
      '<h3>Tavsiya etilgan choralar</h3><ol class="finding-remediation">' + finding.remediation.map(function (step) { return '<li>' + escapeHTML(step) + '</li>'; }).join('') +
      '</ol>' + dialogCloseButton());
  }
  function showAuditDetails(id) {
    var record = typeof id === 'number' ? records[id] : records.find(function (entry) { return entry.id === String(id); });
    if (!record) return;
    showDialog(record.name,
      '<dl class="audit-details"><dt>Audit ID</dt><dd>' + escapeHTML(record.id) +
      '</dd><dt>Qamrov</dt><dd>' + escapeHTML(record.scope) +
      '</dd><dt>Boshlangan</dt><dd>' + escapeHTML(record.started) +
      '</dd><dt>Davomiylik</dt><dd>' + escapeHTML(record.duration || '—') +
      '</dd><dt>Holat</dt><dd>' + statusBadge(record.status) + '</dd></dl>' +
      '<p class="muted">Namuna ma’lumotlari. Real tarmoq tekshirilmagan.</p>' +
      (record.snapshot ? '<div class="buttons"><button onclick="viewAuditRun(' + jsArgument(record.id) + ')">Audit natijalarini ochish</button></div>' : '') + dialogCloseButton());
  }
  function ipv4Number(value) {
    var parts = value.split('.');
    if (parts.length !== 4 || parts.some(function (part) {
      return !/^(0|[1-9]\d{0,2})$/.test(part) || Number(part) > 255;
    })) return null;
    return parts.reduce(function (number, part) { return number * 256 + Number(part); }, 0);
  }
  function validateScope(value) {
    var scope = String(value || '').trim();
    if (!scope || scope.length > 64) return { valid: false, error: 'IPv4 manzil, CIDR yoki IP oralig‘ini kiriting.' };
    if (scope.includes('/')) {
      var cidr = scope.split('/');
      if (cidr.length !== 2 || ipv4Number(cidr[0]) === null || !/^(0|[1-9]\d?)$/.test(cidr[1]) || Number(cidr[1]) > 32) {
        return { valid: false, error: 'CIDR noto‘g‘ri. Masalan: 192.168.0.0/24. Prefiks 0–32 bo‘lishi kerak.' };
      }
      return { valid: true, scope: scope };
    }
    if (/[-–]/.test(scope)) {
      var range = scope.split(/[-–]/).map(function (part) { return part.trim(); });
      if (range.length !== 2) return { valid: false, error: 'IP oralig‘ini ikki IPv4 manzil bilan kiriting.' };
      var first = ipv4Number(range[0]), last = ipv4Number(range[1]);
      if (first === null || last === null || first > last) {
        return { valid: false, error: 'IP oralig‘i noto‘g‘ri. Masalan: 192.168.0.1 - 192.168.0.254.' };
      }
      return { valid: true, scope: range[0] + ' - ' + range[1] };
    }
    if (ipv4Number(scope) === null) return { valid: false, error: 'IPv4 manzil noto‘g‘ri. Masalan: 192.168.0.10.' };
    return { valid: true, scope: scope };
  }
  function openAudit(initialScope) {
    if (state.running) { state.selectedRecordId = null; navigate('audit'); notify('Demo audit allaqachon ishlamoqda.'); return; }
    var scope = typeof initialScope === 'string' ? initialScope : '192.168.0.0/24';
    showDialog('Yangi auditni boshlash',
      '<p id="auditDemoNotice" class="muted">24 soniyalik vizual demo. Tarmoqqa hech qanday so‘rov yuborilmaydi.</p>' +
      '<form id="auditForm" novalidate><label for="scope">IPv4 manzil, CIDR yoki IP oralig‘i</label>' +
      '<input id="scope" name="scope" type="text" required maxlength="64" autocomplete="off" spellcheck="false" ' +
      'autofocus value="' + escapeHTML(scope) + '" aria-describedby="scopeHint scopeError auditDemoNotice">' +
      '<p id="scopeHint" class="muted">Masalan: 192.168.0.10, 192.168.0.0/24 yoki 192.168.0.1 - 192.168.0.254</p>' +
      '<p class="muted">Domain Admin ixtiyoriy. Ushbu namoyish parol so‘ramaydi. Qurilmalar va tekshiruvlar bitta jarayonda ketma-ket ko‘rinadi.</p>' +
      '<p id="scopeError" class="form-error" role="alert" hidden></p>' +
      '<div class="buttons"><button type="button" onclick="closeModal()">Bekor qilish</button>' +
      '<button class="primary" type="submit">' + glyph('play') + ' Demo auditni boshlash</button></div></form>');
    byId('auditForm').addEventListener('submit', function (event) {
      event.preventDefault();
      var input = byId('scope'), result = validateScope(input.value), error = byId('scopeError');
      if (!result.valid) {
        error.textContent = result.error;
        error.hidden = false;
        input.setAttribute('aria-invalid', 'true');
        input.focus();
        return;
      }
      input.removeAttribute('aria-invalid');
      startAudit(result.scope);
      closeModal();
    });
    byId('scope').addEventListener('input', function () {
      this.removeAttribute('aria-invalid');
      byId('scopeError').hidden = true;
    });
  }
  function startAudit(scope) {
    if (state.running) return;
    var result = validateScope(scope);
    if (!result.valid) { notify(result.error); return; }
    if (!window.ARKONAudit) { notify('Audit namoyishi moduli yuklanmadi. To‘liq HTML faylini qayta oching.'); return; }
    var now = new Date();
    var runId;
    do { runId = 'AUD-DEMO-' + now.getTime() + '-' + (++runSequence); }
    while (records.some(function (record) { return record.id === runId; }));
    var run;
    try { run = window.ARKONAudit.createDemoRun({ scope: result.scope, id: runId, startedAt: now.toISOString(), domainAdmin: state.domainAdmin }); }
    catch (_) { notify('Audit doirasini tekshiring va qayta urinib ko‘ring.'); return; }
    clearInterval(state.timer);
    state.running = true;
    state.paused = false;
    state.progress = 0;
    state.elapsed = 0;
    state.outcome = 'running';
    state.lastTick = performance.now();
    state.auditRun = run;
    state.selectedRecordId = null;
    state.lastPersistSecond = 0;
    state.auditRecord = {
      id: runId, name: 'Yagona avtomatik audit — demo',
      scope: result.scope, started: tashkentStamp(now), startedAt: now.toISOString(),
      status: 'Bajarilmoqda', duration: '00:00', durationMs: 0, progress: 0, demo: true,
      source: 'fixture', outcome: 'running', domainAdminExplanation: state.domainAdmin
    };
    records.unshift(state.auditRecord);
    var generated = 0;
    records = records.filter(function (record) { return record.source !== 'fixture' || ++generated <= HISTORY_LIMIT; });
    captureAuditSnapshot();
    saveAuditHistory();
    refreshHistoryViews();
    navigate('audit');
    state.timer = setInterval(tickAudit, 200);
  }
  function tickAudit() {
    if (!state.running || state.paused) return;
    var now = performance.now();
    state.elapsed = Math.min(AUDIT_DURATION, state.elapsed + Math.max(0, now - state.lastTick));
    state.lastTick = now;
    state.progress = Math.min(100, Math.floor(state.elapsed / AUDIT_DURATION * 100));
    state.auditRecord.progress = state.progress;
    state.auditRecord.durationMs = state.elapsed;
    state.auditRecord.duration = durationStamp(state.elapsed);
    if (state.elapsed >= AUDIT_DURATION) {
      state.running = false;
      state.paused = false;
      state.outcome = 'complete';
      state.auditRecord.status = 'Yakunlangan';
      state.auditRecord.finishedAt = new Date().toISOString();
      clearInterval(state.timer);
      state.timer = null;
      notify('Demo audit yakunlandi. Namuna natijalari tayyor.');
    }
    captureAuditSnapshot();
    var second = Math.floor(state.elapsed / 1000);
    if (second !== state.lastPersistSecond || !state.running) {
      state.lastPersistSecond = second;
      saveAuditHistory();
      refreshHistoryViews();
    }
    updateAuditUI();
  }
  function pauseAudit() {
    if (!state.running) return;
    if (!state.paused) {
      tickAudit();
      if (!state.running) return;
      state.paused = true;
      state.auditRecord.status = 'Pauzada';
    } else {
      state.paused = false;
      state.lastTick = performance.now();
      state.auditRecord.status = 'Bajarilmoqda';
    }
    captureAuditSnapshot();
    saveAuditHistory();
    refreshHistoryViews();
    updateAuditUI();
  }
  function stopAudit() {
    if (!state.running) return;
    if (!state.paused) tickAudit();
    if (!state.running) return;
    state.running = false;
    state.paused = false;
    state.outcome = 'stopped';
    state.auditRecord.status = 'To‘xtatilgan';
    state.auditRecord.finishedAt = new Date().toISOString();
    state.auditRecord.progress = state.progress;
    clearInterval(state.timer);
    state.timer = null;
    captureAuditSnapshot();
    saveAuditHistory();
    refreshHistoryViews();
    updateAuditUI();
    notify(state.storageAvailable ? 'Demo audit to‘xtatildi. Qisman natijalar tarixga saqlandi.' : 'Demo audit to‘xtatildi. Qisman natijalarni JSON orqali saqlang.');
  }
  function phaseText() {
    if (state.outcome === 'ready') return 'Demo auditni boshlashga tayyor';
    if (state.outcome === 'complete') return 'Demo audit yakunlandi';
    if (state.outcome === 'stopped') return 'Demo audit to‘xtatildi';
    if (state.outcome === 'interrupted') return 'Tugallanmagan audit · qisman natijalar';
    if (state.paused) return 'Audit pauzada';
    return state.progress < 30 ? 'Qurilmalar aniqlanmoqda' :
      state.progress < 70 ? 'Xavfsizlik tekshiruvlari' : 'Natijalar tahlili';
  }
  function auditStatus() {
    return '<div class="audit-state"><h3 id="auditPhase" aria-live="polite">' + escapeHTML(phaseText()) +
      '</h3><p id="auditScope" class="muted"></p><div class="audit-progress-heading"><span>Demo jarayoni</span>' +
      '<strong id="auditPct">' + state.progress + '%</strong></div>' +
      '<div id="auditProgress" class="progress" role="progressbar" aria-label="Demo audit jarayoni" ' +
      'aria-valuemin="0" aria-valuemax="100" aria-valuenow="' + state.progress + '">' +
      '<span id="auditProgressFill" style="transform:scaleX(' + (state.progress / 100) + ')"></span></div>' +
      '<div class="toolbar audit-controls"><button id="auditPause" type="button" onclick="pauseAudit()">' +
      'Pauza</button><button id="auditStop" type="button" onclick="stopAudit()">To‘xtatish</button>' +
      '<button id="auditStart" class="primary" type="button" onclick="openAudit()">Yangi demo audit</button>' +
      '<button id="auditResults" type="button" onclick="navigate(\'findings\')">Topilmalarni ko‘rish</button></div></div>';
  }
  function updateAuditUI() {
    renderLatestAudit();
    if (window.ARKONAuditView) {
      if (state.page === 'audit') window.ARKONAuditView.update(selectedSnapshot(), auditViewOptions());
      return;
    }
    if (!byId('auditPhase')) return;
    var phase = phaseText();
    if (byId('auditPhase').textContent !== phase) byId('auditPhase').textContent = phase;
    byId('auditScope').textContent = state.auditRecord ? 'Qamrov: ' + state.auditRecord.scope : 'Haqiqiy tarmoq tekshirilmaydi.';
    byId('auditPct').textContent = state.progress + '%';
    byId('auditProgress').setAttribute('aria-valuenow', String(state.progress));
    byId('auditProgress').setAttribute('aria-valuetext', state.progress + '% — ' + phase);
    byId('auditProgressFill').style.transform = 'scaleX(' + (state.progress / 100) + ')';
    byId('auditPause').hidden = !state.running;
    byId('auditPause').textContent = state.paused ? 'Davom ettirish' : 'Pauza';
    byId('auditStop').hidden = !state.running;
    byId('auditStart').hidden = state.running;
    byId('auditResults').hidden = state.outcome !== 'complete';
  }
  function recheckFinding(index) {
    var finding = findings[Number(index)];
    if (!finding) return;
    finding.checkedAt = new Date().toISOString();
    if (state.page === 'findings') navigate('findings');
    notify('Namunaviy qayta tekshiruv belgilandi. Real tarmoq so‘rovi yuborilmadi.');
  }
  function recheckAudit() {
    openAudit(state.auditRecord ? state.auditRecord.scope : '192.168.0.0/24');
  }

  function setReportType(value) { if (reportTypes.includes(value)) state.reportType = value; }
  function downloadJSON(payload, typeIndex) {
    var blob = new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json;charset=utf-8' });
    var url = URL.createObjectURL(blob), anchor = document.createElement('a');
    anchor.href = url;
    var fileDate = new Intl.DateTimeFormat('en-GB', {timeZone: TIME_ZONE, year: 'numeric', month: '2-digit', day: '2-digit'}).format(new Date()).split('/').reverse().join('-');
    anchor.download = 'ARKON-demo-hisobot-' + typeIndex + '-' + fileDate + '.json';
    anchor.style.display = 'none';
    document.body.appendChild(anchor);
    anchor.click();
    anchor.remove();
    setTimeout(function () { URL.revokeObjectURL(url); }, 1500);
    notify('JSON eksporti tayyor: ' + payload.reportType + '.');
  }
  function runReportPayload(reportType) {
    var record = selectedRecord(), snapshot = selectedSnapshot();
    if (!record || !snapshot) return null;
    var coverage = snapshot.coverage;
    var partial = record.outcome !== 'complete';
    return {
      product: 'ARKON Desktop', version: VERSION, schemaVersion: '1.0', source: 'fixture',
      demo: true, networkRequests: false, reportType: reportType,
      generatedAt: new Date().toISOString(), timeZone: TIME_ZONE,
      provenance: { adapter: 'fixture-1.0', realNetworkAudited: false, referenceDashboardIncluded: false },
      audit: {
        id: record.id, scope: record.scope, startedAt: record.startedAt, finishedAt: record.finishedAt || null,
        status: record.status, outcome: record.outcome, durationMs: record.durationMs,
        domainAdminExplanation: Boolean(record.domainAdminExplanation)
      },
      partial: partial,
      coverageComplete: !partial && coverage.checked === coverage.planned,
      summary: {
        totalDevices: coverage.planned, discoveredDevices: coverage.discovered, auditedDevices: coverage.checked,
        permissionRestrictedDevices: coverage.limited, unreachableDevices: coverage.unreachable,
        pendingDevices: coverage.pending, coveragePercent: coverage.planned ? Math.round(coverage.checked / coverage.planned * 100) : 0,
        criticalFindings: snapshot.findings.filter(function (finding) { return finding.severity === 'Kritik'; }).length,
        totalFindings: snapshot.findings.length
      },
      inventoryNote: 'Faqat tanlangan auditning, ko‘pi bilan 8 ta namuna qurilmasi. Bosh sahifadagi 254 qurilmali namuna jamlanmasi qo‘shilmagan.',
      limitations: ['Barcha dalillar sun’iy namuna; tarmoqqa so‘rov yuborilmagan.', 'Cheklangan, javob olinmagan va kutilayotgan tekshiruvlar muvaffaqiyatli deb hisoblanmaydi.', 'Domain Admin hisob ma’lumotlari qabul qilinmagan; yuqori huquqli tekshiruvlar bajarilmagan.'],
      coverage: copy(coverage), phase: copy(snapshot.phase), devices: copy(snapshot.devices),
      findings: copy(snapshot.findings), modules: copy(snapshot.modules), events: copy(snapshot.events)
    };
  }
  function exportCurrentAudit() {
    var payload = runReportPayload('Tanlangan audit');
    if (!payload) { notify('Avval demo auditni boshlang yoki tarixdan auditni tanlang.'); return; }
    downloadJSON(payload, payload.audit.id);
  }
  function exportData() {
    var select = byId('reportType');
    if (select) setReportType(select.value);
    var selectedType = state.page === 'reports' ? state.reportType : 'Umumiy';
    var runPayload = runReportPayload(selectedType);
    if (runPayload) { downloadJSON(runPayload, runPayload.audit.id); return; }
    var payload = {
      product: 'ARKON Desktop', version: VERSION, demo: true, networkRequests: false,
      schemaVersion: '1.0', source: 'reference-sample', referenceSample: true,
      reportType: selectedType, generatedAt: new Date().toISOString(), timeZone: TIME_ZONE,
      summary: {
        totalDevices: 254, auditedDevices: 236, permissionRestrictedDevices: 11,
        unreachableDevices: 7, coveragePercent: 93, criticalFindings: 12,
        totalFindings: 167, riskScore: 74, compliantPercent: 82
      },
      inventoryNote: 'Olti namunaviy qurilma yozuvi; haqiqiy inventar emas.',
      levels: levels.map(function (level) { return { severity: level.name, count: level.count }; }),
      devices: devices, findings: findings, history: records
    };
    var typeIndex = selectedType === 'Umumiy' ? 'umumiy' : String(reportTypes.indexOf(selectedType) + 1);
    downloadJSON(payload, typeIndex);
  }
  function setDomainAdmin(enabled) {
    state.domainAdmin = Boolean(enabled);
    var info = byId('domainAdminInfo');
    if (info) info.hidden = !state.domainAdmin;
  }
  function applyMotion() {
    var active = motionEnabled && !document.hidden;
    document.documentElement.classList.toggle('motion-off', !active);
    if (document.body) document.body.classList.toggle('motion-off', !active);
    document.documentElement.style.setProperty('--animation-state', active ? 'running' : 'paused');
    document.querySelectorAll('[data-motion], #motion, #motionButton').forEach(function (button) {
      button.setAttribute('aria-pressed', String(motionEnabled));
      button.title = motionEnabled ? 'Animatsiyani o‘chirish' : 'Animatsiyani yoqish';
      if (button.id === 'settingsMotion') button.textContent = button.title;
      else if (button.id === 'motion') button.innerHTML = glyph(motionEnabled ? 'pause' : 'play');
    });
    var motionLabel = byId('motionLabel');
    if (motionLabel) motionLabel.textContent = motionEnabled ? 'Interfeys animatsiyalari: yoqilgan' : 'Interfeys animatsiyalari: o‘chirilgan';
    var motionIcon = document.querySelector('#motionButton .ico');
    if (motionIcon) motionIcon.outerHTML = glyph(motionEnabled ? 'pause' : 'play');
    window.motion = motionEnabled;
    window.dispatchEvent(new CustomEvent('arkon:motionchange', { detail: { enabled: motionEnabled, active: active } }));
  }
  function setMotion(enabled, silent) {
    if (enabled && reducedMotion.matches) {
      motionEnabled = false;
      applyMotion();
      if (!silent) notify('Tizimda harakatni kamaytirish yoqilgan. Fon harakati o‘chirilgan.');
      return;
    }
    motionEnabled = Boolean(enabled);
    try { window.localStorage.setItem('arkon-motion', motionEnabled ? 'on' : 'off'); } catch (_) {}
    applyMotion();
    if (!silent) notify(motionEnabled ? 'Animatsiya yoqildi.' : 'Animatsiya o‘chirildi.');
  }
  function toggleMotion() { setMotion(!motionEnabled); }
  function toggleAuditMenu() {
    var trigger = document.querySelector('#auditToggle, #nav [data-audit-toggle], #nav [aria-controls="auditChildren"], #nav [aria-controls="auditSubnav"]');
    var groupId = trigger && trigger.getAttribute('aria-controls');
    var group = (groupId && byId(groupId)) || byId('auditChildren') || byId('auditSubnav') || byId('auditMenu') || document.querySelector('#nav .audit-children, #nav .audit-subnav, #nav .subnav');
    if (!group) return;
    var expanded = trigger ? trigger.getAttribute('aria-expanded') !== 'false' : !group.hidden;
    group.hidden = expanded;
    group.classList.toggle('collapsed', expanded);
    if (trigger) trigger.setAttribute('aria-expanded', String(!expanded));
  }
  function updateDate() {
    var now = new Date(), dateText = byId('dateText'), timeText = byId('timeText');
    if (dateText) {
      var dateParts = new Intl.DateTimeFormat('en-GB', {
        timeZone: TIME_ZONE, day: 'numeric', month: 'numeric', year: 'numeric'
      }).formatToParts(now);
      var parts = {};
      dateParts.forEach(function (part) { parts[part.type] = part.value; });
      var months = ['yanvar', 'fevral', 'mart', 'aprel', 'may', 'iyun', 'iyul', 'avgust', 'sentabr', 'oktabr', 'noyabr', 'dekabr'];
      dateText.textContent = parts.day + '-' + months[Number(parts.month) - 1] + ', ' + parts.year;
    }
    if (timeText) timeText.textContent = new Intl.DateTimeFormat('en-GB', {
      timeZone: TIME_ZONE, hour: '2-digit', minute: '2-digit', hourCycle: 'h23'
    }).format(now);
  }
  // The shell is a responsive grid; only the fixed-coordinate device chart is fitted.
  function fitNetwork() {
    var frames = document.querySelectorAll('.network-frame, .detail-network');
    Array.prototype.forEach.call(frames, function (frame) {
      var width = frame.clientWidth;
      if (!width) return;
      var compact = width < 600;
      var scale = Math.max(0.6, Math.min(1.2, (width - 24) / NETWORK_WIDTH));
      frame.classList.toggle('network-compact', compact);
      frame.style.setProperty('--net-scale', compact ? '1' : scale.toFixed(4));
    });
  }
  function setNavOpen(open) {
    var root = document.body, toggle = byId('menuToggle'), sidebar = byId('sidebar');
    var mobile = document.documentElement.dataset.layout === 'mobile';
    open = Boolean(open && mobile);
    root.classList.toggle('nav-open', open);
    if (toggle && mobile) {
      toggle.setAttribute('aria-expanded', String(open));
      toggle.setAttribute('aria-label', open ? 'Menyuni yopish' : 'Menyuni ochish');
    }
    if (sidebar) {
      if (mobile && !open) sidebar.setAttribute('inert', '');
      else sidebar.removeAttribute('inert');
    }
  }
  function scaleStage() {
    var stage = byId('stage'), viewport = byId('viewport');
    var scroller = byId('stageScroll'), tools = byId('stageTools');
    if (!stage || !viewport || !scroller || !tools) return;
    var root = document.documentElement;
    var width = window.innerWidth;
    var layout = width < MOBILE_LAYOUT_WIDTH ? 'mobile' : width < COMPACT_LAYOUT_WIDTH ? 'compact' : 'wide';
    var changed = root.dataset.layout !== layout;
    root.dataset.layout = layout;
    root.style.setProperty('--shell-extra-height', '0px');
    root.style.setProperty('--stage-scale', '1');
    tools.hidden = true;
    stage.style.transform = '';
    viewport.style.width = '';
    viewport.style.height = '';
    if (changed) setNavOpen(false);
    applyNavState();
    fitNetwork();
  }
  function stored(key) { try { return window.localStorage.getItem(key); } catch (_) { return null; } }
  function store(key, value) { try { window.localStorage.setItem(key, value); } catch (_) { /* Preference stays for this session only. */ } }
  // The sidebar follows the saved choice; without one it collapses on medium-width windows.
  function applyNavState() {
    var root = document.documentElement, toggle = byId('menuToggle');
    var layout = root.dataset.layout, saved = stored('arkon-nav');
    var collapsed = layout !== 'mobile' && (saved ? saved === 'collapsed' : layout === 'compact');
    if (collapsed) root.setAttribute('data-nav', 'collapsed'); else root.removeAttribute('data-nav');
    if (toggle && layout !== 'mobile') {
      toggle.setAttribute('aria-expanded', String(!collapsed));
      toggle.setAttribute('aria-label', collapsed ? 'Yon panelni yoyish' : 'Yon panelni yig‘ish');
    }
  }
  function setTheme(theme) {
    var root = document.documentElement;
    root.setAttribute('data-theme', theme === 'light' ? 'light' : 'dark');
    var toggle = byId('themeToggle');
    if (toggle) toggle.setAttribute('aria-pressed', String(theme === 'light'));
  }
  function toggleTheme() {
    var next = document.documentElement.getAttribute('data-theme') === 'light' ? 'dark' : 'light';
    store('arkon-theme', next);
    setTheme(next);
  }
  function enterPage(page) {
    if (!page || !motionEnabled) return;
    page.classList.remove('page-enter');
    void page.offsetWidth;
    page.classList.add('page-enter');
  }
  function riskFocus(key) {
    var donut = byId('riskDonut');
    if (!donut || !donut.querySelectorAll) return;
    var segments = donut.querySelectorAll('.donut-segment');
    var rows = document.querySelectorAll('#home .risk-row');
    var focused = null;
    Array.prototype.forEach.call(segments, function (segment) {
      var match = segment.getAttribute('data-risk-key') === key;
      segment.classList.toggle('is-focused', match);
      if (match) focused = segment;
    });
    Array.prototype.forEach.call(rows, function (row) {
      row.classList.toggle('is-focused', Boolean(key) && row.getAttribute('data-risk-key') === key);
    });
    donut.classList.toggle('has-focus', Boolean(focused));
    var value = byId('riskDonutValue'), label = byId('riskDonutLabel');
    if (!value || !label) return;
    if (!donut.dataset.total) { donut.dataset.total = value.textContent; donut.dataset.label = label.textContent; }
    var row = key && document.querySelector('#home .risk-row[data-risk-key="' + key + '"]');
    if (row) {
      var count = row.querySelector('strong'), name = row.querySelector('span');
      value.textContent = count ? count.textContent : '';
      label.textContent = name ? name.textContent : '';
    } else {
      value.textContent = donut.dataset.total;
      label.textContent = donut.dataset.label;
    }
  }
  function bindShellInteractions() {
    var toggle = byId('menuToggle'), scrim = byId('navScrim');
    if (toggle) toggle.addEventListener('click', function () {
      if (document.documentElement.dataset.layout === 'mobile') { setNavOpen(!document.body.classList.contains('nav-open')); return; }
      store('arkon-nav', document.documentElement.getAttribute('data-nav') === 'collapsed' ? 'expanded' : 'collapsed');
      applyNavState();
    });
    var theme = byId('themeToggle');
    if (theme) theme.addEventListener('click', toggleTheme);
    setTheme(document.documentElement.getAttribute('data-theme') || 'dark');
    if (scrim) scrim.addEventListener('click', function () { setNavOpen(false); });
    document.addEventListener('keydown', function (event) {
      if (event.key === 'Escape' && document.body.classList.contains('nav-open')) { setNavOpen(false); if (toggle) toggle.focus(); }
      if (event.key === 'Escape') Array.prototype.forEach.call(document.querySelectorAll('details.menu[open]'), function (menu) { menu.removeAttribute('open'); });
    });
    document.addEventListener('click', function (event) {
      if (!event.target || !event.target.closest) return;
      if (event.target.closest('#nav button, .sidebar .brand, .sidebar .license-status')) setNavOpen(false);
      Array.prototype.forEach.call(document.querySelectorAll('details.menu[open]'), function (menu) {
        if (!menu.contains(event.target) || event.target.closest('.menu-pop button')) menu.removeAttribute('open');
      });
      var segment = event.target.closest('.donut-segment');
      if (segment) {
        var row = document.querySelector('#home .risk-row[data-risk-key="' + segment.getAttribute('data-risk-key') + '"]');
        if (row && row.tagName === 'BUTTON') row.click();
        else navigate('risk');
      }
    });
    document.addEventListener('mouseover', function (event) {
      if (!event.target || !event.target.closest) return;
      var target = event.target.closest('#home .risk-panel [data-risk-key]');
      var inside = event.target.closest('#home .risk-overview');
      if (target) riskFocus(target.getAttribute('data-risk-key'));
      else if (!inside) riskFocus('');
    });
    document.addEventListener('focusin', function (event) {
      var target = event.target && event.target.closest && event.target.closest('#home .risk-row[data-risk-key]');
      riskFocus(target ? target.getAttribute('data-risk-key') : '');
    });
    if (typeof window.ResizeObserver === 'function') {
      var observer = new window.ResizeObserver(function () { fitNetwork(); });
      Array.prototype.forEach.call(document.querySelectorAll('.network-frame, .workspace'), function (node) { observer.observe(node); });
    }
  }
  function bindStaticActions() {
    document.addEventListener('click', function (event) {
      var element = event.target.closest('[data-action], #nav [data-page], [data-device-category]');
      if (!element || element.hasAttribute('onclick')) return;
      if (element.hasAttribute('data-device-category')) { showDeviceGroup(element.dataset.deviceCategory); return; }
      if (element.dataset.page) { navigate(element.dataset.page); return; }
      var action = element.dataset.action;
      var handlers = {
        'audit': openAudit, 'new-audit': openAudit, 'openAudit': openAudit, 'recheck': recheckAudit,
        'export': exportData, 'exportData': exportData, 'license': showLicense, 'help': showHelp,
        'notifications': showNotifications, 'motion': toggleMotion, 'toggle-audit': toggleAuditMenu
      };
      if (handlers[action]) handlers[action]();
      else if (Object.prototype.hasOwnProperty.call(pageNames, action)) navigate(action);
      else if (action === 'navigate' && element.dataset.target) navigate(element.dataset.target);
    });
    document.addEventListener('keydown', function (event) {
      var element = event.target;
      if (element.getAttribute && element.getAttribute('role') === 'button' &&
          !/^(BUTTON|INPUT|A|SELECT|TEXTAREA)$/.test(element.tagName) &&
          (event.key === 'Enter' || event.key === ' ')) {
        event.preventDefault();
        element.dispatchEvent(new MouseEvent('click', { bubbles: true }));
      }
    });
    var modal = byId('modal');
    if (modal) {
      modal.addEventListener('cancel', function (event) {
        if (document.body.classList.contains('real-runtime')) return;
        event.preventDefault();
        closeModal();
      });
      modal.addEventListener('close', function () {
        if (document.body.classList.contains('real-runtime')) return;
        var returnFocus = state.returnFocus;
        state.returnFocus = null;
        if (returnFocus && returnFocus.isConnected && !returnFocus.closest('[hidden]')) {
          returnFocus.focus({ preventScroll: true });
        } else {
          var activeNav = document.querySelector('#nav [aria-current="page"]');
          if (activeNav) activeNav.focus({ preventScroll: true });
        }
      });
    }
  }

  Object.assign(window, {
    navigate: navigate, notify: notify, openAudit: openAudit, startAudit: startAudit,
    pauseAudit: pauseAudit, togglePause: pauseAudit, stopAudit: stopAudit,
    auditStatus: auditStatus, filterRows: filterRows, setDeviceCategory: setDeviceCategory,
    showDeviceGroup: showDeviceGroup, showAuditDetails: showAuditDetails, openFinding: openFinding,
    viewAuditRun: viewAuditRun, openAuditDevice: openAuditDevice, openAuditFinding: openAuditFinding,
    showLicense: showLicense, showHelp: showHelp, showNotifications: showNotifications,
    closeModal: closeModal, recheckFinding: recheckFinding, recheckAudit: recheckAudit,
    exportData: exportData, generateReport: exportData, setReportType: setReportType,
    exportCurrentAudit: exportCurrentAudit,
    setDomainAdmin: setDomainAdmin, setMotion: setMotion, toggleMotion: toggleMotion,
    toggleAuditMenu: toggleAuditMenu, toggleAudit: toggleAuditMenu,
    updateDate: updateDate, scaleStage: scaleStage, renderHistory: renderHistory,
    fitNetwork: fitNetwork, enterPage: enterPage, setNavOpen: setNavOpen, setTheme: setTheme
  });
  window.ARKON = Object.freeze({
    validateScope: validateScope,
    getState: function () {
      return {
        page: state.page, running: state.running, paused: state.paused,
        progress: state.progress, motion: motionEnabled,
        elapsed: state.elapsed, outcome: state.outcome,
        auditId: state.auditRecord ? state.auditRecord.id : null,
        selectedAuditId: selectedRecord() ? selectedRecord().id : null,
        currentSnapshot: copy(selectedSnapshot()), liveSnapshot: copy(state.auditSnapshot),
        storageAvailable: state.storageAvailable,
        scope: state.auditRecord ? state.auditRecord.scope : null,
        history: copy(records)
      };
    }
  });
  function initialize() {
    if (window.ARKONAtlas && byId('home')) window.ARKONAtlas.bind(byId('home'));
    var viewportMeta = document.querySelector('meta[name="viewport"]');
    if (viewportMeta) viewportMeta.setAttribute('content', 'width=device-width, initial-scale=1');
    bindStaticActions();
    bindShellInteractions();
    restoreAuditHistory();
    renderHistory();
    updateDate();
    applyMotion();
    scaleStage();
    navigate('home');
    setInterval(updateDate, 1000);
    window.addEventListener('resize', scaleStage, { passive: true });
    window.addEventListener('pagehide', function () { if (state.running && !state.paused) tickAudit(); saveAuditHistory(); });
    document.addEventListener('fullscreenchange', scaleStage);
    document.addEventListener('visibilitychange', function () { applyMotion(); updateDate(); if (!document.hidden) tickAudit(); });
    var preferenceChanged = function (event) { if (event.matches) setMotion(false, true); };
    if (reducedMotion.addEventListener) reducedMotion.addEventListener('change', preferenceChanged);
    else reducedMotion.addListener(preferenceChanged);
  }
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', initialize, { once: true });
  else initialize();
})();
