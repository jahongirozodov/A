/* ARKON audit adapter contract 1.0. This fixture adapter makes no network requests. */
(function (host) {
  'use strict';

  var SCHEMA_VERSION = '1.0';
  var DURATION = 24000;
  var DISCOVERY_START = 1800;
  var CHECK_START = 7800;
  var REPORT_START = 21500;
  var MAX_FIXTURES = 8;

  function copy(value) { return JSON.parse(JSON.stringify(value)); }
  function ipv4Number(value) {
    if (typeof value !== 'string' || !/^(0|[1-9]\d{0,2})(\.(0|[1-9]\d{0,2})){3}$/.test(value)) return null;
    var parts = value.split('.').map(Number);
    if (parts.some(function (part) { return part > 255; })) return null;
    return ((parts[0] * 256 + parts[1]) * 256 + parts[2]) * 256 + parts[3];
  }
  function ipv4String(value) {
    return [Math.floor(value / 16777216) % 256, Math.floor(value / 65536) % 256,
      Math.floor(value / 256) % 256, value % 256].join('.');
  }
  function invalid(error) { return { valid: false, error: error }; }
  function validateScope(value) {
    if (typeof value !== 'string' || value.length > 64) return invalid('IPv4 manzil, CIDR yoki IP oralig‘ini kiriting.');
    var scope = value.trim();
    if (!scope) return invalid('Audit doirasi kiritilmagan.');
    var first, last, start, end;
    if (scope.indexOf('/') !== -1) {
      var cidr = scope.split('/');
      if (cidr.length !== 2 || !/^(0|[1-9]\d?)$/.test(cidr[1]) || Number(cidr[1]) > 32) {
        return invalid('CIDR prefiksi 0 dan 32 gacha bo‘lishi kerak.');
      }
      var address = ipv4Number(cidr[0]);
      if (address === null) return invalid('CIDR ichidagi IPv4 manzil noto‘g‘ri.');
      var prefix = Number(cidr[1]), size = Math.pow(2, 32 - prefix);
      start = Math.floor(address / size) * size;
      end = start + size - 1;
      first = prefix < 31 ? start + 1 : start;
      last = prefix < 31 ? end - 1 : end;
      return { valid: true, scope: cidr[0] + '/' + prefix, kind: 'cidr',
        start: start, end: end, firstHost: first, lastHost: last, hostCount: last - first + 1,
        prefix: prefix, network: ipv4String(start) + '/' + prefix };
    }
    if (scope.indexOf('-') !== -1) {
      var range = scope.split('-');
      if (range.length !== 2) return invalid('IP oralig‘i noto‘g‘ri.');
      var firstText = range[0].trim(), lastText = range[1].trim();
      first = ipv4Number(firstText); last = ipv4Number(lastText);
      if (first === null || last === null || first > last) return invalid('IP oralig‘i o‘sish tartibida kiritilishi kerak.');
      return { valid: true, scope: firstText + ' - ' + lastText, kind: 'range',
        start: first, end: last, firstHost: first, lastHost: last, hostCount: last - first + 1 };
    }
    first = ipv4Number(scope);
    if (first === null) return invalid('IPv4 manzil noto‘g‘ri. Boshlang‘ich ortiqcha nollarni olib tashlang.');
    return { valid: true, scope: scope, kind: 'host', start: first, end: first,
      firstHost: first, lastHost: first, hostCount: 1 };
  }

  var FIXTURES = [
    { name: 'DC-01', vendor: 'Virtual server (namuna)', type: 'Windows Server / AD', category: 'server',
      outcome: 'checked', services: [{ name: 'LDAPS', port: 636 }, { name: 'WinRM', port: 5986 }],
      finding: { title: 'Ortiqcha administrator huquqi', severity: 'Kritik',
        evidence: 'Namuna: DC-01 kundalik hisobining administrator guruhiga a’zoligi fixture yozuvida belgilangan. Haqiqiy AD so‘rovi bajarilmagan.',
        remediation: ['Administrator guruhidagi a’zoliklarni mas’ul xodim bilan tekshiring.', 'Tasdiqlangan o‘zgarish tartibida zarur eng kam huquqlarni qoldiring.'] } },
    { name: 'FILE-SRV', vendor: 'Virtual server (namuna)', type: 'Windows Server', category: 'server',
      outcome: 'checked', services: [{ name: 'SMB', port: 445 }],
      finding: { title: 'Xavfsizlik yangilanishlari eskirgan', severity: 'O‘rta',
        evidence: 'Namuna: FILE-SRV fixture yozuvida kutilayotgan xavfsizlik yangilanishlari bor. Qurilmadan ma’lumot olinmagan.',
        remediation: ['Yangilanishlar ro‘yxati va xizmatlarga ta’sirini tekshiring.', 'Tasdiqlangan xizmat ko‘rsatish vaqtida yangilang va qayta tekshiring.'] } },
    { name: 'WS-118', vendor: 'Ishchi stansiya (namuna)', type: 'Windows ishchi stansiyasi', category: 'workstation',
      outcome: 'checked', services: [{ name: 'WinRM', port: 5986 }],
      finding: { title: 'Antivirus faol emas', severity: 'Yuqori',
        evidence: 'Namuna: WS-118 fixture yozuvida real vaqtdagi himoya faol emas deb berilgan. Haqiqiy antivirus holati tekshirilmagan.',
        remediation: ['Antivirus xizmati va boshqaruv siyosati holatini tekshiring.', 'Tashkilot siyosatiga muvofiq himoyani tiklang va bazalarni yangilang.'] } },
    { name: 'SW-CORE', vendor: 'Tarmoq uskunasi (namuna)', type: 'Boshqariladigan kommutator', category: 'network',
      outcome: 'checked', services: [{ name: 'HTTPS', port: 443, web: 'https' }, { name: 'SSH', port: 22 }] },
    { name: 'NVR-02', vendor: 'Video qurilma (namuna)', type: 'Kamera / NVR', category: 'camera',
      outcome: 'limited', services: [{ name: 'HTTPS', port: 443, web: 'https' }],
      reason: 'Namuna: boshqaruv sahifasi ma’lum, ammo konfiguratsiyani o‘qish uchun ruxsat yo‘q. Ichki sozlamalar tekshirilmagan.' },
    { name: 'PRN-01', vendor: 'Ofis qurilmasi (namuna)', type: 'Printer / IoT', category: 'printer',
      outcome: 'checked', services: [{ name: 'HTTP', port: 80, web: 'http' }],
      finding: { title: 'Boshqaruv interfeysi shifrlanmagan', severity: 'O‘rta',
        evidence: 'Namuna: PRN-01 fixture yozuvida HTTP boshqaruv manzili ko‘rsatilgan. TLS yoki haqiqiy sahifa tekshirilmagan.',
        remediation: ['Qurilmaning HTTPS imkoniyatini tekshiring.', 'Tashkilot tartibi bo‘yicha himoyalangan boshqaruv kanalini sozlang.'] } },
    { name: 'LNX-APP', vendor: 'Virtual server (namuna)', type: 'Linux server', category: 'server',
      outcome: 'checked', services: [{ name: 'SSH', port: 22 }, { name: 'HTTPS', port: 443, web: 'https' }] },
    { name: 'WS-204', vendor: 'Noma’lum (namuna)', type: 'Oldingi inventar yozuvi', category: 'workstation',
      outcome: 'unreachable', services: [],
      reason: 'Namuna: berilgan urinishda javob olinmadi. Bu qurilma o‘chirilganini yoki mavjud emasligini isbotlamaydi; tekshiruv bajarilmadi.' }
  ];

  function phaseAt(elapsed) {
    if (elapsed < DISCOVERY_START) return { key: 'preflight', label: 'Tayyorlik tekshiruvi', index: 0 };
    if (elapsed < CHECK_START) return { key: 'discovery', label: 'Qurilmalarni aniqlash', index: 1 };
    if (elapsed < REPORT_START) return { key: 'checking', label: 'Qurilmalarni tekshirish', index: 2 };
    if (elapsed < DURATION) return { key: 'reporting', label: 'Natijalarni jamlash', index: 3 };
    return { key: 'complete', label: 'Demo audit yakunlandi', index: 4 };
  }
  function moduleStatus(elapsed, start, end) {
    return elapsed < start ? 'waiting' : elapsed < end ? 'running' : 'complete';
  }
  function normalizeElapsed(value) {
    var numeric = Number(value);
    if (!isFinite(numeric)) numeric = 0;
    return Math.max(0, Math.min(DURATION, Math.floor(numeric)));
  }
  function createDemoRun(options) {
    options = options || {};
    var parsed = validateScope(options.scope);
    if (!parsed.valid) throw new TypeError(parsed.error);
    var auditId = options.id == null ? 'AUD-DEMO-' + Date.now() : String(options.id);
    if (!/^[A-Za-z0-9_.:-]{1,100}$/.test(auditId)) throw new TypeError('Audit identifikatori noto‘g‘ri.');
    var started = options.startedAt == null ? new Date() : new Date(options.startedAt);
    if (!isFinite(started.getTime())) throw new TypeError('Audit boshlanish vaqti noto‘g‘ri.');
    var startedAt = started.toISOString();
    var domainAdminRequested = options.domainAdmin === true;
    var count = Math.min(MAX_FIXTURES, parsed.hostCount);
    var planned = [];
    for (var index = 0; index < count; index++) {
      var template = FIXTURES[index];
      var ip = ipv4String(parsed.firstHost + index);
      var id = 'fixture-' + ip.replace(/\./g, '-');
      planned.push({ id: id, index: index, ip: ip, template: template,
        discoveredAtMs: DISCOVERY_START + index * 700,
        checkAtMs: CHECK_START + index * 1300,
        finishAtMs: CHECK_START + 2800 + index * 1300 });
    }
    var advancedReason = domainAdminRequested ?
      'Domain Admin tushuntirish rejimi yoqilgan. Hisob yoki parol berilmagan; bu adapter haqiqiy yuqori huquqli AD tekshiruvini bajarmaydi.' :
      'Domain Admin ixtiyoriy. Bu fixture adapter haqiqiy AD hisobidan foydalanmaydi; yuqori huquqli tekshiruv bajarilmagan.';

    function snapshot(elapsedMs) {
      var elapsed = normalizeElapsed(elapsedMs);
      var coverage = { planned: count, discovered: 0, checked: 0, limited: 0, unreachable: 0, pending: count };
      var devices = [], findings = [], events = [
        { id: auditId + ':start', atMs: 0, type: 'audit-started', message: 'Demo audit boshlandi. Tarmoqqa so‘rov yuborilmaydi.' }
      ];
      var stageEvents = [
        { atMs: DISCOVERY_START, key: 'discovery', message: 'Tayyorlik tugadi; namunaviy qurilmalar ro‘yxati ketma-ket ochilmoqda.' },
        { atMs: CHECK_START, key: 'checking', message: 'Aniqlash tugadi; qurilma tekshiruvlari namoyishi boshlandi.' },
        { atMs: REPORT_START, key: 'reporting', message: 'Topilmalar va qamrov cheklovlari jamlanmoqda.' },
        { atMs: DURATION, key: 'complete', message: 'Demo audit yakunlandi. Natijalar namunaviy; haqiqiy tarmoq tekshirilmagan.' }
      ];
      stageEvents.forEach(function (stage) {
        if (elapsed >= stage.atMs) events.push({ id: auditId + ':phase:' + stage.key, atMs: stage.atMs, type: 'phase', message: stage.message });
      });

      planned.forEach(function (entry) {
        if (elapsed < entry.discoveredAtMs) return;
        var template = entry.template;
        var done = elapsed >= entry.finishAtMs;
        var status = done ? template.outcome : elapsed >= entry.checkAtMs ? 'checking' : 'waiting';
        var services = template.services.map(function (service) {
          var result = { name: service.name, port: service.port, demo: true };
          if (service.web) result.url = service.web + '://' + entry.ip + '/';
          return result;
        });
        var deviceFindings = [];
        if (done && status === 'checked' && template.finding) {
          var finding = copy(template.finding);
          finding.id = auditId + ':finding:' + entry.id;
          finding.deviceId = entry.id;
          finding.device = template.name;
          finding.ip = entry.ip;
          finding.demo = true;
          finding.source = 'fixture';
          finding.detectedAtMs = entry.finishAtMs;
          findings.push(finding);
          deviceFindings.push(copy(finding));
        }
        var reason = done ? template.reason || 'Faqat namunaviy tekshiruvlar tugadi. Haqiqiy qurilmadan dalil olinmagan.' :
          status === 'checking' ? 'Namunaviy tekshiruv bajarilmoqda.' : 'Tekshiruv navbatini kutmoqda.';
        devices.push({ id: entry.id, name: template.name, ip: entry.ip,
          mac: '02:41:52:4B:00:' + ('0' + (entry.index + 1).toString(16)).slice(-2).toUpperCase(),
          vendor: template.vendor, type: template.type, category: template.category,
          discoveredAtMs: entry.discoveredAtMs, status: status, coverageReason: reason,
          services: services, findings: deviceFindings, source: 'fixture', demo: true });
        coverage.discovered++;
        if (done) { coverage[status]++; coverage.pending--; }
        events.push({ id: auditId + ':discovered:' + entry.id, atMs: entry.discoveredAtMs,
          type: 'device-discovered', deviceId: entry.id, message: template.name + ' · ' + entry.ip + ' — namuna yozuvi qo‘shildi.' });
        if (elapsed >= entry.checkAtMs) events.push({ id: auditId + ':checking:' + entry.id, atMs: entry.checkAtMs,
          type: 'device-checking', deviceId: entry.id, message: template.name + ' — namunaviy tekshiruv boshlandi.' });
        if (done) events.push({ id: auditId + ':result:' + entry.id, atMs: entry.finishAtMs,
          type: 'device-' + status, deviceId: entry.id,
          message: template.name + ' — ' + (status === 'checked' ? 'namunaviy tekshiruv tugadi.' :
            status === 'limited' ? 'ruxsat cheklovi; ichki tekshiruv bajarilmadi.' : 'javob olinmadi; tekshiruv bajarilmadi.') });
        deviceFindings.forEach(function (finding) {
          events.push({ id: finding.id + ':event', atMs: entry.finishAtMs, type: 'finding', deviceId: entry.id,
            message: template.name + ' — ' + finding.title + ' (namuna).' });
        });
      });
      if (elapsed >= CHECK_START) events.push({ id: auditId + ':advanced', atMs: CHECK_START, type: 'coverage-limited', message: advancedReason });
      events.sort(function (a, b) { return a.atMs - b.atMs || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0); });
      var modules = [
        { id: 'preflight', label: 'Tayyorlik', status: moduleStatus(elapsed, 0, DISCOVERY_START) },
        { id: 'discovery', label: 'Qurilmalarni aniqlash', status: moduleStatus(elapsed, DISCOVERY_START, CHECK_START) },
        { id: 'device-checks', label: 'Qurilmalarni tekshirish', status: moduleStatus(elapsed, CHECK_START, REPORT_START) },
        { id: 'advanced-ad', label: 'Kengaytirilgan AD', status: elapsed < CHECK_START ? 'waiting' : 'limited', reason: advancedReason },
        { id: 'report', label: 'Natijalarni jamlash', status: moduleStatus(elapsed, REPORT_START, DURATION) }
      ];
      if (elapsed >= REPORT_START && coverage.limited + coverage.unreachable > 0) {
        modules[2].status = 'limited';
        modules[2].reason = 'Ayrim namunaviy qurilmalarda ruxsat yoki ulanish cheklovi bor; ular tekshirilgan deb hisoblanmadi.';
      }
      return { schemaVersion: SCHEMA_VERSION, auditId: auditId, scope: parsed.scope,
        scopeHostCount: parsed.hostCount, source: 'fixture', demo: true, networkRequests: false,
        startedAt: startedAt, elapsedMs: elapsed, durationMs: DURATION,
        progress: Math.floor(elapsed / DURATION * 100), phase: phaseAt(elapsed),
        devices: devices, findings: findings, events: events, coverage: coverage, modules: modules,
        domainAdminRequested: domainAdminRequested,
        fixtureNote: 'Tanlangan doirada ko‘pi bilan sakkizta namunaviy yozuv. Bu aniqlangan haqiqiy qurilmalar soni emas.',
        complete: elapsed === DURATION, partial: elapsed < DURATION };
    }

    return Object.freeze({ snapshot: snapshot, exportSnapshot: snapshot });
  }

  host.ARKONAudit = Object.freeze({ schemaVersion: SCHEMA_VERSION, durationMs: DURATION,
    validateScope: validateScope, createDemoRun: createDemoRun });
})(typeof window !== 'undefined' ? window : globalThis);
