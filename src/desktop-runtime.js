/* Real local desktop runtime. Activated only by a verified same-origin bootstrap. */
(function (host) {
  'use strict';
  var api = host.ARKONBackend;
  if (!api) return;
  var S = {
    enabled: false, connected: false, authenticated: false, setupRequired: false,
    version: '', user: null, capabilities: {}, page: 'home', settingsTab: 'general',
    settings: {}, audits: [], activeId: null, selectedId: null, snapshot: null, latest: null,
    inventory: [], inventoryVersion: 0, inventoryLimit: 100, findings: [], vault: [], users: [], logs: [], logIntegrity: null,
    license: null, knowledge: null, nuclei: null, knowledgeSearch: null, policy: null, compliance: null, catalog: null,
    generalOptions: null, interfaces: null, reportTemplate: null, retention: null, retentionPlan: null, retentionState: {}, versions: null, baselines: null,
    riskSettings: null, softwareLists: null, exceptions: null, noticed: {},
    reportOpts: null, reportOptionsOpen: false, reportAuditId: '', reportData: {}, reportHistory: {}, reportLoading: {}, reportSigning: null, normVersions: null, complianceViews: {}, complianceChosen: '', directionViews: {}, checkDirection: '',
    query: '', logLimit: 50, checkFilter: '', catalogQuery: '', catalogStatus: '', category: '', severity: '', findingStatus: '', errors: {},
    reportType: 'technical', pollTimer: null, pollBusy: false, loadToken: 0,
    returnFocus: null, sort: {}, authBusy: false, bootBusy: false, bootError: '', lastRefresh: null, lastActivitySent: 0
  };
  var discovery = {scope: '', automatic: false, busy: false, message: '', error: false, timer: null, generation: 0};
  var discoveryInterval = 60000;
  var pendingActions = new Set();
  var composingQuery = null;
  var roleNames = {admin: 'Administrator', auditor: 'Auditor', viewer: 'Ko‘ruvchi'};
  var roleHelp = 'Administrator — barcha sozlamalar; Auditor — audit o‘tkazadi va topilmalarni boshqaradi; Ko‘ruvchi — natija va hisobotlarni ko‘radi, hech narsani o‘zgartirmaydi.';
  var portNames = [[22, 'SSH'], [80, 'HTTP'], [443, 'HTTPS'], [445, 'SMB'], [3389, 'RDP'], [5986, 'WinRM'], [8080, 'HTTP-alt'], [8443, 'HTTPS-alt']];
  var expiryPresets = [[1, '1 soat'], [8, '8 soat'], [24, '1 kun'], [72, '3 kun'], [168, '7 kun']];
  var runNames = {running: 'Bajarilmoqda', paused: 'Pauzada', complete: 'Yakunlangan', stopped: 'To‘xtatilgan', interrupted: 'Uzilgan', failed: 'Xatolik'};
  var deviceNames = {waiting: 'Navbatda', checking: 'Tekshirilmoqda', checked: 'Tekshirildi', limited: 'Cheklangan', unreachable: 'Javob olinmadi'};
  var findingNames = {discovered: 'Aniqlandi', reviewed: 'Ko‘rib chiqildi', remediation: 'Tuzatilmoqda', retest: 'Qayta tekshiruv', resolved: 'Bartaraf etildi', false_positive: 'Soxta topilma', risk_accepted: 'Xavf qabul qilindi', reappeared: 'Qayta aniqlandi', insufficient_evidence: 'Dalil yetarli emas'};
  var findingLabels = Object.assign({suspected: 'Tekshirish kerak'}, findingNames);
  var lifecycleNames = {new: 'Yangi', observed: 'Kuzatilgan', reappeared: 'Qayta paydo bo‘lgan', missing: 'Oxirgi auditda ko‘rinmagan'};
  var identityNames = {ip_only: 'Faqat IP', ip_mac: 'Kuzatilgan IP va MAC'};
  var windowsNeighborSource = 'Windows qo‘shnilar jadvali';
  var checkNames = {observed: 'Kuzatuv', finding: 'Talabga mos emas', failed: 'Talabga mos emas', fail: 'Talabga mos emas', non_compliant: 'Talabga mos emas', not_checked: 'Tekshirilmagan', tentative: 'Taxminiy', permission_denied: 'Ruxsat yetarli emas', unreachable: 'Javob olinmadi', not_applicable: 'Qo‘llanilmaydi', error: 'Xatolik', pass: 'Talabga mos', compliant: 'Talabga mos', passed: 'Talabga mos'};
  var categories = [['', 'Barcha turlar'], ['server', 'Serverlar'], ['workstation', 'Ishchi stansiyalar'], ['network', 'Tarmoq qurilmalari'], ['camera', 'Kamera / NVR'], ['printer', 'Printer / IoT'], ['other', 'Turi aniqlanmagan']];
  var pageTitles = {home: 'Bosh sahifa', history: 'Auditlar', audit: 'Audit', devices: 'Qurilmalar', findings: 'Topilmalar', topology: 'Topologiya', compliance: 'Muvofiqlik', directions: 'Yo‘nalishlar', reports: 'Hisobotlar', settings: 'Sozlamalar'};
  var categoryIcons = {server: 'server', network: 'router', camera: 'camera', printer: 'printer', workstation: 'devices', other: 'devices'};
  var severityList = [['Kritik', 'critical'], ['Yuqori', 'high'], ['O‘rta', 'medium'], ['Past', 'low']];
  var reportTypes = [['management', 'Rahbariyat uchun'], ['technical', 'Texnik'], ['inventory', 'Inventar'], ['compliance', 'Muvofiqlik'], ['comparison', 'Taqqoslash'], ['action_plan', 'Chora-tadbirlar'], ['risk_register', 'Xavf registri']];
  var reportFormats = [['pdf', 'PDF hujjat'], ['docx', 'Word · DOCX'], ['xlsx', 'Excel · XLSX'], ['html', 'Oflayn HTML'], ['csv', 'CSV jadval'], ['json', 'JSON ma’lumot'], ['svg', 'Topologiya · SVG'], ['png', 'Topologiya · PNG']];
  var credentialKinds = {windows: 'Windows kompyuter · WinRM HTTPS', ssh: 'Linux server · SSH', ad: 'Active Directory · LDAPS', snmp: 'Tarmoq qurilmasi · SNMPv3', onvif: 'Kamera / NVR · ONVIF HTTPS', restconf: 'Tarmoq qurilmasi · RESTCONF HTTPS (ACL)'};
  var credentialDefaults = {windows: ['5986', 'DOMAIN\\user yoki user'], ssh: ['22', 'Linux foydalanuvchi nomi'], ad: ['636', 'user@example.local'], snmp: ['161', 'SNMPv3 foydalanuvchi nomi'], onvif: ['443', 'Kamera foydalanuvchi nomi'], restconf: ['443', 'Qurilma foydalanuvchi nomi']};
  var equipmentProfiles = {'': 'Tizim va interfeyslar', 'bridge-lldp': 'VLAN va LLDP', 'bridge-lldp-cdp': 'VLAN, LLDP va CDP'};
  var logActions = {'auth.succeeded': 'Tizimga kirildi', 'auth.failed': 'Kirish muvaffaqiyatsiz', 'auth.logout': 'Sessiya qulflandi', 'audit.started': 'Audit boshlandi', 'audit.pause': 'Audit pauzaga olindi', 'audit.resume': 'Audit davom ettirildi', 'audit.stop': 'Audit to‘xtatildi', 'audit.finalized': 'Audit yakunlandi', 'audit.imported': 'Natija import qilindi', 'report.exported': 'Hisobot yuklab olindi', 'backup.exported': 'Zaxira yaratildi', 'log.checkpoint': 'Jurnal nazorat nuqtasi olindi', 'diagnostics.exported': 'Diagnostika fayli yuklandi', 'software.staged': 'Dastur yangilanishi qabul qilindi', 'software.rejected': 'Dastur yangilanishi rad etildi', 'software.discarded': 'Kutayotgan dastur yangilanishi bekor qilindi', 'software.rolled_back': 'Dastur oldingi versiyaga qaytarildi', 'backup.created': 'Zaxira yaratildi', 'backup.restored': 'Zaxiradan tiklandi', 'knowledge.installed': 'Bilim paketi o‘rnatildi', 'knowledge.rolled_back': 'Bilim bazasi oldingi versiyaga qaytarildi', 'license.installed': 'Litsenziya o‘rnatildi', 'license.requested': 'Litsenziya so‘rovi yaratildi', 'finding.updated': 'Topilma holati o‘zgardi', 'retention.pruned': 'Eski tarix tozalandi', 'retention.archived': 'Saqlash arxivi olindi', 'retention.deleted': 'Muddati o‘tgan audit o‘chirildi', 'retention.applied': 'Saqlash muddati bo‘yicha tozalash bajarildi', 'retention.hold.set': 'Audit yuridik ushlab turildi', 'retention.hold.released': 'Yuridik ushlab turish olib tashlandi', 'retention.log_archived': 'Jurnal arxivi olindi', 'credential.tested': 'Hisob sinab ko‘rildi (faqat o‘qish)', 'credential.reauthenticated': 'Domain Admin hisobi uchun parol qayta tasdiqlandi', 'credential.reauth_failed': 'Domain Admin hisobi uchun parol tasdiqlanmadi', 'credential.updated': 'Hisob saqlandi', 'credential.deleted': 'Hisob o‘chirildi', 'license.rejected': 'Litsenziya fayli rad etildi', 'policy.version.created': 'Siyosat versiyasi yaratildi', 'exception.created': 'Istisno qo‘shildi', 'exception.revoked': 'Istisno bekor qilindi', 'report.logo.set': 'Hisobot logotipi yuklandi', 'report.logo.removed': 'Hisobot logotipi olib tashlandi', 'settings.updated': 'Sozlamalar o‘zgartirildi', 'user.created': 'Foydalanuvchi yaratildi', 'user.updated': 'Foydalanuvchi o‘zgartirildi', 'user.password_changed': 'Parol o‘zgartirildi'};
  function logDetails(value) {
    if (value == null || value === '' || typeof value === 'object' && !Object.keys(value).length) return '—';
    if (typeof value !== 'object') return String(value);
    // a value the product itself wrote ('Maxfiy', a marking) is read in the language of the interface; the key is the name of the stored field and stays as it is
    return Object.keys(value).map(function (key) { var item = typeof value[key] === 'object' ? JSON.stringify(value[key]) : String(value[key]); return key + ': ' + (item.length > 28 ? item.slice(0, 28) + '…' : typeof I18N !== 'undefined' && I18N && I18N.lang() !== 'uz' ? I18N.translate(item) : item); }).join(', ');
  }
  var plainTerms = [[/Offline advisory mosligi/g, 'Oflayn bilim bazasi bilan solishtirish'], [/Scope va vakolat/g, 'Doira va ruxsat'], [/\bScope\b/g, 'Doira'], [/\bscope\b/g, 'doira'], [/\bread-only\b/gi, 'faqat o‘qish uchun'], [/\bpublic key\b/gi, 'ochiq kalit']];
  function plain(value) { return typeof value === 'string' ? plainTerms.reduce(function (text, pair) { return text.replace(pair[0], pair[1]); }, value) : value; }
  var statusHelp = {discovered: 'Topilma hozirgina aniqlangan.', reviewed: 'Ko‘rib chiqildi, qaror kutilmoqda.', remediation: 'Tuzatish boshlangan. Mas’ul va muddatni belgilang.', retest: 'Tuzatish bajarilgan, qayta tekshiruv kutilmoqda.', resolved: 'Bartaraf etildi. Tuzatish dalili majburiy.', false_positive: 'Topilma noto‘g‘ri. Sabab va tasdiqlovchi dalil majburiy; muallif va sana yoziladi, dalillar saqlanadi.', risk_accepted: 'Xavf bilinib turib qabul qilinadi. Sabab va muddat majburiy; faqat administrator belgilaydi.', reappeared: 'Bartaraf etilgan topilma yana aniqlandi.', insufficient_evidence: 'Dalil yetarli emas; qo‘shimcha tekshiruv kerak.'};
  var confidenceNames = {observed: 'Kuzatilgan dalil', suspected: 'Taxminiy — tasdiq kerak', candidate: 'Nomzod — tasdiq kerak'};
  var enc = encodeURIComponent;
  function el(id) { return document.getElementById(id); }
  function esc(value) { return String(value == null ? '' : value).replace(/[&<>"']/g, function (c) { return {'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'}[c]; }); }
  function glyph(name) { return typeof host.icon === 'function' ? host.icon(name) : ''; }
  function text(id, value) { var node = el(id); if (node) node.textContent = String(value == null ? '' : value); }
  function str(value, fallback) { return value == null || value === '' ? (fallback || '—') : typeof value === 'object' ? JSON.stringify(value, null, 2) : String(value); }
  function list(value) { return Array.isArray(value) ? value : value && Array.isArray(value.items) ? value.items : []; }
  function canWrite() { return !!(S.authenticated && S.user && S.user.role !== 'viewer'); }
  function isAdmin() { return !!(S.authenticated && S.user && S.user.role === 'admin'); }
  function runId(value) { return value && (value.auditId || value.id); }
  function outcome(value) { return value && (value.resultStatus || value.status) || 'interrupted'; }
  function isActive(value) { return ['running', 'paused'].indexOf(outcome(value)) !== -1; }
  var offlineEvidenceLabels = new Map([
    ['arkon-platform-evidence-v1', 'Platforma konfiguratsiyasi'],
    ['arkon-device-evidence-v1', 'Qurilma konfiguratsiyasi']
  ]);
  function offlineEvidenceLabel(value) {
    if (!value || value.source !== 'import') return;
    return offlineEvidenceLabels.get(value.evidenceFormat || (value.provenance && value.provenance.format));
  }
  function shortScope(value) {
    var parts = String(value || '').split(/[\n,;]+/).map(function (part) { return part.trim(); }).filter(Boolean);
    return parts.length > 3 ? parts.slice(0, 2).join(', ') + ' va yana ' + (parts.length - 2) + ' ta manzil' : parts.join(', ') || '—';
  }
  function sourceLabel(value) {
    var source = value && value.source, format = value && value.provenance && value.provenance.format;
    var label = offlineEvidenceLabel(value);
    if (label) return label + ' · Import';
    if (source === 'neighbor_cache' || format === 'windows_neighbor_cache') return windowsNeighborSource;
    if (format === 'windows_neighbor_csv') return 'Windows qo‘shnilar keshi · Import';
    return source === 'import' ? 'Import' : 'Tarmoq auditi';
  }
  function isWindowsNeighbor(device) {
    var format = device.provenance && device.provenance.format;
    return device.source === 'neighbor_cache' || format === 'windows_neighbor_csv' || format === 'windows_neighbor_cache';
  }
  function deviceStatus(device) { return isWindowsNeighbor(device) || offlineEvidenceLabel(device) ? status('not_checked', checkNames) : status(device.status, deviceNames); }
  // Where a stored password is kept: "session" is a Domain Admin password held only in the server's memory (it may have expired), "vault" the encrypted vault.
  function passwordStorageLabel(v) {
    if (v.passwordStorage === 'session') return v.hasPassword ? 'Parol sessiyada (faqat xotirada)' : 'Parol sessiyada yo‘q (muddat tugagan, audit tugagan yoki dastur qayta ishga tushgan): qayta kiriting';
    return v.hasPassword ? (v.domainAdmin ? 'Parol shifrlangan omborda saqlangan' : 'Parol saqlangan') : '';
  }
  function credentialLabel(value) {
    var protocol = credentialKinds[value.kind] || value.kind, profile = value.equipmentProfile;
    var label = value.kind === 'snmp' && profile && equipmentProfiles[profile] ? protocol + ' · ' + equipmentProfiles[profile] : protocol;
    if (value.kind === 'ad' && value.advanced === false) return label + ' · katalog o‘qilmaydi';
    return value.kind === 'snmp' && value.deviceProfile === 'printer-iot' ? label + ' · Printer / IoT' : label;
  }
  function date(value) {
    if (!value) return '—';
    var d = new Date(value); if (Number.isNaN(d.getTime())) return String(value);
    var parts = {};
    new Intl.DateTimeFormat('en-GB', {timeZone: 'Asia/Tashkent', year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', hour12: false}).formatToParts(d).forEach(function (part) { parts[part.type] = part.value; });
    return parts.day + '.' + parts.month + '.' + parts.year + ' ' + parts.hour + ':' + parts.minute;
  }
  function duration(value) { var s = Math.floor(Math.max(0, Number(value) || 0) / 1000); return (s >= 3600 ? Math.floor(s / 3600) + ':' : '') + String(Math.floor(s / 60) % 60).padStart(2, '0') + ':' + String(s % 60).padStart(2, '0'); }
  function localInputDate(value) { var d = new Date(value || Date.now() + 24 * 3600000); return new Date(d.getTime() - d.getTimezoneOffset() * 60000).toISOString().slice(0, 16); }
  function button(label, action, attrs, className) { return '<button type="button" class="' + esc(className || '') + '" data-real-action="' + esc(action) + '"' + (attrs || '') + '>' + label + '</button>'; }
  function attr(name, value) { return ' data-' + name + '="' + esc(value) + '"'; }
  function options(rows, selected) { return rows.map(function (row) { return '<option value="' + esc(row[0]) + '"' + (String(row[0]) === String(selected) ? ' selected' : '') + '>' + esc(row[1]) + '</option>'; }).join(''); }
  function isRequired(markup) { return /<(?:input|select|textarea)\b[^>]*\srequired(?=[\s>=])/.test(markup); }
  function field(label, name, input, hint) { return '<div class="runtime-field"><label for="' + esc(name) + '">' + esc(label) + (isRequired(input) ? '<span class="req" aria-hidden="true"> *</span>' : '') + '</label>' + input + (hint ? '<small id="' + esc(name) + 'Hint">' + esc(hint) + '</small>' : '') + '</div>'; }
  function input(name, value, attributes) { return '<input id="' + esc(name) + '" name="' + esc(name) + '" value="' + esc(value == null ? '' : value) + '"' + (attributes || '') + '>'; }
  function select(name, rows, selected, attributes) { return '<select id="' + esc(name) + '" name="' + esc(name) + '"' + (attributes || '') + '>' + options(rows, selected) + '</select>'; }
  function textarea(name, value, attributes) { return '<textarea id="' + esc(name) + '" name="' + esc(name) + '"' + (attributes || '') + '>' + esc(value || '') + '</textarea>'; }
  function group(title, body, note) { return '<fieldset class="runtime-group"><legend>' + esc(title) + '</legend>' + (note ? '<p class="runtime-muted">' + esc(note) + '</p>' : '') + body + '</fieldset>'; }
  function formError() { return '<p id="runtimeFormError" class="form-error" role="alert" hidden></p>'; }
  // Inline validation in Uzbek. The browser still decides what is valid (required, min/max, length);
  // only the wording and the place of the message change, so server-side rules are untouched.
  function validationText(node) {
    var v = node.validity || {}, type = node.type;
    if (v.valueMissing) return type === 'checkbox' ? 'Davom etish uchun belgilang.' : type === 'file' ? 'Faylni tanlang.' : node.tagName === 'SELECT' ? 'Variantni tanlang.' : 'Bu maydonni to‘ldiring.';
    if (v.customError) return node.validationMessage;
    if (v.tooShort) return 'Kamida ' + node.minLength + ' ta belgi kerak (hozir ' + String(node.value || '').length + ' ta).';
    if (v.tooLong) return 'Ko‘pi bilan ' + node.maxLength + ' ta belgi mumkin.';
    if (v.badInput) return 'To‘g‘ri qiymat kiriting.';
    if (v.rangeUnderflow || v.rangeOverflow) return node.min && node.max ? 'Qiymat ' + node.min + ' va ' + node.max + ' orasida bo‘lishi kerak.' : v.rangeUnderflow ? 'Qiymat ' + node.min + ' dan kichik bo‘lmasligi kerak.' : 'Qiymat ' + node.max + ' dan katta bo‘lmasligi kerak.';
    if (v.stepMismatch) return 'Butun son kiriting.';
    if (v.patternMismatch) return node.title || 'Qiymat formati noto‘g‘ri.';
    if (v.typeMismatch) return 'Qiymat formati noto‘g‘ri.';
    return node.validationMessage || 'Qiymatni tekshiring.';
  }
  function showFieldError(node, message) {
    var holder = node.closest('.runtime-field') || node.closest('label'), id = (node.id || node.name) + 'Error';
    if (!holder) return;
    var note = el(id);
    if (!note) {
      note = document.createElement('small'); note.id = id; note.className = 'field-error'; note.setAttribute('role', 'alert');
      if (holder.tagName === 'LABEL') holder.insertAdjacentElement('afterend', note); else holder.appendChild(note);
    }
    note.textContent = message;
    node.setAttribute('aria-invalid', 'true');
    var described = (node.getAttribute('aria-describedby') || '').split(' ').filter(Boolean);
    if (described.indexOf(id) === -1) described.push(id);
    node.setAttribute('aria-describedby', described.join(' '));
  }
  function clearFieldError(node) {
    var id = (node.id || node.name) + 'Error', note = el(id);
    if (note) note.remove();
    node.removeAttribute('aria-invalid');
    var described = (node.getAttribute('aria-describedby') || '').split(' ').filter(function (part) { return part && part !== id; });
    if (described.length) node.setAttribute('aria-describedby', described.join(' ')); else node.removeAttribute('aria-describedby');
  }
  // After a rule is switched off (a field stopped being required or was disabled) its old message must not stay on screen.
  function dropStaleErrors(root) {
    (root || document).querySelectorAll('[aria-invalid="true"]').forEach(function (node) { if (node.validity && (!node.willValidate || node.validity.valid)) clearFieldError(node); });
  }
  // One line under the form explains the asterisk, only when the form has a required field.
  function decorateForms(root) {
    (root || document).querySelectorAll('form[data-real-form]').forEach(function (form) {
      if (form.querySelector('.form-legend') || !form.querySelector('.req')) return;
      var anchor = form.querySelector('.form-error') || form.querySelector('.buttons');
      if (anchor) anchor.insertAdjacentHTML('beforebegin', '<p class="form-legend"><span class="req" aria-hidden="true">*</span> — to‘ldirish shart bo‘lgan maydon</p>');
    });
  }
  function formButtons(label, cancel, danger) { return '<div class="buttons">' + (cancel === false ? '' : button('Bekor qilish', 'close')) + '<button type="submit" class="primary' + (danger ? ' danger' : '') + '">' + esc(label) + '</button></div>'; }
  // Password field with a show/hide button; the toggle is handled by the 'toggle-password' action.
  function secretInput(name, attributes) { return '<span class="input-affix">' + input(name, '', ' type="password"' + (attributes || '')) + button(glyph('eye'), 'toggle-password', ' aria-label="Parolni ko‘rsatish" aria-pressed="false"' + attr('focus-key', 'reveal-' + name), 'affix-btn') + '</span>'; }
  // File field in Uzbek instead of the browser's own "Choose file" control; the input stays real, so required, accept and drag-and-drop keep working.
  function filePicker(name, accept) { return '<div class="file-pick"><input id="' + esc(name) + '" name="' + esc(name) + '" type="file" accept="' + esc(accept) + '" required data-real-change="file-name"><span class="file-btn" aria-hidden="true">' + glyph('file') + 'Fayl tanlash</span><span class="file-name" id="' + esc(name) + 'Name" aria-live="polite">Fayl tanlanmagan</span></div>'; }
  function fileSize(bytes) { return bytes >= 1048576 ? (bytes / 1048576).toFixed(1) + ' MB' : Math.max(1, Math.round(bytes / 1024)) + ' KB'; }
  function severityKey(value) { return String(value || '').trim().toLowerCase().replace(/[‘’ʻʼ]/g, "'"); }
  function hasSeverity(value, pair) {
    var key = severityKey(value);
    return pair[1] === key || severityKey(pair[0]) === key;
  }
  function severity(value) { var item = severityList.find(function (pair) { return hasSeverity(value, pair); }); return '<span class="severity ' + (item ? item[1] : 'low') + '">' + esc(item ? item[0] : value || 'Baholanmagan') + '</span>'; }
  function status(value, names) { var name = (names || runNames)[value] || value || '—'; var cls = ['complete', 'checked', 'pass', 'resolved'].indexOf(value) !== -1 ? 'complete' : ['paused', 'limited', 'permission_denied', 'risk_accepted'].indexOf(value) !== -1 ? 'paused' : ['running', 'checking', 'remediation'].indexOf(value) !== -1 ? 'running' : 'stopped'; return '<span class="status-badge ' + cls + '">' + esc(name) + '</span>'; }
  // A header is a label, or [label, sortKey] when the column can be sorted.
  function headLabel(v) { return Array.isArray(v) ? v[0] : v; }
  function sortState() { return S.sort[S.page] || {key: '', dir: 1}; }
  function sortRows(rows, getters) {
    var state = sortState(), get = getters[state.key];
    if (!get) return rows;
    return rows.slice().sort(function (a, b) {
      var x = get(a), y = get(b);
      var result = typeof x === 'number' && typeof y === 'number' ? x - y : String(x == null ? '' : x).localeCompare(String(y == null ? '' : y), uiLanguage(), {numeric: true, sensitivity: 'base'});
      return result * state.dir;
    });
  }
  function ipKey(value) { var parts = String(value || '').split('.'); return parts.length === 4 ? parts.reduce(function (sum, part) { return sum * 256 + (Number(part) || 0); }, 0) : Number.MAX_SAFE_INTEGER; }
  function table(headers, rows, emptyMessage) { var sorted = sortState(); return '<div class="table-scroll runtime-table-scroll"><table class="data-table"><thead><tr>' + headers.map(function (v) { if (!Array.isArray(v)) return '<th scope="col">' + esc(v) + '</th>'; var active = sorted.key === v[1]; return '<th scope="col"' + (active ? ' aria-sort="' + (sorted.dir > 0 ? 'ascending' : 'descending') + '"' : '') + '>' + button(esc(v[0]), 'sort', attr('key', v[1]) + attr('focus-key', 'sort-' + v[1]), 'th-sort') + '</th>'; }).join('') + '</tr></thead><tbody>' + (rows.length ? rows.map(function (cells) { return '<tr>' + cells.map(function (v, i) { return '<td data-label="' + esc(headLabel(headers[i]) || '') + '">' + v + '</td>'; }).join('') + '</tr>'; }).join('') : '<tr><td colspan="' + headers.length + '" class="empty-state">' + esc(emptyMessage || 'Yozuv topilmadi.') + '</td></tr>') + '</tbody></table></div>'; }
  function empty(title, body, action) { return '<div class="runtime-empty">' + glyph('clipboard') + '<h3>' + esc(title) + '</h3><p>' + esc(body) + '</p>' + (action || '') + '</div>'; }
  function banner(message, kind) { return '<div class="runtime-banner ' + esc(kind || '') + '" role="status">' + glyph(kind === 'error' || kind === 'warn' ? 'warning' : 'info') + '<span>' + esc(message) + '</span></div>'; }
  // Settings sections SET-01 ... SET-21: the markup and form logic are pure and live in src/settings-panels.js; loading data and events are in this file.
  var SP = host.ARKONSettings;
  var panels = SP.create({esc: esc, field: field, input: input, select: select, textarea: textarea, group: group, banner: banner, button: button, attr: attr, table: table, glyph: glyph, formError: formError});
  // Reports and normative documents REP-01 ... REP-20: pure markup and logic in src/report-panels.js.
  var RP = host.ARKONReports;
  var rpanels = RP.create({esc: esc, field: field, input: input, select: select, textarea: textarea, group: group, banner: banner, button: button, attr: attr, table: table, glyph: glyph, formError: formError, formButtons: formButtons});
  // Topology links, segments and the zone matrix (TZ 6.1): pure markup and logic in src/topology-panels.js.
  var TP = host.ARKONTopology;
  var tpanels = TP.create({esc: esc, button: button, attr: attr, table: table, glyph: glyph, sortRows: sortRows, date: date});
  // Inventory changes (LAN-07) and the long-table footer: pure markup in src/inventory-panels.js.
  var IPN = host.ARKONInventory;
  var ipanels = IPN.create({esc: esc, button: button, attr: attr, table: table, glyph: glyph, field: field, input: input, date: date});
  // Audit directions (TZ 21.1): pure markup in src/direction-panels.js.
  var DP = host.ARKONDirections;
  var dpanels = DP.create({esc: esc, button: button, attr: attr, table: table});
  var changes = {view: null, key: '', error: '', loading: false, hidden: {}, limit: 50};
  // The change view is derived from the stored audits again whenever the inventory changes (a new audit, an import, a discovery).
  function changesKey() { return S.inventoryVersion + '|' + S.inventory.length + '|' + S.inventory.reduce(function (latest, d) { var at = String(d.lastSeen || ''); return at > latest ? at : latest; }, ''); }
  async function loadInventoryChanges() {
    var key = changesKey();
    if (changes.loading || changes.key === key) return;
    changes.loading = true; changes.error = '';
    try {
      var view = await api.get('/api/inventory/changes');
      changes.view = view; changes.key = key;
    } catch (error) {
      changes.view = null; changes.key = key; changes.error = error && error.message ? error.message : 'Noma’lum xato';
    }
    changes.loading = false;
    if (S.page === 'devices') preserveRender();
  }
  function changesSection() {
    loadInventoryChanges();
    if (changes.error) return '<section class="panel" id="inventoryChanges">' + banner('Inventar o‘zgarishlarini yuklab bo‘lmadi: ' + changes.error, 'error') + button('Qayta urinish', 'change-reload', '', 'secondary') + '</section>';
    if (!changes.view) return '<section class="panel" id="inventoryChanges"><p class="runtime-muted" role="status">Inventar o‘zgarishlari yuklanmoqda…</p></section>';
    return ipanels.changesPanel(changes.view, {hidden: changes.hidden, limit: changes.limit});
  }
  function formValues(form) { var values = {}; new FormData(form).forEach(function (value, key) { values[key] = value; }); return values; }
  var pageAreas = {audit: 'Audit', history: 'Audit', findings: 'Audit', compliance: 'Audit', directions: 'Audit', devices: 'Tarmoq', topology: 'Tarmoq', reports: 'Natija', settings: 'Tizim'};
  function pageHeader(title, subtitle, actions) { var area = pageAreas[S.page]; return '<header class="detail-head"><div>' + (area ? '<div class="detail-eyebrow">// ' + esc(area) + '</div>' : '') + '<h1 tabindex="-1">' + esc(title) + '</h1><p>' + esc(subtitle) + '</p></div><div class="runtime-head-actions">' + (actions || '') + '</div></header>' + staleBanner(); }
  function allChecks(snapshot) { return snapshot ? (snapshot.devices || []).flatMap(function (d) { return (d.checks || []).map(function (c) { return Object.assign({}, c, {device: d.name || d.ip, ip: d.ip, deviceId: d.id}); }); }) : []; }
  function checkTotals(snapshot) { var rows = allChecks(snapshot); var passed = rows.filter(function (c) { return ['pass', 'passed', 'compliant'].includes(c.outcome || c.status); }).length; var failed = rows.filter(function (c) { return ['finding', 'fail', 'failed', 'non_compliant'].includes(c.outcome || c.status); }).length; var notApplicable = rows.filter(function (c) { return (c.outcome || c.status) === 'not_applicable'; }).length; return {rows: rows, passed: passed, failed: failed, unknown: rows.length - passed - failed - notApplicable, notApplicable: notApplicable, percent: passed + failed ? Math.round(passed / (passed + failed) * 100) : null}; }
  function orderedFindings(rows) {
    function rank(value) {
      var index = severityList.findIndex(function (pair) { return hasSeverity(value, pair); });
      return index === -1 ? severityList.length : index;
    }
    return rows.slice().sort(function (a, b) { return rank(a.severity) - rank(b.severity); });
  }
  function findingState(f) { return f.workflow && f.workflow.status || f.status || 'discovered'; }
  function isActiveFinding(f) { return !['resolved', 'false_positive'].includes(findingState(f)); }
  function evidence(value) { return '<pre class="runtime-evidence">' + esc(str(value, 'Dalil qayd etilmagan.')) + '</pre>'; }
  function checkEvidence(control) {
    var proof = control.evidence;
    var equipmentProof = ['SNMP-MODEL', 'SNMP-VLANS', 'SNMP-LLDP', 'SNMP-CDP', 'RESTCONF-HARDWARE', 'RESTCONF-ACLS'].includes(control.id);
    if (proof && (equipmentProof || ['offline_platform_configuration', 'offline_device_configuration'].includes(proof.method))) {
      return (control.reason ? '<div>' + esc(control.reason) + '</div>' : '') + '<details class="runtime-details"><summary>Manba dalili</summary>' + evidence(proof) + '</details>';
    }
    if (proof && typeof proof === 'object') {
      return (control.reason ? '<div class="runtime-inline-evidence">' + esc(control.reason) + '</div>' : '') + '<details class="runtime-details runtime-details-compact"><summary>Dalilni ko‘rish</summary>' + evidence(proof) + '</details>';
    }
    return '<div class="runtime-inline-evidence">' + esc(str(proof || control.reason, 'Dalil taqdim etilmagan')) + '</div>';
  }

  function prepareSnapshot(value) {
    var raw = value && (value.snapshot || value);
    if (!raw || !runId(raw) || raw.demo === true) return null;
    var snapshot = Object.assign({}, raw, {auditId: runId(raw), demo: false});
    snapshot.coverage = Object.assign({planned: 0, discovered: 0, checked: 0, limited: 0, unreachable: 0, pending: 0}, raw.coverage || {});
    snapshot.phase = Object.assign({key: 'report', label: runNames[outcome(raw)] || 'Audit natijasi', index: 3}, raw.phase || {});
    snapshot.devices = list(raw.devices).map(function (d) { return Object.assign({}, d, typeof d.coverageReason === 'string' ? {coverageReason: plain(d.coverageReason)} : {}, {name: d.name || d.ip || 'Noma’lum', type: d.type || 'Noma’lum', category: d.category || 'other', services: list(d.services), findings: list(d.findings), checks: list(d.checks).map(function (c) { return Object.assign({}, c, {title: plain(c.title), name: plain(c.name), reason: plain(c.reason)}); })}); });
    snapshot.findings = list(raw.findings).map(function (f) { return Object.assign({}, f, {auditId: snapshot.auditId, workflow: raw.findingWorkflow && raw.findingWorkflow[f.id] || f.workflow || null}); });
    snapshot.events = list(raw.events).map(function (event) { return Object.assign({}, event, {type: event.type || event.level || 'info', message: plain(event.message)}); });
    snapshot.modules = list(raw.modules).map(function (module) { return Object.assign({}, module, typeof module.reason === 'string' ? {reason: plain(module.reason)} : {}, {label: plain(module.label || module.name || module.id)}); });
    snapshot.progress = Math.max(0, Math.min(100, Number(raw.progress) || 0));
    snapshot.resultStatus = outcome(raw); snapshot.complete = outcome(raw) === 'complete';
    return snapshot;
  }

  function notify(message) { if (typeof host.notify === 'function') host.notify(message); }
  function showError(error, inForm) {
    if (error && error.status === 401 && !inForm) return;
    var message = plain(error && error.message) || 'Amal bajarilmadi. Qayta urinib ko‘ring.';
    var modal = el('modal');
    var target = inForm && (modal && modal.open ? modal.querySelector('.form-error') : el('runtimeFormError'));
    if (target) { target.textContent = message; target.hidden = false; }
    else notify(message);
  }
  function setDialog(title, html, locked, trigger) {
    var modal = el('modal');
    if (!modal) return;
    S.loadToken += 1;
    if (dialogCloseTimer) { host.clearTimeout(dialogCloseTimer); dialogCloseTimer = null; }
    modal.classList.remove('is-closing');
    if (!modal.open) S.returnFocus = trigger || captureFocus(document.activeElement);
    modal.classList.remove('runtime-dialog-wide', 'auth-dialog');
    modal.classList.add('runtime-dialog');
    modal.dataset.locked = locked ? 'true' : 'false';
    el('modalContent').innerHTML = '<div class="modal-head"><h2 id="modalTitle" tabindex="-1">' + esc(title) + '</h2>' + (locked ? '' : button(glyph('close'), 'close', ' aria-label="Oynani yopish"', 'icon-button')) + '</div>' + html;
    if (!modal.open) modal.showModal();
    modal.scrollTop = 0;
    decorateForms(modal);
    var focus = modal.querySelector('[autofocus]') ||
      modal.querySelector('form input:not([type="checkbox"]):not([type="hidden"]):enabled, form select:enabled, form textarea:enabled');
    if (!focus || focus.closest('[hidden]') || focus.getBoundingClientRect().bottom > modal.getBoundingClientRect().bottom) focus = el('modalTitle');
    focus.focus({preventScroll: true});
  }
  var dialogCloseTimer = null;
  function motionAllowed() {
    if (document.body.classList.contains('motion-off')) return false;
    return !(typeof host.matchMedia === 'function' && host.matchMedia('(prefers-reduced-motion: reduce)').matches);
  }
  function closeDialog() {
    var modal = el('modal');
    if (!modal || !modal.open || modal.dataset.locked === 'true' || dialogCloseTimer) return;
    S.loadToken += 1;
    var finish = function () {
      dialogCloseTimer = null;
      modal.classList.remove('is-closing');
      if (!modal.open) return;
      modal.close();
      modal.classList.remove('runtime-dialog', 'runtime-dialog-wide', 'auth-dialog');
      el('modalContent').textContent = '';
      var focus = S.returnFocus; S.returnFocus = null;
      if (!restoreFocus(focus, el('stage'))) focusPageHeading();
    };
    if (!motionAllowed()) { finish(); return; }
    modal.classList.add('is-closing');
    dialogCloseTimer = host.setTimeout(finish, 170);
  }

  function renderShell() {
    var org = document.querySelector('.organization');
    if (org) {
      var name = S.settings.organization || 'Tashkilot';
      org.innerHTML = '<span class="runtime-ellipsis">' + esc(name) + '</span>' + glyph('chevron');
      org.title = 'Tashkilot sozlamalari';
      org.setAttribute('aria-label', name + ' · Tashkilot sozlamalari');
      org.onclick = function () { S.settingsTab = 'general'; return navigate('settings'); };
    }
    var footer = document.querySelector('.global-footer');
    if (footer) footer.innerHTML = '<span>' + (S.connected ? 'Mahalliy xizmat' : 'Xizmat bilan aloqa uzildi') + ' · ' + esc(S.user ? S.user.username + ' / ' + roleNames[S.user.role] : 'Kirish talab etiladi') + '</span><span>v' + esc(S.version) + '</span>';
    var offline = document.querySelector('.offline');
    if (offline) offline.innerHTML = '<i class="status-dot' + (S.connected ? '' : ' disconnected') + '"></i>' + (S.connected ? 'Lokal rejim' : 'Aloqa yo‘q');
    var license = document.querySelector('.license-status');
    var licenseStatus = S.license && (S.license.status || (S.license.valid ? 'valid' : ''));
    var valid = S.license && (S.license.valid === true || S.license.verified === true && ['active', 'valid'].indexOf(licenseStatus) !== -1);
    var licenseState = S.license && S.license.state, licenseText = valid ? (licenseState === 'expiring' ? 'Litsenziya muddati yaqin' : 'Litsenziya tasdiqlangan') : licenseState && licenseState !== 'none' ? S.license.label : 'Litsenziya ma’lumoti';
    if (license) license.innerHTML = '<span class="status-dot' + (valid && licenseState !== 'expiring' ? '' : ' neutral') + '"></span><span>' + esc(licenseText) + '<small>' + esc(S.settings.organization || 'Mahalliy o‘rnatish') + '</small></span>';
    var bell = document.querySelector('.notification');
    if (bell) { bell.setAttribute('aria-label', 'Audit va xizmat voqealari'); var dot = bell.querySelector('i'); if (dot) dot.hidden = !S.activeId && !Object.keys(S.errors).length; }
    var userMenu = el('userMenu');
    if (userMenu) {
      userMenu.hidden = !S.user;
      var userKey = S.user ? S.user.username + '|' + S.user.role : '';
      if (userMenu.dataset.user !== userKey) {
        userMenu.dataset.user = userKey;
        userMenu.innerHTML = S.user ? '<details class="menu"><summary aria-label="Foydalanuvchi menyusi"><span class="avatar" aria-hidden="true">' + esc(S.user.username.slice(0, 1)) + '</span><span class="runtime-ellipsis">' + esc(S.user.username) + '</span></summary><div class="menu-pop"><div class="menu-head"><strong>' + esc(S.user.username) + '</strong>' + esc(roleNames[S.user.role] || S.user.role) + '</div>' +
          button(glyph('settings') + 'Sozlamalar', 'page', attr('page', 'settings')) + button(glyph('key') + 'Parolni o‘zgartirish', 'password') + button(glyph('lock') + 'Sessiyani qulflash', 'logout') + '</div></details>' : '';
      }
    }
    text('crumb', pageTitles[S.page] || '');
    document.title = 'ARKON Desktop — ' + (S.version || 'Mahalliy audit');
    document.querySelectorAll('.new-audit').forEach(function (node) { node.disabled = !canWrite(); node.title = canWrite() ? 'Ruxsat berilgan doirada yangi audit' : 'Bu rol faqat natijalarni ko‘radi'; });
    if (typeof S.settings.animationEnabled === 'boolean') document.body.classList.toggle('motion-off', !S.settings.animationEnabled);
  }

  // Numeric metrics count from their previous value; text values ("—") are set directly.
  function countTo(node, value) {
    var target = String(value), match = /^(\d+)(%?)$/.exec(target), previous = node.dataset.value;
    node.dataset.value = target;
    if (node.countFrame && typeof host.cancelAnimationFrame === 'function') host.cancelAnimationFrame(node.countFrame);
    node.countFrame = null;
    var start = previous && /^\d+/.test(previous) ? parseInt(previous, 10) : 0;
    if (!match || previous === target || !motionAllowed() || typeof host.requestAnimationFrame !== 'function' || start === Number(match[1])) { node.textContent = target; return; }
    var end = Number(match[1]), suffix = match[2], began = null, span = 650;
    var step = function (time) {
      if (began === null) began = time;
      var t = Math.min(1, (time - began) / span), eased = 1 - Math.pow(1 - t, 3);
      node.textContent = Math.round(start + (end - start) * eased) + suffix;
      node.countFrame = t < 1 ? host.requestAnimationFrame(step) : null;
    };
    node.countFrame = host.requestAnimationFrame(step);
  }
  function metric(selector, value, subtitle, small, percent) {
    var node = document.querySelector(selector + ' .metric-copy'); if (!node) return;
    countTo(node.querySelector('strong'), value);
    if (subtitle) node.querySelector('span').textContent = subtitle;
    var detail = node.querySelector('small');
    var showProgress = Number.isFinite(percent);
    detail.classList.toggle('metric-progress-line', showProgress);
    detail.innerHTML = esc(small) + (showProgress
      ? '<i class="micro-progress" aria-hidden="true"><i style="width:' + Math.max(0, Math.min(100, percent)) + '%"></i></i>'
      : '');
  }
  function renderRiskDonut(counts, total, unavailable) {
    var donut = el('riskDonut'), segments = el('riskDonutSegments');
    if (!donut || !segments) return;
    var circumference = 2 * Math.PI * 62, offset = 0;
    var markup = unavailable || !total ? '' : severityList.map(function (pair, index) {
      var length = counts[index] / total * circumference, start = offset; offset += length;
      if (!counts[index]) return '';
      return '<circle class="donut-segment ' + pair[1] + '" data-risk-key="' + pair[1] + '" cx="74" cy="74" r="62" style="stroke-dasharray:' + Math.max(0.5, length - 2).toFixed(2) + ' ' + circumference.toFixed(2) + ';stroke-dashoffset:' + (-start).toFixed(2) + '"><title>' + esc(pair[0] + ': ' + counts[index]) + '</title></circle>';
    }).join('');
    if (segments.innerHTML !== markup) segments.innerHTML = markup;
    donut.dataset.total = unavailable ? '—' : String(total);
    donut.dataset.label = unavailable ? 'ma’lumot yo‘q' : 'faol topilma';
    if (!donut.classList.contains('has-focus')) { text('riskDonutValue', donut.dataset.total); text('riskDonutLabel', donut.dataset.label); }
  }
  var homeMarkup = {};
  function renderHome() {
    var home = el('home'); if (home) home.classList.toggle('is-loading', S.authenticated && !S.lastRefresh);
    var latest = S.latest, coverage = latest && latest.coverage || {}, totals = checkTotals(latest);
    var findings = S.findings.filter(isActiveFinding);
    var findingsUnavailable = !!S.errors.findings && !S.findings.length;
    var rank = function (f) { var index = severityList.findIndex(function (pair) { return hasSeverity(f.severity, pair); }); return index === -1 ? 3 : index; };
    var riskCounts = [0, 0, 0, 0], byIp = {}, byName = {};
    findings.forEach(function (f) {
      var level = rank(f); riskCounts[level]++;
      var ip = String(f.ip || '').trim(), name = String(f.device || '').trim().toLocaleLowerCase();
      if (ip) (byIp[ip] = byIp[ip] || [0, 0, 0, 0])[level]++;
      else if (name) (byName[name] = byName[name] || [0, 0, 0, 0])[level]++;
    });
    var critical = riskCounts[0];
    var planned = Number(coverage.planned) || 0, checked = Number(coverage.checked) || 0, limited = Number(coverage.limited) || 0, unreachable = Number(coverage.unreachable) || 0;
    var coveragePercent = planned > 0 ? Math.round(checked / planned * 100) : null;
    var categoryLabel = function (key) { var pair = categories.find(function (c) { return c[0] === key; }); return pair ? pair[1] : 'Turi aniqlanmagan'; };
    var worstOf = function (sev) { for (var i = 0; i < 4; i++) if (sev[i]) return i; return 4; };
    var sum = function (sev) { return sev[0] + sev[1] + sev[2] + sev[3]; };
    var call = function (fn, value) { return ' onclick="' + fn + '(\'' + esc(value) + '\')"'; };
    var act = function (action, extra) { return ' data-real-action="' + esc(action) + '"' + (extra || ''); };
    var devices = S.inventory.map(function (d) {
      var sev = byIp[String(d.ip || '').trim()] || byName[String(d.name || '').trim().toLocaleLowerCase()] || [0, 0, 0, 0];
      var octet = String(d.ip || '').split('.');
      return {record: d, name: d.name || d.ip || '—', ip: d.ip || '', category: d.category || 'other', sev: sev, worst: worstOf(sev), total: sum(sev),
        short: octet.length === 4 ? '.' + octet[3] : String(d.name || '').slice(0, 4), attrs: act('inventory-device', attr('id', d.id || d.ip))};
    }).sort(function (a, b) { return a.worst - b.worst || b.total - a.total || ipKey(a.ip) - ipKey(b.ip); });
    var mode = S.atlasGroup === 'subnet' || S.atlasGroup === 'severity' ? S.atlasGroup : 'type';
    var buckets = {}, order = [];
    devices.forEach(function (d) {
      var key = mode === 'subnet' ? topoPrefix(d.ip) : mode === 'severity' ? String(d.worst) : d.category;
      if (!buckets[key]) { buckets[key] = []; order.push(key); }
      buckets[key].push(d);
    });
    if (mode === 'type') order = categories.slice(1).map(function (c) { return c[0]; }).filter(function (key) { return buckets[key]; }).concat(order.filter(function (key) { return !categories.some(function (c) { return c[0] === key; }); }));
    else if (mode === 'severity') order.sort();
    else order.sort(function (a, b) { return buckets[b].length - buckets[a].length; });
    if (order.length > 8) {
      var rest = [];
      order.slice(7).forEach(function (key) { rest = rest.concat(buckets[key]); delete buckets[key]; });
      order = order.slice(0, 7).concat(['__rest']); buckets.__rest = rest;
    }
    var severityGroupNames = ['Kritik xavfli', 'Yuqori xavfli', 'O‘rta xavfli', 'Past xavfli', 'Topilmasi yo‘q'];
    var groups = order.map(function (key) {
      var list = buckets[key], sev = [0, 0, 0, 0, 0], affected = 0;
      list.forEach(function (d) { sev[d.worst]++; if (d.worst < 4) affected++; });
      var label = key === '__rest' ? 'Boshqa guruhlar' : mode === 'type' ? categoryLabel(key) : mode === 'severity' ? severityGroupNames[Number(key)] : key;
      var attrs = key === '__rest' ? call('showDeviceGroup', '') : mode === 'type' ? call('showDeviceGroup', key) :
        mode === 'severity' ? (Number(key) < 4 ? act('risk-filter', attr('risk-severity', severityList[Number(key)][0])) : call('showDeviceGroup', '')) :
        key.indexOf('/24') > 0 ? act('atlas-query', attr('query', key.replace('0/24', ''))) : call('showDeviceGroup', '');
      return {key: key, label: label, count: list.length, sev: sev, devices: list, attrs: attrs,
        callout: mode !== 'severity' && list[0].worst <= 1 ? list[0].name : '',
        summary: list.length + ' ta qurilma · ' + (affected ? affected + ' tasida topilma bor' : 'topilma yo‘q')};
    });
    var typesPresent = {}, subnets = {};
    devices.forEach(function (d) { typesPresent[d.category] = 1; subnets[topoPrefix(d.ip)] = 1; });
    var offline = !!latest && latest.source === 'import';
    var liveAudits = S.audits.filter(function (a) { return a.source !== 'import'; });
    var liveRunning = liveAudits.some(function (a) { return ['running', 'paused'].includes(outcome(a)); });
    var liveDone = liveAudits.find(function (a) { return outcome(a) === 'complete'; });
    var pending = findings.filter(function (f) { return ['discovered', 'suspected', 'reappeared'].includes(findingState(f)); }).length;
    var steps = [
      {label: 'Qurilmalar ro‘yxati', note: devices.length ? devices.length + ' ta qurilma saqlangan' : 'Tekshiruv yoki fayl yuklash bilan to‘ldiriladi', state: devices.length ? 'done' : 'current'},
      liveDone ? {label: 'Tarmoqni tekshirish', note: 'Oxirgisi: ' + date(liveDone.startedAt), state: 'done', attrs: act('view-audit', attr('id', runId(liveDone)))} :
        liveRunning ? {label: 'Tarmoqni tekshirish', note: 'Hozir bajarilmoqda', state: 'current', attrs: call('navigate', 'history')} :
        {label: 'Tarmoqni tekshirish', note: 'Hali o‘tkazilmagan', state: devices.length ? 'current' : 'todo', attrs: act('new-audit')},
      findingsUnavailable ? {label: 'Topilmalarni ko‘rib chiqish', note: 'Topilmalarni yuklab bo‘lmadi', state: 'todo', attrs: call('navigate', 'findings')} :
        !S.findings.length ? {label: 'Topilmalarni ko‘rib chiqish', note: 'Hozircha topilma yo‘q', state: 'todo'} :
        pending ? {label: 'Topilmalarni ko‘rib chiqish', note: pending + ' tasi hali ko‘rilmagan', state: 'current', attrs: call('navigate', 'findings')} :
        {label: 'Topilmalarni ko‘rib chiqish', note: 'Barchasi ko‘rib chiqilgan', state: 'done', attrs: call('navigate', 'findings')},
      {label: 'Hisobot tayyorlash', note: latest ? 'Saqlangan natijalardan tuziladi' : 'Avval tekshiruv natijasi kerak', state: 'todo', attrs: call('navigate', 'reports')}
    ];
    var todo = [];
    if (!devices.length && !latest) todo.push({title: 'Birinchi auditni boshlang', text: 'Tekshirishga ruxsat berilgan manzillarni kiriting', attrs: act('new-audit')});
    if (critical) todo.push({title: critical + ' ta kritik topilma', text: 'Eng avval shularni hal qiling', attrs: call('navigate', 'risk')});
    if (pending) todo.push({title: pending + ' ta topilma hali ko‘rilmagan', text: 'Holatini belgilang va mas’ul tayinlang', attrs: call('navigate', 'findings')});
    if (devices.length && !liveDone && !liveRunning) todo.push({title: 'Tarmoq hali tekshirilmagan', text: offline ? 'Hozirgi ma’lumot faqat fayldan yuklangan' : 'Tekshiruv hali boshlanmagan', attrs: act('new-audit')});
    if (latest && !offline && limited + unreachable > 0) todo.push({title: (limited + unreachable) + ' ta qurilma to‘liq tekshirilmadi', text: 'Sababini tekshiruv tafsilotida ko‘ring', attrs: act('view-audit', attr('id', runId(latest)))});
    var knowledgeState = S.knowledge && S.knowledge.baseState;
    if (knowledgeState && (knowledgeState.stale || knowledgeState.state === 'unknown')) todo.push({title: knowledgeState.stale ? 'CVE bazasi eskirgan' : 'CVE bazasining sanasi noaniq', text: knowledgeState.stale ? 'Yangi imzolangan paket o‘rnating' : 'Dolzarbligi baholanmadi', attrs: act('manage-license')});
    var typeRows = categories.slice(1).filter(function (c) { return devices.some(function (d) { return d.category === c[0]; }); }).map(function (c) {
      var sev = [0, 0, 0, 0, 0], affected = 0;
      devices.forEach(function (d) { if (d.category === c[0]) { sev[d.worst]++; if (d.worst < 4) affected++; } });
      return {label: c[1], count: sum(sev) + sev[4], sev: sev, summary: affected ? affected + ' tasida topilma bor' : 'Topilma yo‘q', attrs: call('showDeviceGroup', c[0])};
    });
    var model = {
      eyebrow: latest ? sourceLabel(latest) + ' · ' + date(latest.startedAt) : 'Saqlangan inventar',
      groupMode: mode, groupModes: [['type', 'Turi bo‘yicha'], ['subnet', 'Quyi tarmoq bo‘yicha'], ['severity', 'Xavf bo‘yicha']].map(function (m) { return [m[0], m[1], act('atlas-group', attr('mode', m[0]) + attr('focus-key', 'atlas-mode-' + m[0]))]; }),
      source: {label: 'qurilma', count: devices.length}, groups: groups,
      chips: devices.length ? [devices.length + ' ta qurilma', Object.keys(typesPresent).length + ' xil tur', Object.keys(subnets).length + ' ta quyi tarmoq'] : [],
      coverage: {percent: latest && !offline ? coveragePercent : null,
        note: !latest ? 'Audit hali o‘tkazilmagan' : offline ? (latest.deviceCount || devices.length) + ' ta qurilma faqat fayldan yuklangan' : coveragePercent == null ? 'Hali hisoblanmagan' : planned + ' ta manzildan ' + checked + ' tasi tekshirildi'},
      kpi: {active: findingsUnavailable ? '—' : findings.length, sev: findingsUnavailable ? [] : riskCounts, attrs: call('navigate', critical ? 'risk' : 'findings'),
        note: findingsUnavailable ? 'Topilmalarni yuklab bo‘lmadi' : critical ? critical + ' tasi kritik' : findings.length ? 'Kritigi yo‘q' : !latest ? 'Hali audit o‘tkazilmagan' : 'Topilma qayd etilmadi',
        stats: [
          {value: devices.length, label: 'Qurilmalar', attrs: call('showDeviceGroup', '')},
          {value: offline ? 0 : checked, label: 'Tekshirilgan', attrs: call('navigate', 'history')},
          {value: latest && !offline && coveragePercent != null ? coveragePercent + '%' : '—', label: 'Qamrov', attrs: call('navigate', 'history')},
          {value: totals.percent == null ? '—' : totals.percent + '%', label: 'Talablarga moslik', attrs: call('navigate', 'compliance')}]},
      queue: orderedFindings(findings).slice(0, 5).map(function (f) {
        return {title: f.title, meta: [f.device, f.ip].filter(Boolean).join(' · ') || '—', sev: rank(f), attrs: act('finding', attr('id', f.id) + attr('audit-id', f.auditId) + attr('focus-key', 'queue-' + f.id))};
      }),
      queueEmpty: findingsUnavailable ? ['Topilmalar yuklanmadi', 'Topilmalar bo‘limida qayta urinib ko‘ring.'] : ['Hal qilinmagan topilma yo‘q', latest ? 'Nimalar tekshirilganini tekshiruv tafsilotida ko‘ring.' : 'Saqlangan topilmalar shu yerda ko‘rinadi.'],
      heat: {devices: devices}, steps: steps, todo: todo, types: typeRows,
      risky: devices.filter(function (d) { return d.total; }).slice(0, 5).map(function (d) {
        return {name: d.name, meta: categoryLabel(d.category) + (d.ip && d.ip !== d.name ? ' · ' + d.ip : ''), sev: d.sev, count: d.total, worst: d.worst, attrs: d.attrs};
      })
    };
    if (host.ARKONAtlas) {
      var parts = host.ARKONAtlas.render(model);
      Object.keys(parts).forEach(function (id) {
        var node = el(id); if (!node || homeMarkup[id] === parts[id]) return;
        homeMarkup[id] = parts[id];
        preserveInteraction(node, function () { node.innerHTML = parts[id]; });
      });
      host.ARKONAtlas.bind(home);
    }
    text('typesSummary', devices.length + ' ta qurilma');
    var recent = el('recentAudits');
    if (recent) {
      var recentRows = S.audits.slice(1, 5).map(function (a) {
        var c = a.coverage || {};
        var note = offlineEvidenceLabel(a) ? (a.deviceCount || 0) + ' ta import yozuvi' : (c.checked || 0) + ' / ' + (c.planned || 0) + ' tekshirildi';
        return button('<span><strong class="runtime-ellipsis">' + esc(shortScope(a.scope)) + '</strong><small>' + esc(sourceLabel(a) + ' · ' + date(a.startedAt) + ' · ' + note) + '</small></span>' + status(outcome(a)), 'view-audit', attr('id', runId(a)) + attr('focus-key', 'recent-' + runId(a)), 'recent-row');
      }).join('') || '<p class="atlas-quiet">' + (S.audits.length ? 'Bundan oldin tekshiruv bo‘lmagan.' : 'Tekshiruvlar tarixi shu yerda ko‘rinadi.') + '</p>';
      if (homeMarkup.recentAudits !== recentRows) { homeMarkup.recentAudits = recentRows; preserveInteraction(recent, function () { recent.innerHTML = recentRows; }); }
    }
    text('latestAuditTitle', latest ? (latest.source === 'import' ? 'Oxirgi import: ' : 'Oxirgi audit: ') + (runNames[outcome(latest)] || 'saqlangan') : 'Birinchi auditni boshlang');
    text('latestAuditScope', latest ? shortScope(latest.scope) : 'Ruxsat berilgan doira');
    text('latestAuditDate', latest ? date(latest.startedAt) : '');
    text('latestAuditDuration', latest ? duration(latest.elapsedMs) : '');
    var progress = el('latestAuditProgress'); if (progress) progress.style.transform = 'scaleX(' + (latest ? latest.progress / 100 : 0) + ')';
    var progressWrap = document.querySelector('.latest-progress'); if (progressWrap) { progressWrap.setAttribute('aria-label', 'Audit jarayoni'); progressWrap.setAttribute('aria-valuenow', latest ? latest.progress : 0); progressWrap.setAttribute('aria-valuetext', latest ? latest.progress + '% — ' + (runNames[outcome(latest)] || outcome(latest)) : 'Audit boshlanmagan'); }
    if (typeof host.fitNetwork === 'function') host.fitNetwork();
  }

  async function refreshOverview() {
    var requests = [['settings', '/api/settings'], ['audits', '/api/audits'], ['inventory', '/api/inventory'], ['findings', '/api/findings'], ['license', '/api/license'], ['knowledge', '/api/knowledge'], ['reportTemplate', '/api/report-template']];
    var inventoryVersion = S.inventoryVersion;
    var results = await Promise.allSettled(requests.map(function (item) { return api.get(item[1]); }));
    if (!S.authenticated) return;
    results.forEach(function (result, index) {
      var key = requests[index][0];
      if (key === 'inventory' && inventoryVersion !== S.inventoryVersion) return;
      if (result.status !== 'fulfilled') { S.errors[key] = result.reason.message; return; }
      delete S.errors[key];
      if (key === 'audits') { S.audits = list(result.value).filter(function (a) { return a.demo !== true; }); S.activeId = result.value.activeId || null; }
      else if (key === 'inventory' || key === 'findings') S[key] = list(result.value).filter(function (a) { return a.demo !== true; });
      else S[key] = result.value || {};
    });
    var latestId = S.activeId || runId(S.audits.find(function (run) { return !offlineEvidenceLabel(run); }));
    if (latestId) {
      try { S.latest = prepareSnapshot(await api.get('/api/audits/' + enc(latestId))); delete S.errors.latest; }
      catch (error) { S.errors.latest = error.message; }
    } else S.latest = null;
    if (!S.selectedId && S.latest) { S.selectedId = S.latest.auditId; S.snapshot = S.latest; }
    S.connected = !results.every(function (r) { return r.status === 'rejected'; }); S.lastRefresh = new Date().toISOString();
    applyThemeSetting(); applyLanguageSetting(); applyTemplateType(); renderShell(); renderHome(); announceStanding();
  }

  function applyRole() {
    ['auditStart', 'auditPause', 'auditStop'].forEach(function (id) { var node = el(id); if (node) { node.disabled = !canWrite(); node.title = canWrite() ? '' : 'Bu rol faqat natijalarni ko‘radi'; } });
  }
  function auditOptions(snapshot) { return {record: snapshot, running: isActive(snapshot), paused: outcome(snapshot) === 'paused', elapsed: snapshot && snapshot.elapsedMs || 0, outcome: outcome(snapshot), viewingHistory: !snapshot || snapshot.auditId !== S.activeId, storageAvailable: true, demo: false, source: snapshot && snapshot.source, offlineEvidence: offlineEvidenceLabel(snapshot)}; }
  function renderAudit() {
    var detail = el('detail');
    if (!S.snapshot) { detail.innerHTML = pageHeader('Audit', 'Aniqlash, tekshirish va natijalarni saqlash — bitta oqim') + '<section class="panel">' + empty('Audit hali tanlanmagan', 'Yangi audit boshlang yoki saqlangan natijani auditlar ro‘yxatidan oching.', canWrite() ? button(glyph('plus') + 'Yangi audit', 'new-audit', '', 'primary') : button('Auditlar', 'page', attr('page', 'history'))) + '</section>'; return; }
    var options = auditOptions(S.snapshot);
    var title = options.offlineEvidence ? 'Konfiguratsiya dalili' : S.snapshot.source === 'import' ? 'Import natijasi' : options.running ? 'Audit jarayoni' : 'Audit natijasi';
    detail.classList.add('audit-detail');
    detail.innerHTML = pageHeader(title, sourceLabel(S.snapshot) + ' · ' + date(S.snapshot.startedAt), button('Barcha auditlar', 'page', attr('page', 'history'))) + auditBaseNote(S.snapshot) + host.ARKONAuditView.markup(S.snapshot, options);
    host.ARKONAuditView.update(S.snapshot, options); applyRole();
  }
  function renderHistory() {
    var actions = button(glyph('refresh') + 'Yangilash', 'refresh');
    if (canWrite()) actions += button(glyph('download') + 'Import', 'import') + button(glyph('plus') + 'Yangi audit', 'new-audit', '', 'primary');
    el('detail').innerHTML = pageHeader('Auditlar', 'Har bir natija o‘z doirasi, vaqti va kelib chiqishi bilan saqlanadi. Qatordagi «Ochish» tugmasi natijani ko‘rsatadi.', actions) + (S.errors.audits ? banner(S.errors.audits, 'error') : '') + '<section class="panel">' + table(['Doira', 'Manba', 'Boshlangan', 'Qamrov / import', 'Holat', ''], S.audits.map(function (a) {
      var coverage = a.coverage || {};
      var count = offlineEvidenceLabel(a) ? (a.deviceCount || 0) + ' ta import yozuvi' : (coverage.checked || 0) + ' tekshirildi / ' + (coverage.planned || 0) + ' manzil';
      var found = offlineEvidenceLabel(a) ? a.deviceCount : coverage.discovered;
      return ['<strong title="' + esc(a.scope + ' · ID ' + runId(a)) + '">' + esc(shortScope(a.scope)) + '</strong>' + (found ? '<small class="runtime-cell-note">' + esc(found + ' ta qurilma') + '</small>' : ''), esc(sourceLabel(a)), esc(date(a.startedAt)), esc(count), status(outcome(a)), button('Ochish ' + glyph('arrow'), 'view-audit', attr('id', runId(a)), 'text-button')];
    }), 'Hali saqlangan audit yo‘q. Yangi audit boshlang yoki mavjud natijani import qiling.') + '</section>';
  }
  function queryMatches(values) { return !S.query || values.join(' ').toLocaleLowerCase().includes(S.query.toLocaleLowerCase()); }
  function filterSummary(filtered, total, hasFilters) {
    var count = filtered === total ? String(total) : filtered + ' / ' + total;
    var message = count + ' ta natija';
    var announcement = el('runtimeFilterStatus');
    if (!announcement) {
      announcement = document.createElement('div');
      announcement.id = 'runtimeFilterStatus';
      announcement.className = 'sr-only';
      announcement.setAttribute('role', 'status');
      el('stage').append(announcement);
    }
    if (announcement.textContent !== message) announcement.textContent = message;
    return '<div class="runtime-filter-summary"><span class="runtime-result-count">' + message + '</span>' +
      (hasFilters ? button('Filtrlarni tozalash', 'clear-filters', '', 'text-button') : '') + '</div>';
  }
  function clearFilters() {
    S.query = ''; S.category = ''; S.severity = ''; S.findingStatus = '';
    preserveRender();
    var search = el(S.page === 'devices' ? 'inventoryQuery' : 'findingQuery');
    if (search) search.focus();
  }
  function canDiscover() { return S.page === 'devices' && canWrite() && S.capabilities.windows === true; }
  var inventoryColumns = [['c2', 'IP manzil'], ['c3', 'Turi'], ['c4', 'MAC / ishlab chiqaruvchi'], ['c5', 'Tekshiruv / manba'], ['c6', 'Inventar holati'], ['c7', 'Oxirgi kuzatuv']];
  function hiddenColumns() {
    if (!S.hiddenColumns) {
      var saved = [];
      try { saved = JSON.parse(host.localStorage.getItem('arkon-inventory-columns') || '[]'); } catch (_) { saved = []; }
      S.hiddenColumns = Array.isArray(saved) ? saved.filter(function (key) { return inventoryColumns.some(function (pair) { return pair[0] === key; }); }) : [];
    }
    return S.hiddenColumns;
  }
  function toggleColumn(key, visible) {
    var hidden = hiddenColumns().filter(function (item) { return item !== key; });
    if (!visible) hidden.push(key);
    S.hiddenColumns = hidden;
    try { host.localStorage.setItem('arkon-inventory-columns', JSON.stringify(hidden)); } catch (_) { /* The choice then lasts for this session only. */ }
    var panel = el('inventoryPanel'); if (panel) panel.className = 'panel table-panel ' + hidden.map(function (item) { return 'hide-' + item; }).join(' ');
  }
  function renderDevices() {
    var rows = S.inventory.filter(function (d) { return (!S.category || (d.category || 'other') === S.category) && queryMatches([d.name, d.ip, d.type, d.mac, d.vendor]); });
    rows = sortRows(rows, {
      name: function (d) { return d.name || d.ip; }, ip: function (d) { return ipKey(d.ip); }, type: function (d) { return d.type || ''; },
      mac: function (d) { return d.mac || ''; }, source: function (d) { return sourceLabel(d); },
      state: function (d) { return lifecycleNames[d.lifecycle || d.inventoryStatus] || d.lifecycle || ''; },
      seen: function (d) { return new Date(d.lastSeen || d.observedAt || 0).getTime() || 0; }
    });
    var actions = button(glyph('refresh') + 'Yangilash', 'refresh');
    if (canWrite()) actions += button(glyph('download') + 'Import', 'import');
    var notice = '';
    if (canDiscover()) {
      actions += discovery.automatic
        ? button('Avtomatik yangilashni to‘xtatish', 'discovery-stop', ' id="inventoryDiscoveryButton"')
        : button(glyph('devices') + 'Qurilmalarni aniqlash', 'discovery-open', ' id="inventoryDiscoveryButton"' + (discovery.busy ? ' disabled' : ''), 'primary');
      if (discovery.message) {
        var detail = discovery.automatic ? ' ' + discovery.scope + ' har 60 soniyada yangilanadi.' : '';
        notice = '<div id="inventoryDiscoveryStatus" class="runtime-banner' + (discovery.error ? ' error' : '') + '" role="status">' +
          glyph(discovery.error ? 'warning' : 'info') + '<span>' + esc(discovery.message + detail) + '</span></div>';
      }
    }
    var hidden = hiddenColumns(), inventoryShown = rows.slice(0, Math.max(100, S.inventoryLimit || 100));
    var columnMenu = '<details class="menu column-menu"><summary>' + glyph('columns') + 'Ustunlar</summary><div class="menu-pop">' + inventoryColumns.map(function (pair) {
      return '<label><input type="checkbox" data-real-change="column" value="' + pair[0] + '"' + (hidden.indexOf(pair[0]) === -1 ? ' checked' : '') + '>' + esc(pair[1]) + '</label>';
    }).join('') + '</div></details>';
    el('detail').innerHTML = pageHeader('Qurilmalar', S.inventory.length + ' ta qurilma. Qatorni bosib tafsilotni oching; yangilari audit yoki fayl importi bilan qo‘shiladi.', actions) + notice + (S.errors.inventory ? banner(S.errors.inventory, 'error') : '') + '<section id="inventoryPanel" class="panel table-panel ' + hidden.map(function (item) { return 'hide-' + item; }).join(' ') + '"><div class="toolbar runtime-toolbar">' + field('Qidirish', 'inventoryQuery', input('inventoryQuery', S.query, ' type="search" placeholder="Nom, IP, MAC yoki ishlab chiqaruvchi" data-real-input="query"')) + field('Qurilma turi', 'inventoryCategory', select('inventoryCategory', categories, S.category, ' data-real-change="category"')) + filterSummary(rows.length, S.inventory.length, S.query || S.category) + columnMenu + '</div>' + table([['Qurilma', 'name'], ['IP manzil', 'ip'], ['Turi', 'type'], ['MAC / ishlab chiqaruvchi', 'mac'], ['Tekshiruv / manba', 'source'], ['Inventar holati', 'state'], ['Oxirgi kuzatuv', 'seen']], inventoryShown.map(function (d) {
      var mac = d.identityBasis === 'ip_only' ? identityNames.ip_only : d.mac || '—';
      return [
        button(glyph(categoryIcons[d.category] || 'devices') + '<span>' + esc(d.name || d.ip) + '</span>', 'inventory-device', attr('id', d.id || d.ip), 'row-link'),
        '<span class="mono">' + esc(d.ip || '—') + '</span>',
        esc(d.type || 'Noma’lum'),
        '<span class="' + (d.mac && d.identityBasis !== 'ip_only' ? 'mono' : '') + '">' + esc(mac) + '</span>' + (d.vendor ? '<span class="inline-note">' + esc(d.vendor) + '</span>' : ''),
        deviceStatus(d) + '<span class="inline-note">' + esc(sourceLabel(d)) + '</span>',
        esc(lifecycleNames[d.lifecycle || d.inventoryStatus] || d.lifecycle || 'Kuzatilgan'),
        '<span class="num">' + esc(date(d.lastSeen || d.observedAt)) + '</span>'
      ];
    }), S.inventory.length ? 'Filtrga mos qurilma topilmadi.' : 'Kuzatilgan qurilmalar shu yerda saqlanadi.') + ipanels.more(inventoryShown.length, rows.length, 'inventory-more', 100) + '</section>' + changesSection();
  }
  function renderFindings() {
    var selectedSeverity = severityList.find(function (pair) { return pair[0] === S.severity; });
    var rows = orderedFindings(S.findings.filter(function (f) {
      var severityMatches = !selectedSeverity || hasSeverity(f.severity, selectedSeverity);
      var stateMatches = S.findingStatus === 'active' ? isActiveFinding(f) : !S.findingStatus || findingState(f) === S.findingStatus;
      return severityMatches && stateMatches && queryMatches([f.title, f.device, f.ip, f.owner, f.id]);
    }));
    rows = sortRows(rows, {
      severity: function (f) { var index = severityList.findIndex(function (pair) { return hasSeverity(f.severity, pair); }); return index === -1 ? 9 : index; },
      title: function (f) { return f.title; }, device: function (f) { return f.device || f.ip; },
      state: function (f) { return findingLabels[findingState(f)] || findingState(f); },
      due: function (f) { return (f.workflow || f).dueDate || '9999'; }
    });
    var levels = [['', 'Barcha darajalar']].concat(severityList.map(function (pair) { return [pair[0], pair[0]]; }));
    var states = [['', 'Barcha holatlar'], ['active', 'Faol topilmalar']].concat(Object.entries(findingLabels));
    var filters = field('Qidirish', 'findingQuery', input('findingQuery', S.query, ' type="search" placeholder="Topilma, qurilma yoki IP" data-real-input="query"')) +
      field('Daraja', 'findingSeverity', select('findingSeverity', levels, S.severity, ' data-real-change="severity"')) +
      field('Holat', 'findingState', select('findingState', states, S.findingStatus, ' data-real-change="finding-status"')) +
      filterSummary(rows.length, S.findings.length, S.query || S.severity || S.findingStatus);
    var findingRows = rows.map(function (f) {
      var wf = f.workflow || f;
      var ip = String(f.ip || '').trim();
      var device = String(f.device || '').trim() || ip;
      return [
        severity(f.severity),
        '<strong title="' + esc('ID ' + (f.ruleId ? f.ruleId + ' · ' : '') + f.id) + '">' + esc(f.title) + '</strong>' + (f.confidenceLevel ? '<small class="runtime-cell-note">' + confidenceChip(f.confidenceLevel) + '</small>' : confidenceNames[f.confidence] ? '<small class="runtime-cell-note">' + esc(confidenceNames[f.confidence]) + '</small>' : ''),
        esc(device) + (ip && ip !== device ? '<small class="runtime-cell-note mono">' + esc(ip) + '</small>' : ''),
        status(findingState(f), findingLabels),
        esc(wf.owner || 'Biriktirilmagan') + '<small class="runtime-cell-note">' + esc(wf.dueDate || 'Muddat belgilanmagan') + '</small>',
        button('Ko‘rish', 'finding', attr('id', f.id) + attr('audit-id', f.auditId), 'text-button')
      ];
    });
    var emptyMessage = S.errors.findings ? 'Topilmalarni qayta yuklash uchun Yangilash tugmasini bosing.' :
      S.findings.length ? 'Filtrga mos topilma yo‘q.' : 'Saqlangan topilma yo‘q. Qamrovni audit tafsilotidan ko‘ring.';
    el('detail').innerHTML = pageHeader('Topilmalar', 'Dalil, mas’ul, muddat va qayta tekshiruv holati.', button(glyph('refresh') + 'Yangilash', 'refresh')) +
      (S.errors.findings ? banner(S.errors.findings, 'error') : '') + '<section class="panel table-panel"><div class="toolbar runtime-toolbar">' +
      filters + '</div>' + table([['Daraja', 'severity'], ['Topilma / dalil', 'title'], ['Qurilma', 'device'], ['Holat', 'state'], ['Mas’ul / muddat', 'due'], ''], findingRows, emptyMessage) + '</section>' + webServicesPanel(S.snapshot) + riskRegisterShell();
    loadRiskRegister(false);
  }

  // The map draws only what the audit recorded: which addresses answered the audit point.
  // Groups are a display aid; no cable, switch port or route is drawn.
  var topo = {x: 0, y: 0, k: 1, group: 'type', hidden: {}, query: '', selected: '', fitted: '', width: 0, height: 0, drag: null, view: null, viewKey: '', viewError: '', segment: '', hiddenKinds: {}, linkLimit: 50};
  function topoDevices(snapshot) { return snapshot ? snapshot.devices.filter(function (d) { return d.responsive !== false && d.status !== 'unreachable' && d.status !== 'waiting'; }) : []; }
  function topoPrefix(ip) { var parts = String(ip || '').split('.'); return parts.length === 4 ? parts.slice(0, 3).join('.') + '.0/24' : 'Boshqa manzillar'; }
  // The evidenced links, segments and zone matrix of the open audit come from the server once per audit (GET /api/audits/{id}/topology); nothing is drawn from them before they arrive.
  function topoViewReady(snapshot) { return !!(topo.view && snapshot && topo.viewKey === String(runId(snapshot))); }
  async function loadTopologyView(snapshot) {
    var key = String(runId(snapshot));
    if (!snapshot || !snapshot.auditId || topo.viewKey === key) return;
    topo.viewKey = key; topo.view = null; topo.viewError = ''; topo.segment = ''; topo.linkLimit = 50;
    try {
      var view = await api.get('/api/audits/' + enc(snapshot.auditId) + '/topology');
      if (topo.viewKey === key) topo.view = view;
    } catch (error) {
      if (topo.viewKey === key) topo.viewError = error && error.message ? error.message : 'Noma’lum xato';
    }
    if (S.page === 'topology' && topo.viewKey === key) preserveRender();
  }
  function topoViewNode(id) { return topo.view ? list(topo.view.nodes).find(function (node) { return String(node.id) === String(id); }) : null; }
  function topoMatches(d) { var q = topo.query.trim().toLocaleLowerCase(); return !q || [d.name, d.ip, d.type, d.mac, d.vendor].join(' ').toLocaleLowerCase().includes(q); }
  function applyTopology(animate) {
    var canvas = el('topoCanvas'), world = el('topoWorld'); if (!canvas || !world) return;
    world.classList.toggle('is-animated', !!animate && motionAllowed());
    world.style.transform = 'translate(' + topo.x.toFixed(1) + 'px,' + topo.y.toFixed(1) + 'px) scale(' + topo.k.toFixed(3) + ')';
    text('topoZoom', Math.round(topo.k * 100) + '%');
    var snapshot = S.snapshot || S.latest, devices = topoDevices(snapshot), matches = 0, searching = !!topo.query.trim();
    var selected = devices.find(function (d) { return String(d.id) === topo.selected; });
    world.classList.toggle('is-searching', searching); world.classList.toggle('has-selection', !!selected);
    var selectedGroup = '';
    var linkedIds = {};
    if (selected && topoViewReady(snapshot)) TP.linksOf(topo.view, String(selected.id)).forEach(function (item) { linkedIds[item.other] = true; });
    world.querySelectorAll('.topo-node').forEach(function (node) {
      node.classList.toggle('is-linked', !!linkedIds[node.dataset.id]);
      var device = devices.find(function (d) { return String(d.id) === node.dataset.id; });
      var hit = searching && device && topoMatches(device); if (hit) matches += 1;
      node.classList.toggle('is-match', !!hit);
      var on = !!selected && node.dataset.id === topo.selected;
      node.classList.toggle('is-selected', on); node.setAttribute('aria-pressed', String(on));
      if (on) selectedGroup = node.dataset.group;
    });
    world.querySelectorAll('[data-topo-group]').forEach(function (node) { node.classList.toggle('is-related', !!selectedGroup && node.dataset.topoGroup === selectedGroup); });
    world.querySelectorAll('.topo-evidence path').forEach(function (node) { node.classList.toggle('is-related', !!selected && (node.dataset.a === topo.selected || node.dataset.b === topo.selected)); });
    text('topoMatches', searching ? matches + ' ta mos' : '');
    var info = el('topoInfo'), viewNode = selected && topoViewReady(snapshot) ? topoViewNode(selected.id) : null;
    if (info) {
      info.hidden = !selected;
      info.innerHTML = selected ? '<header>' + glyph(categoryIcons[selected.category] || 'devices') + '<div><strong>' + esc(selected.name || selected.ip) + '</strong><span class="mono">' + esc(selected.ip || '—') + '</span></div>' + button(glyph('close'), 'topo-select', attr('id', '') + ' aria-label="Tanlovni bekor qilish"', 'icon-button') + '</header><dl><div><dt>Turi</dt><dd>' + esc(selected.type || 'Noma’lum') + '</dd></div><div><dt>Holat</dt><dd>' + status(selected.status, deviceNames) + '</dd></div><div><dt>MAC</dt><dd class="mono">' + esc(selected.mac || '—') + '</dd></div><div><dt>Ochiq xizmatlar</dt><dd class="mono">' + esc(list(selected.services).map(function (item) { return item.port + '/' + (item.transport || 'tcp'); }).join(', ') || '—') + '</dd></div><div><dt>Aloqa asosi</dt><dd>' + (viewNode ? 'Audit nuqtasidan javob olingan.' : 'Audit nuqtasidan javob olingan. Fizik ulanish aniqlanmagan.') + '</dd></div>' + (viewNode ? tpanels.cardRows(topo.view, viewNode) : '') + '</dl>' + button('Tafsilotni ochish' + glyph('arrow'), 'snapshot-device', attr('id', selected.id), 'primary') : '';
    }
  }
  function fitTopology(animate) {
    var canvas = el('topoCanvas'); if (!canvas || !topo.width) return;
    var w = canvas.clientWidth || 900, h = canvas.clientHeight || 520, pad = 28;
    var whole = Math.min(1, (w - pad * 2) / topo.width, (h - pad * 2) / topo.height);
    // The first view stays readable: a tall map starts at the top and is panned, the fit button shows all of it.
    topo.k = Math.max(0.15, animate ? whole : Math.max(whole, Math.min(0.85, (w - pad * 2) / topo.width)));
    topo.x = Math.max(pad, (w - topo.width * topo.k) / 2); topo.y = Math.max(pad, (h - topo.height * topo.k) / 2);
    applyTopology(animate);
  }
  function zoomTopology(factor, cx, cy, animate) {
    var canvas = el('topoCanvas'); if (!canvas) return;
    if (cx == null) { cx = canvas.clientWidth / 2; cy = canvas.clientHeight / 2; }
    var next = Math.max(0.15, Math.min(2.5, topo.k * factor)), ratio = next / topo.k;
    topo.x = cx - (cx - topo.x) * ratio; topo.y = cy - (cy - topo.y) * ratio; topo.k = next;
    applyTopology(animate);
  }
  // Under the map: the evidenced links table and the zone matrix, or an honest line while they load / when they could not be loaded.
  function topologyDetails(snapshot, ready, visibleIds) {
    if (ready) return tpanels.linksPanel(topo.view, {hidden: topo.hiddenKinds, visible: visibleIds, limit: topo.linkLimit}) + tpanels.matrixPanel(topo.view);
    if (topo.viewError) return '<section class="panel topo-links-panel">' + banner('Bog‘lanishlar va zonalararo matritsa yuklanmadi: ' + topo.viewError, 'error') + button('Qayta urinish', 'topo-reload', '', 'secondary') + '</section>';
    return '<section class="panel topo-links-panel"><p class="runtime-muted" role="status">Bog‘lanishlar yuklanmoqda…</p></section>';
  }
  function renderTopology() {
    var snapshot = S.snapshot || S.latest;
    if (offlineEvidenceLabel(snapshot)) {
      el('detail').innerHTML = pageHeader('Topologiya', sourceLabel(snapshot), button('Auditni tanlash', 'page', attr('page', 'history'))) +
        '<section class="panel runtime-topology-panel">' + empty('Bu auditda tarmoq kuzatuvi yo‘q', 'Oflayn konfiguratsiya dalili tarmoq xaritasini tuzish uchun ishlatilmaydi.') + '</section>';
      return;
    }
    var devices = topoDevices(snapshot);
    var silent = snapshot ? snapshot.devices.length - devices.length : 0;
    var summary = snapshot ? shortScope(snapshot.scope) + ' · ' + devices.length + ' ta kuzatilgan qurilma' + (silent ? ' · ' + silent + ' ta manzil javob bermagan' : '') : 'Tanlangan auditdagi kuzatuvlar';
    var head = pageHeader('Topologiya', summary, button('Auditni tanlash', 'page', attr('page', 'history')) + (snapshot ? button(glyph('download') + 'SVG', 'download-report', attr('id', snapshot.auditId) + attr('format', 'svg')) + button(glyph('download') + 'PNG', 'download-report', attr('id', snapshot.auditId) + attr('format', 'png')) : ''));
    if (!snapshot || !devices.length) {
      el('detail').innerHTML = head + '<section class="panel runtime-topology-panel">' + empty('Chizish uchun kuzatuv yo‘q', 'Audit natijasi yoki import qilingan inventarni tanlang. Javob bermagan manzillar qurilma sifatida tasvirlanmaydi.', canWrite() ? button('Yangi audit', 'new-audit', '', 'primary') : '') + '</section>';
      return;
    }
    var typed = categories.slice(1);
    var present = typed.filter(function (pair) { return devices.some(function (d) { return (d.category || 'other') === pair[0]; }); });
    loadTopologyView(snapshot);
    var ready = topoViewReady(snapshot);
    if (ready && topo.segment && !list(topo.view.segments).some(function (segment) { return segment.id === topo.segment; })) topo.segment = '';
    var inSegment = ready ? TP.segmentMembers(topo.view, topo.segment) : null;
    var visible = devices.filter(function (d) { return !topo.hidden[d.category || 'other'] && (!inSegment || inSegment[d.id]); });
    var visibleIds = {};
    visible.forEach(function (d) { visibleIds[d.id] = true; });
    var groups = [];
    if (topo.group === 'subnet') {
      // With the server's view the groups are the segments it placed each device in (confirmed adapter subnet, organization zone, or the estimated /24 prefix); without it, the /24 prefix.
      var bySubnet = {}, segmentOf = {};
      visible.forEach(function (d) {
        var found = ready ? TP.segmentOf(topo.view, topoViewNode(d.id)) : null, key = found ? found.id : topoPrefix(d.ip);
        if (found) segmentOf[key] = found;
        (bySubnet[key] = bySubnet[key] || []).push(d);
      });
      var groupOrder = function (key) { var found = segmentOf[key], first = found && list(found.cidrs)[0]; return ipKey(String(first || found && found.label || key).split('/')[0]); };
      groups = Object.keys(bySubnet).sort(function (a, b) { return groupOrder(a) - groupOrder(b); }).map(function (key) {
        var found = segmentOf[key];
        return {key: key, label: found ? found.label : key, icon: 'network', mono: !found || found.kind !== 'zone', note: found ? ({confirmed: 'adapter subneti', policy: 'siyosat zonasi', estimated: 'taxminiy'}[found.certainty] || '') : 'taxminiy', devices: bySubnet[key]};
      });
    } else {
      groups = typed.map(function (pair) { return {key: pair[0], label: pair[1], icon: categoryIcons[pair[0]] || 'devices', devices: visible.filter(function (d) { return (d.category || 'other') === pair[0]; })}; }).filter(function (group) { return group.devices.length; });
    }
    var largest = Math.max.apply(null, groups.map(function (group) { return group.devices.length; }).concat([1]));
    var nodeW = 184, nodeH = 46, gap = 10, padX = 14, headH = 40, sourceW = 220, sourceH = 78, groupX = sourceW + 72, groupGap = 18;
    // Enough columns to use the canvas width at a readable zoom, never more than the largest group needs.
    var room = ((el('detail').clientWidth || 1040) - 60) / 0.85 - groupX - padX * 2;
    var columns = Math.max(2, Math.min(largest, 12, Math.floor((room + gap) / (nodeW + gap))));
    var groupW = padX * 2 + columns * nodeW + (columns - 1) * gap, y = 0, links = '', markup = '', positions = {};
    groups.forEach(function (group) {
      group.devices.sort(function (a, b) { return ipKey(a.ip) - ipKey(b.ip); });
      var rowCount = Math.ceil(group.devices.length / columns);
      group.y = y; group.h = headH + rowCount * (nodeH + gap) + padX - gap + 4; y += group.h + groupGap;
    });
    var height = Math.max(sourceH, y - groupGap), sourceY = Math.max(0, height / 2 - sourceH / 2);
    groups.forEach(function (group) {
      var from = sourceY + sourceH / 2, to = group.y + headH / 2, mid = sourceW + 36;
      links += '<path data-topo-group="' + esc(group.key) + '" d="M' + sourceW + ' ' + from.toFixed(1) + ' C' + mid + ' ' + from.toFixed(1) + ',' + mid + ' ' + to.toFixed(1) + ',' + groupX + ' ' + to.toFixed(1) + '"/>';
      markup += '<section class="topo-group" data-topo-group="' + esc(group.key) + '" style="left:' + groupX + 'px;top:' + group.y + 'px;width:' + groupW + 'px;height:' + group.h + 'px"><header>' + glyph(group.icon) + '<strong' + (group.mono ? ' class="mono"' : '') + '>' + esc(group.label) + '</strong>' + (group.note ? '<small class="topo-cert">' + esc(group.note) + '</small>' : '') + '<span>' + group.devices.length + '</span></header>' + group.devices.map(function (d, index) {
        var category = d.category || 'other';
        positions[d.id] = {x: groupX + padX + (index % columns) * (nodeW + gap) + nodeW / 2, y: group.y + headH + Math.floor(index / columns) * (nodeH + gap) + nodeH / 2};
        var tone = ['checked', 'complete'].indexOf(d.status) !== -1 ? 'ok' : ['limited', 'permission_denied'].indexOf(d.status) !== -1 ? 'warn' : 'idle';
        return '<button type="button" class="topo-node t-' + esc(category) + '" data-real-action="topo-select" data-group="' + esc(group.key) + '"' + attr('id', d.id) + ' aria-pressed="false" title="' + esc((d.name || d.ip) + ' · ' + (deviceNames[d.status] || d.status || '')) + '" style="left:' + (padX + (index % columns) * (nodeW + gap)) + 'px;top:' + (headH + Math.floor(index / columns) * (nodeH + gap)) + 'px;width:' + nodeW + 'px;height:' + nodeH + 'px">' + glyph(categoryIcons[category] || 'devices') + '<span><strong>' + esc(d.name || d.ip) + '</strong><small class="mono">' + esc(d.ip || '') + '</small></span><i class="topo-dot ' + tone + '" aria-hidden="true"></i></button>';
      }).join('') + '</section>';
    });
    topo.width = groupX + groupW; topo.height = height;
    positions.observer = {x: sourceW / 2, y: sourceY + sourceH / 2};
    var evidence = ready ? TP.linkPaths(topo.view, topo.hiddenKinds, visibleIds, positions).map(function (item) { return '<path class="lk-' + item.kind + '" data-a="' + esc(item.a) + '" data-b="' + esc(item.b) + '" d="' + item.d + '"/>'; }).join('') : '';
    if (topo.selected && !visible.some(function (d) { return String(d.id) === topo.selected; })) topo.selected = '';
    var chips = present.map(function (pair) {
      var off = !!topo.hidden[pair[0]];
      return button(glyph(categoryIcons[pair[0]] || 'devices') + esc(pair[1]) + '<i>' + devices.filter(function (d) { return (d.category || 'other') === pair[0]; }).length + '</i>', 'topo-filter', attr('category', pair[0]) + ' aria-pressed="' + String(!off) + '"', 'chip t-' + pair[0]);
    }).join('');
    var seg = function (key, label) { return button(label, 'topo-group', attr('group', key) + attr('focus-key', 'topo-group-' + key) + ' aria-pressed="' + String(topo.group === key) + '"'); };
    el('detail').innerHTML = head + '<section class="panel topo-panel" id="topoPanel"><div class="topo-bar"><div class="topo-search">' + glyph('search') + '<input id="topoSearch" type="search" aria-label="Xaritada qidirish" placeholder="Nom, IP yoki MAC" value="' + esc(topo.query) + '" data-topo-input><span id="topoMatches" class="num" data-i18n-ctx="search"></span></div><div class="segmented" role="group" aria-label="Guruhlash">' + seg('type', 'Turi bo‘yicha') + seg('subnet', 'Quyi tarmoq bo‘yicha') + '</div><div class="topo-chiprow"><div class="topo-chips" role="group" aria-label="Tur bo‘yicha filtr">' + chips + '</div>' + (ready ? tpanels.kindChips(topo.view, topo.hiddenKinds) + tpanels.segmentSelect(topo.view, topo.segment) : '') + '</div><div class="topo-tools">' + button(glyph('minus'), 'topo-zoom', attr('dir', 'out') + ' aria-label="Kichraytirish" data-tip="Kichraytirish"', 'icon-button') + '<span id="topoZoom" class="num">100%</span>' + button(glyph('plus'), 'topo-zoom', attr('dir', 'in') + ' aria-label="Kattalashtirish" data-tip="Kattalashtirish"', 'icon-button') + button(glyph('fit'), 'topo-fit', ' aria-label="Ekranga moslash" data-tip="Ekranga moslash"', 'icon-button') + button(glyph('expand'), 'topo-fullscreen', ' aria-label="To‘liq ekran" data-tip="To‘liq ekran"', 'icon-button') + '</div></div><div class="topo-canvas" id="topoCanvas" tabindex="0" aria-label="Kuzatilgan qurilmalar xaritasi. Surish uchun torting, masshtab uchun g‘ildirakdan foydalaning."><div class="topo-world" id="topoWorld" style="width:' + topo.width + 'px;height:' + height + 'px"><svg class="topo-links" width="' + topo.width + '" height="' + height + '" aria-hidden="true">' + links + '</svg><svg class="topo-evidence" width="' + topo.width + '" height="' + height + '" aria-hidden="true">' + evidence + '</svg><div class="topo-source" style="left:0;top:' + sourceY.toFixed(1) + 'px;width:' + sourceW + 'px;height:' + sourceH + 'px">' + glyph(snapshot.source === 'import' ? 'file' : 'shield') + '<div><small>' + (snapshot.source === 'import' ? 'Import manbasi' : 'Audit nuqtasi') + '</small><strong>' + esc(sourceLabel(snapshot)) + '</strong><span class="mono">' + esc(shortScope(snapshot.scope)) + '</span></div></div>' + markup + '</div><aside class="topo-info" id="topoInfo" hidden></aside>' + (visible.length ? '' : '<p class="topo-empty">Barcha turlar yashirilgan. Filtrdan kamida bitta turni yoqing.</p>') + '</div><footer class="topo-legend"><span><i class="lg-line"></i>Mantiqiy guruh: ' + (topo.group === 'subnet' ? (ready ? 'adapter subneti, siyosat zonasi yoki taxminiy prefiks (VLAN emas)' : 'manzil prefiksi (VLAN emas)') : 'qurilma turi') + '</span><span><i class="topo-dot ok"></i>Tekshirilgan</span><span><i class="topo-dot warn"></i>Cheklangan</span><span><i class="topo-dot idle"></i>Faqat kuzatilgan</span><span class="lg-note">' + glyph('info') + (ready ? 'Chiziq faqat auditda o‘qilgan dalili bor bog‘lanishni bildiradi. Chiziq yo‘q joy «ulanmagan» degani emas: u ma’lum emas.' : 'Fizik kabel, switch porti va marshrut tasdiqlanmagan — chizilmaydi.') + '</span></footer></section>' + topologyDetails(snapshot, ready, visibleIds);
    var layoutKey = runId(snapshot) + '|' + topo.group + '|' + Object.keys(topo.hidden).filter(function (key) { return topo.hidden[key]; }).join(',') + '|' + devices.length + '|' + (ready ? 'v' : '') + '|' + topo.segment;
    if (topo.fitted !== layoutKey) { topo.fitted = layoutKey; fitTopology(false); } else applyTopology(false);
  }
  function bindTopology() {
    document.addEventListener('wheel', function (event) {
      var canvas = event.target.closest && event.target.closest('#topoCanvas'); if (!canvas) return;
      event.preventDefault();
      var box = canvas.getBoundingClientRect();
      zoomTopology(Math.exp(-event.deltaY * 0.0015), event.clientX - box.left, event.clientY - box.top, false);
    }, {passive: false});
    document.addEventListener('pointerdown', function (event) {
      var canvas = event.target.closest && event.target.closest('#topoCanvas');
      if (!canvas || event.button !== 0 || event.target.closest('.topo-info')) return;
      topo.drag = {px: event.clientX, py: event.clientY, x: topo.x, y: topo.y, moved: false};
    });
    document.addEventListener('pointermove', function (event) {
      var drag = topo.drag; if (!drag) return;
      var dx = event.clientX - drag.px, dy = event.clientY - drag.py;
      if (!drag.moved && Math.abs(dx) + Math.abs(dy) < 5) return;
      drag.moved = true; topo.x = drag.x + dx; topo.y = drag.y + dy;
      var canvas = el('topoCanvas'); if (canvas) canvas.classList.add('is-dragging');
      applyTopology(false);
    });
    var end = function () {
      var drag = topo.drag; topo.drag = null;
      var canvas = el('topoCanvas'); if (canvas) canvas.classList.remove('is-dragging');
      // A drag that started on a node must not also select it.
      if (drag && drag.moved) { topo.suppressClick = true; host.setTimeout(function () { topo.suppressClick = false; }, 0); }
    };
    document.addEventListener('pointerup', end); document.addEventListener('pointercancel', end);
    document.addEventListener('click', function (event) { if (topo.suppressClick && event.target.closest && event.target.closest('#topoCanvas')) { event.stopPropagation(); event.preventDefault(); } }, true);
    document.addEventListener('input', function (event) {
      if (!event.target.matches || !event.target.matches('[data-topo-input]')) return;
      topo.query = event.target.value.slice(0, 80); applyTopology(false);
    });
    document.addEventListener('change', function (event) {
      if (!event.target.matches || !event.target.matches('[data-topo-segment]')) return;
      topo.segment = event.target.value.slice(0, 200); preserveRender();
    });
    document.addEventListener('keydown', function (event) {
      if (event.target.id !== 'topoCanvas') return;
      var step = 60, handled = true;
      if (event.key === 'ArrowLeft') topo.x += step; else if (event.key === 'ArrowRight') topo.x -= step;
      else if (event.key === 'ArrowUp') topo.y += step; else if (event.key === 'ArrowDown') topo.y -= step;
      else if (event.key === '+' || event.key === '=') { zoomTopology(1.25, null, null, true); return; }
      else if (event.key === '-') { zoomTopology(0.8, null, null, true); return; }
      else if (event.key === '0') { fitTopology(true); return; }
      else handled = false;
      if (handled) { event.preventDefault(); applyTopology(true); }
    });
    document.addEventListener('fullscreenchange', function () { if (el('topoCanvas')) host.setTimeout(function () { fitTopology(false); }, 60); });
  }
  function checkGroup(c) { var o = c.outcome || c.status; return ['finding', 'fail', 'failed', 'non_compliant'].indexOf(o) !== -1 ? 'failed' : ['pass', 'passed', 'compliant'].indexOf(o) !== -1 ? 'pass' : o === 'not_applicable' ? 'na' : 'other'; }
  function renderCompliance() {
    var snapshot = S.snapshot || S.latest, totals = checkTotals(snapshot);
    var groupRank = {failed: 0, other: 1, pass: 2, na: 3};
    var shownChecks = totals.rows.filter(function (c) { return (!S.checkFilter || checkGroup(c) === S.checkFilter) && (!S.checkDirection || DP.directionOf(c.id) === S.checkDirection); }).map(function (c, index) { return [groupRank[checkGroup(c)], index, c]; }).sort(function (a, b) { return a[0] - b[0] || a[1] - b[1]; }).map(function (item) { return item[2]; });
    // The counts of the «Natija bo‘yicha» choices follow the direction filter, so each choice says how many rows the table would show.
    var scoped = dpanels.resultCounts(totals.rows, S.checkDirection, checkGroup);
    el('detail').innerHTML = pageHeader('Muvofiqlik', snapshot ? snapshot.scope + ' · faqat dalil bilan baholangan tekshiruvlar' : 'Dalil mavjud bo‘lmaguncha muvofiqlik foizi hisoblanmaydi.', button('Auditni tanlash', 'page', attr('page', 'history'))) + '<div class="runtime-stat-row"><div><span>Talabga mos</span><strong>' + totals.passed + '</strong></div><div><span>Talabga mos emas</span><strong>' + totals.failed + '</strong></div><div><span>Baholanmagan / kuzatuv</span><strong>' + totals.unknown + '</strong></div><div><span>Baholanganlar bo‘yicha</span><strong>' + (totals.percent == null ? '—' : totals.percent + '%') + '</strong></div></div>' + banner('Portning ochiqligi va oddiy kuzatuv muvofiqlik bahosi emas. Foiz faqat «Talabga mos» va «Talabga mos emas» natijalaridan hisoblanadi. Qo‘llanilmaydigan tekshiruvlar: ' + totals.notApplicable + ' ta.') + '<p class="runtime-muted runtime-guide"><strong>Qanday o‘qiladi:</strong> «Talabga mos» — tekshiruv o‘tdi; «Talabga mos emas» — kamchilik topildi; «Baholanmagan» — tekshirib bo‘lmadi yoki faqat kuzatuv qilindi. Birinchi bo‘lib kamchiliklar ko‘rsatiladi.</p>' + (S.checkDirection ? '<p class="runtime-muted runtime-guide" role="status">Yuqoridagi to‘rtta son butun audit bo‘yicha. Jadval va «Natija bo‘yicha» sonlari tanlangan yo‘nalish bilan cheklangan.</p>' : '') + '<section class="panel"><div class="runtime-section-head"><h2>Tekshiruv dalillari</h2>' + (totals.rows.length ? '<div class="runtime-head-actions">' + directionFilter() + field('Natija bo‘yicha', 'checkFilter', select('checkFilter', [['', 'Barchasi (' + scoped.all + ')'], ['failed', 'Talabga mos emas (' + scoped.failed + ')'], ['other', 'Baholanmagan / kuzatuv (' + scoped.other + ')'], ['pass', 'Talabga mos (' + scoped.pass + ')']].concat(scoped.na || S.checkFilter === 'na' ? [['na', 'Qo‘llanilmaydi (' + scoped.na + ')']] : []), S.checkFilter, ' data-real-change="check-filter"')) + '</div>' : '') + '</div>' + table(['Qurilma / IP', 'Tekshiruv', 'Natija', 'Dalil / cheklov'], shownChecks.map(function (c) { return [esc(c.device) + (c.ip && c.ip !== c.device ? '<small class="runtime-cell-note">' + esc(c.ip) + '</small>' : ''), esc(c.title || c.name || c.id), status(c.outcome || c.status, checkNames), checkEvidence(c)]; }), S.checkFilter ? 'Tanlangan natijaga mos yozuv yo‘q.' : 'Baholash yozuvlari yo‘q. Kerakli ruxsat va qo‘llab-quvvatlanadigan tekshiruvlar bilan audit o‘tkazing.') + '</section>';
    if (snapshot) {
      var view = S.complianceViews[complianceKey(runId(snapshot))];
      if (view && view.failed) el('detail').innerHTML += '<section class="panel">' + banner('Normativ natijani olib bo‘lmadi: ' + view.error, 'error') + '</section>';
      else if (view && view.summary) el('detail').innerHTML += rpanels.complianceView(view, {versions: list(S.normVersions && S.normVersions.items), chosen: S.complianceChosen});
      else if (snapshot.compliance && list(snapshot.compliance.requirements).length) {
        var compliance = snapshot.compliance;
        el('detail').innerHTML += '<section class="panel"><div class="runtime-section-head"><div><h2>Tashkilot mezonlari</h2><p>Mezonlar versiyasi: ' + esc(compliance.version || '—') + ' · ' + esc(compliance.note || 'Faqat kiritilgan va dalil bilan baholangan bandlar.') + '</p></div><span class="status-badge stopped">' + (compliance.percentage == null ? 'Baholanmagan' : esc(compliance.percentage) + '%') + '</span></div>' + table(['Band', 'Talab', 'Tekshiruvlar', 'Kuzatuvlar', 'Natija'], list(compliance.requirements).map(function (requirement) { return [esc(requirement.id), esc(requirement.title), esc(list(requirement.checkIds).join(', ') || 'Bog‘lanmagan'), esc(requirement.observations || 0), status(requirement.status, checkNames)]; }), 'Tashkilotning me’yoriy bandlari kiritilmagan. Administrator Sozlamalar → Siyosat va mezonlar orqali ularni belgilaydi.') + '</section>';
      } else if (!view) el('detail').innerHTML += '<section class="panel"><h2>Normativ hujjatlar bo‘yicha muvofiqlik</h2><p class="runtime-muted">Yuklanmoqda…</p></section>';
      else el('detail').innerHTML += rpanels.complianceView(view, {versions: list(S.normVersions && S.normVersions.items), chosen: S.complianceChosen});
    }
  }
  function directionFilter() {
    var options = dpanels.filterOptions(directionView());
    return options.length || S.checkDirection ? field('Yo‘nalish bo‘yicha', 'checkDirection', select('checkDirection', [['', 'Barcha yo‘nalishlar']].concat(options), S.checkDirection, ' data-real-change="check-direction"')) : '';
  }
  function complianceKey(id) { return id + '|' + (S.complianceChosen || ''); }
  // REP-05/15: the four-state result of the selected audit against the normative catalogue it was judged with (or another stored version).
  async function loadComplianceView(force) {
    var snapshot = S.snapshot || S.latest, id = snapshot && runId(snapshot);
    if (!id) return;
    var key = complianceKey(id);
    if (S.complianceViews[key] && !force) return;
    try {
      var jobs = [api.get('/api/audits/' + enc(id) + '/compliance' + (S.complianceChosen ? '?version=' + enc(S.complianceChosen) : ''))];
      if (!S.normVersions) jobs.push(api.get('/api/compliance/versions').then(function (value) { S.normVersions = value; }));
      S.complianceViews[key] = (await Promise.all(jobs))[0];
    } catch (error) { S.complianceViews[key] = {failed: true, error: error.message}; }
    if (S.authenticated && S.page === 'compliance') preserveRender();
  }

  // TZ 21.1: the results of the open audit grouped by audit direction come from the server (GET /api/audits/{id}/directions); a finished audit is asked once.
  async function loadDirections(force) {
    var snapshot = S.snapshot || S.latest, id = snapshot && runId(snapshot);
    if (!id) return;
    var key = String(id), entry = S.directionViews[key];
    if (entry && (entry.loading || (!force && !entry.error && !isActive(snapshot)))) return;
    S.directionViews[key] = {view: entry && entry.view || null, error: '', loading: true};
    try {
      S.directionViews[key] = {view: await api.get('/api/audits/' + enc(id) + '/directions'), error: '', loading: false};
    } catch (error) {
      S.directionViews[key] = {view: null, error: error && error.message ? error.message : 'Noma’lum xato', loading: false};
    }
    if (S.authenticated && (S.page === 'directions' || S.page === 'compliance')) preserveRender();
  }
  function renderDirections() {
    var snapshot = S.snapshot || S.latest;
    var head = pageHeader('Audit yo‘nalishlari', snapshot ? snapshot.scope + ' · natijalar yo‘nalish bo‘yicha' : 'Natijalar audit tanlangandan keyin yo‘nalish bo‘yicha ko‘rsatiladi.', button('Auditni tanlash', 'page', attr('page', 'history')));
    if (!snapshot) { el('detail').innerHTML = head + '<section class="panel">' + empty('Audit tanlanmagan', 'Yo‘nalishlar bo‘yicha natijani ko‘rish uchun avval audit o‘tkazing yoki Auditlar sahifasidan birini tanlang.', button('Auditlarni ochish', 'page', attr('page', 'history'))) + '</section>'; return; }
    var entry = S.directionViews[String(runId(snapshot))];
    var body = !entry || (entry.loading && !entry.view) ? '<section class="panel"><p class="runtime-muted" role="status">Yo‘nalishlar bo‘yicha natija yuklanmoqda…</p></section>' :
      entry.error ? '<section class="panel">' + banner('Yo‘nalishlar bo‘yicha natijani olib bo‘lmadi: ' + entry.error, 'error') + button('Qayta urinish', 'direction-reload', '', 'secondary') + '</section>' : dpanels.panel(entry.view);
    el('detail').innerHTML = head + body;
  }
  function directionView() { var snapshot = S.snapshot || S.latest, entry = snapshot && S.directionViews[String(runId(snapshot))]; return entry && entry.view || null; }

  // SET-17: the report template's default formats. The first available one is preselected; with several, one button downloads all of them.
  function templateDefaults(id) {
    var template = S.reportTemplate && S.reportTemplate.template, available = reportFormatsFor(id).map(function (format) { return format[0]; });
    var chosen = (template && Array.isArray(template.defaultFormats) ? template.defaultFormats : []).filter(function (format) { return available.indexOf(format) !== -1; });
    return {formats: chosen, first: chosen[0] || 'pdf'};
  }
  // REP-10: the language of one export. It starts at the report template's default language (Settings > Report template) and is sent with the request.
  function reportLanguageField() {
    var catalogue = S.reportTemplate || {}, template = catalogue.template || {};
    var rows = list(catalogue.languages).filter(function (item) { return item.available; }).map(function (item) { return [item.code, item.name]; });
    if (!rows.length) rows = [['uz', 'O‘zbekcha (lotin)'], ['ru', 'Русский']];
    var chosen = S.reportLanguage || template.defaultLanguage || 'uz';
    return field('Hisobot tili', 'reportLanguage', select('reportLanguage', rows, chosen, ' data-real-change="report-language"'), 'Faylning o‘zi shu tilda tayyorlanadi; interfeys tiliga bog‘liq emas.');
  }
  function defaultsButton(id) {
    var formats = templateDefaults(id).formats;
    if (formats.length < 2) return '';
    var names = formats.map(function (key) { var pair = reportFormats.find(function (item) { return item[0] === key; }); return pair ? pair[1] : key; });
    return '<div class="buttons">' + button('Standart formatlarning hammasi: ' + esc(names.join(', ')), 'report-defaults', '', '') + '</div>';
  }
  async function downloadDefaults(node) {
    var form = node.closest('form'), values = form ? formValues(form) : {}, id = values.reportAudit, type = values.reportKind || S.reportType;
    S.reportType = type; S.reportTypeTouched = true;
    var formats = templateDefaults(id).formats;
    if (!formats.length) throw new Error('Standart format tanlanmagan yoki bu audit uchun mavjud emas.');
    var inDialog = el('modal').contains(form);
    for (var index = 0; index < formats.length; index += 1) await downloadReport(id, formats[index], type, values.reportCompare, inDialog ? defaultReportOptions() : reportOptions(), values.reportLanguage);
  }
  function reportFormatsFor(id) {
    var selected = runId(S.snapshot) === id ? S.snapshot : S.audits.find(function (audit) { return runId(audit) === id; });
    return offlineEvidenceLabel(selected) ? reportFormats.filter(function (format) {
      return format[0] !== 'svg' && format[0] !== 'png';
    }) : reportFormats;
  }
  function reportAuditId() { return S.reportAuditId || S.selectedId || runId(S.audits[0]); }
  function reportOptions() {
    if (!S.reportOpts) S.reportOpts = RP.initialOptions(S.reportTemplate && S.reportTemplate.template);
    return S.reportOpts;
  }
  // REP-16/20: the stored versions, the approval and export history and the automatic report of one audit are read from the local service.
  async function loadReportData(id, force) {
    if (!id || (S.reportLoading[id] && !force)) return;
    S.reportLoading[id] = true;
    try {
      var results = await Promise.all([api.get('/api/audits/' + enc(id) + '/report-copies'), api.get('/api/audits/' + enc(id) + '/report-history')]);
      S.reportData[id] = results[0]; S.reportHistory[id] = results[1]; delete S.errors['reports-' + id];
      if (results[0] && results[0].signing) S.reportSigning = results[0].signing;
    } catch (error) {
      S.errors['reports-' + id] = error.message;
      S.reportData[id] = {items: [], job: null, storage: {}, failed: true};
    } finally { S.reportLoading[id] = false; }
    if (!S.authenticated) return;
    var data = S.reportData[id];
    if (data && data.job && data.job.state === 'running') host.setTimeout(function () { if (S.authenticated && S.page === 'reports' && reportAuditId() === id) loadReportData(id, true); }, 3000);
    if (S.page === 'reports' && reportAuditId() === id) preserveRender();
  }
  async function loadReportPage() {
    var jobs = [];
    if (!S.reportTemplate) jobs.push(api.get('/api/report-template').then(function (value) { S.reportTemplate = value; }));
    jobs.push(api.get('/api/compliance/versions').then(function (value) { S.normVersions = value; }));
    await Promise.allSettled(jobs);
    var id = reportAuditId();
    if (id) await loadReportData(id, true); else if (S.page === 'reports') preserveRender();
  }
  function renderReports() {
    var selected = reportAuditId(), opts = reportOptions(), catalogue = S.reportTemplate || {};
    if (selected && !S.reportData[selected] && !S.reportLoading[selected]) loadReportData(selected);
    var data = selected ? S.reportData[selected] || null : null, history = selected ? S.reportHistory[selected] || null : null;
    var model = {catalogue: catalogue, canApprove: canWrite(), canRun: canWrite()};
    el('detail').innerHTML = pageHeader('Hisobotlar', 'Tanlangan auditning natijalari, qamrovi va cheklovlari bilan eksport.', button(glyph('refresh') + 'Yangilash', 'report-refresh')) + (selected && S.errors['reports-' + selected] ? banner('Saqlangan hisobotlar ro‘yxatini olib bo‘lmadi: ' + S.errors['reports-' + selected], 'error') : '') +
      '<section class="panel runtime-report-panel"><form data-real-form="report"><div class="runtime-form-grid">' + field('Audit', 'reportAudit', select('reportAudit', S.audits.map(function (a) { return [runId(a), a.scope + ' · ' + date(a.startedAt) + ' · ' + (runNames[outcome(a)] || outcome(a))]; }), selected, ' required data-real-change="report-audit"')) + field('Hisobot turi', 'reportKind', select('reportKind', reportTypes, S.reportType, ' data-real-change="report-type"')) + field('Fayl formati', 'reportFormat', select('reportFormat', reportFormatsFor(selected), templateDefaults(selected).first)) + reportLanguageField() + '<div id="comparisonField"' + (S.reportType === 'comparison' ? '' : ' hidden') + '>' + field('Taqqoslanadigan oldingi audit', 'reportCompare', select('reportCompare', [['', 'Audit tanlang']].concat(S.audits.map(function (a) { return [runId(a), a.scope + ' · ' + date(a.startedAt)]; })), '')) + '</div></div>' +
      (S.reportTemplate ? rpanels.optionsPanel({catalogue: catalogue, type: S.reportType, opts: opts, versions: list(S.normVersions && S.normVersions.items), open: S.reportOptionsOpen}) : '') +
      '<dl class="runtime-kv runtime-report-help"><div><dt>Rahbariyat uchun</dt><dd>Qisqa xulosa: umumiy xavf, eng muhim xavflar, oldingi audit bilan farq va qamrov bo‘shliqlari.</dd></div><div><dt>Texnik</dt><dd>Qurilmalar va topilmalar bo‘yicha dalillar, ishonchlilik darajasi, CVE nomzodlari va bartaraf etish qadamlari.</dd></div><div><dt>Inventar</dt><dd>Aniqlangan qurilmalar ro‘yxati.</dd></div><div><dt>Muvofiqlik</dt><dd>Normativ hujjatlar bandlari bo‘yicha: mos, zid, tekshirilmagan, tatbiq etilmaydi.</dd></div><div><dt>Taqqoslash</dt><dd>Ikki audit orasidagi farq: yangi, bartaraf etilgan, saqlanib qolgan va qayta paydo bo‘lgan.</dd></div><div><dt>Chora-tadbirlar</dt><dd>Bartaraf etish rejasi: mas’ul, ustuvorlik, muddat va holat.</dd></div><div><dt>Xavf registri</dt><dd>Har bir yozuv uchun joriy xavf, holat, mas’ul va himoya chorasi.</dd></div></dl><p class="runtime-muted">Fayl shu kompyuterning o‘zida tayyorlanadi va o‘zgarmas versiya sifatida saqlanadi. PDF, Word, Excel, HTML, CSV va JSON — hisobot; SVG va PNG — auditning qurilmalar sxemasi. Hisob parollari hisobotga kiritilmaydi.</p>' + defaultsButton(selected) + formError() + '<div class="buttons"><button type="submit" class="primary"' + (S.audits.length ? '' : ' disabled') + '>' + glyph('download') + 'Hisobotni yuklab olish</button></div></form></section>' +
      (!S.audits.length ? '<section class="panel">' + empty('Hisobot uchun audit yo‘q', 'Yangi auditni bajaring yoki tashqi natijani import qiling.', canWrite() ? button('Import qilish', 'import') : '') + '</section>' : '') +
      (selected ? rpanels.jobPanel(data && data.job, model) + rpanels.copiesPanel(data, model) + rpanels.historyPanel(history, model) : '') +
      (S.reportSigning || data ? rpanels.signingPanel(S.reportSigning || (data && data.signing), isAdmin()) : '') +
      '<section class="panel runtime-report-notes"><h2>Natija qanday talqin qilinadi?</h2><div class="runtime-note-grid"><div><h3>Qamrov saqlanadi</h3><p>Yakunlangan, qisman, to‘xtatilgan va uzilgan auditlar o‘z holati bilan chiqariladi.</p></div><div><h3>Manba ko‘rsatiladi</h3><p>Mahalliy tarmoq auditi va import ma’lumotlari alohida manba sifatida belgilanadi.</p></div><div><h3>Dalilga tayangan baho</h3><p>Javob yo‘qligi yoki ruxsat cheklovi muvaffaqiyatli tekshiruv deb ko‘rsatilmaydi.</p></div></div></section>';
  }

  function settingsGeneral() {
    var s = S.settings;
    var editable = isAdmin();
    return '<section class="panel"><h2>Tashkilot va audit parametrlari</h2><p class="runtime-muted">Bu qiymatlar yangi audit oynasida tayyor holda chiqadi, ularni u yerda o‘zgartirish mumkin. Audit hech qachon o‘zi boshlanmaydi.</p><form data-real-form="settings"><fieldset' + (editable ? '' : ' disabled') + '>' +
      group('Tashkilot', field('Tashkilot nomi', 'organization', input('organization', s.organization || '', ' maxlength="160" required placeholder="Masalan: Markaziy bank filiali"'), 'Chap yuqori burchakda ko‘rinadi.')) +
      group('Yangi audit uchun odatdagi qiymatlar',
        '<div class="runtime-field-group">' + field('Boshlang‘ich audit doirasi · ixtiyoriy', 'defaultScope', input('defaultScope', s.scope || '', ' maxlength="4096" placeholder="Masalan: 192.168.10.0/24"'), 'Yangi audit oynasida shu doira avtomatik yoziladi.') + (editable ? netBox('defaultScope', false, 'Boshlang‘ich audit doirasi') : '') + '</div>' +
        field('Istisno manzillar · ixtiyoriy', 'defaultExclude', textarea('defaultExclude', Array.isArray(s.exclude) ? s.exclude.join('\n') : s.exclude || '', ' rows="2" maxlength="8192" placeholder="Masalan: 192.168.10.1"'), 'Har satrda bitta manzil yoki tarmoq. Ular doira ichida bo‘lsa ham tekshirilmaydi.') +
        field('TCP portlari', 'defaultPorts', input('defaultPorts', (s.ports || [22, 80, 443, 445, 3389, 5986, 8080, 8443]).join(', '), ' required maxlength="4096" data-port-field="1"'), 'Faqat shu portlar kuzatiladi. Tugmalar bilan tanlang yoki o‘zingiz yozing (1–65535).') + portChips('defaultPorts') +
        '<div class="runtime-form-grid runtime-form-grid-3">' +
        field('Javob kutish vaqti (ms)', 'defaultTimeout', input('defaultTimeout', s.timeoutMs || 500, ' type="number" min="100" max="10000" step="100" required'), '100–10000. Sekin tarmoqda oshiring.') +
        field('Bir vaqtdagi ulanishlar', 'defaultConcurrency', input('defaultConcurrency', s.concurrency || 16, ' type="number" min="1" max="64" required'), '1–64. Kam bo‘lsa, tarmoqqa yengilroq.') +
        field('Manzillar soni chegarasi', 'defaultMaxHosts', input('defaultMaxHosts', s.maxHosts || 4096, ' type="number" min="1" max="65536" required'), 'Doira shundan katta bo‘lsa, audit boshlanmaydi. Litsenziya limiti emas.') + '</div>') +
      group('Ko‘rinish', '<label class="runtime-check"><input type="checkbox" name="animationEnabled"' + (s.animationEnabled !== false ? ' checked' : '') + '><span>Interfeys animatsiyalari<small>Tizimda harakat kamaytirilgan bo‘lsa, animatsiyalar o‘chiriladi.</small></span></label>') + panels.generalPreferences(Object.assign({}, s, {language: uiLanguage()}), S.generalOptions) + localThemeNote() + formError() + '<div class="buttons"><button type="submit" class="primary">Sozlamalarni saqlash</button></div></fieldset></form>' + (!editable ? banner('Tashkilot sozlamalarini administrator o‘zgartiradi.') : '') + '</section>' + generalPanels() + '<section class="panel"><h2>Ulanish imkoniyatlari</h2><p class="runtime-muted">Bu kompyuterda qaysi tekshiruv turlari ishlashi mumkinligi. Bu ro‘yxat faqat ma’lumot uchun.</p>' + capabilityMarkup() + '</section>';
  }
  function capabilityMarkup() {
    var labels = {native: 'Desktop oynasi', network: 'TCP / HTTP / TLS kuzatuvi', encryptedStorage: 'Shifrlangan mahalliy baza', windows: 'Windows muhiti', winrm: 'Windows · WinRM HTTPS', ssh: 'Linux · SSH', ldap: 'Active Directory · LDAPS', ldaps: 'Active Directory · LDAPS', snmp: 'SNMPv3', onvif: 'ONVIF HTTPS', restconf: credentialKinds.restconf, vendorApis: 'Qurilma API modullari', nmap: 'Nmap import', discovery: 'Tarmoq kuzatuvi'};
    var keys = Object.keys(S.capabilities).filter(function (key) { return !['csrf', 'paths', 'secrets', 'demo', 'licenseEnforced'].includes(key); });
    if (!keys.length) return '<p class="runtime-muted">Xizmat imkoniyatlari haqida ma’lumot qaytarmadi.</p>';
    return '<div class="runtime-capabilities">' + keys.map(function (key) {
      var value = S.capabilities[key];
      var enabled = value === true || value && (value.available === true || value.enabled === true || value.supported === true);
      var label = typeof value === 'object' && value ? value.label || labels[key] || key : labels[key] || key;
      var reason = typeof value === 'object' && value ? value.reason || value.description || '' : typeof value === 'string' ? value : '';
      return '<div><strong>' + esc(label) + '</strong>' + status(enabled ? 'checked' : 'limited', {checked: 'Mavjud', limited: 'Cheklangan / mavjud emas'}) + (reason ? '<small>' + esc(reason) + '</small>' : '') + '</div>';
    }).join('') + '</div><p class="runtime-muted">Modul mavjudligi tekshiruv muvaffaqiyatini kafolatlamaydi. Qurilma, ruxsat va sertifikat cheklovlari har auditda alohida yoziladi.</p>';
  }
  function settingsVault() {
    if (!canWrite()) return '<section class="panel">' + empty('Hisoblar ombori', 'Ko‘ruvchi roli hisoblar omboriga kira olmaydi. Natijalar va hisobotlar boshqa bo‘limlarda ochiq.') + '</section>';
    return '<section class="panel"><div class="runtime-section-head"><div><h2>Hisoblar ombori</h2><p>Hisob ma’lumoti serverdagi shifrlangan omborda saqlanadi; faqat Domain Admin paroli standart holda omborga yozilmaydi va xotirada turadi. Maxfiy qiymatlar qayta ko‘rsatilmaydi.</p></div>' + (isAdmin() ? button(glyph('plus') + 'Hisob qo‘shish', 'new-credential', '', 'primary') : '') + '</div>' + table(['Nomi / protokol', 'Ruxsat etilgan doira', 'Hisob', 'Maxfiy qiymat', ''], S.vault.map(function (v) { return ['<strong>' + esc(v.name || credentialLabel(v)) + '</strong><small class="runtime-cell-note">' + esc(credentialLabel(v)) + (v.domainAdmin ? ' · Domain Admin' : '') + '</small>' + connectionNote(v), esc(Array.isArray(v.scopes) ? v.scopes.join(', ') : v.scope || '—'), esc(v.username || '—'), esc([passwordStorageLabel(v), v.hasPrivateKey ? 'Kalit saqlangan' : '', v.hasAuthKey ? 'Auth kaliti saqlangan' : '', v.hasPrivKey ? 'Privacy kaliti saqlangan' : ''].filter(Boolean).join(' · ') || 'Qiymat qaytarilmaydi'), isAdmin() ? (panels.canTest(v) ? button('Tekshirish', 'credential-test', attr('id', v.id), 'text-button') + ' ' : '') + button('O‘chirish', 'delete-credential', attr('id', v.id) + attr('name', v.name || credentialLabel(v)), 'text-button runtime-danger-text') : '—']; }), 'Hisob qo‘shilmagan. Hisobsiz audit faqat mavjud tarmoq kuzatuvlarini bajaradi.') + '</section>' + banner('Domain Admin ixtiyoriy va faqat LDAPS/AD hisobi uchun. Uning paroli standart holda faqat dastur xotirasida saqlanadi (taxminan 1 soat, audit tugagach o‘chiriladi) va diskka, snapshotga yoki eksportga yozilmaydi; shifrlangan omborda saqlash alohida tanlanadi. Huquq mavjudligi natijada tekshiriladi; hisobni kiritish boshqa protokollarga avtomatik administrator kirishini bermaydi.');
  }
  function settingsUsers() {
    if (!isAdmin()) return '<section class="panel">' + empty('Foydalanuvchilar boshqaruvi', 'Bu bo‘lim administrator uchun. Sizning rolingiz: ' + (roleNames[S.user.role] || S.user.role)) + '</section>';
    return '<section class="panel"><div class="runtime-section-head"><div><h2>Mahalliy foydalanuvchilar</h2><p>' + esc(roleHelp) + '</p></div>' + button(glyph('plus') + 'Foydalanuvchi', 'new-user', '', 'primary') + '</div>' + table(['Foydalanuvchi', 'Rol', 'Holat', 'Yaratilgan', ''], S.users.map(function (u) { return ['<strong>' + esc(u.username) + '</strong>', esc(roleNames[u.role] || u.role), status(u.disabled ? 'stopped' : 'checked', {stopped: 'Faolsiz', checked: 'Faol'}), esc(date(u.createdAt)), button('Boshqarish', 'edit-user', attr('id', u.id), 'text-button')]; }), 'Foydalanuvchilar ro‘yxati bo‘sh.') + '</section>';
  }
  function statusDocument(value, type) {
    if (!value) return '<p class="runtime-muted">Holat ma’lumoti olinmadi.</p>';
    var claims = value.payload || value.claims || {};
    var fields = type === 'license' ? [['Holat', value.status || (value.valid ? 'Tasdiqlangan' : 'Litsenziya kiritilmagan')], ['Tashkilot', value.organization || claims.organization], ['Amal qilish muddati', value.expiresAt || claims.expiresAt || claims.expires], ['Paket', value.edition || claims.edition], ['Qurilmaga bog‘langan', value.deviceBound === true ? 'Ha' : value.deviceBound === false ? 'Yo‘q' : null], ['Tekshiruv', value.reason || value.message]] : [['Holat', value.status || (value.installed ? 'O‘rnatilgan' : 'Paket kiritilmagan')], ['Versiya / ketma-ketlik', value.version || value.sequence || value.metadata && value.metadata.version], ['Manba', value.source || value.publisher], ['Zaiflik yozuvlari soni', value.advisoryCount != null ? value.advisoryCount : value.ruleCount != null ? value.ruleCount : value.rulesCount], ['Imzo', value.signatureVerified === true ? 'Tasdiqlangan' : value.configured === false ? 'Ishonchli ochiq kalit sozlanmagan' : null], ['Yangilangan', value.importedAt ? date(value.importedAt) : value.createdAt ? date(value.createdAt) : value.updatedAt], ['Tekshiruv', value.reason || value.message]];
    if (type === 'knowledge' && value.dataSchemaVersion) fields.push(['Ma’lumot sxemasi', value.dataSchemaVersion]);
    return '<dl class="runtime-kv">' + fields.filter(function (pair) { return pair[1] != null && pair[1] !== ''; }).map(function (pair) { return '<div><dt>' + esc(pair[0]) + '</dt><dd>' + esc(plain(str(pair[1]))) + '</dd></div>'; }).join('') + '</dl>';
  }
  var redistributionNames = {approved: 'Tarqatish tasdiqlangan', pending: 'Tarqatish tasdiqlanishi kutilmoqda', not_approved: 'Tarqatish tasdiqlanmagan (faqat ichki foydalanish)'};
  var nucleiStateNames = {ready: 'Tayyor', disabled: 'O‘chirilgan', not_configured: 'Yo‘l va xesh belgilanmagan', not_installed: 'Fayl topilmadi', unsafe_path: 'Xavfsiz bo‘lmagan joylashuv', hash_mismatch: 'Xesh mos emas', no_catalogue: 'Shablonlar yo‘q', unusable: 'Ishlamaydi'};
  function datasetRows(kn) {
    var sets = kn && kn.datasets || {};
    var rows = [['cvss', 'CVSS 3.1 va 4.0 ballari'], ['kev', 'CISA KEV (ekspluatatsiya qilinayotgani ma’lum zaifliklar)'], ['epss', 'FIRST EPSS (ekspluatatsiya ehtimoli)']];
    return rows.map(function (pair) {
      var info = sets[pair[0]];
      if (!info) return [esc(pair[1]), '—', 'Paketda yo‘q', '—', status('stopped', {stopped: 'Noma’lum'})];
      var version = info.catalogVersion || info.modelVersion;
      return [esc(pair[1]), esc(String(info.records)), esc(info.source) + (version ? '<small class="runtime-cell-note">Versiya ' + esc(version) + '</small>' : ''),
        esc(String(info.date || '').slice(0, 10)) + '<small class="runtime-cell-note">' + esc(info.ageDays) + ' kun oldin</small>',
        info.stale ? status('limited', {limited: 'Eskirgan (30 kundan eski)'}) : status('checked', {checked: 'Dolzarb'})];
    });
  }
  function knowledgeBasePanel(kn) {
    if (!kn || !kn.installed) return '';
    var age = kn.stale ? banner('Baza ' + kn.ageDays + ' kun oldin tayyorlangan (' + (kn.staleAfterDays || 30) + ' kundan eski). Yangi zaifliklar unda bo‘lmasligi mumkin; ishonchli manbadan yangi paket oling. Natijalar, baholar va hisobotlarda ma’lumot sanasi ko‘rsatiladi.') : '';
    var head = '<dl class="runtime-kv"><div><dt>Baza versiyasi va sanasi</dt><dd>Ketma-ketlik ' + esc(kn.sequence) + ' · ' + esc(String(kn.createdAt || '').slice(0, 10)) + '</dd></div><div><dt>Paket yoshi</dt><dd>' + esc(kn.ageDays) + ' kun ' + (kn.stale ? status('limited', {limited: 'Eskirgan'}) : status('checked', {checked: 'Dolzarb'})) + '</dd></div>' +
      '<div><dt>Yangilanish turi</dt><dd>' + esc(kn.updateType === 'delta' ? 'Delta (faqat o‘zgargan fayllar), bazasi ' + kn.baseSequence : 'To‘liq') + '</dd></div>' +
      '<div><dt>Nuclei shablonlari</dt><dd>' + esc(kn.nucleiTemplates != null ? kn.nucleiTemplates + ' ta ko‘rib chiqilgan shablon' : 'Paketda yo‘q') + '</dd></div></dl>';
    var datasets = table(['To‘plam', 'Yozuvlar', 'Manba', 'Sana', 'Holat'], datasetRows(kn), '');
    var sources = list(kn.sources).length ? '<h3>Ma’lumot manbalari va tarqatish shartlari</h3>' + table(['Manba', 'Olingan sana', 'Litsenziya', 'Tarqatish'], list(kn.sources).map(function (item) {
      return [esc(item.name) + '<small class="runtime-cell-note">' + esc(item.url) + '</small>', esc(String(item.retrievedAt || '').slice(0, 10)), esc(item.license), status(item.redistribution === 'approved' ? 'checked' : 'limited', {checked: redistributionNames.approved, limited: redistributionNames[item.redistribution] || item.redistribution})];
    }), '') : '';
    var rollback = isAdmin() && kn.hasPrevious ? '<div class="buttons">' + button('Oldingi bazaga qaytarish', 'knowledge-rollback') + '</div><p class="runtime-muted">Yangi paket o‘rnatilganda oldingisi zaxira sifatida saqlanadi. Qaytarishda ikkalasi qayta tekshiriladi va almashtiriladi; audit ishlayotganda mumkin emas.</p>' : '';
    return age + head + '<h3>Ma’lumot to‘plamlari</h3>' + datasets + sources + rollback;
  }
  // The stale-base threshold is an organisation setting: it is editable (and applies to the warning) whether or not a base is installed.
  function staleDaysForm(kn) {
    kn = kn || {};
    return '<form data-real-form="stale-days" class="runtime-inline-form"><fieldset' + (isAdmin() ? '' : ' disabled') + '>' + field('Baza eskirgan deb hisoblanadigan muddat (kun)', 'staleDays', input('staleDays', (kn.baseState && kn.baseState.staleAfterDays) || kn.staleAfterDays || (S.settings && S.settings.knowledgeStaleDays) || 30, ' type="number" min="1" max="365" step="1" required'), 'Baza sanasi shundan eski bo‘lsa, ilovada ogohlantirish chiqadi (Bosh sahifada «Navbatdagi ishlar»da, boshqa sahifalarda sarlavha ostida) va hisobotga yoziladi (1–365).') + formError() + (isAdmin() ? '<div class="buttons"><button type="submit" class="primary">Chegarani saqlash</button></div>' : '') + '</fieldset></form>';
  }
  function fixLabel(fix) { return esc(fix.provider) + ' · ' + esc(fix.release) + ' · ' + esc(fix.package) + ' ≥ ' + esc(fix.fixedVersion) + (fix.vendorAdvisory ? '<small class="runtime-cell-note">Xabarnoma ' + esc(fix.vendorAdvisory) + '</small>' : ''); }
  function knowledgeSearchPanel() {
    var result = S.knowledgeSearch;
    var form = '<form data-real-form="knowledge-search" class="runtime-search-form">' + field('CVE, mahsulot yoki CPE', 'knowledgeQuery', input('knowledgeQuery', result ? result.query : '', ' required minlength="2" maxlength="128" autocomplete="off" placeholder="Masalan: CVE-2024-12345, openssh yoki cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*"'), 'CVE raqami, mahsulot nomi (qismi ham bo‘ladi) yoki to‘liq CPE 2.3 nomi.') + formError() + '<div class="buttons"><button type="submit" class="primary">' + glyph('search') + 'Qidirish</button></div></form>';
    var out = '';
    if (result) {
      if (!result.base || result.base.installed === false || result.base.configured === false) out = banner(result.note || 'Oflayn bilim paketi o‘rnatilmagan.');
      else {
        var base = result.base;
        out = '<p class="runtime-muted">' + esc(result.total) + ' ta CVE topildi' + (result.truncated ? ' (dastlabki ' + esc(result.returned) + ' tasi ko‘rsatilgan; qidiruvni aniqlashtiring)' : '') + '. Baza: ketma-ketlik ' + esc(base.sequence) + ', ' + esc(String(base.createdAt || '').slice(0, 10)) + (base.stale ? ' — baza eskirgan' : '') + '.</p>' +
          (result.matches.length ? table(['CVE', 'Mahsulot', 'Manba', 'Vendor tuzatishi', 'Baholar'], result.matches.map(function (row) {
            return ['<strong class="mono runtime-id">' + esc(row.id) + '</strong>', esc(list(row.products).join(', ')), esc(list(row.sources).join(', ')), list(row.fixes).length ? list(row.fixes).map(fixLabel).join('<br>') : '—', candidateScores({scores: row.scores})];
          }), '') : empty('Mos yozuv topilmadi', 'O‘rnatilgan paketda bu so‘rovga mos yozuv yo‘q. Bu zaiflik yo‘qligini bildirmaydi.')) +
          (list(result.bindings).length ? '<h3>Inventar nomi → CPE bog‘lanishi</h3>' + table(['Inventar nomi', 'Turi', 'CPE yoki mahsulot'], list(result.bindings).map(function (row) {
            return [esc(row.product), esc(row.evidenceKind), esc(row.cpe || row.msrcProduct || '—') + (row.versionPrefix ? '<small class="runtime-cell-note">Versiya prefiksi ' + esc(row.versionPrefix) + '</small>' : '')];
          }), '') : '') + '<p class="runtime-muted">' + esc(result.note) + '</p>';
      }
    }
    return '<section class="panel"><div class="runtime-section-head"><div><h2>Bazadan qidirish</h2><p>O‘rnatilgan imzolangan paketdan CVE raqami, mahsulot yoki CPE nomi bo‘yicha qidiring. Natija faqat shu paketdagi yozuvlarni ko‘rsatadi.</p></div></div>' + form + '<div aria-live="polite">' + out + '</div></section>';
  }
  var vulnLevels = {confirmed: 'Tasdiqlangan', likely: 'Yuqori ehtimolli', tentative: 'Taxminiy', unverifiable: 'Tekshirib bo‘lmadi', false_positive: 'Soxta topilma'};
  var vulnLevelHelp = {confirmed: 'Sozlama yoki holat to‘g‘ridan-to‘g‘ri o‘qildi yoki ruxsatli xavfsiz tasdiqlash (V2) topdi.', likely: 'Ishlab chiqaruvchi tuzatma chegarasi va aniq build/paket dalili bor; amalda ishga tushishi tasdiqlanmagan.', tentative: 'Faqat versiya moslik yoki tasdiqlanmagan da’vo; qo‘lda tekshiring.', unverifiable: 'Dalil yetarli emas, kesilgan, yaroqsiz yoki dalillar bir-biriga zid.', false_positive: 'Operator sabab bilan «soxta topilma» deb belgilagan; dalillar saqlanadi.'};
  var retestNames = {closed: 'Yopildi: yangi dalil topilmani rad etdi', present: 'Topilma yana tasdiqlandi', insufficient: 'Dalil yetarli emas: topilma ochiq qoldi'};
  var vulnEventNames = {first_seen: 'Birinchi marta aniqlandi', seen: 'Yana aniqlandi', seen_again: 'Dalil yo‘qolgan davrdan keyin yana aniqlandi', reopened: 'Yopilganidan keyin qayta aniqlandi', closed: 'Yopildi', not_seen: 'Topilmadi, lekin tuzatilgani isbotlanmadi', retest: 'Qayta tekshirildi'};
  function confidenceChip(level, label) { return vulnLevels[level] ? '<span class="confidence-chip level-' + esc(level) + '" title="' + esc(vulnLevelHelp[level]) + '">' + esc(label || vulnLevels[level]) + '</span>' : ''; }
  function recordOf(snapshot, id) { return snapshot ? list(snapshot.vulnerabilities).find(function (r) { return list(r.findingIds).indexOf(id) !== -1 || r.workflowId === id || r.id === id; }) || null : null; }
  function shortHash(value) { return value ? String(value).slice(0, 12) + '…' : '—'; }
  function vulnerabilityPanel(record, auditId) {
    var c = record.confidence || {};
    var automatic = c.operatorMarked && c.automatic ? '<p class="runtime-muted">Dastlabki hisoblangan daraja: ' + confidenceChip(c.automatic.level) + ' ' + esc(c.automatic.reason) + '</p>' : '';
    var sources = table(['Dalil manbasi', 'Daraja', 'Dalil SHA-256', 'Qoida'], list(record.sources).map(function (src) {
      var detail = [src.product && (src.product + (src.version ? ' ' + src.version : '')), src.templateId && 'shablon ' + src.templateId, src.checkId, src.webPort && 'veb-port ' + src.webPort, src.method].filter(Boolean).join(' · ');
      return [esc(src.label) + (detail ? '<small class="runtime-cell-note">' + esc(detail) + '</small>' : '') + (src.duplicates ? '<small class="runtime-cell-note">' + esc(src.duplicates) + ' ta aynan takroriy dalil bir marta hisoblandi</small>' : ''), confidenceChip(src.level), '<span class="mono" title="' + esc(src.evidenceSha256 || 'SHA-256 yo‘q') + '">' + esc(shortHash(src.evidenceSha256)) + '</span>', '<span class="runtime-id">' + esc(src.rule) + '</span>'];
    }), 'Dalil manbasi yo‘q.');
    var context = record.context && Object.keys(record.context).length ? '<p class="runtime-muted">Qurilma konteksti: ' + esc(Object.keys(record.context).map(function (k) { return record.context[k]; }).join(' · ')) + '</p>' : '';
    var conflicts = list(record.contradictions).map(function (item) { return '<li>' + esc(item.text) + '</li>'; }).join('');
    var retests = list((record.workflow || {}).retests);
    var retestHtml = retests.length ? '<h3>Qayta tekshiruvlar</h3>' + table(['Vaqt', 'Operator', 'Natija', 'Yangi dalil'], retests.slice().reverse().map(function (r) {
      var hashes = list(r.sources).reduce(function (all, src) { return all.concat(list(src.evidenceSha256)); }, []);
      return [esc(String(r.at || '').slice(0, 16).replace('T', ' ')), esc(r.by), esc(retestNames[r.outcome] || r.outcome) + '<small class="runtime-cell-note">' + esc(r.reason) + '</small>', hashes.length ? hashes.map(function (h) { return '<span class="mono" title="' + esc(h) + '">' + esc(shortHash(h)) + '</span>'; }).join(' ') : '—'];
    }), '') : '';
    return '<h3>Ishonchlilik darajasi</h3><div class="runtime-confidence">' + confidenceChip(c.level) + '<span class="runtime-id">' + esc(c.rule) + '</span></div><p>' + esc(c.reason) + '</p>' + automatic +
      '<h3>Dalil manbalari</h3><p class="runtime-muted">' + esc(record.merge || '') + '</p>' + sources + context + (conflicts ? '<ul class="runtime-help-list">' + conflicts + '</ul>' : '') + retestHtml +
      '<h3>Zaiflik tarixi</h3><div id="vulnHistory" class="runtime-muted" data-record="' + esc(record.id) + '" data-asset="' + esc(record.assetId) + '">Tarix yuklanmoqda…</div>';
  }
  async function loadVulnHistory() {
    var box = el('vulnHistory');
    if (!box) return;
    try {
      var result = await api.get('/api/vulnerabilities?assetId=' + enc(box.dataset.asset));
      var item = list(result).find(function (row) { return row.id === box.dataset.record; });
      if (!el('vulnHistory')) return;
      if (!item) { box.textContent = 'Bu qurilma va zaiflik uchun boshqa audit yozuvi yo‘q.'; return; }
      var day = function (v) { return esc(String(v || '').slice(0, 10)); };
      var mark = item.falsePositive ? '<p class="runtime-muted">«Soxta topilma» belgisi: ' + esc(item.falsePositive.reason) + ' (' + esc(item.falsePositive.by) + ', ' + day(item.falsePositive.at) + ', audit ' + esc(item.falsePositive.auditId) + '). ' + (item.falsePositive.appliedToLatest ? '' : 'Keyingi auditlarga o‘zi qo‘llanmaydi' + (item.falsePositive.sameEvidenceAsLatest ? '; dalil o‘zgarmagan.' : '; dalil o‘zgargan.')) + '</p>' : '';
      box.className = '';
      box.innerHTML = '<dl class="runtime-kv"><div><dt>Birinchi aniqlangan</dt><dd>' + day(item.firstSeen.at) + ' · ' + esc(item.firstSeen.auditId) + '</dd></div><div><dt>Oxirgi aniqlangan</dt><dd>' + day(item.lastSeen.at) + ' · ' + esc(item.lastSeen.auditId) + '</dd></div><div><dt>Holat</dt><dd>' + esc({open: 'Ochiq', closed: 'Yangi dalil bilan yopilgan', reopened: 'Qayta ochilgan', not_seen: 'Topilmadi (tuzatilgani isbotlanmagan)'}[item.state] || item.state) + ' · ' + esc(item.seenCount) + ' marta aniqlangan, ' + esc(item.reopenedCount) + ' marta qayta ochilgan</dd></div></dl>' + mark +
        '<ol class="runtime-timeline">' + item.events.map(function (e) { return '<li><strong>' + esc(vulnEventNames[e.type] || e.type) + '</strong> · ' + day(e.at) + ' · ' + esc(e.auditId) + (e.reason ? '<small class="runtime-cell-note">' + esc(e.reason) + '</small>' : '') + '</li>'; }).join('') + '</ol>';
    } catch (error) { if (el('vulnHistory')) box.textContent = 'Tarixni yuklab bo‘lmadi: ' + error.message; }
  }
  // The base this audit was compared with (date measured at the audit start). The page-wide banner already says it when it is the same stale base.
  function auditBaseNote(snapshot) {
    var base = snapshot && snapshot.knowledgeBase, current = S.knowledge && S.knowledge.baseState;
    if (!base || !base.text || snapshot.source === 'import') return '';
    var warn = base.stale || base.state === 'unknown';
    if (warn && current && (current.stale || current.state === 'unknown') && current.text === base.text) return '';
    return banner('Bu natijadagi CVE bazasi: ' + base.text, warn ? 'warn' : '');
  }
  function staleBanner() {
    var base = S.knowledge && S.knowledge.baseState;
    return base && (base.stale || base.state === 'unknown') ? banner(base.text, 'warn') : '';
  }
  function activePermissions(items) { return list(items).filter(function (p) { return !p.revokedAt && new Date(p.expiresAt).getTime() > Date.now(); }); }
  function v2Group(show, prefix) {
    if (!show) return prefix === 'audit' ? '<p class="runtime-muted">Xavfsiz tasdiqlash (V2) bu auditda ishlatilmaydi: Nuclei Sozlamalarda yoqilmagan yoki tayyor emas. Qolgan tekshiruvlar faqat o‘qish bilan davom etadi.</p>' : '';
    var permits = activePermissions(S.v2permissions);
    var rows = [['', 'V2 ishlatilmaydi (faqat kuzatish va o‘qish)']].concat(permits.map(function (p) { return [p.id, p.documentRef + ' · ' + p.grantedBy + ' · ' + String(p.expiresAt).slice(0, 10) + ' gacha']; }));
    return group('3. Xavfsiz tasdiqlash (V2) · ixtiyoriy', '<p class="runtime-muted">V2 faqat oldindan ko‘rib chiqilgan, zarar yetkazmaydigan shablonni ishga tushiradi (faqat o‘qish so‘rovlari, ekspluatatsiya yo‘q) va faqat yozma ruxsat yozuvi hamda har safar sizning tasdig‘ingiz bilan. Tanlamasangiz, bu qadam o‘tkazib yuboriladi.</p>' +
      field('Yozma ruxsat yozuvi', prefix + 'V2Permission', select(prefix + 'V2Permission', rows, ''), permits.length ? 'Yozuv doirasi, istisnolari va muddati har bir qurilma uchun tekshiriladi.' : 'Faol ruxsat yozuvi yo‘q. Uni Sozlamalar → Bilim va litsenziya bo‘limida administrator kiritadi.') +
      '<label class="runtime-check"><input type="checkbox" name="' + prefix + 'V2Confirmed"><span>Yozma ruxsat hujjati mavjudligini va shu ishda V2 shablonlarini ishga tushirishni tasdiqlayman.</span></label>');
  }
  function v2Choice(fd) {
    var id = String(fd.get('auditV2Permission') || fd.get('retestV2Permission') || '');
    if (!id) return null;
    if (!fd.has('auditV2Confirmed') && !fd.has('retestV2Confirmed')) throw new Error('V2 uchun operator tasdig‘ini belgilang yoki V2 ruxsat yozuvini tanlamang.');
    return {permissionId: id, confirmed: true};
  }
  async function showRetest(auditId, wid, trigger) {
    var snapshot = S.snapshot && S.snapshot.auditId === auditId ? S.snapshot : await api.get('/api/audits/' + enc(auditId));
    var record = recordOf(snapshot, wid);
    if (!record) throw new Error('Yozuv topilmadi. Natijalarni yangilang.');
    var vault = [];
    try { vault = list(await api.get('/api/vault')); } catch (error) { vault = []; }
    var template = list(record.sources).some(function (src) { return src.rule === 'R-TEMPLATE' || src.rule === 'R-V2-SAFE-CHECK'; });
    if (template) { try { S.v2permissions = await api.get('/api/v2-permissions'); } catch (error) { S.v2permissions = null; } }
    var creds = vault.length ? '<details class="runtime-details"><summary>Hisob · hisob bilan o‘qiladigan topilmalar uchun</summary><p>Faqat shu qurilma doirasidagi hisob ishlatiladi.</p><div class="runtime-credential-choices">' + vault.map(function (v) { return '<label class="runtime-check"><input type="checkbox" name="credentialIds" value="' + esc(v.id) + '"' + (v.domainAdmin ? ' data-privileged="1"' : '') + '><span>' + esc(v.name || credentialLabel(v)) + '<small>' + esc(credentialLabel(v) + (v.domainAdmin ? ' · Domain Admin' : '') + ' · ' + (v.scope || (v.scopes || []).join(', '))) + '</small></span></label>'; }).join('') + '</div>' + reauthField(vault) + '</details>' : '';
    setDialog('Topilmani qayta tekshirish', '<p>Faqat shu qurilmadagi shu topilmani yaratgan tekshiruvlar qayta bajariladi: hech narsa o‘zgartirilmaydi, faqat o‘qiladi. Natija yangi dalil sifatida topilma tarixiga yoziladi; audit snapshoti o‘zgarmaydi. Topilma faqat yangi, yaroqli «o‘tdi» dalili bilan yopiladi; dalil yetarli bo‘lmasa, u ochiq qoladi.</p>' +
      '<p class="runtime-muted">Hamma topilma qayta tekshirilmaydi: tarmoq siyosati asosida hosil bo‘lgan topilmalar (masalan, NET-07), dastur, kamera yoki printer firmware’i bo‘yicha CVE nomzodlari va tekshiruvi aniq bog‘lanmagan yozuvlar alohida qayta tekshirilmaydi. Ular uchun yangi audit o‘tkazing; bunday urinish topilmani yopmaydi, faqat «dalil yetarli emas» deb yoziladi.</p>' +
      '<form data-real-form="retest"' + attr('audit-id', auditId) + attr('wid', wid) + '>' + group('1. Ruxsat', field('Ruxsat qachongacha amal qiladi', 'retestExpiry', input('retestExpiry', localInputDate(Date.now() + 3600000), ' type="datetime-local" required'), 'Shu kompyuterning mahalliy vaqti bilan.') +
        '<label class="runtime-check runtime-authorization"><input type="checkbox" name="retestConfirmed" required><span>Bu qurilmani qayta tekshirishga vakolatim borligini tasdiqlayman.</span></label>') + creds + v2Group(template, 'retest').replace('3. Xavfsiz', '2. Xavfsiz') +
      formError() + formButtons('Qayta tekshirish') + '</form>', false, trigger);
  }
  // SEC-08: a Domain Admin account is used only after the operator types their own password again; the password is sent once, with this request, and never kept.
  function reauthField(vault) {
    if (!list(vault).some(function (v) { return v.domainAdmin; })) return '';
    return field('Parolingiz · Domain Admin hisobi tanlansa kerak', 'reauthPassword', input('reauthPassword', '', ' type="password" autocomplete="current-password" maxlength="1024"'),
      'Domain Admin hisobi har safar o‘zingizning parolingiz bilan tasdiqlanadi. Parol saqlanmaydi va jurnalga yozilmaydi.');
  }
  function reauthProof(form, fd, payload) {
    var privileged = !!form.querySelector('input[name="credentialIds"][data-privileged]:checked');
    var password = String(fd.get('reauthPassword') || '');
    if (privileged && !password) throw new Error('Domain Admin hisobi uchun o‘z parolingizni kiriting.');
    if (privileged) payload.reauthentication = {password: password};
    return privileged;
  }
  function clearReauth() { var node = el('reauthPassword'); if (node) node.value = ''; }
  async function retestFinding(form) {
    var fd = new FormData(form), expiry = new Date(fd.get('retestExpiry'));
    if (!fd.has('retestConfirmed')) throw new Error('Qayta tekshirish uchun vakolatni tasdiqlang.');
    if (Number.isNaN(expiry.getTime()) || expiry.getTime() <= Date.now()) throw new Error('Ruxsat muddati kelajakdagi vaqt bo‘lishi kerak.');
    var payload = {authorization: {confirmed: true, expiresAt: expiry.toISOString()}, credentialIds: fd.getAll('credentialIds')};
    reauthProof(form, fd, payload);
    var v2 = v2Choice(fd);
    if (v2) payload.safeConfirmation = v2;
    var button = form.querySelector('button[type=submit]');
    if (button) { button.disabled = true; button.textContent = 'Tekshirilmoqda…'; }
    var result;
    try { result = await api.post('/api/audits/' + enc(form.dataset.auditId) + '/findings/' + enc(form.dataset.wid) + '/retest', payload); }
    catch (error) { clearReauth(); throw error; }
    finally { if (button && button.isConnected) { button.disabled = false; button.textContent = 'Qayta tekshirish'; } }
    var entry = result.retest;
    var hashes = list(entry.sources).reduce(function (all, src) { return all.concat(list(src.evidenceSha256)); }, []);
    setDialog('Qayta tekshiruv natijasi', '<div class="runtime-retest-result ' + esc(entry.outcome) + '"><strong>' + esc(retestNames[entry.outcome] || entry.outcome) + '</strong><p>' + esc(entry.reason) + '</p></div>' +
      (entry.identity ? '<p class="runtime-muted">Qurilma bir xilligi: ' + esc(entry.identity.text) + '</p>' : '') + (entry.networkRequests ? '' : '<p class="runtime-muted">Bu safar qurilmaga so‘rov yuborilmadi.</p>') +
      '<p class="runtime-muted">Yangi dalil: ' + (hashes.length ? hashes.map(function (h) { return '<span class="mono" title="' + esc(h) + '">' + esc(shortHash(h)) + '</span>'; }).join(' ') : 'yangi dalil olinmadi') + ' · yozuv SHA-256 <span class="mono" title="' + esc(entry.sha256) + '">' + esc(shortHash(entry.sha256)) + '</span>. Audit snapshoti o‘zgarmadi.</p><div class="buttons">' + button2('Yopish') + '</div>');
    await refreshOverview(); await refreshSelectedSnapshot();
  }
  function button2(label) { return '<button type="button" class="primary" data-real-action="close">' + esc(label) + '</button>'; }
  function v2Panel() {
    var items = list(S.v2permissions);
    var rows = items.map(function (p) {
      var state = p.revokedAt ? 'Bekor qilingan' : new Date(p.expiresAt).getTime() <= Date.now() ? 'Muddati tugagan' : 'Amalda';
      return [esc(p.documentRef) + '<small class="runtime-cell-note">' + esc(p.grantedBy) + '</small>', esc((p.scope || []).join(', ')) + (list(p.exclusions).length ? '<small class="runtime-cell-note">Istisno: ' + esc(p.exclusions.join(', ')) + '</small>' : ''), esc(String(p.expiresAt).slice(0, 16).replace('T', ' ')), status(state === 'Amalda' ? 'checked' : 'limited', {checked: state, limited: state}), isAdmin() && !p.revokedAt ? button('Bekor qilish', 'v2-revoke', attr('id', p.id), 'text-button') : ''];
    });
    var form = isAdmin() ? '<form data-real-form="v2-permission"><fieldset><div class="runtime-form-grid">' + field('Kim ruxsat bergan', 'v2GrantedBy', input('v2GrantedBy', '', ' required maxlength="200" placeholder="F.I.Sh., lavozim"'), 'Ruxsat bergan mas’ul shaxs.') +
      field('Hujjat raqami yoki havolasi', 'v2Document', input('v2Document', '', ' required maxlength="300" placeholder="Masalan: Buyruq № 12, 2026-12-01"'), 'Yozma ruxsat hujjati.') + '</div>' +
      field('Qurilmalar doirasi', 'v2Scope', textarea('v2Scope', '', ' required rows="2" maxlength="4096" placeholder="192.168.10.0/24"'), 'Hujjatda ko‘rsatilgan manzillar. Boshqa manzillarda V2 bajarilmaydi.') +
      field('Istisnolar · ixtiyoriy', 'v2Exclusions', textarea('v2Exclusions', '', ' rows="2" maxlength="4096"'), 'Doira ichida V2 bajarilmaydigan manzillar.') +
      field('Amal qilish muddati', 'v2Expiry', input('v2Expiry', localInputDate(Date.now() + 30 * 24 * 3600000), ' type="datetime-local" required'), 'Eng ko‘pi bilan 365 kun. Muddat tugagach V2 o‘z-o‘zidan to‘xtaydi.') +
      '<label class="runtime-check"><input type="checkbox" name="v2Confirmed" required><span>Yozma ruxsat hujjati mavjud va yuqoridagi ma’lumotlar unga mos ekanini tasdiqlayman.</span></label>' + formError() + '<div class="buttons"><button type="submit" class="primary">Ruxsat yozuvini saqlash</button></div></fieldset></form>' : banner('Ruxsat yozuvlarini administrator kiritadi.');
    return '<section class="panel"><div class="runtime-section-head"><div><h2>Xavfsiz tasdiqlash (V2) uchun yozma ruxsat</h2><p>V2 faqat shu yozuv bo‘lsa va operator har bir auditda tasdiqlasa ishlaydi: oldindan ko‘rib chiqilgan, zarar yetkazmaydigan tekshiruv, ekspluatatsiya yo‘q. Yozuv bo‘lmasa yoki muddati tugagan bo‘lsa, qadam sababi bilan o‘tkazib yuboriladi.</p></div></div>' + table(['Hujjat va mas’ul', 'Doira', 'Muddat', 'Holat', ''], rows, 'Ruxsat yozuvi kiritilmagan: V2 bajarilmaydi.') + form + '</section>';
  }
  async function saveV2Permission(form) {
    var fd = new FormData(form), expiry = new Date(fd.get('v2Expiry'));
    if (!fd.has('v2Confirmed')) throw new Error('Ruxsat hujjati mavjudligini tasdiqlang.');
    if (Number.isNaN(expiry.getTime()) || expiry.getTime() <= Date.now()) throw new Error('Muddat kelajakdagi vaqt bo‘lishi kerak.');
    await api.post('/api/v2-permissions', {grantedBy: String(fd.get('v2GrantedBy') || '').trim(), documentRef: String(fd.get('v2Document') || '').trim(), scope: splitScope(fd.get('v2Scope')), exclusions: splitScope(fd.get('v2Exclusions')), expiresAt: expiry.toISOString()});
    await loadSettingsTab('knowledge');
    notify('Yozma ruxsat yozuvi saqlandi.');
  }
  async function revokeV2(id) {
    await api.post('/api/v2-permissions/' + enc(id) + '/revoke', {});
    await loadSettingsTab('knowledge');
    notify('Ruxsat yozuvi bekor qilindi.');
  }
  async function saveStaleDays(form) {
    var days = Number(new FormData(form).get('staleDays'));
    if (!Number.isInteger(days) || days < 1 || days > 365) throw new Error('Chegara 1–365 kun oralig‘ida butun son bo‘lishi kerak.');
    S.settings = await api.put('/api/settings', {knowledgeStaleDays: days});
    await loadSettingsTab('knowledge');
    notify('CVE bazasi eskirish chegarasi saqlandi.');
  }
  function webServicesPanel(snapshot) {
    var view = snapshot && snapshot.webServices;
    if (!view || (!list(view.services).length && !list(view.notCovered).length)) return '';
    var rows = list(view.services).map(function (row) {
      var counts = row.checks || {};
      return [esc(row.device || row.ip) + '<small class="runtime-cell-note mono">' + esc(row.ip) + '</small>', esc(row.scheme.toUpperCase() + '/' + row.port) + (row.identified ? '' : '<small class="runtime-cell-note">Veb-xizmat tasdiqlanmagan</small>'),
        esc(['o‘tdi ' + (counts.pass || 0), 'topilma ' + (counts.finding || 0), 'kuzatildi ' + (counts.observed || 0), 'tekshirilmadi ' + (counts.notChecked || 0)].join(' · ')),
        list(row.records).map(function (r) { return confidenceChip(r.confidence) + ' ' + esc(r.issueId); }).join('<br>') || '—'];
    });
    return '<section class="panel"><div class="runtime-section-head"><div><h2>Ichki veb-xizmatlar</h2><p>Audit davomida tasdiqlangan veb-xizmatlar, ularning WEB-* tekshiruvlari va Nuclei nomzodlari bir joyda. Ro‘yxat qisqa bo‘lsa, bu hamma narsa tekshirilgani degani emas.</p></div></div>' + table(['Qurilma', 'Xizmat', 'WEB-* tekshiruvlari', 'Zaiflik yozuvlari'], rows, 'Bu auditda tasdiqlangan veb-xizmat yo‘q.') +
      '<h3>Qamrab olinmagan</h3><ul class="runtime-help-list">' + list(view.notCovered).map(function (t) { return '<li>' + esc(t) + '</li>'; }).join('') + '</ul></section>';
  }
  function nucleiPanel() {
    var n = S.nuclei;
    var settings = n && n.settings || {enabled: false, rateLimit: 5, concurrency: 2, timeoutSeconds: 120, requestTimeoutSeconds: 10, binaryPath: '', binarySha256: ''};
    var disabled = isAdmin() ? '' : ' disabled';
    var head = '<div class="runtime-section-head"><div><h2>Nuclei (ixtiyoriy)</h2><p>Nuclei — alohida o‘rnatiladigan tashqi dastur. ARKON uni yuklab olmaydi, o‘rnatmaydi va PATH dan qidirmaydi: administrator uning to‘liq yo‘lini va SHA-256 xeshini ko‘rsatsa, faqat shu fayl, xesh mos kelsagina ishlatiladi. Faqat imzolangan paketdagi ko‘rib chiqilgan shablonlar, faqat ruxsat etilgan doirada va faqat o‘qish uchun (GET/HEAD) so‘rovlar bilan. Natija topilma emas, CVE nomzodi sifatida yoziladi.</p></div></div>';
    if (!n) return '<section class="panel">' + head + '<p class="runtime-muted">Nuclei holati olinmadi.</p></section>';
    var state = '<dl class="runtime-kv"><div><dt>Holat</dt><dd>' + status(n.state === 'ready' ? 'checked' : 'limited', {checked: 'Tayyor', limited: nucleiStateNames[n.state] || n.state}) + ' ' + esc(n.message) + '</dd></div>' +
      '<div><dt>Nuclei versiyasi</dt><dd>' + esc(n.installed ? n.version || 'Aniqlanmadi' : 'O‘rnatilmagan') + '</dd></div>' +
      '<div><dt>Ko‘rib chiqilgan shablonlar</dt><dd>' + esc(String(n.templates || 0)) + '</dd></div></dl>';
    var form = '<form data-real-form="nuclei"><fieldset' + disabled + '>' +
      '<label class="runtime-check"><input type="checkbox" name="nucleiEnabled"' + (settings.enabled ? ' checked' : '') + '><span>Yangi auditlarda Nuclei shablonlarini ishlatish<small>Standart holda o‘chirilgan. Dastur o‘rnatilmagan bo‘lsa, audit xatosiz davom etadi va holat «Nuclei o‘rnatilmagan» deb yoziladi.</small></span></label>' +
      field('Nuclei faylining to‘liq yo‘li', 'nucleiPath', input('nucleiPath', settings.binaryPath || '', ' maxlength="1024" autocomplete="off" spellcheck="false" placeholder="C:\\Tools\\nuclei\\nuclei.exe yoki /opt/nuclei/nuclei"'), 'Mutlaq yo‘l. Boshqa foydalanuvchilar yoza oladigan fayl rad etiladi. Bo‘sh qoldirsangiz, Nuclei ishlatilmaydi.') +
      field('Faylning SHA-256 xeshi', 'nucleiHash', input('nucleiHash', settings.binarySha256 || '', ' maxlength="64" autocomplete="off" spellcheck="false" placeholder="64 ta kichik harfli o‘n oltilik belgi"'), 'Xeshni ishonchli manbadan oling. Fayl almashtirilgan bo‘lsa (xesh mos kelmasa), u ishga tushirilmaydi; xesh har bir skandan oldin qayta tekshiriladi.') +
      '<div class="runtime-form-grid runtime-form-grid-3">' +
      field('So‘rovlar tezligi (sekundiga)', 'nucleiRate', input('nucleiRate', settings.rateLimit, ' type="number" min="1" max="50" step="1" required'), '1–50. Kam bo‘lsa, qurilmaga yengilroq.') +
      field('Bir vaqtdagi shablonlar', 'nucleiConcurrency', input('nucleiConcurrency', settings.concurrency, ' type="number" min="1" max="10" step="1" required'), '1–10.') +
      field('Umumiy vaqt chegarasi (soniya)', 'nucleiTimeout', input('nucleiTimeout', settings.timeoutSeconds, ' type="number" min="10" max="900" step="1" required'), '10–900. Vaqt tugasa, Nuclei to‘xtatiladi.') +
      field('Bitta so‘rov vaqti (soniya)', 'nucleiRequestTimeout', input('nucleiRequestTimeout', settings.requestTimeoutSeconds, ' type="number" min="3" max="60" step="1" required'), '3–60.') + '</div>' +
      formError() + (isAdmin() ? '<div class="buttons"><button type="submit" class="primary">Nuclei sozlamalarini saqlash</button></div>' : '') + '</fieldset></form>' + (!isAdmin() ? banner('Nuclei sozlamalarini administrator o‘zgartiradi.') : '');
    return '<section class="panel">' + head + state + form + '</section>';
  }
  var softwarePhaseNames = {unconfirmed: 'qo‘llandi; yangi versiya hali tasdiqlanmagan', confirmed: 'qo‘llandi va tasdiqlandi', rolled_back: 'oldingi versiyaga qaytarilgan'};
  function softwarePanel() {
    if (!isAdmin()) return '';
    var info = S.software;
    if (!info) return '<section class="panel">' + banner('Dastur yangilanishi holati xizmatdan olinmadi.', 'error') + '</section>';
    var rows = [['Joriy versiya', info.currentVersion],
      ['Ishonchli kalit', info.trustConfigured ? 'Sozlangan: imzosi tekshirilgan paketlargina qabul qilinadi' : 'Sozlanmagan: dastur yangilanish paketlari qabul qilinmaydi'],
      ['Kutayotgan paket', info.pending ? 'Versiya ' + info.pending.version + ' · ketma-ketlik ' + info.pending.sequence + ' · dastur qayta ishga tushganda qo‘llanadi' : 'Yo‘q'],
      ['Oxirgi qo‘llangan yangilanish', info.applied ? 'Versiya ' + info.applied.version + ' · ' + (softwarePhaseNames[info.applied.phase] || info.applied.phase) : 'Yo‘q'],
      ['Oxirgi muvaffaqiyatsiz urinish', info.lastFailure ? info.lastFailure.reason : 'Yo‘q']];
    var actions = (info.frozen ? '' : button(glyph('download') + 'Yangilanish yuklash', 'software-import')) + (info.pending ? button('Kutayotganini bekor qilish', 'software-discard') : '') + (info.canRollback ? button('Oldingi versiyaga qaytarish', 'software-rollback') : '');
    return '<section class="panel"><div class="runtime-section-head"><div><h2>Dastur yangilanishi</h2><p>Imzolangan dastur paketi avval tekshiriladi, keyingi ishga tushirishda qo‘llanadi. Xato bo‘lsa yoki yangi versiya ishga tushmasa, oldingi versiya avtomatik tiklanadi. Ma’lumotlar bazasi va kalitlarga tegilmaydi.</p></div><div class="runtime-head-actions">' + actions + '</div></div>'
      + (info.frozen ? banner('Kompilyatsiya qilingan dastur joyida yangilanmaydi: yangi installerni ishga tushiring.') : '')
      + (info.restartRequired ? banner('O‘zgarish dastur qayta ishga tushirilganda kuchga kiradi.') : '')
      + '<dl class="runtime-kv">' + rows.map(function (pair) { return '<div><dt>' + esc(pair[0]) + '</dt><dd>' + esc(plain(str(pair[1]))) + '</dd></div>'; }).join('') + '</dl></section>';
  }
  function settingsKnowledge() {
    return '<section class="panel"><div class="runtime-section-head"><div><h2>Oflayn bilim bazasi</h2><p>Zaifliklar (CVE) bo‘yicha solishtirish uchun oflayn paket kerak: uni ishonchli manbadan oling (masalan, USB orqali) va «Paket yuklash»ni bosing. Paket bo‘lmasa, zaifliklar solishtirilmaydi; boshqa tekshiruvlar ishlayveradi. Imzo va sxema avtomatik tekshiriladi.</p></div>' + (isAdmin() ? button(glyph('download') + 'Paket yuklash', 'knowledge-import') : '') + '</div>' + statusDocument(S.knowledge, 'knowledge') + knowledgeBasePanel(S.knowledge) + staleDaysForm(S.knowledge) + '</section>' + softwarePanel() + knowledgeSearchPanel() + nucleiPanel() + v2Panel() + '<section class="panel"><div class="runtime-section-head"><div><h2>Litsenziya</h2><p>Fayldagi da’volar faqat kriptografik tekshiruvdan keyin qo‘llanadi.</p></div><div class="runtime-head-actions">' + (isAdmin() ? button(glyph('file') + 'So‘rov fayli', 'license-request') : '') + (isAdmin() ? button(glyph('download') + 'Litsenziya yuklash', 'license-import') : '') + '</div></div>' + panels.licensePanel(S.license) + '</section>';
  }
  // Policy and compliance form builders: pure functions without DOM access (covered by tests/policy-forms.test.mjs).
  var remediationLevels = ['Kritik', 'Yuqori', 'O‘rta', 'Past'];
  var policyThresholds = [
    ['windowsDefenderSignatureAgeMaxDays', 'Windows Defender bazasi ko‘pi bilan (kun)', 1, 3650, 'Antivirus bazasi shu kundan eski bo‘lsa, topilma chiqadi.'],
    ['linuxSshAuthTriesMax', 'SSH: kirish urinishlari ko‘pi bilan', 1, 65535, 'Linux serverda bir ulanishda ruxsat etilgan parol urinishlari.'],
    ['linuxSshLoginGraceMaxSeconds', 'SSH: kirish vaqti ko‘pi bilan (soniya)', 1, 2147483647, 'Foydalanuvchi kirishi uchun ajratilgan vaqt.'],
    ['adPasswordLengthMin', 'AD: parol uzunligi kamida', 1, 65535, 'Active Directory domenidagi eng qisqa parol.'],
    ['adPasswordHistoryMin', 'AD: parol tarixi kamida (ta parol)', 0, 65535, 'Qayta ishlatish mumkin bo‘lmagan eski parollar soni.'],
    ['adLockoutThresholdMax', 'AD: bloklash chegarasi ko‘pi bilan (urinish)', 1, 65535, 'Shu urinishdan keyin hisob bloklanishi kerak.'],
    ['webCertificateExpiryMinDays', 'Veb-sertifikat muddati kamida (kun)', 1, 3650, 'Veb-xizmat sertifikati tugashiga shundan kam kun qolsa, topilma chiqadi.'],
    ['webHstsMaxAgeMinDays', 'HSTS amal qilish muddati kamida (kun)', 1, 3650, 'Strict-Transport-Security max-age qiymati shundan qisqa bo‘lsa, topilma chiqadi.'],
    ['cameraRetentionMinDays', 'Kamera/NVR: saqlangan yozuvlar oralig‘i kamida (kun)', 1, 3650, 'ONVIF orqali o‘qilgan eng eski va eng yangi yozuv oralig‘i shundan qisqa bo‘lsa, topilma chiqadi.'],
    ['cameraAdminAccountsMax', 'Kamera/NVR: administrator hisoblari ko‘pi bilan', 1, 1000, 'ONVIF ro‘yxatidagi Administrator darajali hisoblar shundan ko‘p bo‘lsa, topilma chiqadi.']
  ];
  function buildPolicyDocument(base, values) {
    var doc = Object.assign({}, base || {}), days = Object.assign({}, doc.remediationDays), limits = Object.assign({}, doc.platformThresholds), notes = String(values.notes || '').trim();
    Object.keys(values.days || {}).forEach(function (level) { days[level] = Number(values.days[level]); });
    Object.keys(values.thresholds || {}).forEach(function (name) { var raw = String(values.thresholds[name] == null ? '' : values.thresholds[name]).trim(); if (raw === '') delete limits[name]; else limits[name] = Number(raw); });
    if (values.network) {
      doc.approvedInventory = parseApprovedInventory(values.network.approved);
      doc.serviceAllowlist = parseServiceAllowlist(values.network.services);
      doc.segmentation = parseSegmentation(values.network.zones, values.network.rules);
    }
    if (values.windows) {
      var windowsRules = parseWindowsPolicy(values.windows);
      if (Object.keys(windowsRules).length) doc.windowsPolicy = windowsRules; else delete doc.windowsPolicy;
    }
    if (values.linux) {
      var linuxRules = parseLinuxPolicy(values.linux);
      if (Object.keys(linuxRules).length) doc.linuxPolicy = linuxRules; else delete doc.linuxPolicy;
    }
    if (values.ad) {
      var adRules = parseAdPolicy(values.ad);
      if (Object.keys(adRules).length) doc.adPolicy = adRules; else delete doc.adPolicy;
    }
    doc.version = Number(values.version); doc.name = String(values.name || '').trim(); doc.remediationDays = days; doc.platformThresholds = limits;
    if (notes || Object.prototype.hasOwnProperty.call(doc, 'notes')) doc.notes = notes;
    return doc;
  }
  // Network policy text forms (NET-01, NET-07, NET-09). One line per entry; the service validates the final document again.
  var serviceCategories = [['default', 'Umumiy (boshqa turlar uchun)'], ['server', 'Server'], ['workstation', 'Ishchi stansiya'], ['network', 'Tarmoq qurilmasi'], ['camera', 'Kamera'], ['printer', 'Printer'], ['other', 'Noma’lum tur']];
  function policyLines(text) { return String(text == null ? '' : text).split(/\r?\n/).map(function (line) { return line.trim(); }).filter(Boolean); }
  function policyPorts(text, lineNo) {
    var ports = String(text || '').split(/[\s,;]+/).filter(Boolean).map(Number);
    if (!ports.length || ports.some(function (port) { return !Number.isInteger(port) || port < 1 || port > 65535; })) throw new Error(lineNo + '-qator: portlar 1–65535 oralig‘idagi sonlar bo‘lishi kerak (vergul bilan).');
    return Array.from(new Set(ports));
  }
  function parseApprovedInventory(text) {
    return policyLines(text).map(function (line, index) {
      var parts = line.split(/\s*;\s*/);
      if (parts.length > 4) throw new Error((index + 1) + '-qator: «IP; MAC; nom; mas’ul» shaklida yozing (MAC, nom va mas’ul ixtiyoriy).');
      var entry = {};
      if (parts[0]) entry.ip = parts[0];
      if (parts[1]) entry.mac = parts[1];
      if (parts[2]) entry.name = parts[2];
      if (parts[3]) entry.owner = parts[3];
      if (!entry.ip && !entry.mac) throw new Error((index + 1) + '-qator: IP yoki MAC manzil kerak.');
      return entry;
    });
  }
  function formatApprovedInventory(items) { return (Array.isArray(items) ? items : []).map(function (item) { return [item.ip || '', item.mac || '', item.name || '', item.owner || ''].join('; ').replace(/(;\s*)+$/, ''); }).join('\n'); }
  function parseServiceAllowlist(text) {
    var result = {}, known = serviceCategories.map(function (row) { return row[0]; });
    policyLines(text).forEach(function (line, index) {
      var at = line.indexOf(':'), key = line.slice(0, at).trim();
      if (at < 1 || known.indexOf(key) === -1) throw new Error((index + 1) + '-qator: «tur: port, port» shaklida yozing; turlar: ' + known.join(', ') + '.');
      var ports = policyPorts(line.slice(at + 1), index + 1);
      if (key === 'default') result.default = ports; else { result.byCategory = result.byCategory || {}; result.byCategory[key] = ports; }
    });
    return result;
  }
  function formatServiceAllowlist(value) {
    var rows = [], source = value && typeof value === 'object' ? value : {};
    if (Array.isArray(source.default)) rows.push('default: ' + source.default.join(', '));
    Object.keys(source.byCategory || {}).forEach(function (key) { rows.push(key + ': ' + source.byCategory[key].join(', ')); });
    return rows.join('\n');
  }
  function parseSegmentation(zonesText, rulesText) {
    var zones = policyLines(zonesText).map(function (line, index) {
      var at = line.indexOf(':');
      if (at < 1) throw new Error((index + 1) + '-qator (zonalar): «nom: 10.1.0.0/24, 10.1.1.0/24» shaklida yozing.');
      return {name: line.slice(0, at).trim(), cidrs: line.slice(at + 1).split(/[\s,;]+/).filter(Boolean)};
    });
    var forbidden = policyLines(rulesText).map(function (line, index) {
      var match = /^(.+?)\s*->\s*(.+?)\s*:\s*(.+)$/.exec(line);
      if (!match) throw new Error((index + 1) + '-qator (taqiqlar): «zona -> zona: port, port» shaklida yozing.');
      return {from: match[1], to: match[2], ports: policyPorts(match[3], index + 1)};
    });
    return zones.length || forbidden.length ? {zones: zones, forbidden: forbidden} : {};
  }
  function formatZones(value) { return list(value && value.zones).map(function (zone) { return zone.name + ': ' + list(zone.cidrs).join(', '); }).join('\n'); }
  function formatForbidden(value) { return list(value && value.forbidden).map(function (rule) { return rule.from + ' -> ' + rule.to + ': ' + list(rule.ports).join(', '); }).join('\n'); }
  // Windows policy text forms (WIN-04, WIN-11, WIN-12, WIN-13). One entry per line; empty fields mean the control is not judged.
  var windowsListFields = [
    ['deniedSoftware', 'Windows: taqiqlangan dasturlar', 'Taqiqlangan dastur topilsa, «O‘rta» topilma chiqadi. Dastur olib tashlanmaydi.'],
    ['allowedSoftware', 'Windows: ruxsat etilgan dasturlar', 'Bu ro‘yxat to‘ldirilsa, unda yo‘q dastur «Past» topilma bo‘ladi.'],
    ['specialSoftware', 'Windows: alohida ruxsat berilgan dasturlar', 'Faqat bitta qurilma uchun istisno: «Dastur@qurilma nomi yoki IP».'],
    ['allowedAdministrators', 'Lokal administratorlar guruhida ruxsat etilgan hisoblar', 'Hisob nomi, «DOMEN\\nom» yoki SID. Faqat «nom» yozilsa, har qanday domen yoki kompyuterdagi shu nomli hisob ruxsat etilgan hisoblanadi; aniq bo‘lishi uchun «DOMEN\\nom» yoki SID yozing. Ro‘yxatdan tashqari a’zo topilma bo‘ladi.']
  ];
  var windowsNumberFields = [
    ['inactiveAccountDays', 'Lokal hisob faolsizligi ko‘pi bilan (kun)', 1, 3650, 'Yoqilgan lokal hisob shundan uzoq kirmagan bo‘lsa, topilma chiqadi.'],
    ['passwordMinLength', 'Lokal parol uzunligi kamida', 1, 128, 'Offlayn yuklangan secedit ma’lumotiga qo‘llanadi.'],
    ['passwordMaxAgeDays', 'Lokal parol amal qilish muddati ko‘pi bilan (kun)', 1, 999, 'Parolning amal qilish muddati sozlamasi shundan uzun yoki cheksiz bo‘lsa, topilma chiqadi.'],
    ['passwordHistoryMin', 'Lokal parol tarixi kamida (ta parol)', 0, 24, 'Qayta ishlatib bo‘lmaydigan eski parollar soni.'],
    ['lockoutThresholdMax', 'Lokal bloklash chegarasi ko‘pi bilan (urinish)', 1, 999, 'Shu urinishdan keyin hisob bloklanishi kerak.']
  ];
  // Windows hardening criteria (WIN-19 ... WIN-32). Without a value the control stays "kuzatildi"; it never passes for want of a rule.
  // List rows: field, label, hint, most entries, longest entry (the same limits the service enforces).
  var windowsHardeningListFields = [
    ['forbiddenServices', 'Windows: taqiqlangan xizmatlar', 'Xizmat nomi, har qatorda bitta (masalan, RemoteRegistry). Ishlayotgan yoki yoqilgan xizmat topilsa, topilma chiqadi. Xizmat to‘xtatilmaydi.', 200, 128],
    ['allowedServices', 'Windows: ruxsat etilgan xizmatlar (istisno)', 'Imzolangan xavfli xizmatlar ro‘yxatida bo‘lsa ham, bu yerdagi xizmat topilma bermaydi.', 200, 128],
    ['allowedAutoruns', 'Windows: ruxsat etilgan avtomatik ishga tushuvchi dasturlar', 'Dastur yo‘li yoki nomi, har qatorda bitta. Oxiridagi «*» shu matn bilan boshlanadigan hammasini bildiradi. Ro‘yxatdan tashqari dastur kuzatiladi.', 500, 260],
    ['allowedScheduledTasks', 'Windows: ruxsat etilgan rejalashtirilgan vazifalar', 'Vazifa yo‘li, masalan «\\Vendor\\Backup». Oxiridagi «*» shu matn bilan boshlanadigan hammasini bildiradi.', 500, 260],
    ['requiredGpos', 'Windows: qo‘llanishi shart bo‘lgan GPO', 'GPO nomi, har qatorda bitta. Offlayn gpresult XML ma’lumotida shu nomli qo‘llangan GPO bo‘lmasa, topilma chiqadi.', 200, 128],
    ['requiredAuditSettings', 'Windows: talab qilingan audit sozlamalari', 'Har qatorda «Kichik toifa=Success», «Kichik toifa=Failure» yoki «Kichik toifa=Success and Failure». Offlayn auditpol zaxira faylidagi qiymat bilan solishtiriladi.', 100, 128]
  ];
  var windowsHardeningNumberFields = [
    ['screenLockMaxSeconds', 'Ekran bloklash muddati ko‘pi bilan (soniya)', 30, 86400, 'Foydalanuvchi harakatsiz qolgach, ekran shundan oldin bloklanishi kerak.'],
    ['securityLogMinMB', 'Security jurnali hajmi kamida (MB)', 1, 4096, 'Jurnal chegarasi shundan kichik bo‘lsa, topilma chiqadi. Jurnal mazmuni o‘qilmaydi.'],
    ['backupMaxAgeDays', 'Oxirgi zaxira ko‘pi bilan (kun)', 1, 365, 'Offlayn zaxira ma’lumotidagi oxirgi nusxa shundan eski bo‘lsa, topilma chiqadi.']
  ];
  var windowsHardeningFlags = [
    ['tpmRequired', 'TPM talab qilinadi', 'Belgi qo‘yilsa, TPM yo‘q, o‘chiq yoki faollashtirilmagan bo‘lsa, topilma chiqadi.'],
    ['credentialGuardRequired', 'Credential Guard talab qilinadi', 'Belgi qo‘yilsa, Credential Guard ishlamayotgan bo‘lsa, topilma chiqadi.']
  ];
  var windowsUsbChoices = [['', 'Baholanmaydi'], ['block', 'USB saqlash qurilmalari bloklangan bo‘lishi shart'], ['readOnly', 'Bloklangan yoki faqat o‘qish rejimida bo‘lsa yetarli']];
  var windowsAuditSetting = /^.+=\s*(success|failure|success and failure)\s*$/i;
  function parseWindowsPolicy(values) {
    var result = {}, source = values || {};
    windowsListFields.concat(windowsHardeningListFields).forEach(function (rule) {
      var entries = policyLines(source[rule[0]]), seen = {}, longest = rule[4] || 128;
      if (rule[3] && entries.length > rule[3]) throw new Error(rule[1] + ': ko‘pi bilan ' + rule[3] + ' ta qator yozish mumkin.');
      entries.forEach(function (entry, index) {
        var folded = entry.toLocaleLowerCase();
        if (entry.length > longest) throw new Error(rule[1] + ', ' + (index + 1) + '-qator: ' + longest + ' belgidan oshmasin.');
        if (rule[0] === 'specialSoftware' && !/^[^@]+@[^@]+$/.test(entry)) throw new Error(rule[1] + ', ' + (index + 1) + '-qator: «Dastur@qurilma» shaklida yozing, masalan «Notepad++@10.1.0.5».');
        if (rule[0] === 'requiredAuditSettings' && !windowsAuditSetting.test(entry)) throw new Error(rule[1] + ', ' + (index + 1) + '-qator: «Kichik toifa=Success», «Kichik toifa=Failure» yoki «Kichik toifa=Success and Failure» shaklida yozing.');
        if (seen[folded]) throw new Error(rule[1] + ', ' + (index + 1) + '-qator: bu yozuv takrorlangan.');
        seen[folded] = 1;
      });
      if (entries.length) result[rule[0]] = entries;
    });
    windowsNumberFields.concat(windowsHardeningNumberFields).forEach(function (rule) {
      var raw = String(source[rule[0]] == null ? '' : source[rule[0]]).trim();
      if (raw === '') return;
      var number = Number(raw);
      if (!/^\d+$/.test(raw) || !Number.isInteger(number) || number < rule[2] || number > rule[3]) throw new Error(rule[1] + ': ' + rule[2] + '–' + rule[3] + ' oralig‘idagi butun son kiriting.');
      result[rule[0]] = number;
    });
    if (source.passwordComplexityRequired === true) result.passwordComplexityRequired = true;
    windowsHardeningFlags.forEach(function (rule) { if (source[rule[0]] === true) result[rule[0]] = true; });
    var usb = String(source.usbStoragePolicy == null ? '' : source.usbStoragePolicy).trim();
    if (usb !== '') {
      if (usb !== 'block' && usb !== 'readOnly') throw new Error('USB saqlash qurilmalari siyosati: ro‘yxatdagi variantlardan birini tanlang.');
      result.usbStoragePolicy = usb;
    }
    return result;
  }
  function formatWindowsList(value) { return (Array.isArray(value) ? value : []).join('\n'); }
  // Linux policy text forms (LNX-07, LNX-10, LNX-11, LNX-13, LNX-14, LNX-16, LNX-18, LNX-19, LNX-20). Same limits as the service;
  // an empty field means the control is only observed, never passed for want of a rule.
  // List rows: field, label, hint, most entries.
  var linuxListFields = [
    ['allowedSudoUsers', 'Linux: to‘liq sudo huquqi mumkin bo‘lgan hisoblar', 'Hisob nomi, har qatorda bitta. «root» doim ruxsat etilgan. Boshqa hisob to‘liq sudo huquqiga ega bo‘lsa, topilma chiqadi. Hech narsa o‘zgartirilmaydi.', 200],
    ['forbiddenServices', 'Linux: taqiqlangan xizmatlar', 'Xizmat nomi, har qatorda bitta (masalan, telnet yoki rsh). Faqat systemd xizmatlari (.service) tekshiriladi; .socket kabi birliklar yozilmaydi. Oxiridagi «*» shu matn bilan boshlanadigan hammasini bildiradi. Ishlayotgan yoki yoqilgan xizmat topilsa, topilma chiqadi. Xizmat to‘xtatilmaydi.', 200],
    ['allowedServices', 'Linux: ruxsat etilgan xizmatlar', 'Bu ro‘yxat to‘ldirilsa, unda yo‘q har bir xizmat «Past» topilma bo‘ladi. Xizmat nomi (masalan, ssh), har qatorda bitta; oxiridagi «*» prefiksni bildiradi. Faqat .service birliklari tekshiriladi.', 500],
    ['allowedTimeServers', 'Linux: ruxsat etilgan vaqt serverlari', 'Server nomi yoki IP, har qatorda bitta. Sozlamada yozilgan boshqa vaqt manbai topilma bo‘ladi.', 50],
    ['allowedPrivilegedContainers', 'Linux: imtiyozli ishlashi mumkin bo‘lgan konteynerlar', 'Konteyner nomi, har qatorda bitta. Boshqa imtiyozli konteyner topilma bo‘ladi. Konteyner to‘xtatilmaydi.', 200]
  ];
  var linuxNumberFields = [
    ['passwordMinLength', 'Linux: parol uzunligi kamida', 1, 128, 'Parol sifati sozlamasidagi eng kam uzunlik shundan kichik bo‘lsa, topilma chiqadi.'],
    ['passwordMaxAgeDays', 'Linux: parol amal qilish muddati ko‘pi bilan (kun)', 1, 999, 'Parol muddati sozlamasi shundan uzun yoki cheksiz bo‘lsa, topilma chiqadi.'],
    ['passwordHistoryMin', 'Linux: parol tarixi kamida (ta parol)', 0, 24, 'Qayta ishlatib bo‘lmaydigan eski parollar soni.'],
    ['lockoutThresholdMax', 'Linux: bloklash chegarasi ko‘pi bilan (urinish)', 1, 999, 'Shu urinishdan keyin hisob bloklanishi kerak.'],
    ['backupMaxAgeDays', 'Linux: oxirgi zaxira ko‘pi bilan (kun)', 1, 365, 'Faqat offlayn yuklangan zaxira ma’lumotiga qo‘llanadi: oxirgi nusxa shundan eski bo‘lsa, topilma chiqadi.']
  ];
  var linuxFlags = [
    ['diskEncryptionRequired', 'Disk shifrlash talab qilinadi', 'Belgi qo‘yilsa, shifrlanmagan ma’lumot disklari topilma bo‘ladi.'],
    ['auditdRequired', 'auditd talab qilinadi', 'Belgi qo‘yilsa, auditd ishlamayotgan bo‘lsa, topilma chiqadi.'],
    ['remoteLoggingRequired', 'Jurnalni uzoq serverga yuborish talab qilinadi', 'Belgi qo‘yilsa, rsyslog uzoq serverga yubormayotgan bo‘lsa, topilma chiqadi.']
  ];
  function parseLinuxPolicy(values) {
    var result = {}, source = values || {};
    linuxListFields.forEach(function (rule) {
      var entries = policyLines(source[rule[0]]), seen = {};
      if (entries.length > rule[3]) throw new Error(rule[1] + ': ko‘pi bilan ' + rule[3] + ' ta qator yozish mumkin.');
      entries.forEach(function (entry, index) {
        var folded = entry.toLocaleLowerCase();
        if (entry.length > 128) throw new Error(rule[1] + ', ' + (index + 1) + '-qator: 128 belgidan oshmasin.');
        if (/[\\|]/.test(entry)) throw new Error(rule[1] + ', ' + (index + 1) + '-qator: «\\» va «|» belgilarini ishlatmang.');
        if ((rule[0] === 'forbiddenServices' || rule[0] === 'allowedServices') && /\.(socket|timer|target|path|mount|automount|slice|scope|swap|device)\*?$/i.test(entry)) throw new Error(rule[1] + ', ' + (index + 1) + '-qator: faqat xizmat nomini yozing (masalan, telnet); .socket, .timer kabi birliklar o‘qilmaydi, shuning uchun tekshirib bo‘lmaydi.');
        if (seen[folded]) throw new Error(rule[1] + ', ' + (index + 1) + '-qator: bu yozuv takrorlangan.');
        seen[folded] = 1;
      });
      if (entries.length) result[rule[0]] = entries;
    });
    linuxNumberFields.forEach(function (rule) {
      var raw = String(source[rule[0]] == null ? '' : source[rule[0]]).trim();
      if (raw === '') return;
      var number = Number(raw);
      if (!/^\d+$/.test(raw) || !Number.isInteger(number) || number < rule[2] || number > rule[3]) throw new Error(rule[1] + ': ' + rule[2] + '–' + rule[3] + ' oralig‘idagi butun son kiriting.');
      result[rule[0]] = number;
    });
    linuxFlags.forEach(function (rule) { if (source[rule[0]] === true) result[rule[0]] = true; });
    return result;
  }
  // Active Directory policy text forms (AD-002, AD-003, AD-006, AD-011 ... AD-018, AD-021, AD-023, AD-024). Same limits as the service;
  // an empty field means the control is only observed, never passed for want of a rule. A privileged-group list can be empty on purpose
  // (nobody approved): that is the separate "hech kimga" check box, so an empty text field never means "approve nobody" by accident.
  var adLevelChoices = [['', 'Baholanmaydi'], ['2', 'Windows Server 2003'], ['3', 'Windows Server 2008'], ['4', 'Windows Server 2008 R2'], ['5', 'Windows Server 2012'], ['6', 'Windows Server 2012 R2'], ['7', 'Windows Server 2016'], ['10', 'Windows Server 2025']];
  var adLevelFields = [
    ['minDomainLevel', 'AD: domen funksional darajasi kamida', 'Domen darajasi tanlanganidan past bo‘lsa, topilma chiqadi. Audit darajani o‘zgartirmaydi.'],
    ['minForestLevel', 'AD: forest funksional darajasi kamida', 'Forest darajasi tanlanganidan past bo‘lsa, topilma chiqadi.']
  ];
  // List rows: field, label, hint, most entries (every entry is plain text of at most 256 characters).
  var adListFields = [
    ['approvedDomainControllers', 'AD: tasdiqlangan domen kontrollerlari', 'DNS yoki qisqa nom, har qatorda bitta (masalan, dc01). Ro‘yxatda yo‘q kontroller topilma bo‘ladi.', 200],
    ['approvedTrusts', 'AD: tasdiqlangan trustlar', 'Sherik domen nomi yoki NetBIOS nomi, har qatorda bitta. Forest ichidagi trustlar tekshirilmaydi; ro‘yxatda yo‘q boshqa trust topilma bo‘ladi.', 200],
    ['approvedDelegates', 'AD: OU huquqi delegatsiya qilingan tasdiqlangan hisoblar', 'Hisob yoki guruh nomi yoki SID, har qatorda bitta. Ro‘yxatda yo‘q hisobga berilgan OU huquqi topilma bo‘ladi.', 500],
    ['requiredGpos', 'AD: majburiy GPO lar (nomi)', 'Guruh siyosati obyektining nomi, har qatorda bitta. Ro‘yxatdagi GPO katalogda yo‘q, hech qayerga ulanmagan yoki o‘chirilgan bo‘lsa, topilma chiqadi. GPO ichidagi sozlama faqat import qilingan GptTmpl.inf va Registry.pol matnidan o‘qiladi (SYSVOL o‘qilmaydi).', 200]
  ];
  var adPrivilegedFields = [
    ['domainAdmins', 'Domain Admins guruhida ruxsat etilgan hisoblar', 'Hisob nomi, «DOMEN\\nom» yoki SID. Ichma-ich guruh orqali kirgan hisoblar ham shu ro‘yxat bilan solishtiriladi.'],
    ['enterpriseAdmins', 'Enterprise Admins guruhida ruxsat etilgan hisoblar', 'Odatda bu guruh bo‘sh bo‘ladi: shunda pastdagi «hech kimga» belgisini qo‘ying.'],
    ['schemaAdmins', 'Schema Admins guruhida ruxsat etilgan hisoblar', 'Odatda bu guruh bo‘sh bo‘ladi: shunda pastdagi «hech kimga» belgisini qo‘ying.'],
    ['builtin', 'Administrators va operator guruhlarida ruxsat etilgan hisoblar', 'Administrators, Account/Server/Print/Backup Operators va Group Policy Creator Owners uchun.'],
    ['any', 'Boshqa imtiyozli guruhlar uchun umumiy ro‘yxat', 'DnsAdmins, Key Admins va Enterprise Key Admins uchun yagona ro‘yxat; boshqa guruhlarda o‘z ro‘yxati bo‘lmasa shu ro‘yxat ishlatiladi.']
  ];
  var adEdgeDays = [30, 45, 60, 90, 120, 180, 270, 365, 730];
  var adEdgeFields = [
    ['inactiveUserDays', 'AD: faol bo‘lmagan foydalanuvchi (kun)', 'Yoqilgan hisob shuncha kundan beri kirmagan bo‘lsa, topilma chiqadi. lastLogonTimestamp 14 kungacha kechikadi, shuning uchun 30 kundan kam tanlanmaydi.'],
    ['inactiveComputerDays', 'AD: faol bo‘lmagan kompyuter hisobi (kun)', 'Yoqilgan kompyuter hisobi shuncha kundan beri parolini yangilamagan yoki kirmagan bo‘lsa, topilma chiqadi.']
  ];
  var adNumberFields = [
    ['inactiveAdminDays', 'AD: faol bo‘lmagan administrator (kun)', 30, 3650, 'Yoqilgan imtiyozli hisob shuncha kundan beri kirmagan bo‘lsa, topilma chiqadi.'],
    ['maxPrivilegedAccounts', 'AD: imtiyozli hisoblar soni ko‘pi bilan', 1, 10000, 'Imtiyozli guruhlardagi hisoblar (ichma-ich a’zolar bilan) shundan ko‘p bo‘lsa, topilma chiqadi.'],
    ['maxPasswordAgeDays', 'AD: parolning eng uzun amal qilish muddati (kun)', 1, 3650, 'Domen yoki PSO da muddat undan uzun yoki «hech qachon tugamaydi» bo‘lsa, topilma chiqadi.'],
    ['minPasswordAgeDays', 'AD: parolning eng qisqa amal qilish muddati (kun)', 1, 998, 'Eng qisqa muddat 0 (cheklov yo‘q) yoki bundan kam bo‘lsa, topilma chiqadi.'],
    ['lockoutDurationMinutes', 'AD: hisobni bloklash muddati kamida (daqiqa)', 1, 99999, 'Blok muddati bundan qisqa bo‘lsa, topilma chiqadi; faqat administrator ochadigan blok mezonga mos.'],
    ['krbtgtMaxAgeDays', 'AD: krbtgt parolining eng katta yoshi (kun)', 30, 3650, 'krbtgt paroli shundan eski bo‘lsa, topilma chiqadi. Hech qanday Kerberos bileti so‘ralmaydi.'],
    ['lmCompatibilityMin', 'AD: LmCompatibilityLevel kamida (0–5)', 0, 5, 'Kontrollerda LmCompatibilityLevel bundan past bo‘lsa, topilma chiqadi.'],
    ['lapsCoverageMinPercent', 'AD: LAPS qamrovi kamida (%)', 1, 100, 'Faol Windows kompyuterlarning shundan kami LAPS muddat atributiga ega bo‘lsa, topilma chiqadi. Parol atributlari o‘qilmaydi.']
  ];
  function adEntries(label, text, limit) {
    var rows = policyLines(text), seen = {};
    if (rows.length > limit) throw new Error(label + ': ko‘pi bilan ' + limit + ' ta qator yozish mumkin.');
    rows.forEach(function (entry, index) {
      var folded = entry.toLocaleLowerCase();
      if (entry.length > 256) throw new Error(label + ', ' + (index + 1) + '-qator: 256 belgidan oshmasin.');
      if (/[\u0000-\u001f\u007f]/.test(entry)) throw new Error(label + ', ' + (index + 1) + '-qator: faqat oddiy matn yozing (boshqaruv belgilarisiz).');
      if (seen[folded]) throw new Error(label + ', ' + (index + 1) + '-qator: bu yozuv takrorlangan.');
      seen[folded] = 1;
    });
    return rows;
  }
  function parseAdPolicy(values) {
    var result = {}, source = values || {}, priv = {};
    adListFields.forEach(function (rule) {
      var rows = adEntries(rule[1], source[rule[0]], rule[3]);
      if (rows.length) result[rule[0]] = rows;
    });
    adPrivilegedFields.forEach(function (rule) {
      var rows = adEntries(rule[1], (source.priv || {})[rule[0]], 500), none = (source.privNone || {})[rule[0]] === true;
      if (rows.length && none) throw new Error(rule[1] + ': ro‘yxat yozilgan bo‘lsa, «hech kimga ruxsat berilmagan» belgisini olib tashlang.');
      if (rows.length) priv[rule[0]] = rows; else if (none) priv[rule[0]] = [];
    });
    if (Object.keys(priv).length) result.approvedPrivileged = priv;
    adLevelFields.forEach(function (rule) {
      var raw = String(source[rule[0]] == null ? '' : source[rule[0]]).trim();
      if (raw === '') return;
      var number = Number(raw);
      if (!/^\d+$/.test(raw) || number > 10) throw new Error(rule[1] + ': 0–10 oralig‘idagi daraja tanlang.');
      result[rule[0]] = number;
    });
    adEdgeFields.forEach(function (rule) {
      var raw = String(source[rule[0]] == null ? '' : source[rule[0]]).trim();
      if (raw === '') return;
      var number = Number(raw);
      if (!/^\d+$/.test(raw) || adEdgeDays.indexOf(number) === -1) throw new Error(rule[1] + ': ro‘yxatdagi qiymatlardan birini tanlang (' + adEdgeDays.join(', ') + ').');
      result[rule[0]] = number;
    });
    adNumberFields.forEach(function (rule) {
      var raw = String(source[rule[0]] == null ? '' : source[rule[0]]).trim();
      if (raw === '') return;
      var number = Number(raw);
      if (!/^\d+$/.test(raw) || !Number.isInteger(number) || number < rule[2] || number > rule[3]) throw new Error(rule[1] + ': ' + rule[2] + '–' + rule[3] + ' oralig‘idagi butun son kiriting.');
      result[rule[0]] = number;
    });
    return result;
  }
  // The level choices always include a stored level the form does not name, so saving the form never drops a rule silently.
  function adLevelRows(current) {
    var known = adLevelChoices.some(function (row) { return row[0] === String(current); });
    return current == null || known ? adLevelChoices : adLevelChoices.concat([[String(current), 'Daraja ' + current]]);
  }
  function parseTokens(value) { return Array.from(new Set(String(value || '').split(/[\s,;]+/).filter(Boolean))); }
  function toggleToken(value, token) { var tokens = parseTokens(value), at = tokens.indexOf(token); if (at === -1) tokens.push(token); else tokens.splice(at, 1); return tokens.join(', '); }
  function upsertRequirement(doc, requirement) {
    var next = Object.assign({}, doc, {requirements: list(doc && doc.requirements).slice()});
    var at = next.requirements.findIndex(function (item) { return item.id === requirement.id; });
    if (at === -1) next.requirements.push(requirement); else next.requirements[at] = Object.assign({}, next.requirements[at], requirement);
    return next;
  }
  function removeRequirement(doc, id) { return Object.assign({}, doc, {requirements: list(doc && doc.requirements).filter(function (item) { return item.id !== id; })}); }
  var catalogStatusNames = {implemented: 'Amalga oshirilgan', partial: 'Qisman', not_implemented: 'Amalga oshirilmagan', not_validated: 'Sinovdan o‘tmagan', lab_evidence_only: 'Faqat laboratoriya dalili'};
  function filterCatalog(items, query, statusKey) {
    var needle = String(query || '').trim().toLocaleLowerCase();
    return list(items).filter(function (item) { return (!statusKey || item.implementation === statusKey) && (!needle || (String(item.id) + ' ' + String(item.title)).toLocaleLowerCase().indexOf(needle) !== -1); });
  }
  // End of policy form builders.
  function settingsPolicy() {
    var admin = isAdmin(), disabled = admin ? '' : ' disabled';
    var jsonEditor = function (title, name, value, endpoint) {
      return '<details class="runtime-details"><summary>' + esc(title) + '</summary><p>Hamma maydonlarni bir butun hujjat sifatida tahrirlash. Oddiy o‘zgarishlar uchun yuqoridagi shakl yetarli; xizmat bu yerda ham sxemani tekshiradi.</p><form data-real-form="json-document" data-endpoint="' + esc(endpoint) + '"><fieldset' + disabled + '>' + field('JSON hujjat', name, textarea(name, JSON.stringify(value, null, 2), ' rows="12" spellcheck="false" class="runtime-code-input" required')) + formError() + '<div class="buttons"><button type="submit" class="primary">JSON hujjatni saqlash</button></div></fieldset></form></details>';
    };
    var policy = S.policy, compliance = S.compliance;
    var policyPanel = '<section class="panel"><div class="runtime-section-head"><div><h2>Audit siyosati</h2><p>Topilma qancha vaqtda bartaraf etilishi kerakligi va tashkilotingiz uchun qo‘shimcha chegaralar. Muddatlar topilma oynasida tavsiya sifatida ko‘rinadi; platforma mezonlari esa shu mezon bo‘yicha tekshiruv natijasini belgilaydi.</p></div></div>';
    if (policy == null) policyPanel += banner('Ushbu hujjat xizmatdan olinmadi. Xatoni tekshiring yoki yangilang.', 'error');
    else {
      var days = policy.remediationDays || {}, limits = policy.platformThresholds || {}, windows = policy.windowsPolicy || {}, linux = policy.linuxPolicy || {}, ad = policy.adPolicy || {}, adPriv = ad.approvedPrivileged || {};
      policyPanel += '<form data-real-form="policy"><fieldset' + disabled + '>' +
        group('Asosiy', field('Siyosat nomi', 'policyName', input('policyName', policy.name || '', ' required maxlength="200"'), '1–200 belgi.') + '<p class="runtime-muted">Joriy versiya: <strong>' + esc(policy.version == null ? 1 : policy.version) + '</strong>. Har saqlashda xizmat uni o‘zi 1 taga oshiradi; natijalarda qaysi versiya qo‘llangani yoziladi.</p>') +
        group('Tuzatish muddatlari', '<div class="runtime-form-grid runtime-form-grid-4">' + remediationLevels.map(function (level, index) { return field(level + ' topilma (kun)', 'policyDays' + index, input('policyDays' + index, days[level] == null ? '' : days[level], ' type="number" min="1" max="3650" step="1" required'), index === 0 ? '1–3650 kun.' : ''); }).join('') + '</div>', 'Topilma topilganidan keyin necha kun ichida bartaraf etilishi kerak. Topilma oynasida «tavsiya muddati» sifatida ko‘rinadi.') +
        group('Platforma mezonlari · ixtiyoriy', '<div class="runtime-form-grid">' + policyThresholds.map(function (rule) { return field(rule[1], 'policyLimit-' + rule[0], input('policyLimit-' + rule[0], limits[rule[0]] == null ? '' : limits[rule[0]], ' type="number" min="' + rule[2] + '" max="' + rule[3] + '" step="1"'), rule[4] + ' ' + rule[2] + '–' + rule[3] + '.'); }).join('') + '</div>', 'Maydon bo‘sh bo‘lsa, shu mezon bo‘yicha baholash o‘tkazilmaydi. Mezon faqat tekshiruvda o‘lchangan qiymatga qo‘llanadi; o‘lchanmagan qiymat solishtirilmaydi.') +
        group('Tarmoq siyosati · ixtiyoriy',
          field('Tasdiqlangan qurilmalar', 'policyApproved', textarea('policyApproved', formatApprovedInventory(policy.approvedInventory), ' rows="4" spellcheck="false" class="runtime-code-input" placeholder="10.1.0.5; aa:bb:cc:00:11:22; Asosiy switch"'), 'Har qatorda bitta qurilma: IP; MAC; nom; mas’ul (MAC, nom va mas’ul ixtiyoriy). Ro‘yxatda yo‘q qurilma «noma’lum» deb belgilanadi, zararli deb emas.') +
          field('Ruxsat etilgan xizmatlar (TCP portlar)', 'policyServices', textarea('policyServices', formatServiceAllowlist(policy.serviceAllowlist), ' rows="3" spellcheck="false" class="runtime-code-input" placeholder="server: 22, 443\nprinter: 631, 9100"'), 'Har qatorda «tur: port, port». Turlar: default, server, workstation, network, camera, printer, other. Ro‘yxatdan tashqari ochiq port topilma bo‘ladi.') +
          field('Segmentatsiya zonalari', 'policyZones', textarea('policyZones', formatZones(policy.segmentation), ' rows="3" spellcheck="false" class="runtime-code-input" placeholder="ofis: 10.1.0.0/24\nserver: 10.2.0.0/24"'), 'Har qatorda «nom: CIDR, CIDR». Zonalar bir-birini kesmasligi kerak.') +
          field('Taqiqlangan zonalararo portlar', 'policyRules', textarea('policyRules', formatForbidden(policy.segmentation), ' rows="3" spellcheck="false" class="runtime-code-input" placeholder="ofis -> server: 3389, 445"'), 'Har qatorda «zona -> zona: port». Faqat audit kompyuteri turgan zonadan kuzatilgani baholanadi; boshqa yo‘llar tekshirilmaydi.'),
          'Maydonlar bo‘sh bo‘lsa, tegishli nazorat baholanmaydi (natija «tekshirilmadi» bo‘lib qoladi).') +
        group('Windows siyosati · ixtiyoriy',
          windowsListFields.map(function (rule) { return field(rule[1], 'policyWin-' + rule[0], textarea('policyWin-' + rule[0], formatWindowsList(windows[rule[0]]), ' rows="3" spellcheck="false" class="runtime-code-input" maxlength="64000"' + (rule[0] === 'allowedAdministrators' ? ' placeholder="Administrator\nDOMEN\\it-admin"' : rule[0] === 'specialSoftware' ? ' placeholder="Notepad++@10.1.0.5"' : ' placeholder="Masalan: Dastur nomi\nDastur*\nDastur|15"')), rule[2]); }).join('') +
          '<div class="runtime-form-grid">' + windowsNumberFields.map(function (rule) { return field(rule[1], 'policyWin-' + rule[0], input('policyWin-' + rule[0], windows[rule[0]] == null ? '' : windows[rule[0]], ' type="number" min="' + rule[2] + '" max="' + rule[3] + '" step="1"'), rule[4] + ' ' + rule[2] + '–' + rule[3] + '.'); }).join('') + '</div>' +
          '<label class="runtime-check"><input type="checkbox" name="policyWin-passwordComplexityRequired"' + (windows.passwordComplexityRequired === true ? ' checked' : '') + '><span>Lokal parol murakkabligi talab qilinadi<small>Belgi qo‘yilsa, offlayn secedit ma’lumotida murakkablik o‘chiq bo‘lsa, topilma chiqadi.</small></span></label>',
          'Dastur nomi bitta qator: «Nom» (to‘liq nom), «Nom*» (shu matn bilan boshlanadi) yoki «Nom|versiya». Bo‘sh maydon bo‘yicha baholash o‘tkazilmaydi: natija «kuzatildi» bo‘lib qoladi, hech qachon «mos» bo‘lmaydi. Audit hech narsani o‘chirmaydi va o‘zgartirmaydi.') +
        group('Windows xavfsizlik sozlamalari siyosati · ixtiyoriy',
          field('USB saqlash qurilmalari siyosati', 'policyWin-usbStoragePolicy', select('policyWin-usbStoragePolicy', windowsUsbChoices, windows.usbStoragePolicy || ''), 'USBSTOR va RemovableStorageDevices reyestr qiymatlari shu talab bilan solishtiriladi. Qurilma ulanishi o‘zgartirilmaydi.') +
          windowsHardeningListFields.map(function (rule) { return field(rule[1], 'policyWin-' + rule[0], textarea('policyWin-' + rule[0], formatWindowsList(windows[rule[0]]), ' rows="3" spellcheck="false" class="runtime-code-input" maxlength="64000"' + (rule[0] === 'requiredAuditSettings' ? ' placeholder="Logon=Success and Failure\nProcess Creation=Success"' : rule[0] === 'forbiddenServices' ? ' placeholder="RemoteRegistry\nTlntSvr"' : '')), rule[2]); }).join('') +
          '<div class="runtime-form-grid">' + windowsHardeningNumberFields.map(function (rule) { return field(rule[1], 'policyWin-' + rule[0], input('policyWin-' + rule[0], windows[rule[0]] == null ? '' : windows[rule[0]], ' type="number" min="' + rule[2] + '" max="' + rule[3] + '" step="1"'), rule[4] + ' ' + rule[2] + '–' + rule[3] + '.'); }).join('') + '</div>' +
          windowsHardeningFlags.map(function (rule) { return '<label class="runtime-check"><input type="checkbox" name="policyWin-' + esc(rule[0]) + '"' + (windows[rule[0]] === true ? ' checked' : '') + '><span>' + esc(rule[1]) + '<small>' + esc(rule[2]) + '</small></span></label>'; }).join(''),
          'BitLocker, Secure Boot, UAC va eskirgan protokollar kabi nazoratlar mezon talab qilmaydi. Bu yerdagi mezonlar bo‘sh bo‘lsa, tegishli nazorat «kuzatildi» bo‘lib qoladi va hech qachon «mos» deb belgilanmaydi. Mezonlar audit saqlanayotganda yoki fayl import qilinayotganda qo‘llanadi; keyin o‘zgartirsangiz, tugagan audit qayta baholanmaydi (yangi audit o‘tkazing yoki faylni qayta import qiling). Audit sozlamani o‘zgartirmaydi, xizmatni to‘xtatmaydi.') +
        group('Linux siyosati · ixtiyoriy',
          linuxListFields.map(function (rule) { return field(rule[1], 'policyLnx-' + rule[0], textarea('policyLnx-' + rule[0], formatWindowsList(linux[rule[0]]), ' rows="3" spellcheck="false" class="runtime-code-input" maxlength="64000"' + (rule[0] === 'forbiddenServices' ? ' placeholder="telnet\nrsh"' : rule[0] === 'allowedSudoUsers' ? ' placeholder="admin\ndeploy"' : rule[0] === 'allowedTimeServers' ? ' placeholder="ntp.example.local"' : '')), rule[2]); }).join('') +
          '<div class="runtime-form-grid">' + linuxNumberFields.map(function (rule) { return field(rule[1], 'policyLnx-' + rule[0], input('policyLnx-' + rule[0], linux[rule[0]] == null ? '' : linux[rule[0]], ' type="number" min="' + rule[2] + '" max="' + rule[3] + '" step="1"'), rule[4] + ' ' + rule[2] + '–' + rule[3] + '.'); }).join('') + '</div>' +
          linuxFlags.map(function (rule) { return '<label class="runtime-check"><input type="checkbox" name="policyLnx-' + esc(rule[0]) + '"' + (linux[rule[0]] === true ? ' checked' : '') + '><span>' + esc(rule[1]) + '<small>' + esc(rule[2]) + '</small></span></label>'; }).join(''),
          'Tizim yangilanishlari, SSH sozlamalari, xavfsizlik devori, fayl huquqlari va boshqa nazoratlar mezon talab qilmaydi. Bu yerdagi mezonlar bo‘sh bo‘lsa, tegishli nazorat «kuzatildi» bo‘lib qoladi va hech qachon «mos» deb belgilanmaydi. Mezonlar audit saqlanayotganda yoki fayl import qilinayotganda qo‘llanadi; keyin o‘zgartirsangiz, tugagan audit qayta baholanmaydi. Audit Linux serverda hech narsani o‘zgartirmaydi va xizmatni to‘xtatmaydi.') +
        group('Active Directory siyosati · ixtiyoriy',
          '<div class="runtime-form-grid">' + adLevelFields.map(function (rule) { return field(rule[1], 'policyAd-' + rule[0], select('policyAd-' + rule[0], adLevelRows(ad[rule[0]]), ad[rule[0]] == null ? '' : String(ad[rule[0]])), rule[2]); }).join('') + '</div>' +
          adListFields.map(function (rule) { return field(rule[1], 'policyAd-' + rule[0], textarea('policyAd-' + rule[0], formatWindowsList(ad[rule[0]]), ' rows="3" spellcheck="false" class="runtime-code-input" maxlength="64000"' + (rule[0] === 'approvedDomainControllers' ? ' placeholder="dc01\ndc02.example.local"' : rule[0] === 'approvedTrusts' ? ' placeholder="partner.example.com"' : rule[0] === 'requiredGpos' ? ' placeholder="Default Domain Policy\nDomain Controllers Baseline"' : ' placeholder="Helpdesk\nDOMEN\\ou-admin"')), rule[2]); }).join('') +
          adPrivilegedFields.map(function (rule) { return field(rule[1], 'policyAd-priv-' + rule[0], textarea('policyAd-priv-' + rule[0], formatWindowsList(adPriv[rule[0]]), ' rows="3" spellcheck="false" class="runtime-code-input" maxlength="64000" placeholder="Administrator\nDOMEN\\ali"'), rule[2]) +
            '<label class="runtime-check"><input type="checkbox" name="policyAd-none-' + esc(rule[0]) + '"' + (Array.isArray(adPriv[rule[0]]) && adPriv[rule[0]].length === 0 ? ' checked' : '') + '><span>Hech kimga ruxsat berilmagan<small>Belgi qo‘yilsa va ro‘yxat bo‘sh bo‘lsa, bu guruhdagi har bir hisob tasdiqlanmagan hisoblanadi.</small></span></label>'; }).join('') +
          '<div class="runtime-form-grid">' + adEdgeFields.map(function (rule) { return field(rule[1], 'policyAd-' + rule[0], select('policyAd-' + rule[0], [['', 'Baholanmaydi']].concat(adEdgeDays.map(function (day) { return [String(day), day + ' kun']; })), ad[rule[0]] == null ? '' : String(ad[rule[0]])), rule[2]); }).join('') +
          adNumberFields.map(function (rule) { return field(rule[1], 'policyAd-' + rule[0], input('policyAd-' + rule[0], ad[rule[0]] == null ? '' : ad[rule[0]], ' type="number" min="' + rule[2] + '" max="' + rule[3] + '" step="1"'), rule[4] + ' ' + rule[2] + '–' + rule[3] + '.'); }).join('') + '</div>',
          'Guruh a’zoligi o‘zi topilma emas: ro‘yxat kiritilmaguncha a’zolik faqat «kuzatildi» bo‘lib ko‘rinadi va hech qachon «mos» yoki «ortiqcha» deb baholanmaydi. Ro‘yxatni tashkilotingiz tasdiqlagan hisoblar bilan to‘ldiring. Mezonlar audit saqlanayotganda qo‘llanadi; keyin o‘zgartirsangiz, tugagan audit qayta baholanmaydi. Audit domenda hech narsani o‘zgartirmaydi.') +
        group('Izoh', field('Siyosat izohi · ixtiyoriy', 'policyNotes', textarea('policyNotes', policy.notes || '', ' rows="2" maxlength="2000"'), 'Masalan, kim va qachon tasdiqlagani.')) +
        '<p class="runtime-muted">Aktivlar muhimligi, veb-server dasturlarining taqiqlangan ro‘yxati, veb-kirish qoidalari (portlar va HTTP) hamda istisnolar bu shaklda o‘zgarmaydi; ularni pastdagi JSON hujjat orqali tahrirlash mumkin. JSON dagi eski «allowedServices» ro‘yxati hisobga olinmaydi: xizmatlar yuqoridagi TCP portlar ro‘yxati bo‘yicha baholanadi.</p>' + formError() + (admin ? '<div class="buttons"><button type="submit" class="primary">Siyosatni saqlash</button></div>' : '') + '</fieldset></form>' + (admin ? '' : banner('Siyosatni administrator o‘zgartiradi.')) + jsonEditor('Ilg‘or: siyosatning JSON hujjati', 'policyJson', policy, '/api/policy');
    }
    policyPanel += '</section>';
    var compliancePanel = '<section class="panel"><div class="runtime-section-head"><div><h2>Muvofiqlik mezonlari</h2><p>Tashkilotingiz talablari (masalan, ichki siyosat bandlari) va ularni qaysi tekshiruvlar tasdiqlashi. Natija «Muvofiqlik» sahifasida chiqadi.</p></div>' + (admin && compliance != null ? button(glyph('plus') + 'Band qo‘shish', 'requirement-new', '', 'primary') : '') + '</div>';
    if (compliance == null) compliancePanel += banner('Ushbu hujjat xizmatdan olinmadi. Xatoni tekshiring yoki yangilang.', 'error');
    else {
      var requirements = list(compliance.requirements), shown = requirements.slice(0, 100), documents = list(compliance.documents);
      var documentNames = {}; documents.forEach(function (d) { documentNames[d.id] = d.name || d.title || d.id; });
      compliancePanel += table(['Band', 'Hujjat · band raqami', 'Bog‘langan tekshiruvlar', 'Qo‘llanadi', ''], shown.map(function (r) {
          var checks = list(r.checkIds), docId = r.documentId || r.document;
          return ['<strong>' + esc(r.id) + '</strong><small class="runtime-cell-note">' + esc(r.title) + '</small>', esc([docId ? documentNames[docId] || docId : '', r.clause].filter(Boolean).join(' · ') || '—'),
            r.automation === 'manual' ? '<span class="runtime-muted">Qo‘lda baholanadi' + (r.manual ? ': ' + (r.manual.state === 'compliant' ? 'Mos' : 'Zid') : ' — baho yo‘q (Tekshirilmagan)') + '</span>' : (checks.length ? esc(checks.join(', ')) : '<span class="runtime-muted">Bog‘lanmagan — «Tekshirilmagan» bo‘lib qoladi</span>'), r.applicable === false ? 'Yo‘q' : 'Ha', admin ? button('Tahrirlash', 'requirement-edit', attr('id', r.id), 'text-button') + button('O‘chirish', 'requirement-delete', attr('id', r.id), 'text-button runtime-danger-text') : '—'];
        }), 'Hali band qo‘shilmagan. «Band qo‘shish» tugmasi bilan birinchi bandni kiriting.') + (requirements.length > shown.length ? '<p class="runtime-muted">Dastlabki ' + shown.length + ' ta band ko‘rsatildi; qolgan ' + (requirements.length - shown.length) + ' tasi saqlanadi va JSON hujjatda ko‘rinadi.</p>' : '') + jsonEditor('Ilg‘or: muvofiqlik mezonlarining JSON hujjati', 'complianceJson', compliance, '/api/compliance');
    }
    compliancePanel += '</section>';
    if (compliance != null) compliancePanel = rpanels.documentsPanel(compliance, admin) + compliancePanel + rpanels.versionsPanel(list(S.normVersions && S.normVersions.items));
    var items = list(S.catalog && S.catalog.items);
    var catalogPanel = !S.catalog ? '' : '<section class="panel"><div class="runtime-section-head"><div><h2>Texnik topshiriq talablari</h2><p>Mahsulot qamrab olishi kerak bo‘lgan ' + items.length + ' ta talab va ularning joriy holati. «Amalga oshirilgan» — kod yozilgani; qabul sinovi alohida tasdiqlanadi.</p></div></div>' +
      '<div class="runtime-toolbar">' + field('Qidirish', 'catalogQuery', input('catalogQuery', S.catalogQuery || '', ' type="search" maxlength="150" autocomplete="off" placeholder="Kod yoki nom bo‘yicha" data-real-input="catalog-query"')) + field('Holati', 'catalogStatus', select('catalogStatus', [['', 'Barcha holatlar']].concat(Object.entries(catalogStatusNames)), S.catalogStatus || '', ' data-real-change="catalog-status"')) + '</div>' +
      '<div id="catalogResults">' + catalogResults() + '</div></section>';
    return policyPanel + compliancePanel + catalogPanel;
  }
  // Only the catalog table is redrawn while filtering, so unsaved edits in the forms above are never lost.
  function catalogResults() {
    var found = filterCatalog(S.catalog && S.catalog.items, S.catalogQuery, S.catalogStatus), cap = found.slice(0, 60);
    return table(['Kod', 'Talab', 'Holati', 'Qabul sinovi'], cap.map(function (item) { return ['<strong>' + esc(item.id) + '</strong>', esc(item.title), esc(catalogStatusNames[item.implementation] || item.implementation || '—'), item.validated === true ? 'Tasdiqlangan' : 'Tasdiqlanmagan']; }), 'Bunday talab topilmadi.') +
      '<p class="runtime-muted">' + found.length + ' ta talab' + (found.length > cap.length ? ' topildi; dastlabki ' + cap.length + ' tasi ko‘rsatildi. Qidiruv bilan toraytiring.' : ' ko‘rsatildi.') + '</p>';
  }
  function updateCatalogResults() { var box = el('catalogResults'); if (box) box.innerHTML = catalogResults(); }
  function observedCheckIds() {
    var seen = {}, rows = [];
    allChecks(S.latest).forEach(function (check) { var id = check.id || check.code; if (id && !seen[id]) { seen[id] = 1; rows.push([id, check.title || check.name || '']); } });
    return rows.slice(0, 60);
  }
  function showRequirementForm(id) {
    if (!isAdmin()) return;
    var current = id ? list(S.compliance && S.compliance.requirements).find(function (r) { return r.id === id; }) : null;
    if (id && !current) return;
    var known = observedCheckIds();
    setDialog(current ? 'Bandni tahrirlash' : 'Yangi band', '<p>Band — tashkilotingizdagi bitta talab. Unga tekshiruv kodlari bog‘lansa, audit natijasiga qarab «Talabga mos» yoki «Talabga mos emas» deb belgilanadi.</p><form data-real-form="requirement"' + (current ? attr('editing', current.id) : '') + '>' +
      field('Band raqami', 'reqId', input('reqId', current ? current.id : '', ' required maxlength="128"' + (current ? ' readonly' : ' autofocus') + ' placeholder="Masalan: IB-4.2"'), current ? 'Raqamni o‘zgartirib bo‘lmaydi.' : 'Takrorlanmas qisqa belgi, ko‘pi bilan 128 belgi.') +
      field('Band nomi', 'reqTitle', textarea('reqTitle', current ? current.title : '', ' required rows="2" maxlength="1000"' + (current ? ' autofocus' : '') + ' placeholder="Masalan: Parol uzunligi kamida 12 belgi"')) +
      rpanels.requirementFields(current, list(S.compliance && S.compliance.documents)) +
      field('Bog‘lanadigan tekshiruv kodlari · ixtiyoriy', 'reqChecks', input('reqChecks', current ? list(current.checkIds).join(', ') : '', ' maxlength="4000" spellcheck="false" data-token-field="1" placeholder="Masalan: AD-PASSWORD-MIN-LENGTH"'), 'Vergul bilan ajrating. Kod bo‘lmasa, band «Tekshirilmagan» bo‘lib qoladi.') +
      (known.length ? '<details class="runtime-details"><summary>Oxirgi auditdagi tekshiruv kodlari (' + known.length + ')</summary><div class="port-chips" data-token-chips="reqChecks">' + known.map(function (pair) { return button(esc(pair[0]), 'token-toggle', attr('token', pair[0]) + attr('target', 'reqChecks') + ' aria-pressed="false" title="' + esc(pair[1]) + '"', 'pick-chip'); }).join('') + '</div></details>' : '') +
      '<label class="runtime-check"><input type="checkbox" name="reqApplicable"' + (current && current.applicable === false ? '' : ' checked') + '><span>Bu band tashkilotimizga tegishli<small>Belgi olib tashlansa, band «Qo‘llanilmaydi» deb hisoblanadi.</small></span></label>' + formError() + formButtons('Saqlash') + '</form>');
    var checks = el('reqChecks'); if (checks) syncTokenChips(checks);
  }
  function syncTokenChips(fieldNode) {
    var group = document.querySelector('[data-token-chips="' + fieldNode.id + '"]'); if (!group) return;
    var tokens = parseTokens(fieldNode.value);
    group.querySelectorAll('[data-real-action="token-toggle"]').forEach(function (chip) { chip.setAttribute('aria-pressed', String(tokens.indexOf(chip.dataset.token) !== -1)); });
  }
  async function savePolicy(form) {
    var fd = new FormData(form), values = {version: S.policy && S.policy.version, name: fd.get('policyName'), notes: fd.get('policyNotes'), days: {}, thresholds: {}};
    remediationLevels.forEach(function (level, index) { values.days[level] = fd.get('policyDays' + index); });
    policyThresholds.forEach(function (rule) { values.thresholds[rule[0]] = fd.get('policyLimit-' + rule[0]) || ''; });
    values.network = {approved: fd.get('policyApproved'), services: fd.get('policyServices'), zones: fd.get('policyZones'), rules: fd.get('policyRules')};
    values.windows = {passwordComplexityRequired: fd.has('policyWin-passwordComplexityRequired')};
    windowsListFields.concat(windowsNumberFields, windowsHardeningListFields, windowsHardeningNumberFields).forEach(function (rule) { values.windows[rule[0]] = fd.get('policyWin-' + rule[0]) || ''; });
    windowsHardeningFlags.forEach(function (rule) { values.windows[rule[0]] = fd.has('policyWin-' + rule[0]); });
    values.windows.usbStoragePolicy = fd.get('policyWin-usbStoragePolicy') || '';
    values.linux = {};
    linuxListFields.concat(linuxNumberFields).forEach(function (rule) { values.linux[rule[0]] = fd.get('policyLnx-' + rule[0]) || ''; });
    linuxFlags.forEach(function (rule) { values.linux[rule[0]] = fd.has('policyLnx-' + rule[0]); });
    values.ad = {priv: {}, privNone: {}};
    adLevelFields.concat(adListFields, adEdgeFields, adNumberFields).forEach(function (rule) { values.ad[rule[0]] = fd.get('policyAd-' + rule[0]) || ''; });
    adPrivilegedFields.forEach(function (rule) { values.ad.priv[rule[0]] = fd.get('policyAd-priv-' + rule[0]) || ''; values.ad.privNone[rule[0]] = fd.has('policyAd-none-' + rule[0]); });
    S.policy = await api.put('/api/policy', buildPolicyDocument(S.policy, values));
    preserveRender(); notify('Siyosat tekshirilib saqlandi.');
  }
  async function saveRequirement(form) {
    var fd = new FormData(form), editing = form.dataset.editing, id = String(fd.get('reqId') || '').trim();
    if (!editing && list(S.compliance && S.compliance.requirements).some(function (r) { return r.id === id; })) throw new Error('Bunday raqamli band allaqachon bor. Boshqa raqam kiriting yoki mavjud bandni tahrirlang.');
    var requirement = {id: id, title: String(fd.get('reqTitle') || '').trim(), checkIds: parseTokens(fd.get('reqChecks'))};
    if (!fd.has('reqApplicable')) requirement.applicable = false; else if (editing) requirement.applicable = true;
    var extra = rpanels.collectRequirementExtra(formValues(form));
    var existing = list(S.compliance && S.compliance.requirements).find(function (r) { return r.id === id; }) || {};
    var next = Object.assign({}, existing, requirement, extra);
    ['documentId', 'document', 'clause', 'notApplicableReason', 'manual'].forEach(function (key) { if (!extra[key]) delete next[key]; });
    if (extra.documentId) delete next.document;
    var doc = Object.assign({}, S.compliance, {requirements: list(S.compliance && S.compliance.requirements).filter(function (r) { return r.id !== id; }).concat([next]), changeReason: 'Band saqlandi: ' + id});
    var order = {}; list(S.compliance && S.compliance.requirements).forEach(function (r, index) { order[r.id] = index; });
    doc.requirements.sort(function (a, b) { return (order[a.id] == null ? 1e9 : order[a.id]) - (order[b.id] == null ? 1e9 : order[b.id]); });
    S.compliance = await api.put('/api/compliance', doc);
    await refreshNormVersions();
    closeDialog(); preserveRender(); notify('Band saqlandi. Katalogning yangi versiyasi yaratildi.');
  }
  async function refreshNormVersions() { try { S.normVersions = await api.get('/api/compliance/versions'); } catch (error) { S.errors.normVersions = error.message; } }
  function showDocumentForm(id) {
    if (!isAdmin()) return;
    var current = id ? list(S.compliance && S.compliance.documents).find(function (d) { return d.id === id; }) : null;
    if (id && !current) return;
    setDialog(current ? 'Hujjatni tahrirlash' : 'Yangi normativ hujjat', rpanels.documentForm(current));
  }
  async function saveDocument(form) {
    var item = rpanels.collectDocument(formValues(form)), editing = form.dataset.editing, documents = list(S.compliance && S.compliance.documents).slice();
    var at = documents.findIndex(function (d) { return d.id === item.id; });
    if (!editing && at !== -1) throw new Error('Bunday belgili hujjat allaqachon bor. Boshqa belgi kiriting yoki mavjudini tahrirlang.');
    if (at === -1) documents.push(item); else documents[at] = item;
    S.compliance = await api.put('/api/compliance', Object.assign({}, S.compliance, {documents: documents, changeReason: 'Hujjat saqlandi: ' + item.id}));
    await refreshNormVersions();
    closeDialog(); preserveRender(); notify('Hujjat saqlandi. Katalogning yangi versiyasi yaratildi.');
  }
  async function deleteDocument(form) {
    var id = form.dataset.id;
    var requirements = list(S.compliance && S.compliance.requirements).map(function (r) {
      if ((r.documentId || r.document) !== id) return r;
      var copy = Object.assign({}, r); delete copy.documentId; delete copy.document; return copy;
    });
    S.compliance = await api.put('/api/compliance', Object.assign({}, S.compliance, {documents: list(S.compliance && S.compliance.documents).filter(function (d) { return d.id !== id; }), requirements: requirements, changeReason: 'Hujjat o‘chirildi: ' + id}));
    await refreshNormVersions();
    closeDialog(); preserveRender(); notify('Hujjat o‘chirildi. Katalogning avvalgi versiyasi saqlanadi.');
  }
  // A checkpoint file that is damaged or belongs to another installation cannot say anything about the journal: the chain itself may be fine.
  function checkpointUnusable(status) { return status === 'invalid' || status === 'foreign'; }
  function journalNote(i) {
    var cp = i.checkpoint && i.checkpoint.status, count = typeof i.count === 'number' ? i.count : null;
    var checkpointText = {match: 'Saqlangan nazorat nuqtasi bilan to‘liq mos.', extended: 'Nazorat nuqtasi olingandan keyin yangi yozuvlar qo‘shilgan, avvalgilari o‘zgarmagan.',
      truncated: 'Nazorat nuqtasidan keyingi yozuvlar jurnaldan olib tashlangan.', rewritten: 'Nazorat nuqtasi olingan paytdagi yozuvlar o‘zgartirilgan.',
      foreign: 'Bu nazorat nuqtasi boshqa o‘rnatishga tegishli; solishtirib bo‘lmaydi.', invalid: 'Nazorat nuqtasi fayli yaroqsiz yoki o‘zgartirilgan; solishtirish natijasi ishonchli emas.'};
    if (i.chainValid === false || (i.valid === false && !cp)) {
      return 'Jurnal yaxlitligi: nomuvofiqlik aniqlandi. ' + (i.brokenIndex ? i.brokenIndex + '-yozuvdan boshlab zanjir buzilgan. ' : '') + 'Jurnal o‘zi tuzatilmaydi: ma’lumotlar papkasini tekshiring yoki ishonchli zaxiradan tiklang.' + (cp ? ' ' + (checkpointText[cp] || '') : '');
    }
    if (cp) return 'Jurnal yaxlitligi: ' + (i.valid === true ? 'tekshiruvdan o‘tdi' : (checkpointUnusable(cp) ? 'zanjir butun, lekin nazorat nuqtasi bilan solishtirib bo‘lmadi' : 'nomuvofiqlik aniqlandi')) + (count !== null ? ' (' + count + ' ta yozuv). ' : '. ') + (checkpointText[cp] || '');
    if (i.valid === true || i.ok === true) return 'Jurnal yaxlitligi: tekshiruvdan o‘tdi' + (count !== null ? ' (' + count + ' ta yozuv)' : '') + '. Oxiridan yozuv olib tashlanganini faqat avval saqlab qo‘yilgan nazorat nuqtasi bilan aniqlash mumkin.';
    if (i.valid === false || i.ok === false) return 'Jurnal yaxlitligi: nomuvofiqlik aniqlandi';
    return 'Jurnal yaxlitligi: ' + str(i.status || i.message, 'holat qaytarildi');
  }
  async function verifyJournal(checkpoint) {
    var result = await api.post('/api/logs/verify', checkpoint ? {checkpoint: checkpoint} : {});
    S.logIntegrity = result; preserveRender();
    var cpStatus = result.checkpoint && result.checkpoint.status;
    if (result.valid) notify('Jurnal tekshirildi: zanjir butun.');
    else if (result.chainValid !== false && checkpointUnusable(cpStatus)) notify('Jurnal zanjiri butun, lekin nazorat nuqtasi fayli solishtirish uchun yaroqsiz. Batafsil ma’lumot jurnal bo‘limida.');
    else notify('Jurnalda nomuvofiqlik aniqlandi. Batafsil ma’lumot jurnal bo‘limida.');
  }
  async function saveDiagnostics() {
    var result = await api.download('/api/diagnostics', 'ARKON_Diagnostics.json');
    await loadSettingsTab('backup'); notify(result.filename + ' yuklandi. Unda hisob ma’lumotlari yo‘q.');
  }
  async function saveJournalCheckpoint() {
    var result = await api.download('/api/logs/checkpoint', 'ARKON_Journal_Checkpoint.json', {});
    await loadSettingsTab('backup'); notify(result.filename + ' yuklandi. Uni ma’lumotlar papkasidan tashqarida saqlang.');
  }
  function showJournalCompare() {
    if (!isAdmin()) return;
    setDialog('Nazorat nuqtasi bilan solishtirish', '<p>Avval saqlab qo‘yilgan nazorat nuqtasi faylini tanlang. ARKON jurnal zanjirini shu fayl bilan solishtiradi; hech narsa o‘zgartirilmaydi.</p><form data-real-form="log-compare">' + field('Nazorat nuqtasi fayli', 'checkpointFile', filePicker('checkpointFile', '.json'), 'Fayl hajmi: ko‘pi bilan 64 KB.') + formError() + formButtons('Solishtirish') + '</form>');
  }
  async function compareJournalCheckpoint(form) {
    var file = await api.readFile(new FormData(form).get('checkpointFile'), 64 * 1024), checkpoint;
    try { checkpoint = JSON.parse(atob(file.contentBase64)); } catch (_) { throw new Error('Nazorat nuqtasi fayli yaroqsiz.'); }
    if (!checkpoint || typeof checkpoint !== 'object' || Array.isArray(checkpoint)) throw new Error('Nazorat nuqtasi fayli yaroqsiz.');
    closeDialog(); await verifyJournal(checkpoint);
  }
  function settingsBackup() {
    var integrity = S.logIntegrity;
    return '<section class="panel"><div class="runtime-section-head"><div><h2>Zaxira nusxasi</h2><p>Shifrlangan fayl va uni ochish paroli alohida saqlanadi. Tiklash mavjud ma’lumotlarni almashtiradi.</p></div><div class="runtime-head-actions">' + (isAdmin() ? button(glyph('download') + 'Zaxira yaratish', 'backup') + button('Tiklash', 'restore') + button(glyph('download') + 'Diagnostika faylini yuklash', 'diagnostics') : '') + '</div></div>' + (!isAdmin() ? banner('Zaxira va tiklash administrator uchun.') : banner('Diagnostika fayli faqat versiyalar, holatlar va sanoqlarni o‘z ichiga oladi: hisoblar, parollar, kalitlar, audit natijalari, manzillar va foydalanuvchi nomlari unga kirmaydi.')) + '</section>' + retentionSections() + '<section class="panel"><div class="runtime-section-head"><div><h2>Amallar jurnali</h2><p>Kirish, audit, eksport va boshqaruv hodisalari.</p></div><div class="runtime-head-actions">' + button(glyph('refresh') + 'Yangilash', 'settings-tab', attr('tab', 'backup')) + button('Zanjirni tekshirish', 'log-verify') + (isAdmin() ? button(glyph('download') + 'Nazorat nuqtasini saqlash', 'log-checkpoint') + button('Nazorat nuqtasi bilan solishtirish', 'log-compare') : '') + '</div></div>' + (integrity ? banner(journalNote(integrity), integrity.valid === false || integrity.ok === false ? 'error' : '') : '') + table(['Vaqt', 'Foydalanuvchi', 'Amal', 'Tafsilot'], S.logs.slice(0, S.logLimit).map(function (l) { var code = l.action || l.event || l.type; return [esc(date(l.createdAt || l.timestamp || l.at)), esc(l.username || l.actor || l.user || 'Tizim'), '<strong>' + esc(logActions[code] || code) + '</strong>' + (logActions[code] ? '<small class="runtime-cell-note mono">' + esc(code) + '</small>' : ''), '<div class="runtime-inline-evidence" title="' + esc(str(l.details || l.detail || l.message)) + '">' + esc(logDetails(l.details || l.detail || l.message)) + '</div>']; }), 'Jurnal yozuvlari yo‘q.') + (S.logs.length > S.logLimit ? '<p class="runtime-muted">Eng so‘nggi ' + S.logLimit + ' ta yozuv ko‘rsatildi (jami ' + S.logs.length + ' ta).</p><div class="buttons">' + button('Yana 50 ta ko‘rsatish', 'log-more') + '</div>' : '') + '</section>';
  }
  function renderSettings() {
    var tabs = [['general', 'Umumiy'], ['vault', 'Hisoblar ombori'], ['users', 'Foydalanuvchilar'], ['knowledge', 'Bilim va litsenziya'], ['policy', 'Siyosat va mezonlar'], ['standards', 'Andozalar va versiyalar'], ['risk', 'Xavf va dasturlar'], ['exceptions', 'Istisnolar'], ['backup', 'Zaxira va jurnal']];
    var content = {general: settingsGeneral, vault: settingsVault, users: settingsUsers, knowledge: settingsKnowledge, policy: settingsPolicy, standards: settingsStandards, risk: settingsRisk, exceptions: settingsExceptions, backup: settingsBackup};
    el('detail').innerHTML = pageHeader('Sozlamalar', (S.settings.organization || 'Mahalliy o‘rnatish') + ' · ' + roleNames[S.user.role], button('Parolni o‘zgartirish', 'password') + button(glyph('key') + 'Sessiyani qulflash', 'logout')) + '<nav class="tabs runtime-settings-tabs" aria-label="Sozlamalar bo‘limlari">' + tabs.map(function (tab) { return button(esc(tab[1]), 'settings-tab', attr('tab', tab[0]) + (S.settingsTab === tab[0] ? ' aria-current="page"' : ''), S.settingsTab === tab[0] ? 'active' : ''); }).join('') + '</nav>' + (S.errors['settings-' + S.settingsTab] ? banner(S.errors['settings-' + S.settingsTab], 'error') : '') + (content[S.settingsTab] || settingsGeneral)();
    if (S.settingsTab === 'general') { var defaultPorts = el('defaultPorts'); if (defaultPorts) syncPortChips(defaultPorts); }
    if (S.settingsTab === 'general' && isAdmin()) loadNetworkSuggestions(el('detail'));
  }
  async function loadSettingsTab(tab) {
    S.settingsTab = tab;
    var endpoints = {general: [['settings', '/api/settings'], ['generalOptions', '/api/general/options'], ['reportTemplate', '/api/report-template']].concat(isAdmin() || S.user.role === 'auditor' ? [['interfaces', '/api/network/interfaces']] : []), standards: [['versions', '/api/policy/versions'], ['baselines', '/api/policy/baselines']], risk: [['riskSettings', '/api/risk/settings'], ['softwareLists', '/api/policy/software-lists']], exceptions: [['exceptions', '/api/exceptions']], vault: canWrite() ? [['vault', '/api/vault']] : [], users: isAdmin() ? [['users', '/api/users']] : [], knowledge: [['knowledge', '/api/knowledge'], ['license', '/api/license'], ['nuclei', '/api/nuclei'], ['v2permissions', '/api/v2-permissions']].concat(isAdmin() ? [['software', '/api/software-update']] : []), policy: [['policy', '/api/policy'], ['compliance', '/api/compliance'], ['normVersions', '/api/compliance/versions'], ['catalog', '/api/catalog']], backup: (canWrite() ? [['logs', '/api/logs']] : []).concat(isAdmin() ? [['retention', '/api/retention/plan']] : [])};
    var requests = endpoints[tab] || [], errors = [];
    var results = await Promise.allSettled(requests.map(function (pair) { return api.get(pair[1]); }));
    results.forEach(function (result, index) {
      var key = requests[index][0];
      if (result.status === 'rejected') { errors.push(result.reason.message); return; }
      if (key === 'logs') { S.logs = list(result.value); S.logIntegrity = result.value.integrity || null; }
      else S[key] = ['vault', 'users'].includes(key) ? list(result.value) : result.value;
    });
    if (errors.length) S.errors['settings-' + tab] = errors.join(' '); else delete S.errors['settings-' + tab];
    if (S.authenticated && S.user && S.page === 'settings' && S.settingsTab === tab) preserveRender();
    renderShell();
  }

  function renderCurrent() {
    if (!S.authenticated) return;
    var home = el('home'), detail = el('detail');
    home.classList.toggle('active', S.page === 'home'); home.hidden = S.page !== 'home';
    detail.classList.toggle('active', S.page !== 'home'); detail.hidden = S.page === 'home';
    detail.classList.remove('audit-detail');
    document.querySelectorAll('#nav [data-page]').forEach(function (node) {
      var active = node.dataset.page === (S.page === 'audit' ? 'history' : S.page);
      node.classList.toggle('active', active);
      if (active) node.setAttribute('aria-current', 'page'); else node.removeAttribute('aria-current');
    });
    var renderers = {home: renderHome, history: renderHistory, audit: renderAudit, devices: renderDevices, findings: renderFindings, topology: renderTopology, compliance: renderCompliance, directions: renderDirections, reports: renderReports, settings: renderSettings};
    (renderers[S.page] || renderHome)();
    decorateForms(detail);
    text('crumb', pageTitles[S.page] || '');
    if (S.renderedPage !== S.page && typeof host.enterPage === 'function') host.enterPage(S.page === 'home' ? home : detail);
    S.renderedPage = S.page;
  }
  async function navigate(page, riskSeverity) {
    if (!S.enabled) return;
    if (!S.authenticated) { showAuth(); return; }
    S.loadToken += 1;
    if (page === 'risk') page = 'findings';
    if (!['home', 'history', 'audit', 'devices', 'findings', 'topology', 'compliance', 'directions', 'reports', 'settings'].includes(page)) page = 'home';
    var changed = S.page !== page;
    if (changed && S.page === 'devices') {
      stopDiscovery(true);
      if (el('inventoryDiscoveryScope')) closeDialog();
    }
    S.page = page;
    if (changed) { S.query = ''; S.category = ''; S.severity = ''; S.findingStatus = ''; if (page !== 'compliance') S.checkDirection = ''; }
    if (riskSeverity) { S.severity = riskSeverity; S.findingStatus = 'active'; }
    if (changed) {
      composingQuery = null;
      renderCurrent();
      el('detail').scrollTop = 0;
      focusPageHeading(true);
    } else preserveRender();
    if (page === 'settings') await loadSettingsTab(S.settingsTab);
    if (page === 'reports') await loadReportPage();
    if (page === 'compliance') { await Promise.all([loadComplianceView(), loadDirections()]); }
    if (page === 'directions') await loadDirections();
  }
  function isCurrentDetail(token) { return S.authenticated && token === S.loadToken; }
  async function requestDetailSnapshot(id, token) {
    try {
      var result = await api.get('/api/audits/' + enc(id));
      return isCurrentDetail(token) ? prepareSnapshot(result) : null;
    } catch (error) {
      if (isCurrentDetail(token)) throw error;
      return null;
    }
  }
  async function viewAudit(id) {
    var token = ++S.loadToken;
    var snapshot = await requestDetailSnapshot(id, token);
    if (!isCurrentDetail(token)) return;
    if (!snapshot) throw new Error('Audit natijasi yaroqsiz yoki demo manbadan olingan.');
    S.snapshot = snapshot; S.selectedId = snapshot.auditId;
    await navigate('audit');
  }

  function showAuth(error) {
    if (!S.enabled) return;
    el('stage').inert = true;
    var setup = S.setupRequired;
    var secret = function (name, autocomplete, extra) { return secretInput(name, ' autocomplete="' + autocomplete + '" required maxlength="256"' + (extra || '')); };
    var brand = '<aside class="auth-brand"><div class="auth-logo"><span class="brand-mark" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><path d="M5 20 12 4l7 16"/><path d="M8.2 14h7.6"/></svg></span><strong>ARKON</strong>Desktop</div><div class="auth-statement"><p class="auth-eyebrow">// Lokal audit stansiyasi</p><h1>Tarmoq auditi.<br><em>Faqat o‘qish rejimida.</em></h1><p>Qurilmalarni aniqlash, konfiguratsiyani tekshirish va topilmalarni dalil bilan qayd etish — barchasi shu kompyuterda.</p><div class="auth-scope" aria-hidden="true"><span><i></i>faqat o‘qish</span><span><i></i>oflayn</span><span><i></i>shifrlangan ombor</span></div></div><dl class="auth-facts"><div><dt>Xizmat</dt><dd>' + esc(host.location.host || 'mahalliy') + '</dd></div><div><dt>Versiya</dt><dd>' + esc(S.version || '—') + '</dd></div><div><dt data-i18n-ctx="data">Ma’lumot</dt><dd>shu qurilmada</dd></div></dl><div class="auth-radar" aria-hidden="true"><svg viewBox="0 0 600 600"><defs><linearGradient id="authSweep" x1="0" y1="0" x2="1" y2="0"><stop offset="0" class="sweep-a"/><stop offset="1" class="sweep-b"/></linearGradient></defs><circle class="radar-ring" cx="300" cy="300" r="290"/><circle class="radar-ring" cx="300" cy="300" r="218"/><circle class="radar-ring" cx="300" cy="300" r="145"/><circle class="radar-ring" cx="300" cy="300" r="72"/><line class="radar-axis" x1="300" y1="10" x2="300" y2="590"/><line class="radar-axis" x1="10" y1="300" x2="590" y2="300"/><g class="auth-sweep"><path d="M300 300 L444.3 48.5 A290 290 0 0 1 590 300 Z" fill="url(#authSweep)"/><line x1="300" y1="300" x2="590" y2="300"/></g><circle class="auth-core" cx="300" cy="300" r="7"/></svg></div></aside>';
    setDialog(setup ? 'Birinchi administrator' : 'Tizimga kirish', brand + '<div class="auth-form"><p class="auth-lead">' + (setup ? 'Mahalliy administrator hisobini yarating. Auditlar va sozlamalar shu o‘rnatishda saqlanadi.' : 'Mahalliy hisobingiz bilan kiring.') + '</p><form data-real-form="auth" autocomplete="on">' + field('Foydalanuvchi nomi', 'authUsername', input('authUsername', '', ' autocomplete="username" required minlength="3" maxlength="64" autofocus')) + field('Parol', 'authPassword', secret('authPassword', setup ? 'new-password' : 'current-password', setup ? ' minlength="12"' : ''), setup ? 'Kamida 12 ta belgi. Harf, raqam va belgilarni aralashtirish xavfsizroq.' : '') + (setup ? field('Parolni takrorlang', 'authConfirm', secret('authConfirm', 'new-password', ' minlength="12" data-match="authPassword"'), 'Yuqoridagi parolni yana bir marta yozing.') : '') + '<p class="auth-caps" id="authCaps" role="status" hidden>' + glyph('warning') + 'Caps Lock yoqilgan</p>' + formError() + formButtons(setup ? 'Hisobni yaratish' : 'Kirish', false) + '</form><p class="runtime-auth-note">' + glyph('lock') + (setup ? 'Parol faqat shu qurilmada, xesh ko‘rinishida saqlanadi.' : 'Sessiya qulflanganda audit natijalari bazada saqlanib qoladi.') + '</p></div>', true);
    el('modal').classList.add('auth-dialog');
    var caps = function (event) { var note = el('authCaps'); if (note && event.getModifierState) note.hidden = !event.getModifierState('CapsLock'); };
    el('modal').onkeydown = caps; el('modal').onkeyup = caps;
    if (error) showError(error, true);
  }
  async function authenticate(form) {
    if (S.authBusy) return;
    var fd = new FormData(form), password = String(fd.get('authPassword') || '');
    if (S.setupRequired && password !== fd.get('authConfirm')) throw new Error('Takrorlangan parol mos kelmadi.');
    S.authBusy = true;
    var submit = form.querySelector('button[type="submit"]'), submitLabel = submit && submit.innerHTML;
    if (submit) { submit.disabled = true; submit.setAttribute('aria-busy', 'true'); submit.textContent = 'Tekshirilmoqda…'; }
    try {
      var result = await api.post(S.setupRequired ? '/api/setup' : '/api/login', {username: String(fd.get('authUsername') || '').trim(), password: password});
      var boot = result && result.mode === 'local' ? result : await api.bootstrap();
      form.reset();
      applyBootstrap(boot);
      if (!S.authenticated) { showAuth(); return; }
      el('stage').inert = false; el('modal').dataset.locked = 'false'; closeDialog();
      renderHome();
      await refreshOverview();
      S.page = 'home'; renderCurrent(); focusPageHeading(); schedulePoll();
      notify('Xush kelibsiz, ' + S.user.username + '.');
    } finally { password = ''; S.authBusy = false; if (submit && submit.isConnected) { submit.disabled = false; submit.removeAttribute('aria-busy'); submit.innerHTML = submitLabel; } }
  }
  function applyBootstrap(boot) {
    S.version = boot.version || '2.0'; S.setupRequired = !!boot.setupRequired;
    S.authenticated = !!boot.authenticated; S.user = boot.user || null;
    S.capabilities = boot.capabilities || {}; S.connected = true;
    if (!S.authenticated) applyLanguageSetting(boot.language);
    renderShell();
  }
  async function lockSession() {
    stopDiscovery(true);
    if (canDiscover()) preserveRender();
    await api.post('/api/logout', {});
    await sessionExpired();
  }
  async function sessionExpired() {
    if (!S.enabled || S.authBusy) return;
    host.clearTimeout(S.pollTimer); S.pollTimer = null;
    stopDiscovery(true);
    S.inventoryVersion += 1;
    S.authenticated = false; S.user = null; S.audits = []; S.inventory = []; S.findings = []; S.vault = []; S.users = []; S.logs = [];
    S.snapshot = S.latest = null; S.selectedId = S.activeId = null;
    S.settings = {}; S.license = S.knowledge = S.nuclei = S.v2permissions = S.knowledgeSearch = S.policy = S.compliance = S.catalog = S.logIntegrity = null;
    resetRiskCache(); openRisk = null;
    S.errors = {}; S.query = S.category = S.severity = S.findingStatus = ''; S.page = 'home'; S.returnFocus = null; S.lastRefresh = null; S.renderedPage = null;
    el('detail').textContent = ''; el('detail').hidden = true; el('detail').classList.remove('active');
    el('home').hidden = false; el('home').classList.add('active');
    renderHome(); renderShell();
    var modal = el('modal');
    if (dialogCloseTimer) { host.clearTimeout(dialogCloseTimer); dialogCloseTimer = null; }
    modal.classList.remove('is-closing');
    if (modal.open) { modal.dataset.locked = 'false'; modal.close(); }
    try { applyBootstrap(await api.bootstrap()); } catch (error) { S.connected = false; renderShell(); showAuth(error); return; }
    showAuth();
  }


  // Local network detection: suggestions only. Nothing is stored, started or confirmed here.
  function netBox(targetId, autoFill, label) {
    return '<div class="runtime-netsuggest" data-net-target="' + esc(targetId) + '" data-net-label="' + esc(label || '') + '"' + (autoFill ? ' data-net-autofill="true"' : '') + ' aria-live="polite"><p class="runtime-muted">Mahalliy tarmoq aniqlanmoqda…</p></div>';
  }
  function netCount(value) {
    var n = Number(value);
    return Number.isFinite(n) ? String(Math.trunc(n)).replace(/\B(?=(\d{3})+(?!\d))/g, ' ') : '—';
  }
  function netHosts(value) { return Number(value) === 1 ? '1 ta manzil' : netCount(value) + ' ta manzil'; }
  function netLine(item) { return esc(item.cidr) + ' · ' + esc(item.interface) + ' · ' + netHosts(item.hostCount); }
  function netLead(filled, label) {
    return filled ? 'Doira shu kompyuterdagi tarmoqdan avtomatik aniqlandi. Uni o‘zgartirishingiz mumkin; audit o‘zi boshlanmaydi.' : 'Shu kompyuterdagi tarmoqlar. Bosilsa' + (label ? ' «' + label + '»' : '') + ' maydoniga yoziladi; audit o‘zi boshlanmaydi.';
  }
  function netSuggestionHtml(data, targetId, fill, label) {
    var items = list(data.items);
    if (!items.length) return '<p class="runtime-muted">' + esc(data.message || 'Mahalliy tarmoq aniqlanmadi. Doirani qo‘lda kiriting.') + '</p>';
    var rows = items.map(function (item) {
      var note = item.virtual ? ' <span class="runtime-net-tag">virtual yoki VPN</span>' : '';
      if (item.tooLarge) {
        var fit = item.scope ? '<button type="button" class="runtime-net-pick" data-real-action="use-network" data-scope="' + esc(item.scope) + '" data-target="' + esc(targetId) + '"><span class="runtime-net-eyebrow">Toraytirilgan taklif</span><strong>' + esc(item.scope) + '</strong><small>Kompyuter atrofidagi blok · ' + netHosts(item.scopeHostCount) + '</small></button>' : '';
        return '<li><p class="runtime-net-warn">Tarmoq juda katta: ' + netLine(item) + '. Chegara ' + netHosts(data.maxHosts) + '.' + note + '</p>' + (fit || '<p class="runtime-muted">Chegaraga sig‘adigan blok topilmadi. Doirani qo‘lda kiriting.</p>') + '</li>';
      }
      return '<li><button type="button" class="runtime-net-pick" data-real-action="use-network" data-scope="' + esc(item.scope) + '" data-target="' + esc(targetId) + '"><span class="runtime-net-eyebrow">Aniqlangan tarmoq</span><strong>' + esc(item.cidr) + '</strong><small>' + esc(item.interface) + ' · ' + netHosts(item.hostCount) + (item.virtual ? ' · virtual yoki VPN' : '') + '</small></button></li>';
    }).join('');
    return '<p class="runtime-muted runtime-net-lead">' + esc(netLead(fill, label)) + '</p><ul class="runtime-net-list">' + rows + '</ul>';
  }
  async function loadNetworkSuggestions(root) {
    var box = root && root.querySelector('.runtime-netsuggest');
    if (!box) return;
    var targetId = box.dataset.netTarget, label = box.dataset.netLabel || '', data;
    try { data = await api.get('/api/network/local'); }
    catch (error) { data = null; }
    var target = el(targetId);
    if (!box.isConnected || !target) return;
    if (!data || !Array.isArray(data.items)) { box.innerHTML = '<p class="runtime-muted">Tarmoqni aniqlab bo‘lmadi. Doirani qo‘lda kiriting.</p>'; return; }
    var only = list(data.items).filter(function (item) { return item.preferred && item.scope; })[0];
    // Pre-fill only an empty field and only for one unambiguous network; the user still confirms and starts.
    var fill = !!(only && box.dataset.netAutofill === 'true' && !target.value.trim());
    if (fill) target.value = only.scope;
    box.innerHTML = netSuggestionHtml(data, targetId, fill, label);
    if (fill) {
      var filled = only.scope;
      target.addEventListener('input', function onEdit() {
        if (target.value.trim() === filled) return;
        var lead = box.querySelector('.runtime-net-lead');
        if (lead) lead.textContent = netLead(false, label);
        target.removeEventListener('input', onEdit);
      });
    }
  }
  function useNetwork(node) {
    var target = el(node.dataset.target);
    if (!target || !node.dataset.scope) return;
    target.value = node.dataset.scope;
    target.dispatchEvent(new Event('input', {bubbles: true}));
    target.focus();
    notify('Doira maydonga yozildi. Tekshirib, o‘zingiz tasdiqlang.');
  }
  // End of local network detection.

  async function openAuditDialog(prefill) {
    if (!canWrite()) { notify('Audit boshlash uchun auditor yoki administrator roli kerak.'); return; }
    if (S.activeId) { await viewAudit(S.activeId); notify('Avval joriy auditni yakunlang yoki to‘xtating.'); return; }
    var token = ++S.loadToken;
    var trigger = captureFocus(document.activeElement), s = S.settings, vault;
    try { vault = list(await api.get('/api/vault')); }
    catch (error) {
      if (!isCurrentDetail(token)) return;
      if (error.status !== 403) throw error;
      vault = [];
    }
    if (!isCurrentDetail(token)) return;
    S.vault = vault;
    try { S.v2permissions = await api.get('/api/v2-permissions'); } catch (error) { S.v2permissions = null; }
    try { S.nuclei = await api.get('/api/nuclei'); } catch (error) { S.nuclei = null; }
    var scope = prefill || s.scope || '';
    setDialog('Yangi avtomatik audit', '<p>Ruxsat berilgan doirani ko‘rsating. Audit qurilmalarni aniqlaydi, mavjud tekshiruvlarni bajaradi va natijani saqlaydi. Hech narsa o‘zgartirilmaydi — faqat o‘qiladi.</p><form data-real-form="audit">' +
      group('1. Nimani tekshiramiz', field('Audit doirasi', 'auditScopeInput', textarea('auditScopeInput', scope, ' required rows="2" maxlength="4096" autofocus placeholder="192.168.10.0/24 yoki 192.168.10.10–192.168.10.30"'), 'Bitta qurilma (192.168.10.5), butun tarmoq (192.168.10.0/24), oraliq yoki host nomi. Bir nechtasini vergul yoki yangi qatordan ajrating.') + netBox('auditScopeInput', true, 'Audit doirasi') +
        field('Istisno manzillar · ixtiyoriy', 'auditExclusions', textarea('auditExclusions', Array.isArray(s.exclude) ? s.exclude.join('\n') : s.exclude || '', ' rows="2" maxlength="8192" placeholder="Masalan: 192.168.10.1"'), 'Bu manzillar doira ichida bo‘lsa ham tekshirilmaydi. Har birini yangi qatordan yozing.')) +
      '<details class="runtime-details"><summary>Ulanish parametrlari · odatdagi qiymatlar ko‘p holatda yetarli</summary>' +
        field('TCP portlari', 'auditPorts', input('auditPorts', (s.ports || [22, 80, 443, 445, 3389, 5986, 8080, 8443]).join(', '), ' required maxlength="4096" data-port-field="1"'), 'Qaysi xizmatlar ochiqligini aniqlash uchun. Tugmalar bilan tanlang yoki o‘zingiz yozing (1–65535).') + portChips('auditPorts') +
        '<div class="runtime-form-grid">' +
        field('Javob kutish vaqti (ms)', 'auditTimeout', input('auditTimeout', s.timeoutMs || 500, ' type="number" min="100" max="10000" required'), 'Bir ulanish uchun, 100–10000. Sekin tarmoqda oshiring.') +
        field('Bir vaqtdagi ulanishlar', 'auditConcurrency', input('auditConcurrency', s.concurrency || 16, ' type="number" min="1" max="64" required'), '1–64. Kam bo‘lsa, tarmoqqa yengilroq.') +
        field('Manzillar soni chegarasi', 'auditMaxHosts', input('auditMaxHosts', s.maxHosts || 4096, ' type="number" min="1" max="65536" required'), 'Doira shundan katta bo‘lsa, audit boshlanmaydi.') + '</div></details>' +
      (S.vault.length ? '<details class="runtime-details"><summary>Saqlangan hisoblar · ixtiyoriy</summary><p>Faqat mos doiraga tegishli hisob ishlatiladi. Yangi hisob Sozlamalar bo‘limida qo‘shiladi.</p><div class="runtime-credential-choices">' + S.vault.map(function (v) { return '<label class="runtime-check"><input type="checkbox" name="credentialIds" value="' + esc(v.id) + '"' + (v.domainAdmin ? ' data-privileged="1"' : '') + '><span>' + esc(v.name || credentialLabel(v)) + '<small>' + esc(credentialLabel(v) + (v.domainAdmin ? ' · Domain Admin' : '') + ' · ' + (v.scope || (v.scopes || []).join(', '))) + '</small></span></label>'; }).join('') + '</div>' + reauthField(S.vault) + '</details>' : '<p class="runtime-muted">Hisob tanlanmagan. Hisobsiz tekshiruvlar bilan davom etiladi; ruxsat talab qiladigan natijalar alohida belgilanadi.</p>') +
      group('2. Ruxsat', field('Ruxsat qachongacha amal qiladi', 'authorizationExpiry', input('authorizationExpiry', localInputDate(), ' type="datetime-local" required data-real-change="expiry"'), 'Vaqt shu kompyuterning mahalliy vaqti bilan. Tez tanlash:') +
        '<div class="port-chips" role="group" aria-label="Muddatni tez tanlash">' + expiryPresets.map(function (pair) { return button(esc(pair[1]), 'expiry-preset', attr('hours', pair[0]), 'pick-chip'); }).join('') + '</div>' +
        '<p id="authorizationExpiryText" class="runtime-muted" role="status">' + esc(expiryText(localInputDate())) + '</p>' +
        '<label class="runtime-check runtime-authorization"><input type="checkbox" name="authorizationConfirmed" required><span>Ko‘rsatilgan doiradagi qurilmalarni tekshirishga vakolatim borligini tasdiqlayman.</span></label>') +
      v2Group(S.nuclei && S.nuclei.settings && S.nuclei.settings.enabled && S.nuclei.state === 'ready', 'audit') +
      formError() + formButtons('Auditni boshlash') + '</form>', false, trigger);
    syncPortChips(el('auditPorts'));
    loadNetworkSuggestions(el('modal'));
  }
  function splitScope(value) { return String(value || '').split(/[\n,;]+/).map(function (part) { return part.trim(); }).filter(Boolean); }
  function parsePorts(value) {
    var ports = String(value || '').split(/[\s,;]+/).filter(Boolean).map(function (n) { if (!/^\d+$/.test(n) || Number(n) < 1 || Number(n) > 65535) throw new Error('Portlar 1–65535 oralig‘idagi butun son bo‘lishi kerak.'); return Number(n); });
    if (!ports.length) throw new Error('Kamida bitta TCP portini kiriting.');
    return Array.from(new Set(ports));
  }
  function portList(value) { return String(value || '').split(/[\s,;]+/).filter(Boolean).map(Number).filter(function (n) { return Number.isInteger(n) && n >= 1 && n <= 65535; }); }
  function togglePortList(value, port) { var ports = portList(value), at = ports.indexOf(Number(port)); if (at === -1) ports.push(Number(port)); else ports.splice(at, 1); return Array.from(new Set(ports)).sort(function (a, b) { return a - b; }).join(', '); }
  function portChips(target) {
    return '<div class="port-chips" role="group" aria-label="Keng tarqalgan portlar" data-port-chips="' + esc(target) + '">' + portNames.map(function (pair) { return button(pair[0] + ' <small>' + esc(pair[1]) + '</small>', 'port-toggle', attr('port', pair[0]) + attr('target', target) + ' aria-pressed="false"', 'pick-chip'); }).join('') + '</div>';
  }
  function syncPortChips(fieldNode) {
    var group = document.querySelector('[data-port-chips="' + fieldNode.id + '"]'); if (!group) return;
    var ports = portList(fieldNode.value);
    group.querySelectorAll('[data-real-action="port-toggle"]').forEach(function (chip) { chip.setAttribute('aria-pressed', String(ports.indexOf(Number(chip.dataset.port)) !== -1)); });
  }
  function expiryText(value) {
    var at = new Date(value);
    if (!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}/.test(String(value)) || Number.isNaN(at.getTime())) return 'Muddatni kiriting.';
    if (at.getTime() <= Date.now()) return 'Bu vaqt o‘tib ketgan. Kelajakdagi vaqtni tanlang.';
    return 'Ruxsat ' + value.slice(8, 10) + '.' + value.slice(5, 7) + '.' + value.slice(0, 4) + ' ' + value.slice(11, 16) + ' gacha amal qiladi. Shu vaqtda audit o‘zi to‘xtaydi va olingan qisman natijalar saqlanadi.';
  }
  async function startAudit(form) {
    var fd = new FormData(form), expiry = new Date(fd.get('authorizationExpiry'));
    if (!fd.has('authorizationConfirmed')) throw new Error('Audit doirasi uchun vakolatni tasdiqlang.');
    if (Number.isNaN(expiry.getTime()) || expiry.getTime() <= Date.now()) throw new Error('Ruxsat muddati kelajakdagi vaqt bo‘lishi kerak.');
    var payload = {scope: String(fd.get('auditScopeInput') || '').trim().replace(/–/g, '-'), exclusions: splitScope(fd.get('auditExclusions')), ports: parsePorts(fd.get('auditPorts')), timeoutMs: Number(fd.get('auditTimeout')), concurrency: Number(fd.get('auditConcurrency')), maxHosts: Number(fd.get('auditMaxHosts')), authorization: {confirmed: true, expiresAt: expiry.toISOString()}, credentialIds: fd.getAll('credentialIds')};
    reauthProof(form, fd, payload);
    var v2 = v2Choice(fd);
    if (v2) payload.safeConfirmation = v2;
    var snapshot;
    try { snapshot = prepareSnapshot(await api.post('/api/audits', payload)); }
    catch (error) { clearReauth(); throw error; }
    if (!snapshot) throw new Error('Xizmat audit identifikatorini qaytarmadi. Auditlar ro‘yxatini yangilang.');
    closeDialog(); S.snapshot = S.latest = snapshot; S.selectedId = snapshot.auditId; S.activeId = isActive(snapshot) ? snapshot.auditId : null;
    S.audits.unshift(snapshot); await navigate('audit'); renderHome(); schedulePoll();
    notify('Audit boshlandi. Natijalar kelishi bilan ko‘rsatiladi.');
  }
  async function controlAudit(action) {
    if (!canWrite()) throw new Error('Bu rol auditni boshqara olmaydi.');
    var current = S.snapshot && isActive(S.snapshot) ? S.snapshot : S.latest && isActive(S.latest) ? S.latest : null;
    if (!current) return;
    var snapshot = prepareSnapshot(await api.post('/api/audits/' + enc(current.auditId) + '/control', {action: action}));
    if (!snapshot) snapshot = prepareSnapshot(await api.get('/api/audits/' + enc(current.auditId)));
    if (snapshot) {
      if (S.selectedId === snapshot.auditId) S.snapshot = snapshot;
      S.latest = snapshot;
      if (!isActive(snapshot)) S.activeId = null;
      if (S.page === 'audit' && S.snapshot) { host.ARKONAuditView.update(S.snapshot, auditOptions(S.snapshot)); applyRole(); }
      renderHome();
    }
    notify(action === 'stop' ? 'Audit to‘xtatildi. Olingan qisman natijalar saqlandi.' : action === 'pause' ? 'Audit pauzaga olindi.' : 'Audit davom ettirildi.');
    if (action === 'stop') { await refreshOverview(); if (S.page !== 'audit') renderCurrent(); }
    schedulePoll();
  }

  function safeServiceUrl(value) { try { var url = new URL(value); return ['http:', 'https:'].includes(url.protocol) && !url.username && !url.password ? url.href : null; } catch (_) { return null; } }
  var advisoryBasis = {cpe_configuration: 'NVD CPE sharti', cpe_range_undecided: 'NVD CPE sharti: versiya oralig‘i aniq solishtirilmadi', msrc_affected_product: 'MSRC mahsuloti',
    msrc_build_below_fix: 'MSRC tuzatish buildidan past', debian_package_version: 'Debian tuzatish chegarasidan past',
    ubuntu_package_version: 'Ubuntu tuzatish chegarasidan past', rpm_package_version: 'RPM tuzatish chegarasidan past',
    nuclei_template: 'Nuclei shabloni javobda belgini topdi (faqat o‘qish so‘rovi)'};
  var advisoryVendors = {DSA: 'Debian', DLA: 'Debian LTS', USN: 'Ubuntu', RHSA: 'Red Hat', RLSA: 'Rocky Linux', ALSA: 'AlmaLinux', CESA: 'CentOS', ELSA: 'Oracle Linux', FEDORA: 'Fedora'};
  var cvssNames = {critical: 'Kritik', high: 'Yuqori', medium: 'O‘rta', low: 'Past', none: 'Yo‘q'};
  var priorityNames = {P0: 'Zudlik bilan', P1: 'Yuqori', P2: 'O‘rta', P3: 'Past'};
  function scoreChip(label, value, kind) { return '<span class="runtime-score' + (kind ? ' ' + kind : '') + '"><span>' + esc(label) + '</span>' + (value ? '<b>' + esc(value) + '</b>' : '') + '</span>'; }
  function scoreDay(value) { return value ? String(value).slice(0, 10) : ''; }
  // CVSS 3.1, CVSS 4.0, KEV and EPSS are shown as separate badges, each with its own source and date. A dataset the package does not carry is
  // "unknown" (never zero or clean); an old dataset is shown as stale.
  function candidateScores(item) {
    var scores = item && item.scores && typeof item.scores === 'object' ? item.scores : null;
    if (!scores) return '<small class="runtime-cell-note">Baholar: paketda CVSS, KEV va EPSS ma’lumoti yo‘q yoki bu yozuv CVE bilan bog‘lanmagan.</small>';
    var chips = [], notes = [];
    var cvss = scores.cvss || {}, kev = scores.kev || {}, epss = scores.epss || {};
    if (cvss.state === 'scored') {
      [['v31', 'CVSS 3.1'], ['v40', 'CVSS 4.0']].forEach(function (pair) {
        var metric = cvss[pair[0]];
        if (metric && typeof metric.baseScore === 'number') chips.push(scoreChip(pair[1], metric.baseScore.toFixed(1) + ' · ' + (cvssNames[metric.severity] || '') + (metric.scoreMatchesVector === false ? ' · ball vektorga mos emas' : ''), metric.scoreMatchesVector === false ? 'warn' : 'rated ' + esc(metric.severity)));
        else chips.push(scoreChip(pair[1], 'yozuv yo‘q', 'unknown'));
      });
    } else chips.push(scoreChip('CVSS', cvss.state === 'absent' ? 'bazada yo‘q' : 'paketda yo‘q', 'unknown'));
    if (cvss.state === 'scored' || cvss.state === 'absent') notes.push('CVSS: ' + esc(cvss.source) + ', ' + esc(scoreDay(cvss.date)) + (cvss.stale ? ' (eskirgan)' : ''));
    if (kev.state === 'listed') chips.push(scoreChip('KEV', 'ro‘yxatda' + (kev.knownRansomwareCampaignUse === 'Known' ? ' · ransomware' : ''), 'kev'));
    else chips.push(scoreChip('KEV', kev.state === 'not_listed' ? 'ro‘yxatda yo‘q' : 'ma’lumot yo‘q', 'unknown'));
    if (kev.state === 'listed' || kev.state === 'not_listed') notes.push('KEV: ' + esc(kev.source) + ', ' + esc(scoreDay(kev.date)) + (kev.state === 'listed' ? ', qo‘shilgan ' + esc(kev.dateAdded) + ', muddat ' + esc(kev.dueDate) : '') + (kev.stale ? ' (eskirgan)' : ''));
    if (epss.state === 'scored') chips.push(scoreChip('EPSS', epss.score + ' · foiz tartibi ' + epss.percentile + (epss.stale ? ' · eskirgan' : ''), epss.stale ? 'stale' : ''));
    else chips.push(scoreChip('EPSS', epss.state === 'not_scored' ? 'bahosi yo‘q' : 'ma’lumot yo‘q', 'unknown'));
    if (epss.state === 'scored' || epss.state === 'not_scored') notes.push('EPSS: ' + esc(epss.source) + ' ' + esc(epss.modelVersion) + ', ' + esc(scoreDay(epss.modelDate)) + (epss.stale ? ' (30 kundan eski: ustuvorlikka qo‘shilmadi)' : ''));
    return '<div class="runtime-scores">' + chips.join('') + '</div>' + (notes.length ? '<small class="runtime-cell-note">' + notes.join(' · ') + '</small>' : '');
  }
  function candidatePriority(item) {
    var risk = item && item.candidateRisk;
    if (!risk || typeof risk !== 'object') return '';
    var factors = list(risk.factors).map(function (factor) { return '<li><strong>' + esc(factor.label) + ':</strong> ' + esc(factor.text) + '</li>'; }).join('');
    return '<div class="runtime-priority">' + severity(risk.level) + '<strong>Ko‘rib chiqish ustuvorligi ' + esc(risk.priority) + (priorityNames[risk.priority] ? ' · ' + esc(priorityNames[risk.priority]) : '') + '</strong></div>' +
      '<small class="runtime-cell-note">Bu CVE nomzodi: tasdiqlangan topilma emas va topilmalar hisobiga kirmaydi.</small>' +
      (factors ? '<details class="runtime-details"><summary>Ustuvorlik qanday hisoblandi</summary><ul class="runtime-factor-list">' + factors + '</ul></details>' : '');
  }
  function deviceAdvisories(device) {
    var matches = list(device.advisories).filter(function (item) {
      return item && (item.source === 'offline_knowledge' || item.source === 'nuclei') && item.matchStatus === 'candidate';
    });
    if (!matches.length) return '';
    return '<h3>CVE nomzodlari</h3><p class="runtime-muted">Versiya mosligini ishlab chiqaruvchi va patch dalili bilan tasdiqlash kerak.</p>' +
      table(['Yozuv IDsi', 'Mahsulot', 'Kuzatilgan versiya', 'Moslik asosi', 'Baholar va ustuvorlik'], matches.map(function (item) {
        var range = item.matchedRange;
        var basis = item.matchBasis === 'numeric_version_range' && range && range.minInclusive && range.maxExclusive
          ? '≥ ' + range.minInclusive + ', < ' + range.maxExclusive : advisoryBasis[item.matchBasis] || 'Aniq versiya';
        var packageNote = item.knowledgeSequence == null ? '' : '<small class="runtime-cell-note">Paket ketma-ketligi ' + esc(item.knowledgeSequence) + '</small>';
        var fix = item.fixedVersion || item.fixedBuild;
        var fixNote = fix ? '<small class="runtime-cell-note">Manbadagi tuzatish versiyasi ' + esc(fix) + '</small>' : '';
        var vendor = item.vendorAdvisory ? '<small class="runtime-cell-note">Vendor xabarnomasi ' + esc(item.vendorAdvisory) + ' (' + esc(advisoryVendors[String(item.vendorAdvisory).split('-')[0]] || 'vendor') + ')</small>' : '';
        var ambiguity = item.ambiguity && item.ambiguity.text ? '<small class="runtime-cell-note">Noaniqlik sababi: ' + esc(item.ambiguity.text) + '</small>' : '';
        var buildNote = item.installedBuild ? '<small class="runtime-cell-note">UBR bilan build ' + esc(item.installedBuild) + '</small>' : '';
        var nuclei = item.source === 'nuclei' ? '<small class="runtime-cell-note">Shablon ' + esc(item.templateId) + (item.evidence && item.evidence.details && item.evidence.details.reviewer ? ' · ko‘rib chiquvchi ' + esc(item.evidence.details.reviewer) + ', ' + esc(scoreDay(item.evidence.details.reviewedAt)) : '') + '. Ekspluatatsiya qilinmagan.</small>' : '';
        var snap = S.snapshot, rec = snap && list(snap.vulnerabilities).find(function (r) { return list(r.candidateIds).indexOf(item.id) !== -1 && String(r.deviceId) === String(device.id); });
        var recordLink = rec ? '<small class="runtime-cell-note">' + confidenceChip(rec.confidence.level) + ' ' + button('Yozuv va dalillar', 'finding', attr('id', rec.workflowId) + attr('audit-id', snap.auditId), 'text-button') + '</small>' : '';
        return ['<span class="runtime-id">' + esc(item.advisoryId || item.id) + '</span>' + recordLink, esc(item.observedProduct || item.product), esc(item.observedVersion) + buildNote, esc(basis) + ambiguity + vendor + fixNote + nuclei + packageNote, candidateScores(item) + candidatePriority(item)];
      }));
  }
  function deviceBackports(checks) {
    var control = checks.find(function (record) { return record.id === 'KNOWLEDGE-MATCH'; });
    var details = control && control.evidence && control.evidence.details;
    var legacy = details && !details.fixThresholds;
    var rows = list(details && (legacy ? details.debianFixThresholds : details.fixThresholds));
    var count = details && (legacy ? details.debianFixThresholdCount : details.fixThresholdCount);
    if (!rows.length) return '';
    return '<h3>Tuzatish chegarasiga yetgan paket va buildlar</h3>' +
      table(['CVE', 'Manba', 'Paket yoki mahsulot', 'Reliz yoki hujjat', 'Kuzatilgan versiya', 'Tuzatish versiyasi'], rows.map(function (item) {
        return [esc(item.id), esc(item.provider || 'Debian'), esc(item.sourcePackage || item.providerProduct),
          esc(item.distributionRelease || item.documentId), esc(item.installedSourceVersion || item.installedBuild),
          esc(item.fixedVersion || item.fixedBuild)];
      })) + (count > rows.length ? '<p class="runtime-muted">Jadvalda dastlabki 50 ta natija ko‘rsatilgan.</p>' : '');
  }
  // Active Directory panel model: figures and lists read from the directory checks stored for one domain controller. A figure the audit did not
  // read completely is null and is shown as "o‘qilmadi"; nothing is estimated, summed from partial lists or filled in.
  var adControlOrder = Array.from({length: 44}, function (_, index) { return 'AD-' + String(index + 1).padStart(3, '0'); });
  var adTrustClasses = {external: 'Tashqi', forest: 'Forest', within_forest: 'Forest ichida', realm: 'Kerberos realm'};
  function adStored(checks, id) {
    var found = list(checks).filter(function (item) { return item && item.id === id; });
    if (found.length !== 1) return null;
    var proof = found[0].evidence, details = proof && typeof proof === 'object' ? proof.details : null;
    return {check: found[0], details: details && typeof details === 'object' && !Array.isArray(details) ? details : null};
  }
  function adRows(value) { return list(value).filter(function (row) { return row && typeof row === 'object' && !Array.isArray(row); }); }
  function adPanelModel(device) {
    var checks = list(device && device.checks), inventory = device && device.inventory && typeof device.inventory === 'object' ? device.inventory : {};
    var summary = inventory.activeDirectory && typeof inventory.activeDirectory === 'object' ? inventory.activeDirectory : null;
    var controls = adControlOrder.map(function (id) {
      var stored = adStored(checks, id);
      return stored ? {id: id, title: stored.check.title || id, outcome: stored.check.outcome || stored.check.status || 'not_checked', reason: stored.check.reason || ''} : null;
    }).filter(Boolean);
    if (!summary && !controls.length) return null;
    var count = function (key) { return summary && typeof summary[key] === 'number' && summary[key] >= 0 ? summary[key] : null; };
    var name = function (key) { return summary && typeof summary[key] === 'string' && summary[key] ? summary[key] : null; };
    var detailsOf = function (id) { var stored = adStored(checks, id); return stored && stored.details ? stored.details : {}; };
    var chainStored = adStored(checks, 'AD-015'), chainDetails = detailsOf('AD-015');
    var chains = adRows(chainDetails.chains).filter(function (row) { return Array.isArray(row.chain) && row.chain.length > 1; });
    return {
      stats: [['Domen', name('domain')], ['Forest ildizi', name('forestRoot')], ['Domen kontrollerlari', count('domainControllers')], ['Saytlar', count('sites')], ['Trustlar', count('trusts')],
        ['Foydalanuvchi hisoblari', count('users')], ['Shundan yoqilgan', count('enabledUsers')], ['Kompyuter hisoblari', count('computers')], ['Guruhlar', count('groups')],
        ['Xizmat hisoblari (SPN bor)', count('serviceAccounts')], ['Imtiyozli hisoblar', count('privilegedAccounts')]],
      groups: adRows(summary && summary.privilegedGroups).map(function (row) { return {label: String(row.label || '—'), members: typeof row.members === 'number' ? row.members : null, complete: row.complete === true}; }),
      chains: {rows: chains, complete: chainDetails.complete === true, outcome: chainStored ? chainStored.check.outcome : null, reason: chainStored ? chainStored.check.reason || '' : '', count: typeof chainDetails.chainCount === 'number' ? chainDetails.chainCount : chains.length},
      controllers: adRows(detailsOf('AD-003').dcs), fsmo: adRows(detailsOf('AD-004').roles), trusts: adRows(detailsOf('AD-006').trusts), delegations: adRows(detailsOf('AD-023').delegations),
      security: adSecurityModel(detailsOf, function (id) { return controls.filter(function (row) { return row.id === id; })[0] || null; }),
      controls: controls
    };
  }
  // Directory-based security figures (AD-031, AD-035, AD-039, AD-040, AD-042). Every figure is read from the stored derived check; a control the audit
  // did not store, or stored with an outcome that is not a reading, contributes no rows and shows only its reason.
  function adSecurityModel(detailsOf, control) {
    var pso = detailsOf('AD-031'), kerberos = detailsOf('AD-035'), adcs = detailsOf('AD-039'), laps = detailsOf('AD-040'), gpo = detailsOf('AD-042');
    var effective = pso.effective && typeof pso.effective === 'object' && !Array.isArray(pso.effective) ? pso.effective : {};
    var whole = function (value) { return typeof value === 'number' && isFinite(value) ? value : null; };
    return {
      pso: {control: control('AD-031'), rows: adRows(pso.psos), effectiveRead: effective.read === true, effectiveReason: typeof effective.reason === 'string' ? effective.reason : '',
        withPso: whole(effective.withPso), total: whole(effective.total), accounts: adRows(effective.accounts).filter(function (row) { return row.resultantPso; })},
      kerberos: {control: control('AD-035'), age: whole(kerberos.krbtgtAgeDays), disabled: typeof kerberos.krbtgtDisabled === 'boolean' ? kerberos.krbtgtDisabled : null,
        controllers: adRows(kerberos.controllers), desOnly: kerberos.desOnlyFlag && typeof kerberos.desOnlyFlag === 'object' ? kerberos.desOnlyFlag : null,
        noPreauth: kerberos.noPreauth && typeof kerberos.noPreauth === 'object' ? kerberos.noPreauth : null},
      adcs: {control: control('AD-039'), cas: whole(adcs.caCount), templates: whole(adcs.templateCount), published: whole(adcs.published), undecided: whole(adcs.undecided),
        candidates: adRows(adcs.candidates)},
      laps: {control: control('AD-040'), eligible: whole(laps.eligible), covered: whole(laps.covered), percent: whole(laps.coveragePercent), overdue: whole(laps.overdue),
        unreadable: whole(laps.unreadable), uncovered: whole(laps.uncovered), legacy: laps.legacySchema === true, windows: laps.windowsSchema === true},
      gpo: {control: control('AD-042'), count: whole(gpo.count), rows: adRows(gpo.gpos), points: adRows(gpo.linkPoints), unlinked: list(gpo.unlinked), broken: list(gpo.brokenLinks),
        truncated: gpo.listTruncated === true}
    };
  }
  // End of Active Directory panel model.
  var adPatternNames = {esc1: 'ESC1', esc2: 'ESC2', esc3: 'ESC3', esc4: 'ESC4'};
  // Certificate purpose class of a template (AD-039) in plain words; an unknown value is shown as read.
  var adEkuClasses = {client_auth: 'mijoz kirishi', any_purpose: 'istalgan maqsad', no_eku: 'belgilanmagan (istalgan maqsad)', other: 'boshqa maqsad'};
  // Broad trustees a template DACL can name: well-known SIDs and the relative ids (RID) of domain groups. Only these are ever reported as "broad".
  var adBroadSids = {'S-1-1-0': 'Everyone: barcha foydalanuvchilar', 'S-1-5-11': 'Authenticated Users: tizimga kirgan har bir hisob', 'S-1-5-32-545': 'Users: mahalliy Users guruhi',
    'S-1-5-32-546': 'Guests: mehmon guruhi'};
  var adBroadRids = {'501': 'Guest: mehmon hisobi', '513': 'Domain Users: barcha domen foydalanuvchilari', '514': 'Domain Guests: domen mehmonlari', '515': 'Domain Computers: barcha domen kompyuterlari'};
  // One "who may ..." cell of the AD CS table. ``value`` is the list of broad trustee SIDs the DACL grants the right to: a non-empty list names them, an empty list
  // means none was found ("Yo‘q"), and anything else (null, absent, damaged) means the DACL was not read ("—"). ``others`` is the count of other, narrower trustees.
  function adTrusteeText(value, others) {
    if (!Array.isArray(value)) return '—';
    var sids = value.filter(function (sid) { return typeof sid === 'string' && /^S-1-\d+(-\d+)+$/.test(sid); });
    if (value.length && !sids.length) return '—';
    var named = sids.slice(0, 6).map(function (sid) {
      var parts = sid.split('-'), rid = parts[parts.length - 1], domain = sid.indexOf('S-1-5-21-') === 0 && parts.length >= 8;
      return adBroadSids[sid] || (domain && adBroadRids[rid] ? adBroadRids[rid] + ' (…-' + rid + ')' : sid);
    });
    var text = named.length ? named.join('; ') + (sids.length > named.length ? ' va yana ' + (sids.length - named.length) + ' ta' : '') : 'Yo‘q';
    return text + (typeof others === 'number' && others > 0 ? '; boshqa ' + others + ' ta hisob yoki guruh' : '');
  }
  var adKerberosClasses = {default: 'Standart (atribut belgilanmagan)', des: 'DES ruxsat etilgan', rc4_only: 'Faqat RC4', aes_and_rc4: 'AES va RC4', aes_only: 'Faqat AES'};
  function adSecurityHtml(security, section, cut, yes) {
    var cell = function (value) { return value == null || value === '' ? '—' : esc(value); };
    var why = function (item, fallback) { return item && item.reason ? item.reason : fallback; };
    var note = function (item, fallback) { return '<p class="runtime-muted">' + esc(why(item, fallback)) + '</p>'; };
    var ageText = function (never, seconds) { return never === true ? 'Cheklanmagan' : typeof seconds === 'number' ? String(Math.round(seconds / 86400)) : '—'; };
    var count = function (value) { return value == null ? 'O‘qilmadi' : String(value); };
    var kv = function (pairs) { return '<dl class="kv">' + pairs.map(function (pair) { return '<div><dt>' + esc(pair[0]) + '</dt><dd' + (pair[1] == null ? ' class="runtime-muted"' : '') + '>' + (pair[1] == null ? 'O‘qilmadi' : esc(pair[1])) + '</dd></div>'; }).join('') + '</dl>'; };
    var pso = security.pso, psoBody = cut(pso.rows, function (row) {
      return ['<strong>' + cell(row.name) + '</strong><small class="runtime-cell-note">Ustuvorlik: ' + cell(row.precedence) + '</small>', cell(row.minLength) + ' · ' + cell(row.history), ageText(row.maxAgeNever, row.maxAgeSeconds),
        cell(row.lockoutThreshold), cell(row.appliesCount) + (row.appliesTruncated ? '+' : '') + (Array.isArray(row.unknown) && row.unknown.length ? '<small class="runtime-cell-note">Ba’zi qiymatlar o‘qilmadi</small>' : '')];
    }, ['PSO', 'Uzunlik · tarix', 'Parol muddati (kun)', 'Bloklash chegarasi', 'Tatbiq etilgan'], pso.control && pso.control.outcome === 'observed' ? 'Domenda PSO yo‘q.' : why(pso.control, 'PSO ro‘yxati o‘qilmadi.'));
    psoBody += pso.effectiveRead && pso.total != null
      ? '<p class="runtime-muted">Imtiyozli hisoblardan ' + esc(pso.total) + ' tasining amaldagi PSO si (msDS-ResultantPSO) so‘raldi; PSO biriktirilgani: ' + esc(pso.withPso == null ? '—' : pso.withPso) + '. Atribut yo‘qligi «PSO yo‘q» ni isbotlamaydi.</p>' +
        (pso.accounts.length ? cut(pso.accounts, function (row) { return [cell(row.sam), '<span class="mono">' + cell(row.resultantPso) + '</span>']; }, ['Imtiyozli hisob', 'Amaldagi PSO'], '') : '')
      : '<p class="runtime-muted">' + esc(pso.effectiveReason || 'Imtiyozli hisoblarning amaldagi PSO si o‘qilmadi.') + '</p>';
    var kerberos = security.kerberos, kerberosBody = kv([['krbtgt parolining yoshi (kun)', kerberos.age], ['krbtgt hisobi holati', kerberos.disabled == null ? null : kerberos.disabled ? 'O‘chirilgan (bu odatiy holat)' : 'Yoqilgan'],
      ['Faqat DES kaliti bayrog‘i (hisoblar)', kerberos.desOnly ? [kerberos.desOnly.users, kerberos.desOnly.computers].map(function (value) { return value == null ? '—' : value; }).join(' / ') : null],
      ['Oldindan autentifikatsiyasiz (hisoblar)', kerberos.noPreauth ? [kerberos.noPreauth.users, kerberos.noPreauth.computers].map(function (value) { return value == null ? '—' : value; }).join(' / ') : null]]) +
      '<p class="runtime-muted">Hisoblar soni: foydalanuvchilar / kompyuterlar. Hech qanday Kerberos bileti so‘ralmaydi: ma’lumot faqat hisob atributlaridan olinadi.</p>' +
      cut(kerberos.controllers, function (row) { return [cell(row.sam), cell(row.dns), cell(row.etypes), esc(adKerberosClasses[row.class] || row.class || '—')]; }, ['Kontroller', 'DNS nomi', 'Shifr turlari (msDS-SupportedEncryptionTypes)', 'Shifr sinfi'], why(kerberos.control, 'Kerberos ma’lumoti o‘qilmadi.'));
    var adcs = security.adcs, adcsBody = kv([['Sertifikat xizmatlari (CA)', adcs.cas], ['Shablonlar', adcs.templates], ['Nashr etilgan shablonlar', adcs.published], ['Baholanmagan shablonlar', adcs.undecided]]) +
      '<p class="runtime-muted">Bular shablon bayroqlari va DACL idan chiqarilgan nomzodlar: sertifikat so‘ralmaydi, CA sozlamalari tekshirilmaydi, qo‘lda tasdiqlash kerak.</p>' +
      '<p class="runtime-muted">Naqshlar: ESC1 — so‘rovchi sertifikat egasining nomini o‘zi yozadi; ESC2 — sertifikat istalgan maqsadga yaroqli; ESC3 — boshqa nomdan so‘rash huquqi beriladi; ESC4 — shablonni keng doira o‘zgartira oladi. EKU — sertifikat nima uchun ishlatilishi mumkinligi: «mijoz kirishi» sertifikat bilan tizimga kirish (Client Authentication) degani.</p>' +
      cut(adcs.candidates, function (row) { return ['<strong>' + cell(row.name) + '</strong><small class="runtime-cell-note">Maqsad (EKU): ' + esc(adEkuClasses[row.ekuClass] || (row.ekuClass == null || row.ekuClass === '' ? '—' : row.ekuClass)) + '</small>',
        esc(list(row.patterns).map(function (name) { return adPatternNames[name] || name; }).join(', ') || '—'),
        row.published === true ? 'Ha' : row.published === false ? 'Yo‘q' : '—', row.enrolleeSuppliesSubject === true ? 'Ha' : row.enrolleeSuppliesSubject === false ? 'Yo‘q' : '—',
        'So‘rash: ' + esc(adTrusteeText(row.broadEnroll, row.otherEnroll)) + '<small class="runtime-cell-note">O‘zgartirish: ' + esc(adTrusteeText(row.broadWrite, row.otherWrite)) + '</small>'];
      }, ['Shablon', 'Nomzod naqsh', 'Nashr etilgan', 'Nomni so‘rovchi beradi', 'Keng doira huquqi'], adcs.control && adcs.control.outcome === 'observed' ? 'Nomzod naqsh topilmadi (bu xavfsizlik isboti emas).' : why(adcs.control, 'AD CS ma’lumoti o‘qilmadi.'));
    var laps = security.laps, lapsBody = kv([['Windows LAPS sxemasi', laps.control && laps.control.outcome !== 'not_checked' ? (laps.windows ? 'Bor' : 'Yo‘q') : null], ['Eski Microsoft LAPS sxemasi', laps.control && laps.control.outcome !== 'not_checked' ? (laps.legacy ? 'Bor' : 'Yo‘q') : null],
      ['Faol Windows kompyuterlar', laps.eligible], ['Muddat atributi ko‘rinadigan', laps.covered], ['Qamrov (%)', laps.percent], ['Muddati o‘tgan', laps.overdue], ['Atributi o‘qilmagan', laps.unreadable]]) +
      note(laps.control, 'LAPS ma’lumoti o‘qilmadi.') + '<p class="runtime-muted">Faqat muddat atributlari o‘qiladi; LAPS parol atributlari hech qachon so‘ralmaydi.</p>';
    var gpo = security.gpo, gpoBody = kv([['GPO obyektlari', gpo.count], ['Hech qayerga ulanmaganlar', gpo.control && gpo.control.outcome !== 'not_checked' ? gpo.unlinked.length : null], ['Mavjud emas GPO ga ulanishlar', gpo.control && gpo.control.outcome !== 'not_checked' ? gpo.broken.length : null]]) +
      '<p class="runtime-muted">Bu faqat katalogdagi GPO obyektlari va ulanishlari (e’lon). GPO ichidagi sozlamalar SYSVOL dan o‘qilmaydi; ular faqat import qilingan GptTmpl.inf va Registry.pol matnidan olinadi va kompyuterdagi amaldagi sozlama emas.</p>' +
      cut(gpo.rows, function (row) { return [cell(row.name), cell(row.linkCount), row.linkedEnabled === true ? 'Ha' : row.linkedEnabled === false ? 'Yo‘q' : '—', row.computerDisabled && row.userDisabled ? 'Ikkala qismi o‘chirilgan' : row.computerDisabled ? 'Kompyuter qismi o‘chirilgan' : row.userDisabled ? 'Foydalanuvchi qismi o‘chirilgan' : 'Yoqilgan', cell(row.wmiFilter ? 'Bor' : '')]; },
        ['GPO', 'Ulanishlar', 'Yoqilgan ulanish', 'Holati', 'WMI filtri'], why(gpo.control, 'GPO obyektlari o‘qilmadi.')) + (gpo.truncated ? '<p class="runtime-muted">GPO ro‘yxati cheklovga yetdi: to‘liq emas.</p>' : '') +
      cut(gpo.points, function (row) { return ['<span class="mono">' + cell(row.container) + '</span>', cell(row.kind), row.blockInheritance === true ? 'Ha' : '—', esc(list(row.links).map(function (link) { return (link.name || link.guid || '?') + (link.disabled ? ' (o‘chirilgan)' : '') + (link.enforced ? ' (majburiy)' : ''); }).join(', ') || '—')]; },
        ['Ulanish nuqtasi', 'Turi', 'Meros bloklangan', 'Ulangan GPO lar'], 'Ulanish nuqtalari o‘qilmadi yoki yo‘q.');
    return section('Parol sozlamalari obyektlari (PSO, AD-031)', psoBody) + section('Kerberos (AD-035)', kerberosBody) + section('AD CS shablonlari (AD-039)', adcsBody) +
      section('LAPS qamrovi (AD-040)', lapsBody) + section('Guruh siyosati obyektlari (AD-042)', gpoBody);
  }
  function adPanelHtml(model) {
    var shown = 40;
    var section = function (title, body) { return '<section class="kv-group"><h3>' + esc(title) + '</h3>' + body + '</section>'; };
    var cut = function (rows, render, headers, emptyText) {
      return table(headers, rows.slice(0, shown).map(render), emptyText) + (rows.length > shown ? '<p class="runtime-muted">Dastlabki ' + shown + ' ta ko‘rsatildi; qolgan ' + (rows.length - shown) + ' tasi saqlangan dalilda bor.</p>' : '');
    };
    var yes = function (value) { return value === true ? 'Ha' : value === false ? 'Yo‘q' : '—'; };
    var stats = '<dl class="kv">' + model.stats.map(function (pair) {
      return '<div><dt>' + esc(pair[0]) + '</dt><dd' + (pair[1] == null ? ' class="runtime-muted"' : '') + '>' + (pair[1] == null ? 'O‘qilmadi' : esc(pair[1])) + '</dd></div>';
    }).join('') + '</dl>';
    var chains = model.chains, chainBody;
    if (chains.rows.length) {
      chainBody = '<ol class="runtime-chain-list">' + chains.rows.slice(0, 100).map(function (row) {
        return '<li><span class="mono">' + esc(row.chain.join(' → ')) + '</span><small class="runtime-cell-note">' + esc(row.group || '') + (row.depth ? ' · ' + esc(row.depth) + '-bosqich' : '') + '</small></li>';
      }).join('') + '</ol>' + (chains.rows.length > 100 ? '<p class="runtime-muted">Dastlabki 100 ta zanjir ko‘rsatildi.</p>' : '') +
        (chains.complete ? '' : '<p class="runtime-muted">Ba’zi guruhlar to‘liq o‘qilmadi: ro‘yxat to‘liq emas.</p>');
    } else if (chains.outcome === 'observed' && chains.complete) chainBody = '<p class="runtime-muted">Ichma-ich guruhlar orqali imtiyozli guruhga kirgan hisob topilmadi.</p>';
    else chainBody = '<p class="runtime-muted">' + esc(chains.reason || 'Ichma-ich a’zolik zanjirlari o‘qilmadi.') + '</p>';
    return banner('Faqat shu domen kontrolleri ko‘rsatgan va o‘qilgan ma’lumot ko‘rsatiladi. Raqam to‘liq o‘qilmagan bo‘lsa, «o‘qilmadi» deb yoziladi; hech narsa taxmin qilinmaydi. Guruh a’zoligining o‘zi topilma emas: u tashkilotning tasdiqlangan ro‘yxati (Sozlamalar › Siyosat) bilan solishtiriladi.') +
      section('Statistika', stats) +
      section('Imtiyozli guruhlar', cut(model.groups, function (row) { return [esc(row.label), row.members == null ? '—' : esc(row.members), row.complete ? 'To‘liq o‘qilgan' : 'To‘liq o‘qilmagan']; }, ['Guruh', 'Hisoblar (ichma-ich bilan)', 'Holat'], 'Imtiyozli guruhlar o‘qilmadi.')) +
      section('Ichma-ich a’zolik zanjirlari (AD-015)', chainBody) +
      section('Domen kontrollerlari', cut(model.controllers, function (row) { return [esc(row.name || row.sam || '—'), esc(row.site || '—'), esc(yes(row.gc)), esc(row.os || '—'), row.rodc ? 'Faqat o‘qiydigan' : 'Yozish mumkin']; }, ['Nomi', 'Sayt', 'Global katalog', 'Operatsion tizim', 'Turi'], 'Kontrollerlar ro‘yxati o‘qilmadi.')) +
      section('FSMO rollari', cut(model.fsmo, function (row) { return [esc(row.label || row.role || '—'), esc(row.server || (row.known === false ? 'Mavjud emas' : '—')), esc(row.site || '—')]; }, ['Rol', 'Egasi', 'Sayt'], 'FSMO rollari o‘qilmadi.')) +
      section('Trustlar', cut(model.trusts, function (row) { return [esc(row.partner || '—'), esc(row.direction || '—'), esc(adTrustClasses[row.class] || row.class || '—'), row.sidFiltering == null ? '—' : yes(row.sidFiltering)]; }, ['Sherik domen', 'Yo‘nalish', 'Turi', 'SID filtrlash'], 'Trust ro‘yxati o‘qilmadi yoki trust yo‘q.')) +
      section('OU delegatsiyalari', cut(model.delegations, function (row) { return [esc(row.name || row.sid || '—'), '<span class="mono">' + esc(row.ou || '—') + '</span>', esc(list(row.rights).join(', ') || '—')]; }, ['Kimga', 'Qaysi OU', 'Huquq'], 'Standart bo‘lmagan delegatsiya ko‘rsatilmadi yoki o‘qilmadi.')) +
      adSecurityHtml(model.security, section, cut, yes) +
      section('AD nazoratlari', table(['Kod', 'Holat', 'Natija'], model.controls.map(function (row) { return ['<strong>' + esc(row.id) + '</strong><small class="runtime-cell-note">' + esc(row.title) + '</small>', status(row.outcome, checkNames), '<div class="runtime-inline-evidence">' + esc(row.reason) + '</div>']; }), 'AD nazoratlari qayd etilmagan.'));
  }
  // ---- The device dialog: installed software (TZ 20 software_inventory, TZ 21.1 dasturlar) ----
  var softwareState = {view: null, query: '', limit: IPN.SOFTWARE_PAGE};
  function softwareShell(d, auditId) {
    var audit = auditId || d.lastAuditId || '';
    if (!audit) return '<p class="runtime-muted">Dasturlar ro‘yxati saqlangan auditga bog‘liq; bu qurilma uchun audit aniqlanmadi.</p>';
    return '<div id="deviceSoftware" class="runtime-muted" data-audit-id="' + esc(audit) + '" data-device-id="' + esc(d.lastDeviceId || d.id || '') + '">Dasturlar ro‘yxati yuklanmoqda…</div>';
  }
  function updateSoftwareList() { var box = el('softwareList'); if (box) box.innerHTML = ipanels.softwareList(softwareState.view, {query: softwareState.query, limit: softwareState.limit}); }
  async function loadDeviceSoftware() {
    var box = el('deviceSoftware');
    if (!box || box.dataset.loaded) return;
    box.dataset.loaded = '1';
    try {
      var view = await api.get('/api/audits/' + enc(box.dataset.auditId) + '/devices/' + enc(box.dataset.deviceId) + '/software');
      if (!el('deviceSoftware')) return;
      softwareState = {view: view, query: '', limit: IPN.SOFTWARE_PAGE};
      box.className = '';
      box.innerHTML = ipanels.softwarePanel(view, {query: '', limit: softwareState.limit});
    } catch (error) { if (el('deviceSoftware')) { box.className = 'runtime-muted'; box.textContent = 'Dasturlar ro‘yxatini yuklab bo‘lmadi: ' + error.message; delete box.dataset.loaded; } }
  }

  // ---- Risk (RISK-01…16) and connection (CON-02…09) panels.
  // The browser only shows what the server stored or computed. It never scores, guesses a criticality or fills a gap in a chart.
  var riskCache = {register: null, model: null};
  var riskCharts = {};
  var openRisk = null;
  var riskOriginNames = {live: 'Jonli audit', import: 'Import qilingan natija', offline_config: 'Oflayn konfiguratsiya'};
  var riskStateNames = {used: 'Hisobga olindi', unknown: 'Noma’lum', assumed: 'Taxmin (dastlabki baho)', internet: 'Internetga ochiq (operator)', reachable: 'Audit kompyuteridan ko‘rindi', internal_declared: 'Ichki deb belgilangan (operator)', none: 'Yo‘q', active: 'Amalda', invalid: 'Yaroqsiz', revoked: 'Bekor qilingan', not_started: 'Boshlanmagan', expired: 'Muddati o‘tgan', listed: 'Ro‘yxatda', stale: 'Eskirgan (hisobga olinmadi)'};
  var mitigationStateNames = {active: 'Amalda', expired: 'Muddati o‘tgan', revoked: 'Bekor qilingan', not_started: 'Hali boshlanmagan', invalid: 'Yaroqsiz'};
  var criticalityChoices = [['', 'Belgilanmagan'], ['Past', 'Past'], ['O‘rta', 'O‘rta'], ['Yuqori', 'Yuqori'], ['Kritik', 'Kritik']];
  var internetChoices = [['', 'Noma’lum (belgilanmagan)'], ['true', 'Internetga ochiq'], ['false', 'Faqat ichki tarmoq']];
  var criticalitySourceNames = {device: 'qurilma uchun belgilangan', group: 'qurilma guruhi bo‘yicha', policy: 'tashkilot siyosati bo‘yicha'};
  var riskAxisNames = {impact: 'Ta’sir', likelihood: 'Ehtimol'};
  var riskModeNames = {base: 'Asos', floor: 'Pastki chegara', set: 'Belgilaydi', add: 'Qo‘shiladi / ayriladi'};
  var riskLevels = ['Past', 'O‘rta', 'Yuqori', 'Kritik'];
  var riskLevelStyles = [['Kritik', 'c-critical', '', 'circle'], ['Yuqori', 'c-high', '9 4', 'square'], ['O‘rta', 'c-medium', '2 4', 'triangle'], ['Past', 'c-low', '10 3 2 3', 'diamond']];
  var connectionMethodNames = {kerberos: 'Kerberos', negotiate: 'Negotiate (Kerberos yoki NTLM)', ntlm: 'NTLM', publickey: 'Ochiq kalit', password: 'Parol', ldaps_simple: 'LDAPS (tekshirilgan TLS ichida oddiy bind)'};
  var accountTypeNames = {domain: 'Domen hisobi', local: 'Lokal hisob', unknown: 'Noma’lum'};
  var accountSourceNames = {operator: 'operator belgilagan', username_form: 'foydalanuvchi nomi shaklidan', protocol: 'protokol talabi', evidence: 'qurilma ma’lumotidan', unresolved: 'aniqlanmagan'};
  var connectionStatusNames = {connected: 'Ulandi', failed: 'Ulanmadi', not_attempted: 'Urinilmadi'};
  var failureStageNames = {tcp: 'tarmoq ulanishi', tls: 'TLS / sertifikat', authentication: 'kirish (autentifikatsiya)', bind: 'katalogga kirish', host_key: 'host kaliti', winrm: 'WinRM', ssh: 'SSH', ssh_protocol: 'SSH protokoli', ldap: 'LDAP', configuration: 'saqlangan hisob sozlamasi', unknown: 'noma’lum'};
  var failureObserverNames = {audit_tcp_probe: 'audit paytidagi TCP tekshiruvi'};
  var privilegeNames = {full: 'To‘liq', limited: 'Cheklangan', unknown: 'Noma’lum'};
  function resetRiskCache() { riskCache = {register: null, model: null}; riskCharts = {}; }
  function riskModelOnce() {
    if (riskCache.model) return Promise.resolve(riskCache.model);
    return api.get('/api/risk/model').then(function (model) { riskCache.model = model; return model; });
  }
  function riskLevelCell(risk) {
    if (!risk) return '<span class="runtime-muted">Baholanmagan</span>';
    var notes = [];
    if (risk.priority) notes.push('Ustuvorlik ' + risk.priority);
    if (risk.mitigated) notes.push('himoya bilan (himoyasiz: ' + (risk.unmitigatedLevel || '—') + ')');
    if (risk.provisional) notes.push('dastlabki baho');
    return severity(risk.level) + (notes.length ? '<small class="runtime-cell-note">' + esc(notes.join(' · ')) + '</small>' : '');
  }
  function riskWeight(factor) {
    if (factor.weight == null) return '—';
    var number = Number(factor.weight);
    return factor.mode === 'add' && number > 0 ? '+' + number : String(number);
  }
  function riskFactorTable(risk) {
    var rows = list(risk && risk.factors);
    if (!rows.length) return '';
    return table(['Omil', 'Holat', 'Og‘irlik', 'Izoh'], rows.map(function (factor) {
      return ['<strong>' + esc(factor.label || factor.id) + '</strong>', esc(riskStateNames[factor.state] || factor.state || '—'), esc(riskWeight(factor)), esc(factor.text || '')];
    }), '');
  }
  function riskFactorsHtml(risk) {
    if (!risk || !list(risk.factors).length) return '';
    return '<details class="runtime-details"><summary>Bahoga ta’sir qilgan omillar va og‘irliklar</summary>' + riskFactorTable(risk) +
      '<p class="runtime-muted">Formula: ' + esc(risk.version || '—') + '. CVSS texnik bahosi alohida saqlanadi va formulaga qo‘shilmaydi; noma’lum omil xavfni pasaytirmaydi.</p></details>';
  }
  function riskFormulaHtml(model) {
    if (!model || !model.id) return '';
    var matrix = table(['Ehtimol \\ Ta’sir'].concat(list(model.levels)), list(model.matrix).map(function (row, index) {
      return ['<strong>' + esc(list(model.likelihoods)[index] || '') + '</strong>'].concat(list(row).map(function (cell) { return severity(cell); }));
    }), '');
    var factors = table(['Omil', 'Ta’sir / ehtimol', 'Qanday ishlaydi', 'Og‘irlik', 'Qoida'], list(model.factors).map(function (factor) {
      var weight = factor.weights ? Object.keys(factor.weights).map(function (key) { return key + ' = ' + factor.weights[key]; }).join(', ')
        : factor.bands ? factor.bands.map(function (band) { return 'EPSS ≥ ' + band.min + ' → ' + band.weight; }).join(', ') : riskWeight(factor);
      return ['<strong>' + esc(factor.label) + '</strong>', esc(riskAxisNames[factor.axis] || factor.axis), esc(riskModeNames[factor.mode] || factor.mode), esc(weight), esc(factor.rule || '')];
    }), '');
    return '<details class="runtime-details"><summary>Formula va og‘irliklar · ' + esc(model.id) + '</summary><p>' + esc(model.summary || '') + '</p><ul class="runtime-help-list runtime-plain-list">' +
      list(model.steps).map(function (step) { return '<li>' + esc(step) + '</li>'; }).join('') + '</ul><h4 class="runtime-subhead">Omillar</h4>' + factors + '<h4 class="runtime-subhead">Matritsa</h4>' + matrix +
      '<p class="runtime-muted">' + esc(model.matrixNote || '') + ' Barmoq izi: <span class="mono">' + esc(String(model.fingerprint || '').slice(0, 16)) + '</span></p></details>';
  }

  // ---- Operator criticality and internet-facing flag (RISK-03, RISK-05) ----
  function riskAssetForm(kind, key, state) {
    return '<form data-real-form="risk-asset"' + attr('kind', kind) + attr('key', key) + attr('initial-criticality', state.level) + attr('initial-internet', state.internet) + '><fieldset' + (canWrite() ? '' : ' disabled') + '><div class="runtime-form-grid">' +
      field('Muhimlik', 'riskCriticality', select('riskCriticality', criticalityChoices, state.level), 'Faqat mas’ul shaxs belgilaydi. «Belgilanmagan» tanlansa, muhimlik taxmin qilinmaydi va baho dastlabki bo‘ladi.') +
      (kind === 'device' ? field('Internetga ochiqlik', 'riskInternet', select('riskInternet', internetChoices, state.internet), 'Operator dalil yoki tarmoq sxemasi asosida belgilaydi. Noma’lum qiymat xavfni pasaytirmaydi.') : '') +
      '</div>' + field('Sabab', 'riskReason', input('riskReason', '', ' maxlength="500" autocomplete="off"'), 'Qiymat belgilanganda majburiy (5–500 belgi). Muallif va sana avtomatik yoziladi.') +
      '<p class="form-error" role="alert" hidden></p>' + (canWrite() ? '<div class="buttons"><button type="submit" class="primary">Saqlash</button></div>' : '') + '</fieldset></form>' +
      (canWrite() ? '' : banner('Ko‘ruvchi roli muhimlik va ochiqlikni o‘zgartirmaydi.'));
  }
  function riskSuggestionHtml(suggestion) {
    if (!suggestion) return '';
    return '<div class="runtime-banner" role="status">' + glyph('info') + '<span><strong>Taklif: ' + esc(suggestion.name) + '.</strong> ' + esc(suggestion.text) + '</span></div>' +
      (canWrite() ? '<div class="buttons">' + button('Taklifni maydonga qo‘yish (saqlanmaydi)', 'risk-suggest', attr('level', suggestion.name), 'text-button') + '</div>' : '');
  }
  async function saveRiskAsset(form) {
    var fd = new FormData(form), kind = form.dataset.kind, patch = {}, reason = String(fd.get('riskReason') || '').trim();
    var level = String(fd.get('riskCriticality') || ''), internet = fd.has('riskInternet') ? String(fd.get('riskInternet') || '') : null;
    if (level !== form.dataset.initialCriticality) patch.criticality = level === '' ? null : level;
    if (internet !== null && internet !== form.dataset.initialInternet) patch.internetFacing = internet === '' ? null : internet === 'true';
    if (!Object.keys(patch).length) throw new Error('O‘zgarish yo‘q: avval muhimlik yoki ochiqlik qiymatini o‘zgartiring.');
    var setting = (patch.criticality != null) || (patch.internetFacing != null);
    if (setting && (reason.length < 5 || reason.length > 500)) throw new Error('Qiymat belgilash sababini 5–500 belgi bilan yozing.');
    if (setting) patch.reason = reason;
    await api.put('/api/risk/assets/' + enc(kind) + '/' + enc(form.dataset.key), patch);
    riskCache.register = null;
    notify(kind === 'group' ? 'Guruh muhimligi saqlandi.' : 'Qurilma muhimligi va ochiqligi saqlandi.');
    if (kind === 'group') { closeDialog(); await loadRiskRegister(true); return; }
    var box = el('deviceRisk');
    if (box) { delete box.dataset.loaded; await loadDeviceRisk(); }
  }
  function showGroupCriticality(key, name) {
    if (!canWrite()) throw new Error('Ko‘ruvchi roli muhimlikni o‘zgartirmaydi.');
    var assets = riskCache.register && riskCache.register.data ? list(riskCache.register.data.assets) : [];
    var current = assets.find(function (item) { return item.kind === 'group' && item.key === key; });
    var level = current && current.criticality ? current.criticality.name : '';
    setDialog('Guruh muhimligi · ' + name, '<p>Belgilangan muhimlik shu turdagi, alohida muhimligi yo‘q barcha qurilmalarga qo‘llanadi. Alohida qurilmaga belgilangan qiymat guruh qiymatidan ustun turadi. ' +
      'Natija mavjud auditlarni o‘zgartirmaydi: yangi baho «Qayta baholash» orqali alohida versiya bo‘ladi.</p>' + riskAssetForm('group', key, {level: level, internet: ''}));
  }

  // ---- The device dialog: connection (CON-02…09) ----
  function failureBanner(failure) {
    if (!failure) return '';
    var facts = [];
    if (failure.stage) facts.push('bosqich: ' + (failureStageNames[failure.stage] || 'noma’lum'));
    if (failure.port) facts.push('port ' + failure.port);
    if (failure.hresult) facts.push('HRESULT ' + failure.hresult);
    if (failure.ldapSubcode) facts.push('LDAP kod ' + failure.ldapSubcode);
    if (failure.observedBy) facts.push('manba: ' + (failureObserverNames[failure.observedBy] || 'noma’lum'));
    return '<div class="runtime-banner error" role="status">' + glyph('warning') + '<span><strong>' + esc(failure.label || 'Ulanmadi') + '</strong><br>' + esc(failure.cause || '') +
      (failure.advice ? '<br><em>Tavsiya:</em> ' + esc(failure.advice) : '') +
      (failure.determinable === false ? '<br>Sabab aniq aniqlanmadi; taxmin qilinmaydi.' : '') +
      (facts.length ? '<br><small class="mono">' + esc(facts.join(' · ')) + '</small>' : '') + '</span></div>';
  }
  function privilegeBadge(privilege) {
    if (!privilege) return '<span class="status-badge stopped">Baholanmadi</span>';
    var cls = privilege.level === 'full' ? 'complete' : privilege.level === 'limited' ? 'paused' : 'stopped';
    return '<span class="status-badge ' + cls + '">' + esc(privilege.label || privilegeNames[privilege.level] || '—') + '</span>';
  }
  function connectionCard(item) {
    var privilege = item.privilege, environment = item.environment, proof = item.evidence && item.evidence.sha256;
    var methods = function (ids) { return list(ids).map(function (id) { return connectionMethodNames[id] || id; }).join(', '); };
    var method = item.methodLabel || connectionMethodNames[item.method] || (item.method ? String(item.method) : 'Tanlanmadi');
    var refusedNow = list(item.refusedMethods).map(function (row) { return (row.id || '') + ' — ' + (row.reason || ''); });
    var pairs = [
      ['Tanlangan usul', method + (item.status === 'connected' ? '' : ' (urinish)') + (item.allowedByDefault ? ' · standart tanlov' : '')],
      ['Ruxsat etilgan usullar', (methods(item.allowedMethods) || '—') + (item.allowedByDefault ? ' (operator cheklamagan)' : '')],
      ['Hech qachon ishlatilmaydi', list(item.neverUsed).join(', ') || '—', true],
      ['Hisob turi', (accountTypeNames[item.accountType] || item.accountTypeLabel || 'Noma’lum') + ' · ' + (accountSourceNames[item.accountTypeSource] || item.accountTypeSource || '—') + (item.accountTypeNote ? '. ' + item.accountTypeNote : '')],
      ['Muhit', environment ? (environment.label || '—') + (environment.name ? ' · ' + environment.name : '') + (environment.controller ? ' · domen kontrolleri' : '') + (environment.note ? '. ' + environment.note : '') : 'Aniqlanmadi'],
      ['Qayta urinish', 'Yo‘q: muvaffaqiyatsiz urinishdan keyin zaifroq usulga, boshqa hisobga yoki ikkinchi parolga o‘tilmaydi.'],
      ['Dalil (SHA-256)', proof ? shortHash(proof) : '—', true]
    ];
    var kv = '<dl class="runtime-kv">' + pairs.map(function (pair) { return '<div><dt>' + esc(pair[0]) + '</dt><dd' + (pair[2] ? ' class="mono"' : '') + (pair[0] === 'Dalil (SHA-256)' && proof ? ' title="' + esc(proof) + '"' : '') + '>' + esc(pair[1]) + '</dd></div>'; }).join('') + '</dl>';
    var affected = privilege && list(privilege.affected).length ? '<h4 class="runtime-subhead">Vakolat sabab bo‘lgan cheklovlar</h4>' + table(['Tekshiruv', 'Holat', 'Sabab'], privilege.affected.map(function (check) {
      return ['<strong>' + esc(check.title || check.id) + '</strong><small class="runtime-cell-note">' + esc(check.id) + '</small>', status(check.outcome, checkNames), '<div class="runtime-inline-evidence">' + esc(check.reason || '') + '</div>'];
    }), '') : '';
    var privilegeBlock = '<div class="runtime-connection-privilege"><span>Hisob vakolati</span>' + privilegeBadge(privilege) + '<p>' + esc(privilege ? privilege.text || '' : 'Ulanish bajarilmagani uchun vakolat baholanmadi.') + '</p>' +
      '<p class="runtime-muted">' + esc(privilege && privilege.note ? privilege.note : 'ARKON huquqni oshirishga urinmaydi (sudo, runas va shunga o‘xshash usullar ishlatilmaydi): faqat berilgan huquq bilan o‘qiladi.') + '</p></div>';
    return '<section class="runtime-connection"><header><strong>' + esc(item.protocol || item.kind || 'Ulanish') + '</strong><span class="mono">port ' + esc(item.port == null ? '—' : item.port) + '</span>' +
      '<span class="status-badge ' + (item.status === 'connected' ? 'complete' : item.status === 'failed' ? 'stopped' : 'paused') + '">' + esc(connectionStatusNames[item.status] || item.status || '—') + '</span></header>' +
      failureBanner(item.failure) + (item.reason ? '<p class="runtime-muted">' + esc(item.reason) + '</p>' : '') + kv +
      (refusedNow.length ? '<p class="runtime-muted">Rad etilgan so‘rovlar: ' + esc(refusedNow.join('; ')) + '</p>' : '') + privilegeBlock + affected + '</section>';
  }
  function connectionPanel(d) {
    var rows = list(d.connections);
    var intro = banner('ARKON operator ruxsat bergan usullardan eng kuchlisini bir marta tanlaydi. Muvaffaqiyatsiz urinishdan keyin zaifroq usulga, boshqa hisobga yoki himoyasi pasaytirilgan sozlamaga o‘tilmaydi. Hisob nomi va maxfiy qiymat bu yerda ko‘rsatilmaydi.');
    if (!rows.length) return intro + '<p class="runtime-muted">Bu qurilma uchun saqlangan hisob bilan ulanish urinishi qayd etilmagan: shu doiraga hisob biriktirilmagan, qurilma turi hisob bilan o‘qilmaydi yoki natija import qilingan. Hisobsiz kuzatuvlar «Tekshiruvlar» bo‘limida.</p>';
    return intro + rows.map(connectionCard).join('');
  }

  // ---- The device dialog: risk (RISK-03/05/15) ----
  function deviceRiskShell(d, auditId) {
    var audit = auditId || d.lastAuditId || '';
    if (!audit) return '<p class="runtime-muted">Xavf ko‘rinishi saqlangan auditga bog‘liq; bu qurilma uchun audit aniqlanmadi.</p>';
    return '<div id="deviceRisk" class="runtime-muted" data-audit-id="' + esc(audit) + '" data-device-id="' + esc(d.lastDeviceId || d.id || '') + '" data-asset-id="' + esc(d.id || '') + '" data-ip="' + esc(d.ip || '') + '">Xavf ma’lumoti yuklanmoqda…</div>';
  }
  function riskDeviceRow(view, box) {
    var rows = list(view && view.devices);
    var row = rows.find(function (item) { return item.assetId === box.dataset.assetId || (box.dataset.deviceId && String(item.deviceId) === box.dataset.deviceId) || String(item.deviceId) === box.dataset.assetId; });
    if (row) return row;
    var sameAddress = rows.filter(function (item) { return box.dataset.ip && item.ip === box.dataset.ip; });
    return sameAddress.length === 1 ? sameAddress[0] : null;
  }
  async function loadDeviceRisk() {
    var box = el('deviceRisk');
    if (!box || box.dataset.loaded) return;
    box.dataset.loaded = '1';
    try {
      var view = await api.get('/api/audits/' + enc(box.dataset.auditId) + '/risk');
      var row = riskDeviceRow(view, box);
      if (!el('deviceRisk')) return;
      if (!row) { box.textContent = 'Bu qurilma tanlangan auditning xavf ko‘rinishida topilmadi.'; return; }
      var history = await api.get('/api/risk/history?assetId=' + enc(row.assetId));
      if (!el('deviceRisk')) return;
      var c = row.criticality || {}, flag = row.internetFacing;
      var pairs = [
        ['Muhimlik', (c.level ? c.name : 'Belgilanmagan') + (c.source ? ' · ' + (criticalitySourceNames[c.source] || c.source) + (c.group ? ' (' + c.group + ')' : '') : '')],
        ['Kim belgilagan', c.by ? c.by + ' · ' + date(c.at) : ''],
        ['Sabab', c.reason || ''],
        ['Internetga ochiqlik', flag ? (flag.value ? 'Internetga ochiq' : 'Faqat ichki tarmoq') + ' · operator: ' + flag.by + ', ' + date(flag.at) + (flag.reason ? ' · ' + flag.reason : '') : 'Noma’lum: xavfni pasaytirmaydi']
      ].filter(function (pair) { return pair[1]; });
      var note = c.level == null ? banner('Muhimlik belgilanmagan: ARKON uni taxmin qilmaydi. Bu qurilmadagi topilmalarning bahosi dastlabki bo‘lib qoladi.', 'warn') : '';
      var groupNote = c.source === 'group' ? '<p class="runtime-muted">Hozirgi muhimlik guruhdan olingan. Qurilma uchun alohida qiymat belgilansa, u guruh qiymatidan ustun turadi.</p>' : '';
      box.className = '';
      box.innerHTML = '<h3>Muhimlik va ochiqlik</h3>' + note + '<dl class="runtime-kv">' + pairs.map(function (pair) { return '<div><dt>' + esc(pair[0]) + '</dt><dd>' + esc(pair[1]) + '</dd></div>'; }).join('') + '</dl>' + groupNote +
        riskSuggestionHtml(row.suggestion) +
        riskAssetForm('device', row.assetId, {level: c.source === 'device' && c.level ? c.name : '', internet: flag ? String(flag.value === true) : ''}) +
        '<h3>Xavf tarixi</h3>' + riskChartBox('deviceRiskHistory', history, row.assetId);
      decorateForms(el('modal'));
    } catch (error) { if (el('deviceRisk')) { box.className = 'runtime-muted'; box.textContent = 'Xavf ma’lumotini yuklab bo‘lmadi: ' + error.message; delete box.dataset.loaded; } }
  }

  // ---- The finding drawer: factors, current view, mitigation (RISK-01/04/06) ----
  function riskCurrentShell(auditId) {
    return auditId ? '<div id="riskCurrent" class="runtime-muted">Joriy xavf ko‘rinishi yuklanmoqda…</div>' : '';
  }
  function mitigationTable(rows, auditId) {
    return table(['Himoya chorasi', 'Dalil havolasi', 'Muallif / sana', 'Amal qilish muddati', 'Holat', ''], rows.map(function (m) {
      var live = m.state === 'active' || m.state === 'not_started';
      return ['<div class="runtime-inline-evidence">' + esc(m.description) + '</div>', esc(m.evidenceRef), esc(m.by) + '<small class="runtime-cell-note">' + esc(date(m.createdAt)) + '</small>', esc(date(m.expiresAt)),
        esc(mitigationStateNames[m.state] || m.state) + (m.revokedAt ? '<small class="runtime-cell-note">' + esc(m.revokedBy || '') + ' · ' + esc(m.revokeReason || '') + '</small>' : ''),
        live && canWrite() ? button('Bekor qilish', 'risk-revoke', attr('id', m.id) + attr('audit-id', auditId), 'text-button runtime-danger-text') : ''];
    }), 'Himoya chorasi yo‘q.');
  }
  function mitigationForm(auditId, recordId) {
    var soonest = localInputDate(Date.now() + 86400000).slice(0, 10), latest = localInputDate(Date.now() + 365 * 86400000).slice(0, 10);
    return '<form data-real-form="risk-mitigation"' + attr('audit-id', auditId) + attr('record-id', recordId) + '><div class="runtime-form-grid">' +
      field('Himoya chorasi tavsifi', 'mitigationDescription', textarea('mitigationDescription', '', ' required rows="3" minlength="10" maxlength="1000"'), 'Nima qilingani (kamida 10 belgi). Masalan: xizmat xavfsizlik devori ortiga yopildi.') +
      '<div>' + field('Dalil havolasi', 'mitigationEvidence', input('mitigationEvidence', '', ' required minlength="3" maxlength="500" autocomplete="off"'), 'Hujjat, bilet yoki fayl identifikatori. Dalilsiz chora xavfni pasaytirmaydi.') +
      field('Amal qilish muddati', 'mitigationExpiry', input('mitigationExpiry', '', ' type="date" required min="' + soonest + '" max="' + latest + '"'), 'Ko‘pi bilan 366 kun. Muddat tugagach chora hisobga olinmaydi; qayta tasdiqlash kerak.') + '</div></div>' +
      '<p class="form-error" role="alert" hidden></p><div class="buttons"><button type="submit" class="primary">Himoya chorasini qayd etish</button></div></form>';
  }
  async function loadRiskCurrent(finding, stored, record, auditId) {
    var box = el('riskCurrent');
    if (!box || !auditId) return;
    try {
      var view = await api.get('/api/audits/' + enc(auditId) + '/risk');
      if (!el('riskCurrent')) return;
      var now = (view.findings && view.findings[finding.id]) || (record && view.records && view.records[record.id]) || null;
      var mitigations = record && view.mitigations ? list(view.mitigations[record.id]) : [];
      var html = '<h3>Joriy xavf ko‘rinishi</h3>';
      if (now) {
        var differs = !stored || stored.level !== now.level || !!stored.mitigated !== !!now.mitigated;
        html += '<div class="runtime-risk-summary">' + severity(now.level) + '<strong>Ustuvorlik ' + esc(now.priority || '—') + '</strong><span>' + (now.mitigated ? 'Himoya chorasi bilan (himoyasiz: ' + esc(now.unmitigatedLevel || '—') + ')' : now.provisional ? 'Dastlabki baho' : 'Operator yozuvlari bilan') + '</span></div>' +
          (differs ? banner('Audit saqlangan paytdagi baho: ' + (stored ? stored.level : 'yo‘q') + '. Hozirgi operator yozuvlari bilan: ' + now.level + '. Saqlangan snapshot o‘zgarmaydi; yangi baho «Xavf registri»dagi qayta baholash bilan alohida versiya sifatida saqlanadi.', 'warn') : '<p class="runtime-muted">Hozirgi operator yozuvlari saqlangan bahoni o‘zgartirmaydi.</p>') + riskFactorsHtml(now);
      } else html += '<p class="runtime-muted">Bu topilma uchun joriy baho ko‘rinishi yo‘q.</p>';
      html += '<h3>Himoya choralari</h3>';
      if (!record) html += '<p class="runtime-muted">Himoya chorasi faqat zaiflik yozuviga bog‘lanadi; bu topilma uchun zaiflik yozuvi yo‘q.</p>';
      else {
        html += mitigationTable(mitigations, auditId);
        if (!view.terminal) html += '<p class="runtime-muted">Audit hali yakunlanmagan: himoya chorasi audit tugagach qayd etiladi.</p>';
        else if (isAdmin()) html += '<h4 class="runtime-subhead">Yangi himoya chorasi</h4>' + banner('Faqat administrator qayd etadi. Chora dalil havolasi, muallif, sana va amal qilish muddati bilan xavfni 1 pog‘onaga pasaytiradi, faqat amal qilgan vaqtda. Auditdagi dalil o‘zgarmaydi.') + mitigationForm(auditId, record.id);
        else html += '<p class="runtime-muted">Yangi himoya chorasini faqat administrator qayd etadi (u xavfni pasaytiradi).</p>';
      }
      box.className = ''; box.innerHTML = html;
      decorateForms(el('modal'));
    } catch (error) { if (el('riskCurrent')) { box.className = 'runtime-muted'; box.textContent = 'Joriy xavf ko‘rinishini yuklab bo‘lmadi: ' + error.message; } }
  }
  async function saveMitigation(form) {
    var fd = new FormData(form), day = String(fd.get('mitigationExpiry') || '');
    var expires = new Date(day + 'T12:00:00');
    if (!day || Number.isNaN(expires.getTime()) || expires.getTime() <= Date.now()) throw new Error('Amal qilish muddati kelajakdagi sana bo‘lishi kerak.');
    await api.post('/api/risk/mitigations', {auditId: form.dataset.auditId, recordId: form.dataset.recordId, description: String(fd.get('mitigationDescription') || '').trim(),
      evidenceRef: String(fd.get('mitigationEvidence') || '').trim(), expiresAt: expires.toISOString()});
    riskCache.register = null;
    notify('Himoya chorasi qayd etildi. U faqat amal qilish muddatigacha xavfni pasaytiradi.');
    if (el('riskCurrent') && openRisk) await loadRiskCurrent(openRisk.finding, openRisk.stored, openRisk.record, openRisk.auditId);
  }
  function showRevoke(id, auditId) {
    setDialog('Himoya chorasini bekor qilish', '<p>Bekor qilingach, chora xavfni pasaytirmaydi. Yozuv saqlanadi.</p><form data-real-form="risk-revoke"' + attr('id', id) + attr('audit-id', auditId) + '>' +
      field('Bekor qilish sababi', 'revokeReason', input('revokeReason', '', ' required minlength="5" maxlength="500" autocomplete="off" autofocus')) + '<p class="form-error" role="alert" hidden></p>' + formButtons('Bekor qilish', true, true) + '</form>');
  }
  async function revokeMitigation(form) {
    await api.post('/api/risk/mitigations/' + enc(form.dataset.id) + '/revoke', {reason: String(new FormData(form).get('revokeReason') || '').trim()});
    riskCache.register = null; closeDialog(); notify('Himoya chorasi bekor qilindi.');
    if (el('riskRegister')) await loadRiskRegister(true);
  }

  // ---- The register, group criticality, re-assessment and history on the Findings page (RISK-14/15/16) ----
  function riskRegisterShell() {
    var audit = S.snapshot && S.snapshot.auditId || S.selectedId || '';
    return '<section id="riskRegister" class="panel" data-audit-id="' + esc(audit) + '"><div class="runtime-section-head"><div><h2>Xavf registri</h2><p>Tanlangan auditdagi har bir topilma va CVE nomzodi uchun joriy xavf, holat, mas’ul va himoya chorasi. ' +
      'CVE nomzodlari tasdiqlanmagan versiya mosligi bo‘lib, topilmalar hisobiga kirmaydi.</p></div><div class="runtime-head-actions">' + (audit ? button(glyph('refresh') + 'Yangilash', 'risk-register-refresh') : '') + '</div></div>' +
      (audit ? '<div id="riskRegisterBody" class="runtime-muted">Xavf registri yuklanmoqda…</div>' : '<p class="runtime-muted">Registr saqlangan auditga bog‘liq. Avval auditni tanlang.</p>') + '</section>';
  }
  async function loadRiskRegister(force) {
    var panel = el('riskRegister');
    if (!panel || !panel.dataset.auditId) return;
    var audit = panel.dataset.auditId, cached = riskCache.register;
    if (!force && cached && cached.auditId === audit && Date.now() - cached.at < 60000) {
      el('riskRegisterBody').className = ''; el('riskRegisterBody').innerHTML = riskRegisterHtml(cached.data, audit); return;
    }
    try {
      var results = await Promise.all([api.get('/api/audits/' + enc(audit) + '/risk/register'), api.get('/api/audits/' + enc(audit) + '/risk'), riskModelOnce(), api.get('/api/risk/assets'), api.get('/api/risk/history')]);
      var data = {register: results[0], view: results[1], model: results[2], assets: results[3], history: results[4]};
      riskCache.register = {auditId: audit, at: Date.now(), data: data};
      var now = el('riskRegister');
      if (!now || now.dataset.auditId !== audit) return;
      el('riskRegisterBody').className = ''; el('riskRegisterBody').innerHTML = riskRegisterHtml(data, audit);
    } catch (error) {
      if (el('riskRegisterBody')) { el('riskRegisterBody').className = 'runtime-muted'; el('riskRegisterBody').textContent = 'Xavf registrini yuklab bo‘lmadi: ' + error.message; }
    }
  }
  function riskRegisterHtml(data, audit) {
    var register = data.register || {}, view = data.view || {}, summary = register.summary || {}, open = summary.openByLevel || {};
    var origin = register.audit && register.audit.origin;
    var auditLine = register.audit ? '<p class="runtime-muted runtime-register-audit"><strong>Registr shu audit uchun:</strong> <span class="mono">' + esc(register.audit.auditId || audit) + '</span>' +
      (register.audit.startedAt ? ' · boshlangan ' + esc(date(register.audit.startedAt)) : '') + (register.audit.scope ? ' · doira ' + esc(String(register.audit.scope).slice(0, 120)) : '') +
      '. Yuqoridagi topilmalar ro‘yxati boshqa auditlardagi topilmalarni ham o‘z ichiga olishi mumkin; boshqa audit registrini ko‘rish uchun uni «Auditlar» bo‘limidan oching.</p>' : '';
    var kv = [
      ['Jami yozuv', summary.total], ['Topilma / CVE nomzodi', (summary.findings || 0) + ' / ' + (summary.candidates || 0)],
      ['Ochiq va himoyalangan (joriy daraja): Kritik · Yuqori · O‘rta · Past', riskLevels.slice().reverse().map(function (level) { return open[level] || 0; }).join(' · ')],
      ['Dastlabki baho', summary.provisional], ['Himoya chorasi amalda', summary.mitigated], ['Himoya bilan darajasi pasaygan', summary.mitigatedLowered], ['Qabul qilingan xavf', summary.accepted],
      ['Mas’ul belgilanmagan', summary.ownerMissing], ['Muddati o‘tgan', summary.overdue], ['Baho vaqti', register.asOf ? date(register.asOf) : '']
    ].filter(function (pair) { return pair[1] != null && pair[1] !== ''; });
    var items = list(register.items), shown = items.slice(0, 300);
    var rows = shown.map(function (item) {
      var live = list(item.mitigations).filter(function (m) { return m.state === 'active'; }).length;
      return [riskLevelCell(item.risk), '<strong>' + esc(item.title) + '</strong><small class="runtime-cell-note">' + esc(item.issueId || '') + (item.candidateOnly ? ' · CVE nomzodi (tasdiqlanmagan)' : '') + (item.riskBasis === 'stored' ? ' · audit paytidagi baho' : '') + '</small>',
        esc(item.device || item.ip || '—') + (item.ip && item.ip !== item.device ? '<small class="runtime-cell-note mono runtime-nowrap">' + esc(item.ip) + '</small>' : ''),
        esc(item.statusLabel || item.status) + (item.overdue ? '<small class="runtime-cell-note">Muddati o‘tgan</small>' : ''),
        esc(item.owner || 'Biriktirilmagan') + '<small class="runtime-cell-note">' + esc(item.dueDate ? String(item.dueDate).slice(0, 10) : 'Muddat belgilanmagan') + '</small>',
        live ? esc(live + ' ta amalda') : '—',
        item.workflowId ? button('Ko‘rish', 'finding', attr('id', item.workflowId) + attr('audit-id', audit), 'text-button') : ''];
    });
    var groups = {};
    list(data.assets).forEach(function (item) { if (item.kind === 'group') groups[item.key] = item; });
    var model = data.model || {};
    var groupRows = list(model.categories).map(function (category) {
      var item = groups[category.id], c = item && item.criticality;
      return ['<strong>' + esc(category.name) + '</strong>', esc(c ? c.name : 'Belgilanmagan'), c ? esc(c.by) + '<small class="runtime-cell-note">' + esc(date(c.at)) + ' · ' + esc(c.reason || '') + '</small>' : '—',
        canWrite() ? button('O‘zgartirish', 'risk-group', attr('key', category.id) + attr('name', category.name), 'text-button') : ''];
    });
    var versions = list(view.versions);
    var versionRows = versions.slice().reverse().map(function (v) {
      var algorithm = v.algorithm && typeof v.algorithm === 'object' ? v.algorithm.id : v.algorithm;
      return ['<strong>' + esc(v.version) + '</strong>', esc(date(v.at)), esc(v.by || '—'), esc(v.reason || ''), esc(algorithm || '—'), esc(v.changeCount == null ? '—' : v.changeCount) + (v.changesTruncated ? '+' : ''), v.summary && v.summary.highest ? severity(v.summary.highest) : '—'];
    });
    var reassess = canWrite() && view.terminal ? button('Qayta baholash', 'risk-reassess', attr('audit-id', audit), 'primary') : '';
    return auditLine + '<dl class="runtime-kv">' + kv.map(function (pair) { return '<div><dt>' + esc(pair[0]) + '</dt><dd>' + esc(pair[1]) + '</dd></div>'; }).join('') + '</dl>' +
      '<p class="runtime-muted">Algoritm: <strong>' + esc(view.algorithm && view.algorithm.id || '—') + '</strong> · siyosat versiyasi ' + esc(view.policyVersion == null ? '—' : view.policyVersion) + ' · ' + esc(origin ? riskOriginNames[origin] || origin : '') + '. ' + esc(view.note || '') + '</p>' +
      riskFormulaHtml(model) + (view.differsFromStored ? banner('Hozirgi operator yozuvlari bilan ' + view.differsFromStored + ' ta topilmaning bahosi audit saqlangan paytdagidan farq qiladi. Saqlangan baho o‘zgarmaydi; «Qayta baholash» yangi versiya yaratadi.', 'warn') : '') +
      table(['Joriy daraja', 'Yozuv', 'Qurilma', 'Holat', 'Mas’ul / muddat', 'Himoya', ''], rows, 'Bu auditda xavf yozuvi yo‘q. Yozuvning yo‘qligi qurilma xavfsiz ekanini isbotlamaydi.') +
      (items.length > shown.length ? '<p class="runtime-muted">Dastlabki ' + shown.length + ' ta yozuv ko‘rsatildi; to‘liq ro‘yxat uchun «Xavf registri» hisobotini yuklab oling.</p>' : '') +
      (register.note ? '<p class="runtime-muted">' + esc(register.note) + '</p>' : '') +
      '<h3>Qurilma guruhlari bo‘yicha muhimlik</h3><p class="runtime-muted">Alohida muhimligi belgilanmagan qurilmalar guruh qiymatini oladi. Belgilanmagan guruh taxmin qilinmaydi.</p>' + table(['Guruh', 'Muhimlik', 'Kim belgilagan', ''], groupRows, 'Guruhlar ro‘yxati yo‘q.') +
      '<h3>Qayta baholash</h3><p class="runtime-muted">Audit snapshoti o‘zgarmaydi. Qayta baholash yangi versiya sifatida saqlanadi; baho asosi (algoritm, siyosat, bilim paketi, muhimlik, ochiqlik, himoya choralari) o‘zgarmagan bo‘lsa, versiya yaratilmaydi.</p>' +
      (reassess ? '<div class="buttons">' + reassess + '</div>' : (view.terminal ? '' : '<p class="runtime-muted">Qayta baholash faqat yakunlangan audit uchun.</p>')) +
      table(['Versiya', 'Vaqt', 'Muallif', 'Sabab', 'Algoritm', 'O‘zgarishlar', 'Eng yuqori daraja'], versionRows, 'Hali qayta baholanmagan: ko‘rsatilgan baho audit saqlangan paytdagi baho.') +
      '<h3>Xavf tarixi</h3>' + riskChartBox('riskHistoryBox', data.history, '');
  }
  function showReassess(auditId) {
    setDialog('Xavfni qayta baholash', '<p>Joriy operator yozuvlari (muhimlik, ochiqlik, himoya choralari) bilan audit yangi versiya sifatida baholanadi. Audit dalili va snapshot o‘zgarmaydi.</p><form data-real-form="risk-reassess"' + attr('audit-id', auditId) + '>' +
      field('Sabab', 'reassessReason', textarea('reassessReason', '', ' required rows="3" minlength="10" maxlength="500" autofocus'), 'Nima o‘zgargani (10–500 belgi).') +
      '<label class="runtime-check"><input type="checkbox" name="reassessScores"><span>KEV va EPSS ballarini o‘rnatilgan bilim paketidan yangilash<small>Faqat imzolangan paketdagi ballar ishlatiladi; tarmoqqa chiqilmaydi. Eskirgan EPSS qiymati hisobga olinmaydi va sababi yoziladi.</small></span></label>' +
      '<p class="form-error" role="alert" hidden></p>' + formButtons('Qayta baholash') + '</form>');
  }
  async function submitReassess(form) {
    var fd = new FormData(form);
    var result = await api.post('/api/audits/' + enc(form.dataset.auditId) + '/reassessments', {reason: String(fd.get('reassessReason') || '').trim(), refreshScores: fd.has('reassessScores')});
    riskCache.register = null; closeDialog();
    notify('Yangi baho versiyasi ' + (result && result.version ? result.version + '-raqam bilan ' : '') + 'saqlandi.');
    if (el('riskRegister')) await loadRiskRegister(true);
  }

  // ---- Risk history chart (RISK-15). Real stored points only: a missing audit is a gap, never an interpolated value. ----
  function riskChartBox(id, history, assetId) {
    riskCharts[id] = {history: history || {}, assetId: assetId || '', origin: (riskCharts[id] && riskCharts[id].origin) || ''};
    return '<div id="' + esc(id) + '" data-risk-chart="' + esc(id) + '">' + riskChartInner(id) + '</div>';
  }
  function riskPoints(state) {
    var h = state.history || {}, series = h.series || {};
    var byTime = function (a, b) { return String(a.at).localeCompare(String(b.at)); };
    var device = state.assetId ? list(h.devices).find(function (item) { return item.assetId === state.assetId; }) : null;
    var origins = Object.keys(riskOriginNames).filter(function (key) {
      return state.assetId ? !!(device && device.origins && list(device.origins[key]).length) : list(series[key]).length > 0;
    });
    if (origins.indexOf(state.origin) === -1) state.origin = origins[0] || '';
    var cats = list(series[state.origin]).slice();
    var track = device && device.origins ? list(device.origins[state.origin]) : [];
    // The device's own stored points are always drawn, even if the audit list of the response does not carry them.
    track.forEach(function (point) { if (!cats.some(function (cat) { return cat.auditId === point.auditId; })) cats.push({auditId: point.auditId, at: point.at}); });
    cats.sort(byTime);
    var valueOf = state.assetId ? function (cat) { return track.find(function (point) { return point.auditId === cat.auditId; }) || null; } : function (cat) { return cat; };
    return {origins: origins, cats: cats, valueOf: valueOf};
  }
  function riskChartInner(id) {
    var state = riskCharts[id], model = riskPoints(state);
    if (!model.origins.length) return '<p class="runtime-muted">' + (state.assetId ? 'Bu qurilma uchun saqlangan audit tarixi yo‘q.' : 'Tarix uchun saqlangan audit yo‘q.') + ' Grafik faqat saqlangan audit natijalaridan chiziladi; hech narsa taxmin qilinmaydi.</p>';
    var cats = model.cats, valueOf = model.valueOf;
    var present = cats.filter(function (cat) { return !!valueOf(cat); });
    var algorithms = {};
    present.forEach(function (cat) { var p = valueOf(cat); algorithms[p.algorithm || 'noma’lum'] = true; });
    var selector = model.origins.length > 1 ? field('Manba', id + 'Origin', select(id + 'Origin', model.origins.map(function (key) { return [key, riskOriginNames[key]]; }), state.origin, ' data-real-change="risk-origin" data-chart="' + esc(id) + '"'), 'Jonli audit, import va oflayn konfiguratsiya aralashtirilmaydi.') : '<p class="runtime-muted">Manba: ' + esc(riskOriginNames[state.origin]) + '</p>';
    var legend = '<ul class="runtime-chart-legend" aria-label="Chiziqlar belgisi">' + riskLevelStyles.map(function (style) {
      return '<li><svg width="38" height="14" viewBox="0 0 38 14" aria-hidden="true"><line class="line ' + style[1] + '" x1="1" x2="37" y1="7" y2="7"' + (style[2] ? ' stroke-dasharray="' + style[2] + '"' : '') + '/>' + riskMarker(style, 19, 7, false) + '</svg>' + esc(style[0]) + '</li>';
    }).join('') + '<li><svg width="14" height="14" viewBox="0 0 14 14" aria-hidden="true"><circle class="mk c-neutral hollow" cx="7" cy="7" r="4.5"/></svg>Qisman audit</li></ul>';
    var rows = cats.map(function (cat) {
      var p = valueOf(cat);
      if (!p) return [esc(date(cat.at)), '<span class="mono">' + esc(cat.auditId) + '</span>', '—', '—', '—', '—', '—', 'Bu auditda qurilma ro‘yxatga olinmagan: nuqta yo‘q'];
      var counts = p.counts || {}, notes = [];
      if (p.partial) notes.push('qisman audit'); if (p.provisional) notes.push('dastlabki baho'); if (p.mitigated) notes.push('himoya bilan pasaytirilgan: ' + p.mitigated);
      if (p.note) notes.push(p.note);
      return [esc(date(cat.at)), '<span class="mono">' + esc(cat.auditId) + '</span>', esc(counts['Kritik'] || 0), esc(counts['Yuqori'] || 0), esc(counts['O‘rta'] || 0), esc(counts['Past'] || 0), p.highest ? severity(p.highest) : '—', esc(notes.join(' · ') || '—')];
    });
    var chart = present.length ? '<figure class="runtime-chart-figure"><div class="runtime-chart-scroll">' + riskSvg(cats, valueOf) + '</div><figcaption>' + legend + '</figcaption></figure>' : '<p class="runtime-muted">Tanlangan manba uchun nuqta yo‘q.</p>';
    return selector + (Object.keys(algorithms).length > 1 ? banner('Nuqtalar turli baholash algoritmlari bilan olingan (' + Object.keys(algorithms).join(', ') + '): ularni to‘liq solishtirib bo‘lmaydi.', 'warn') : '') +
      chart + (present.length === 1 ? '<p class="runtime-muted">Faqat bitta nuqta bor: yo‘nalishni ko‘rsatish uchun kamida ikkita audit kerak.</p>' : '') +
      '<details class="runtime-details"><summary>Jadval ko‘rinishi</summary>' + table(['Sana', 'Audit', 'Kritik', 'Yuqori', 'O‘rta', 'Past', 'Eng yuqori', 'Izoh'], rows, 'Nuqta yo‘q.') + '</details>' +
      '<p class="runtime-muted">' + esc((state.history && state.history.note) || '') + ' Y o‘qi: ochiq topilmalar soni (daraja bo‘yicha); X o‘qi: audit tartibi, vaqt oralig‘i masshtabsiz.</p>';
  }
  function riskMarker(style, x, y, hollow) {
    var cls = 'mk ' + style[1] + (hollow ? ' hollow' : ''), at = function (dx, dy) { return (x + dx).toFixed(1) + ',' + (y + dy).toFixed(1); };
    if (style[3] === 'square') return '<rect class="' + cls + '" x="' + (x - 4).toFixed(1) + '" y="' + (y - 4).toFixed(1) + '" width="8" height="8"/>';
    if (style[3] === 'triangle') return '<polygon class="' + cls + '" points="' + at(0, -5.5) + ' ' + at(5, 4) + ' ' + at(-5, 4) + '"/>';
    if (style[3] === 'diamond') return '<polygon class="' + cls + '" points="' + at(0, -5.5) + ' ' + at(5.5, 0) + ' ' + at(0, 5.5) + ' ' + at(-5.5, 0) + '"/>';
    return '<circle class="' + cls + '" cx="' + x.toFixed(1) + '" cy="' + y.toFixed(1) + '" r="4.5"/>';
  }
  function riskSvg(cats, valueOf) {
    var W = 640, H = 250, L = 46, R = 34, T = 14, B = 52, inset = 14, plotW = W - L - R - 2 * inset, plotH = H - T - B, peak = 0;
    cats.forEach(function (cat) { var p = valueOf(cat); if (p) riskLevels.forEach(function (level) { peak = Math.max(peak, Number((p.counts || {})[level]) || 0); }); });
    var step = peak <= 6 ? 1 : Math.ceil(peak / 6), top = Math.max(step, Math.ceil(peak / step) * step);
    var x = function (i) { return L + inset + (cats.length === 1 ? plotW / 2 : plotW * i / (cats.length - 1)); };
    var y = function (n) { return T + plotH * (1 - n / top); };
    var out = '<svg class="runtime-chart" viewBox="0 0 ' + W + ' ' + H + '" role="img" aria-label="Xavf darajalari bo‘yicha topilmalar soni, ' + cats.length + ' ta audit"><title>Xavf darajalari bo‘yicha topilmalar soni</title>';
    for (var tick = 0; tick <= top; tick += step) out += '<line class="grid" x1="' + L + '" x2="' + (W - R) + '" y1="' + y(tick).toFixed(1) + '" y2="' + y(tick).toFixed(1) + '"/><text class="axis" x="' + (L - 8) + '" y="' + (y(tick) + 4).toFixed(1) + '" text-anchor="end">' + tick + '</text>';
    var every = Math.ceil(cats.length / 7), last = cats.length - 1;
    cats.forEach(function (cat, i) {
      if (i !== last && !(i % every === 0 && last - i >= every)) return;
      var label = date(cat.at); label = label.slice(0, 6) + label.slice(8, 10);
      out += '<text class="axis" x="' + x(i).toFixed(1) + '" y="' + (H - B + 20) + '" text-anchor="middle">' + esc(label) + '</text>';
    });
    out += '<text class="axis-title" x="' + (L + inset + plotW / 2) + '" y="' + (H - 6) + '" text-anchor="middle">Audit sanasi (kun.oy.yil)</text>';
    riskLevelStyles.forEach(function (style, index) {
      var offset = (index - 1.5) * 3, level = style[0], segments = [], run = [];
      cats.forEach(function (cat, i) {
        var p = valueOf(cat);
        if (!p) { if (run.length) segments.push(run); run = []; return; }
        run.push([x(i) + offset, y(Number((p.counts || {})[level]) || 0)]);
      });
      if (run.length) segments.push(run);
      segments.forEach(function (segment) {
        if (segment.length > 1) out += '<polyline class="line ' + style[1] + '"' + (style[2] ? ' stroke-dasharray="' + style[2] + '"' : '') + ' points="' + segment.map(function (pt) { return pt[0].toFixed(1) + ',' + pt[1].toFixed(1); }).join(' ') + '"/>';
      });
      cats.forEach(function (cat, i) {
        var p = valueOf(cat); if (!p) return;
        var n = Number((p.counts || {})[level]) || 0;
        out += '<g>' + riskMarker(style, x(i) + offset, y(n), !!p.partial) + '<title>' + esc(date(cat.at) + ' · ' + level + ': ' + n + (p.partial ? ' · qisman audit' : '')) + '</title></g>';
      });
    });
    return out + '</svg>';
  }

  // ---- The vault table and the credential form: allowed methods and account type (CON-03…06, CON-08) ----
  function connectionNote(v) {
    var parts = [];
    if (v.kind === 'windows' || v.kind === 'ssh') {
      var allowed = list(v.allowedMethods).map(function (id) { return connectionMethodNames[id] || id; });
      parts.push(allowed.length ? 'Usullar: ' + allowed.join(', ') : v.kind === 'windows' ? 'Usul: Negotiate (standart)' : 'Usul: saqlangan maxfiy qiymatga mos');
      if (v.accountType) parts.push(accountTypeNames[v.accountType] || v.accountType);
    }
    if (v.kind === 'windows') parts.push('faqat HTTPS');
    if (v.kind === 'ad') parts.push('LDAPS · domen hisobi');
    return parts.length ? '<small class="runtime-cell-note">' + esc(parts.join(' · ')) + '</small>' : '';
  }
  function windowsConnectionFields() {
    return '<div data-credential-fields="windows"><h3 class="runtime-subhead">Windows (WinRM HTTPS) ulanish usuli</h3>' +
      '<fieldset class="runtime-group"><legend>Ruxsat etilgan autentifikatsiya usullari</legend><p class="runtime-muted">ARKON belgilanganlardan eng kuchlisini bir marta tanlaydi (Kerberos, Negotiate, NTLM tartibida). Muvaffaqiyatsiz urinishdan keyin zaifroq usulga o‘tilmaydi. Basic, Digest, CredSSP va shifrlanmagan HTTP hech qachon ishlatilmaydi.</p>' +
      '<label class="runtime-check"><input type="checkbox" name="credentialMethod" value="kerberos"><span>Kerberos<small>Domen hisobi va host nomi (SPN) kerak; IP manzil bo‘yicha ulanishda ko‘pincha ishlamaydi.</small></span></label>' +
      '<label class="runtime-check"><input type="checkbox" name="credentialMethod" value="negotiate" checked><span>Negotiate (Kerberos yoki NTLM)<small>Windows mos protokolni o‘zi kelishadi; standart usul.</small></span></label>' +
      '<label class="runtime-check"><input type="checkbox" name="credentialMethod" value="ntlm"><span>NTLM<small>Lokal hisoblar va domensiz muhit uchun.</small></span></label></fieldset>' +
      field('Hisob turi · ixtiyoriy', 'credentialWinAccountType', select('credentialWinAccountType', [['', 'Avtomatik (hisob nomi shakliga ko‘ra)'], ['domain', 'Domen hisobi'], ['local', 'Lokal hisob']], ''), 'Domen hisobi DOMEN\\foydalanuvchi yoki foydalanuvchi@domen.uz shaklida, lokal hisob foydalanuvchi yoki QURILMA\\foydalanuvchi shaklida yoziladi.') + '</div>';
  }
  function sshConnectionFields() {
    return '<fieldset class="runtime-group"><legend>Ruxsat etilgan SSH usullari · ixtiyoriy</legend><p class="runtime-muted">Hech narsa belgilanmasa, saqlangan maxfiy qiymatga mos usullar ruxsat etiladi (kalit bo‘lsa avval kalit). Klaviatura-interaktiv, SSH agent va autentifikatsiyasiz kirish hech qachon ishlatilmaydi.</p>' +
      '<label class="runtime-check"><input type="checkbox" name="credentialSshMethod" value="publickey"><span>Ochiq kalit<small>Yopiq kalit shifrlangan omborda saqlanadi.</small></span></label>' +
      '<label class="runtime-check"><input type="checkbox" name="credentialSshMethod" value="password"><span>Parol<small>Faqat saqlangan parol bilan; taxmin qilinmaydi.</small></span></label></fieldset>' +
      field('Hisob turi · ixtiyoriy', 'credentialSshAccountType', select('credentialSshAccountType', [['', 'Avtomatik (hisob nomi shakliga ko‘ra)'], ['domain', 'Domen hisobi'], ['local', 'Lokal hisob']], ''), 'Domen hisobi foydalanuvchi@domen.uz yoki DOMEN\\foydalanuvchi shaklida yoziladi.');
  }
  function connectionSettings(fd, kind, payload, secrets) {
    if (kind === 'windows') {
      var methods = fd.getAll('credentialMethod');
      if (!methods.length) throw new Error('Kamida bitta WinRM autentifikatsiya usulini belgilang.');
      payload.allowedMethods = methods; payload.transport = 'https';
      if (fd.get('credentialWinAccountType')) payload.accountType = String(fd.get('credentialWinAccountType'));
    }
    if (kind === 'ssh') {
      var chosen = fd.getAll('credentialSshMethod');
      if (chosen.indexOf('publickey') !== -1 && !secrets.privateKey) throw new Error('«Ochiq kalit» usuli uchun SSH yopiq kalitini kiriting yoki shu usulni olib tashlang.');
      if (chosen.indexOf('password') !== -1 && !secrets.password) throw new Error('«Parol» usuli uchun parol kiriting yoki shu usulni olib tashlang.');
      if (chosen.length) payload.allowedMethods = chosen;
      if (fd.get('credentialSshAccountType')) payload.accountType = String(fd.get('credentialSshAccountType'));
    }
  }

  // LAN-05: what the classification rules concluded from the evidence, with the level and the reasons. An unknown result says so and gives no type.
  function classificationGroup(d, group) {
    var rows = IPN.classificationRows(d);
    return rows.length ? group('Qurilma tasnifi', rows) : '';
  }
  function showDevice(device, auditId, trigger) {
    if (!device) { notify('Qurilma topilmadi. Ro‘yxatni yangilang.'); return; }
    var d = device;
    var checks = list(d.checks), offlineEvidence = offlineEvidenceLabel(d);
    var neighbor = isWindowsNeighbor(d) ? d.provenance : null;
    var hardware = d.inventory || {};
    var cardable = !offlineEvidence && !neighbor;
    var actions = button('Yopish', 'close');
    if (d.earlierEvidence && d.earlierEvidence.auditId && d.earlierEvidence.deviceId) {
      actions += button('Oldingi dalil', 'earlier-device-evidence', attr('audit-id', d.earlierEvidence.auditId) + attr('device-id', d.earlierEvidence.deviceId));
    }
    if (canWrite() && d.ip && d.source !== 'neighbor_cache' && !offlineEvidence) {
      actions += button('Shu manzilni qayta tekshirish', 'recheck-device', attr('scope', d.ip), 'primary');
    }
    var findingRows = list(d.findings), history = list(d.history), services = list(d.services);
    var group = function (title, pairs) {
      pairs = pairs.filter(function (pair) { return pair[1] != null && pair[1] !== ''; });
      return pairs.length ? '<section class="kv-group"><h3>' + esc(title) + '</h3><dl class="kv">' + pairs.map(function (pair) { return '<div><dt>' + esc(pair[0]) + '</dt><dd' + (pair[2] ? ' class="mono"' : '') + '>' + esc(pair[1]) + '</dd></div>'; }).join('') + '</dl></section>' : '';
    };
    var overview = (d.coverageReason ? banner(d.coverageReason) : '') +
      group('Umumiy', [['Nomi', d.name || '—'], ['Turi', d.type || 'Noma’lum'], ['Ishlab chiqaruvchi', d.vendor || 'Aniqlanmagan'], ['Model', d.model || hardware.model], ['Manba', sourceLabel(d)]]) +
      classificationGroup(d, group) +
      group('Tarmoq', [['IP manzil', d.ip || '—', true], ['MAC manzil', d.mac || 'Aniqlanmagan', !!d.mac], ['Yozuv asosi', d.identityBasis === 'ip_only' || d.identityBasis === 'ip_mac' ? identityNames[d.identityBasis] : ''], ['Qo‘shni kesh holati', neighbor && neighbor.neighborState], ['Interfeys indeksi', neighbor && neighbor.interfaceIndex != null ? String(neighbor.interfaceIndex) : '', true]]) +
      (cardable && d.profile ? ipanels.profileGroup(d.profile, d.id, canWrite()) : '') +
      (cardable && d.id && d.lastAuditId ? '<section class="kv-group" id="assetPlacement"' + attr('audit-id', d.lastAuditId) + attr('device-id', d.lastDeviceId || d.id) + '><h3>Tarmoq joylashuvi</h3><p class="runtime-muted" role="status">Segment va bog‘lanishlar yuklanmoqda…</p></section>' : '') +
      (cardable ? '<section class="kv-group"><h3>Interfeyslar</h3>' + ipanels.interfacePanel(hardware) + '</section>' : '') +
      group('Operatsion tizim', [['Tizim', str(d.os, 'Aniqlanmagan')], ['SNMP sysObjectID', hardware.snmpSystem && hardware.snmpSystem.sysObjectID, true]]) +
      group('Kuzatuv', [['Birinchi kuzatuv', d.firstSeen ? date(d.firstSeen) : ''], ['Oxirgi kuzatuv', d.lastSeen ? date(d.lastSeen) : ''], ['Ochiq xizmatlar', offlineEvidence ? '' : String(services.length)], ['Tekshiruvlar', String(checks.length)], ['Topilmalar', String(findingRows.length)]]);
    var servicesPanel = table(['Port', 'Xizmat', 'Dalil'], services.map(function (service) {
      var url = safeServiceUrl(service.url);
      return ['<span class="mono">' + esc(service.port + '/' + (service.transport || 'tcp')) + '</span>', (url ? '<a class="service-link" href="' + esc(url) + '" target="_blank" rel="noopener noreferrer">' + esc(service.name || 'Veb xizmat') + '</a>' : esc(service.name || 'Noma’lum')) + '<small class="runtime-cell-note">' + (service.protocolConfirmed ? 'Protokol kuzatilgan' : 'Port bo‘yicha taxmin') + '</small>', '<div class="runtime-inline-evidence">' + esc(str(service.evidence)) + '</div>'];
    }), 'Ochiq xizmat qayd etilmagan.') + '<h3 class="runtime-subhead">Sertifikatlar</h3>' + ipanels.certificatePanel(services);
    var checksPanel = offlineEvidence
      ? (checks.length ? '<dl class="runtime-kv">' + checks.map(function (c) { return '<div><dt>' + esc(c.title || c.id) + '</dt><dd>' + checkEvidence(c) + '</dd></div>'; }).join('') + '</dl>' : '<p class="runtime-muted">Konfiguratsiya nazorati qayd etilmagan.</p>')
      : table(['Tekshiruv', 'Holat', 'Dalil / sabab'], checks.map(function (c) { return [esc(c.title || c.id), status(c.outcome || c.status, checkNames), checkEvidence(c)]; }), 'Bu qurilma uchun tekshiruv dalili qayd etilmagan.');
    var advisories = deviceAdvisories(d) + deviceBackports(checks);
    var advisoryCount = list(d.advisories).filter(function (item) { return item && (item.source === 'offline_knowledge' || item.source === 'nuclei') && item.matchStatus === 'candidate'; }).length;
    var findingsPanel = findingRows.length ? '<div class="runtime-device-findings">' + findingRows.map(function (finding) {
      var id = typeof finding === 'string' ? finding : finding.id;
      return button((typeof finding === 'object' && finding.severity ? severity(finding.severity) : '') + '<span>' + esc(typeof finding === 'string' ? finding : finding.title || finding.id) + '</span>' + glyph('arrow'), 'finding', attr('id', id) + attr('audit-id', auditId || d.lastAuditId || ''), 'finding-link');
    }).join('') + '</div>' : '<p class="runtime-muted">Bu qurilma uchun topilma qayd etilmagan. Bu qurilma to‘liq tekshirilganini anglatmaydi — qamrovni «Tekshiruvlar» bo‘limidan ko‘ring.</p>';
    var tabs = [['overview', 'Umumiy', null, overview]];
    if (!offlineEvidence) tabs.push(['services', 'Port va xizmatlar', services.length, servicesPanel]);
    tabs.push(['checks', offlineEvidence ? 'Konfiguratsiya nazoratlari' : 'Tekshiruvlar', checks.length, checksPanel]);
    if (!offlineEvidence && !neighbor) tabs.push(['connection', 'Ulanish', list(d.connections).length || null, connectionPanel(d)]);
    var adModel = offlineEvidence ? null : adPanelModel(d);
    if (adModel) tabs.push(['directory', 'Active Directory', adModel.controls.length || null, adPanelHtml(adModel)]);
    if (advisories) tabs.push(['advisories', 'CVE nomzodlari', advisoryCount || null, advisories]);
    tabs.push(['findings', 'Topilmalar', findingRows.length, findingsPanel]);
    if (!offlineEvidence && !neighbor) tabs.push(['software', 'Dasturlar', null, softwareShell(d, auditId)]);
    if (!neighbor) tabs.push(['risk', 'Xavf', null, deviceRiskShell(d, auditId)]);
    if (history.length) tabs.push(['history', 'Kuzatuv tarixi', history.length, table(['Vaqt', 'Holat', 'Manba'], history.slice().sort(function (a, b) { return new Date(b.at || 0) - new Date(a.at || 0); }).map(function (h) { return [esc(date(h.at)), esc(lifecycleNames[h.state] || h.state || '—'), esc(sourceLabel({source: h.source}))]; }), 'Kuzatuv tarixi yo‘q.') + '<details class="runtime-details"><summary>Xom ma’lumot</summary>' + evidence(d.history) + '</details>']);
    var html = '<div class="runtime-device-heading">' + glyph(categoryIcons[d.category] || 'devices') + '<div>' + (d.ip && d.ip !== (d.name || d.ip) ? '<strong class="mono">' + esc(d.ip) + '</strong>' : '') + '<span>' + esc(d.type || 'Noma’lum') + (d.vendor ? ' · ' + esc(d.vendor) : '') + '</span></div>' + deviceStatus(d) + '</div><div data-tabs class="device-tabs"><div class="tabs" role="tablist" aria-label="Qurilma bo‘limlari">' + tabs.map(function (tab, index) {
      return button(esc(tab[1]) + (tab[2] == null ? '' : '<i>' + tab[2] + '</i>'), 'tab', attr('tab', tab[0]) + ' role="tab" aria-selected="' + String(index === 0) + '" tabindex="' + (index === 0 ? 0 : -1) + '"');
    }).join('') + '</div>' + tabs.map(function (tab, index) { return '<div class="tab-panel" role="tabpanel" data-tab-panel="' + tab[0] + '"' + (index === 0 ? '' : ' hidden') + '>' + tab[3] + '</div>'; }).join('') + '</div><div class="buttons drawer-actions">' + actions + '</div>';
    setDialog(d.name || d.ip || 'Qurilma', html, false, trigger);
    el('modal').classList.add('runtime-dialog-wide');
    loadAssetPlacement();
  }
  // LAN-06: the segment and evidenced links of an inventory card come from the topology of the audit that last saw the device; one view is kept in memory.
  var placementCache = {};
  async function loadAssetPlacement() {
    var box = el('assetPlacement');
    if (!box || box.dataset.loaded) return;
    box.dataset.loaded = '1';
    var auditId = box.dataset.auditId, deviceId = box.dataset.deviceId, body;
    try {
      var view = placementCache[auditId];
      if (!view) { view = await api.get('/api/audits/' + enc(auditId) + '/topology'); placementCache = {}; placementCache[auditId] = view; }
      var node = list(view.nodes).find(function (item) { return String(item.id) === String(deviceId); });
      body = node ? '<dl class="kv">' + tpanels.placementRows(view, node) + '</dl>' : '<p class="runtime-muted">Bu qurilma oxirgi audit topologiyasida topilmadi.</p>';
    } catch (error) {
      body = '<p class="runtime-muted">Segment ma’lumotini yuklab bo‘lmadi: ' + esc(error && error.message ? error.message : 'noma’lum xato') + '</p>';
    }
    if (el('assetPlacement') === box) box.innerHTML = '<h3>Tarmoq joylashuvi</h3>' + body;
  }
  async function saveAssetProfile(form) {
    var owner = el('assetOwner'), location = el('assetLocation'), patch = {};
    if (owner.value.trim() !== owner.defaultValue.trim()) patch.owner = owner.value.trim() || null;
    if (location.value.trim() !== location.defaultValue.trim()) patch.location = location.value.trim() || null;
    if (!Object.keys(patch).length) throw new Error('O‘zgarish yo‘q: avval mas’ul yoki joy qiymatini o‘zgartiring.');
    var updated = await api.put('/api/inventory/' + enc(form.dataset.assetId) + '/profile', patch);
    S.inventory = S.inventory.map(function (item) { return item.id === updated.id ? updated : item; });
    var box = el('assetProfile');
    if (box) { box.outerHTML = ipanels.profileGroup(updated.profile, updated.id, canWrite()); var again = el('assetOwner'); if (again) again.focus(); }
    notify('Mas’ul va joy saqlandi.');
  }
  async function openEarlierDevice(node) {
    var token = ++S.loadToken;
    var snapshot = await requestDetailSnapshot(node.dataset.auditId, token);
    if (!isCurrentDetail(token) || !node.isConnected || !el('modal').open) return;
    var device = snapshot && snapshot.devices.find(function (item) { return String(item.id) === node.dataset.deviceId; });
    if (!device) { notify('Oldingi qurilma dalili topilmadi.'); return; }
    showDevice(device, snapshot.auditId);
  }
  async function openInventoryDevice(id, node) {
    var record = S.inventory.find(function (d) { return String(d.id || d.ip) === String(id); });
    if (!record) return;
    var token = ++S.loadToken;
    var trigger = captureFocus(node || document.activeElement);
    var device = record.device ? Object.assign({}, record.device, record) : record;
    if (record.lastAuditId && !record.checks) {
      var snapshot = await requestDetailSnapshot(record.lastAuditId, token);
      if (!isCurrentDetail(token)) return;
      var snapshotDeviceId = record.lastDeviceId || record.id;
      var full = snapshot && snapshotDeviceId && snapshot.devices.find(function (d) { return String(d.id) === String(snapshotDeviceId); });
      if (!full && snapshot && !record.lastDeviceId && !record.identityBasis) {
        var matches = snapshot.devices.filter(function (d) { return d.ip === record.ip; });
        if (matches.length === 1) full = matches[0];
      }
      if (full) device = Object.assign({}, full, device);
    }
    showDevice(device, record.lastAuditId, trigger);
  }
  function openSnapshotDevice(id) { var snapshot = S.snapshot || S.latest; showDevice(snapshot && snapshot.devices.find(function (d) { return String(d.id) === String(id); }), snapshot && snapshot.auditId); }
  // SET-12: an active exception is named on the finding (the finding itself stays); an expired one says the finding counts again.
  function exceptionNote(finding) {
    var active = finding.exception, expired = finding.exceptionExpired;
    if (active) return banner('Istisno amal qiladi: ' + (active.reason || '—') + ' · mas’ul: ' + (active.owner || '—') + ' · ' + date(active.expiresAt).slice(0, 10) + ' gacha. Topilma o‘chirilmagan, hisobotda alohida ko‘rsatiladi.');
    if (expired) return banner('Bu topilma uchun berilgan istisno muddati ' + date(expired.expiresAt).slice(0, 10) + ' da tugagan: topilma yana oddiy topilma sifatida hisoblanadi.', 'warn');
    return '';
  }
  async function openFinding(id, auditId, node) {
    var token = ++S.loadToken;
    var trigger = captureFocus(node || document.activeElement);
    var snapshot = S.snapshot && (!auditId || S.snapshot.auditId === auditId) ? S.snapshot : null;
    var finding = snapshot && snapshot.findings.find(function (f) { return String(f.id) === String(id); });
    if (!finding) finding = S.findings.find(function (f) { return String(f.id) === String(id) && (!auditId || f.auditId === auditId); });
    auditId = auditId || finding && finding.auditId || S.selectedId;
    if (auditId) {
      var fresh = await requestDetailSnapshot(auditId, token);
      if (!isCurrentDetail(token)) return;
      if (fresh) finding = fresh.findings.find(function (f) { return String(f.id) === String(id); }) || finding;
    }
    if (!finding) {
      var only = recordOf(fresh || snapshot, id);
      if (only && only.kind === 'candidate') finding = {id: only.workflowId, title: only.title, severity: only.severity, device: only.device, ip: only.ip, auditId: auditId, workflow: only.workflow || null,
        evidence: only.merge + ' Bu CVE nomzodi: tasdiqlangan topilma emas va topilmalar hisobiga kirmaydi.'};
    }
    if (!finding) throw new Error('Topilma topilmadi. Natijalarni yangilang.');
    var wf = finding.workflow || finding;
    var record = recordOf(fresh || snapshot, finding.id);
    var currentStatus = findingState(finding);
    var remediation = finding.remediation || finding.recommendation || finding.recommendations;
    var risk = finding.contextRisk;
    var riskHtml = risk ? '<h3>Tashkilot kontekstidagi xavf bahosi</h3><div class="runtime-risk-summary">' + severity(risk.level) + '<strong>' + (risk.priority ? 'Ustuvorlik ' + esc(risk.priority) : '') + '</strong><span>' + (risk.provisional ? 'Dastlabki baho: aktiv muhimligi hali belgilanmagan' : 'Tasdiqlangan aktiv muhimligi bilan') + '</span><small>Hisoblash usuli ' + esc(risk.version || '—') + ' · tavsiya etilgan muddat: ' + esc(risk.recommendedDays || '—') + ' kun</small></div><ul class="runtime-help-list">' + list(risk.reasons).map(function (reason) { return '<li>' + esc(reason) + '</li>'; }).join('') + '</ul>' + riskFactorsHtml(risk) : '';
    var body = '<div class="runtime-finding-meta">' + severity(finding.severity) + '<span>' + esc(finding.device || finding.ip || '—') + '</span>' + (finding.ip && finding.ip !== (finding.device || finding.ip) ? '<span class="mono">' + esc(finding.ip) + '</span>' : '') + '</div>' + exceptionNote(finding) + '<h3>Qayd etilgan dalil</h3>' + evidence(finding.evidence || finding.description) + (finding.impact ? '<h3>Ta’sir</h3><p>' + esc(str(finding.impact)) + '</p>' : '') + (remediation ? '<h3>Tavsiya</h3><div class="finding-remediation">' + (Array.isArray(remediation) ? '<ol>' + remediation.map(function (r) { return '<li>' + esc(str(r)) + '</li>'; }).join('') + '</ol>' : esc(str(remediation))) + '</div>' : '') + riskHtml + riskCurrentShell(auditId) + (record ? vulnerabilityPanel(record, auditId) : '') + '<h3>Topilmani boshqarish</h3><form data-real-form="finding"' + attr('id', finding.id) + attr('audit-id', auditId) + '><fieldset' + (canWrite() ? '' : ' disabled') + '><div class="runtime-form-grid">' +
      field('Holat', 'workflowStatus', select('workflowStatus', Object.entries(findingNames).filter(function (pair) { return isAdmin() || pair[0] !== 'risk_accepted' || currentStatus === 'risk_accepted'; }), currentStatus, ' data-real-change="workflow-status"'), statusHelp[findingNames[currentStatus] ? currentStatus : 'discovered']) +
      field('Mas’ul', 'workflowOwner', input('workflowOwner', wf.owner || '', ' maxlength="120" placeholder="F.I.Sh. yoki bo‘lim"')) +
 '<div>' + field('Bajarish muddati · ixtiyoriy', 'workflowDue', input('workflowDue', wf.dueDate ? String(wf.dueDate).slice(0, 10) : '', ' type="date"'), 'Tez tanlash:') + '<div class="port-chips" role="group" aria-label="Muddatni tez tanlash">' + (risk && Number(risk.recommendedDays) > 0 ? button('Tavsiya: ' + esc(risk.recommendedDays) + ' kun', 'due-preset', attr('days', risk.recommendedDays), 'pick-chip') : '') + [7, 14, 30, 90].filter(function (n) { return !(risk && Number(risk.recommendedDays) === n); }).map(function (n) { return button(n + ' kun', 'due-preset', attr('days', n), 'pick-chip'); }).join('') + '</div></div>' +
      '<div id="riskExpiryField"' + (currentStatus === 'risk_accepted' ? '' : ' hidden') + '>' + field('Riskni qabul qilish muddati', 'workflowRiskExpiry', input('workflowRiskExpiry', localInputDate(wf.riskExpiresAt || undefined), ' type="datetime-local"'), 'Qabul qilingan xavf shu vaqtgacha amal qiladi.') + '</div></div>' +
      field('Izoh', 'workflowNote', textarea('workflowNote', wf.note || '', ' rows="3" maxlength="10000"'), 'Ixtiyoriy; «Xavf qabul qilindi» holatida sabab majburiy.') +
      field('Tuzatish yoki qaror dalili', 'workflowEvidence', textarea('workflowEvidence', wf.evidence && typeof wf.evidence === 'string' ? wf.evidence : '', ' rows="3" maxlength="20000"'), 'Ixtiyoriy; «Bartaraf etildi» va «Soxta topilma» holatlarida dalil majburiy. Dastlabki audit dalili o‘zgartirilmaydi.') + '<div id="fpReasonField"' + (currentStatus === 'false_positive' ? '' : ' hidden') + '>' + field('Soxta topilma sababi', 'workflowFpReason', textarea('workflowFpReason', wf.falsePositive && wf.falsePositive.reason || '', ' rows="2" minlength="10" maxlength="2000"'), 'Majburiy: nega bu topilma noto‘g‘ri ekanini yozing (kamida 10 belgi). Muallif va sana avtomatik yoziladi; dalillar o‘chirilmaydi, tarixda saqlanadi.') + '</div>' + formError() + (canWrite() ? '<div class="buttons"><button type="submit" class="primary">Holatni saqlash</button></div>' : '') + '</fieldset></form>' + (!canWrite() ? banner('Ko‘ruvchi roli topilma holatini o‘zgartirmaydi.') : '') + (list(wf.history).length ? '<details class="runtime-details"><summary>O‘zgarishlar tarixi</summary>' + evidence(wf.history) + '</details>' : '') + '<div class="buttons">' + button('Yopish', 'close') + (canWrite() && record ? button(glyph('refresh') + 'Qayta tekshirish', 'retest', attr('audit-id', auditId) + attr('wid', record.workflowId), 'primary') : '') + (canWrite() && finding.ip ? button('Qayta audit', 'recheck-device', attr('scope', finding.ip)) : '') + '</div>';
    setDialog(finding.title || 'Topilma', body, false, trigger); el('modal').classList.add('runtime-dialog-wide');
    syncWorkflowRequirements();
    loadVulnHistory();
    openRisk = {finding: finding, stored: risk || null, record: record || null, auditId: auditId};
    loadRiskCurrent(finding, risk || null, record || null, auditId);
  }
  // Same rules saveFinding enforces, shown as required markers and inline messages before saving.
  function syncWorkflowRequirements() {
    var state = el('workflowStatus') && el('workflowStatus').value;
    var rules = {workflowEvidence: ['resolved', 'false_positive'], workflowFpReason: ['false_positive'], workflowNote: ['risk_accepted'], workflowRiskExpiry: ['risk_accepted']};
    if (el('fpReasonField')) el('fpReasonField').hidden = state !== 'false_positive';
    Object.keys(rules).forEach(function (id) { var node = el(id); if (!node) return; node.required = rules[id].indexOf(state) !== -1; markRequired(node); });
    if (el('workflowStatus')) dropStaleErrors(el('workflowStatus').form);
    text('workflowStatusHint', statusHelp[state] || '');
  }
  async function saveFinding(form) {
    var fd = new FormData(form), state = fd.get('workflowStatus'), note = String(fd.get('workflowNote') || '').trim(), proof = String(fd.get('workflowEvidence') || '').trim();
    if (state === 'risk_accepted' && !isAdmin()) throw new Error('Riskni qabul qilish va qabul qilingan risk yozuvini o‘zgartirish administrator vakolatiga kiradi.');
    if (['resolved', 'false_positive'].includes(state) && !proof) throw new Error('Tanlangan holat uchun qarorni tasdiqlovchi dalil kiriting.');
    var expires = state === 'risk_accepted' ? new Date(fd.get('workflowRiskExpiry')) : null;
    if (state === 'risk_accepted' && (!note || Number.isNaN(expires.getTime()) || expires.getTime() <= Date.now())) throw new Error('Riskni qabul qilish uchun sabab va kelajakdagi amal qilish muddati kerak.');
    var patch = {status: state, owner: String(fd.get('workflowOwner') || '').trim(), dueDate: fd.get('workflowDue') || null, note: note, evidence: proof};
    if (state === 'risk_accepted') patch.riskExpiresAt = expires.toISOString();
    if (state === 'false_positive') {
      var why = String(fd.get('workflowFpReason') || '').trim();
      if (why.length < 10) throw new Error('«Soxta topilma» uchun sabab yozing (kamida 10 belgi).');
      patch.falsePositiveReason = why;
    }
    await api.patch('/api/audits/' + enc(form.dataset.auditId) + '/findings/' + enc(form.dataset.id), patch);
    if (form.isConnected) closeDialog();
    await refreshOverview();
    await refreshSelectedSnapshot();
    if (!S.authenticated) return;
    preserveRender();
    notify('Topilma holati va izoh saqlandi.');
  }

  function showCredentialForm() {
    if (!isAdmin()) throw new Error('Hisoblar omborini administrator boshqaradi.');
    setDialog('Hisob ma’lumotini qo‘shish', '<p>Hisob faqat belgilangan doirada ishlatiladi va faqat o‘qish uchun. Parol va kalit shifrlangan omborda saqlanadi, qayta ko‘rsatilmaydi va hisobotga chiqarilmaydi. Istisno: Domain Admin paroli standart holda omborga yozilmaydi (quyidagi Domain Admin belgisiga qarang).</p><form data-real-form="credential" autocomplete="off">' +
      group('Qaysi qurilmalar uchun', '<div class="runtime-form-grid">' +
      field('Hisob nomi', 'credentialName', input('credentialName', '', ' required maxlength="120" autofocus placeholder="Masalan: Serverlarni o‘qish"'), 'Ro‘yxatda shu nom ko‘rinadi.') +
      field('Ulanish turi', 'credentialKind', select('credentialKind', Object.entries(credentialKinds), 'windows', ' data-real-change="credential-kind"'), 'Qurilma turiga qarab tanlang.') + '</div>' +
      field('Hisob ishlatiladigan doira', 'credentialScope', textarea('credentialScope', '', ' required rows="2" maxlength="4096" aria-describedby="credentialScopeHint"'), 'Hisob boshqa manzillarga qo‘llanmaydi.')) +
      group('Kirish ma’lumotlari', '<div class="runtime-form-grid">' + field('Foydalanuvchi nomi', 'credentialUsername', input('credentialUsername', '', ' required maxlength="256" autocomplete="off"')) +
      field('Parol', 'credentialPassword', secretInput('credentialPassword', ' maxlength="2048" autocomplete="new-password"')) + '</div>') +
      windowsConnectionFields() +
      '<div data-credential-fields="ssh" hidden><h3 class="runtime-subhead">Linux (SSH) sozlamalari</h3>' + field('SSH known_hosts fayli', 'credentialKnownHosts', input('credentialKnownHosts', '', ' maxlength="2048" placeholder="C:\\Users\\auditor\\.ssh\\known_hosts"'), 'Mahalliy kompyuterdagi mavjud faylning to‘liq yo‘li. Noma’lum host kaliti avtomatik qabul qilinmaydi.') +
      field('SSH yopiq kaliti · ixtiyoriy', 'credentialPrivateKey', textarea('credentialPrivateKey', '', ' rows="4" maxlength="32768" spellcheck="false" autocomplete="off"'), 'PEM/OpenSSH kalit matni; parol o‘rniga ishlatilishi mumkin.') +
      field('Kalit paroli · ixtiyoriy', 'credentialKeyPassphrase', secretInput('credentialKeyPassphrase', ' maxlength="2048" autocomplete="new-password"')) + sshConnectionFields() + '</div>' +
      '<div data-credential-fields="ad" hidden><h3 class="runtime-subhead">Active Directory sozlamalari</h3><p class="runtime-muted">Active Directory hisobi har doim domen hisobi bo‘lib, tekshirilgan LDAPS orqali ulanadi. Shifrlanmagan LDAP, NTLM va anonim bind ishlatilmaydi; usul tanlanmaydi.</p><div class="runtime-form-grid">' +
      field('Sertifikatdagi server nomi', 'credentialHostname', input('credentialHostname', '', ' maxlength="253" placeholder="dc01.example.local"'), 'IP bo‘yicha ulanishda LDAPS sertifikati shu DNS nomiga tekshiriladi.') +
      field('AD qidiruv bazasi', 'credentialBaseDn', input('credentialBaseDn', '', ' maxlength="1024" placeholder="DC=example,DC=local"')) + '</div>' +
      field('CA sertifikat fayli · ixtiyoriy', 'credentialCaPath', input('credentialCaPath', '', ' maxlength="2048" placeholder="Mahalliy to‘liq fayl yo‘li"')) +
      '<label class="runtime-check"><input type="checkbox" name="credentialDirectory" checked><span>Katalogni o‘qish (domen, kontrollerlar, guruhlar, hisoblar)<small>Oddiy domen hisobi yetarli. Faqat o‘qish qidiruvlari ishlatiladi: LDAPS, sahifalab, ruxsat etilgan atributlar bilan; parol va kalit atributlari o‘qilmaydi. Belgi olib tashlansa, katalogga tayangan AD nazoratlari (domen tuzilmasi, imtiyozli hisoblar, parol siyosati, Kerberos, sertifikat shablonlari, LAPS va guruh siyosati) baholanmaydi.</small></span></label>' +
      '<label class="runtime-check"><input type="checkbox" name="credentialDomainAdmin" data-real-change="credential-domain-admin"><span>Domain Admin hisobi · ixtiyoriy<small>Shart emas. Domain Admin paroli standart holda faqat shu dastur xotirasida saqlanadi (taxminan 1 soat, audit tugagach o‘chiriladi): diskka, shifrlangan omborga, snapshotga va eksportga yozilmaydi. Dastur qayta ishga tushsa yoki muddat tugasa, hisobni qayta kiriting. Faqat shu LDAPS/AD tekshiruvlariga tegishli; haqiqiy huquq natijada tekshiriladi.</small></span></label>' +
      '<label class="runtime-check"><input type="checkbox" name="credentialSavePassword" disabled><span>Domain Admin parolini shifrlangan omborda saqlash · ixtiyoriy<small>Faqat Domain Admin belgisi qo‘yilganda tanlanadi. Belgi qo‘yilsa, parol boshqa hisoblar kabi shifrlangan omborda diskka yoziladi va keyingi auditlarda qayta kiritilmaydi; kerak bo‘lmasa Hisoblar omboridan o‘chiring. Belgi qo‘yilmasa, parol faqat xotirada turadi.</small></span></label></div>' +
      '<div data-credential-fields="snmp" hidden><h3 class="runtime-subhead">SNMPv3 sozlamalari</h3><div class="runtime-form-grid">' + field('SNMPv3 autentifikatsiya kaliti', 'credentialAuthKey', secretInput('credentialAuthKey', ' required minlength="8" maxlength="64" autocomplete="new-password"'), '8–64 belgi (UTF-8 bayt).') + field('SNMPv3 shifrlash kaliti', 'credentialPrivKey', secretInput('credentialPrivKey', ' required minlength="8" maxlength="64" autocomplete="new-password"'), '8–64 belgi (UTF-8 bayt); AES-128.') + field('Autentifikatsiya algoritmi', 'credentialAuthProtocol', select('credentialAuthProtocol', [['SHA256', 'SHA-256'], ['SHA384', 'SHA-384'], ['SHA512', 'SHA-512'], ['SHA224', 'SHA-224'], ['SHA1', 'SHA-1']], 'SHA256')) + field('SNMP konteksti · ixtiyoriy', 'credentialContext', input('credentialContext', '', ' maxlength="128"')) + '</div>' +
      field('Qurilma profili · ixtiyoriy', 'credentialEquipmentProfile', select('credentialEquipmentProfile', Object.entries(equipmentProfiles), '', ' data-real-change="credential-profile"'), 'VLAN va qo‘shnilar dalili qurilma modeli mos kelganda o‘qiladi.') +
      '<label class="runtime-check"><input type="checkbox" name="credentialDeviceProfile"><span>Printer va IT IoT qurilma ma’lumotini ham o‘qish · ixtiyoriy<small>Standart HOST-RESOURCES, Printer-MIB, ENTITY-MIB va UPS-MIB jadvallari faqat o‘qiladi (GET/GETNEXT). Hujjat, ish nomi, foydalanuvchi va ekran matni o‘qilmaydi. Qurilma o‘zini printer yoki UPS deb e’lon qilsa, PRN/IOT nazoratlari chiqariladi.</small></span></label>' +
      '<div id="credentialEquipmentIdentity" hidden>' + field('Kutilgan model OID (sysObjectID)', 'credentialExpectedSysObjectId', input('credentialExpectedSysObjectId', '', ' maxlength="128" spellcheck="false" disabled'), 'Qurilma modelining nuqtalar bilan ajratilgan raqamli identifikatorini kiriting.') + '</div>' +
      banner('SNMPv3 authPriv orqali autentifikatsiya va AES-128 shifrlash bilan dalil o‘qiladi.') + '</div>' +
      '<div data-credential-fields="onvif" hidden><h3 class="runtime-subhead">Kamera / NVR sozlamalari</h3>' + field('Sertifikatdagi server nomi · ixtiyoriy', 'credentialOnvifHostname', input('credentialOnvifHostname', '', ' maxlength="253" placeholder="camera01.example.local"'), 'Kamera/NVR sertifikatidagi DNS nomi.') + field('CA sertifikat fayli · ixtiyoriy', 'credentialOnvifCaPath', input('credentialOnvifCaPath', '', ' maxlength="2048" placeholder="Mahalliy to‘liq fayl yo‘li"')) + '</div>' +
      '<div data-credential-fields="restconf" hidden><h3 class="runtime-subhead">Qurilma (RESTCONF) sozlamalari</h3>' + field('Kutilgan qurilma modeli', 'credentialExpectedModel', input('credentialExpectedModel', '', ' maxlength="160" required disabled'), 'Qurilma bildiradigan model nomini aynan kiriting.') +
      field('Sertifikatdagi server nomi · ixtiyoriy', 'credentialRestconfHostname', input('credentialRestconfHostname', '', ' maxlength="253" placeholder="switch01.example.local"'), 'Sertifikat shu DNS nomiga yoki kiritilgan IP manzilga tekshiriladi.') +
      field('CA sertifikat fayli · ixtiyoriy', 'credentialRestconfCaPath', input('credentialRestconfCaPath', '', ' maxlength="2048" placeholder="Mahalliy to‘liq fayl yo‘li"')) + '</div>' +
      field('Ulanish porti · ixtiyoriy', 'credentialPort', input('credentialPort', '', ' type="number" min="1" max="65535"'), 'Bo‘sh qoldirsangiz, protokolning odatdagi porti ishlatiladi.') +
      '<p id="credentialTransportNote" class="runtime-muted"></p>' + formError() + formButtons('Saqlash') + '</form>');
    changeCredentialKind('windows');
  }
  async function saveCredential(form) {
    var fd = new FormData(form), kind = fd.get('credentialKind'), password = String(fd.get('credentialPassword') || ''), privateKey = String(fd.get('credentialPrivateKey') || '');
    if (kind === 'ssh' && !String(fd.get('credentialKnownHosts') || '').trim()) throw new Error('SSH uchun mavjud known_hosts faylining to‘liq yo‘lini kiriting.');
    if (!['ssh', 'snmp'].includes(kind) && !password || kind === 'ssh' && !password && !privateKey) throw new Error('Parol yoki SSH yopiq kalitini kiriting.');
    var payload = {name: String(fd.get('credentialName') || '').trim(), kind: kind, scope: String(fd.get('credentialScope') || '').trim(), username: String(fd.get('credentialUsername') || '').trim(), password: password, domainAdmin: kind === 'ad' && fd.has('credentialDomainAdmin')};
    if (payload.domainAdmin) payload.savePassword = fd.has('credentialSavePassword');
    if (kind === 'ssh') { payload.knownHostsPath = String(fd.get('credentialKnownHosts') || '').trim(); if (privateKey) payload.privateKey = privateKey; if (fd.get('credentialKeyPassphrase')) payload.privateKeyPassphrase = fd.get('credentialKeyPassphrase'); }
    if (kind === 'ad') { payload.expectedHostname = String(fd.get('credentialHostname') || '').trim(); payload.baseDn = String(fd.get('credentialBaseDn') || '').trim(); payload.caCertPath = String(fd.get('credentialCaPath') || '').trim(); payload.advanced = fd.has('credentialDirectory'); }
    if (kind === 'snmp') {
      var authKey = String(fd.get('credentialAuthKey') || ''), privKey = String(fd.get('credentialPrivKey') || '');
      [authKey, privKey].forEach(function (key) { var bytes = new TextEncoder().encode(key).length; if (bytes < 8 || bytes > 64) throw new Error('SNMPv3 kalitlari 8–64 UTF-8 bayt bo‘lishi kerak.'); });
      delete payload.password; payload.authKey = authKey; payload.privKey = privKey; payload.authProtocol = fd.get('credentialAuthProtocol') || 'SHA256'; payload.privProtocol = 'AES128'; payload.contextName = String(fd.get('credentialContext') || '').trim();
      if (fd.has('credentialDeviceProfile')) payload.deviceProfile = 'printer-iot';
      if (fd.get('credentialEquipmentProfile')) {
        payload.equipmentProfile = fd.get('credentialEquipmentProfile');
        payload.expectedSysObjectId = String(fd.get('credentialExpectedSysObjectId') || '').trim();
        if (!payload.expectedSysObjectId) throw new Error('Qurilma profili uchun kutilgan model OID qiymatini kiriting.');
      }
    }
    if (kind === 'onvif') { payload.expectedHostname = String(fd.get('credentialOnvifHostname') || '').trim(); payload.caCertPath = String(fd.get('credentialOnvifCaPath') || '').trim(); }
    if (kind === 'restconf') {
      payload.expectedModel = String(fd.get('credentialExpectedModel') || '').trim();
      if (!payload.expectedModel) throw new Error('RESTCONF uchun kutilgan qurilma modelini kiriting.');
      payload.expectedHostname = String(fd.get('credentialRestconfHostname') || '').trim();
      payload.caCertPath = String(fd.get('credentialRestconfCaPath') || '').trim();
    }
    if (fd.get('credentialPort')) payload.port = Number(fd.get('credentialPort'));
    connectionSettings(fd, kind, payload, {password: password, privateKey: privateKey});
    await api.post('/api/vault', payload); form.reset(); password = privateKey = ''; closeDialog();
    await loadSettingsTab('vault');
    notify(payload.domainAdmin && !payload.savePassword ? 'Domain Admin hisobi saqlandi; parol faqat xotirada turadi va diskka yozilmaydi.' : 'Hisob omborda saqlandi. Maxfiy qiymatlar ko‘rsatilmaydi.');
  }
  function showUserForm() {
    if (!isAdmin()) return;
    setDialog('Mahalliy foydalanuvchi', '<form data-real-form="user" autocomplete="off">' + field('Foydalanuvchi nomi', 'newUsername', input('newUsername', '', ' required minlength="3" maxlength="64" autocomplete="off" autofocus'), 'Kamida 3 ta belgi. Kirishda shu nom yoziladi.') + field('Rol', 'newUserRole', select('newUserRole', Object.entries(roleNames), 'auditor'), roleHelp) + field('Boshlang‘ich parol', 'newUserPassword', secretInput('newUserPassword', ' required minlength="12" maxlength="256" autocomplete="new-password"'), 'Kamida 12 ta belgi. Foydalanuvchi keyin o‘zi almashtirishi mumkin.') + field('Parolni takrorlang', 'newUserConfirm', secretInput('newUserConfirm', ' required minlength="12" maxlength="256" autocomplete="new-password" data-match="newUserPassword"')) + formError() + formButtons('Foydalanuvchi yaratish') + '</form>');
  }
  async function saveUser(form) {
    var fd = new FormData(form); if (fd.get('newUserPassword') !== fd.get('newUserConfirm')) throw new Error('Takrorlangan parol mos kelmadi.');
    await api.post('/api/users', {username: String(fd.get('newUsername') || '').trim(), role: fd.get('newUserRole'), password: fd.get('newUserPassword')});
    form.reset(); closeDialog(); await loadSettingsTab('users'); notify('Foydalanuvchi yaratildi.');
  }
  function showUserEditor(id) {
    if (!isAdmin()) return;
    var user = S.users.find(function (u) { return String(u.id) === String(id); }); if (!user) return;
    setDialog('Foydalanuvchini boshqarish', '<p>' + esc(user.username) + '</p><form data-real-form="edit-user"' + attr('id', user.id) + '>' + field('Rol', 'editUserRole', select('editUserRole', Object.entries(roleNames), user.role), roleHelp) + '<label class="runtime-check"><input type="checkbox" name="editUserDisabled"' + (user.disabled ? ' checked' : '') + '><span>Hisobni faolsizlantirish<small>Foydalanuvchi tizimga kira olmaydi va joriy sessiyasi tugatiladi. Ma’lumotlari saqlanadi; belgini olib tashlab, qayta yoqish mumkin. Oxirgi faol administratorni faolsizlantirib bo‘lmaydi.</small></span></label>' + formError() + formButtons('O‘zgarishlarni saqlash') + '</form>');
  }
  async function editUser(form) {
    var fd = new FormData(form), id = form.dataset.id;
    var result = await api.patch('/api/users/' + enc(id), {role: fd.get('editUserRole'), disabled: fd.has('editUserDisabled')});
    closeDialog();
    if (result && result.reauthenticate) { await sessionExpired(); notify('Foydalanuvchi holati yangilandi. Sessiyalar yangilanishi uchun qayta kiring.'); return; }
    if (String(S.user.id) === String(id)) { var boot = await api.bootstrap(); applyBootstrap(boot); if (!S.authenticated) { await sessionExpired(); return; } }
    await loadSettingsTab('users'); notify('Foydalanuvchi holati yangilandi.');
  }
  function showPasswordForm() {
    setDialog('Parolni o‘zgartirish', '<form data-real-form="password">' + field('Joriy parol', 'currentPassword', secretInput('currentPassword', ' required maxlength="256" autocomplete="current-password" autofocus')) + field('Yangi parol', 'newPassword', secretInput('newPassword', ' required minlength="12" maxlength="256" autocomplete="new-password"'), 'Kamida 12 ta belgi. O‘zgargach, yangi parol bilan qayta kirasiz.') + field('Yangi parolni takrorlang', 'newPasswordConfirm', secretInput('newPasswordConfirm', ' required minlength="12" maxlength="256" autocomplete="new-password" data-match="newPassword"')) + formError() + formButtons('Parolni yangilash') + '</form>');
  }
  async function changePassword(form) {
    var fd = new FormData(form); if (fd.get('newPassword') !== fd.get('newPasswordConfirm')) throw new Error('Takrorlangan parol mos kelmadi.');
    var result = await api.post('/api/password', {currentPassword: fd.get('currentPassword'), newPassword: fd.get('newPassword')});
    form.reset(); closeDialog();
    if (result && result.reauthenticate) await sessionExpired();
    notify('Parol yangilandi. Yangi parol bilan kiring.');
  }
  // ---- Settings sections SET-01 ... SET-21: data loading, actions and saving (markup: src/settings-panels.js) ----
  function localThemeChoice() { try { var value = host.localStorage.getItem('arkon-theme'); return value === 'light' || value === 'dark' ? value : null; } catch (error) { return null; } }
  /* Language of the interface (REP-10, QA-18): Uzbek is the default; the Russian catalogue is applied by src/i18n.js where the text is read. */
  var I18N = host.ARKONI18N || null;
  function uiLanguage() { return I18N ? I18N.lang() : 'uz'; }
  function syncLanguageControls() {
    var current = uiLanguage(), label = el('langToggleLabel');
    if (label) label.textContent = current === 'ru' ? 'UZ' : 'RU';
    var select = el('language');
    if (select && select.value !== current && select.querySelector('option[value="' + current + '"]')) select.value = current;
  }
  async function loadBackendCatalog() {
    var lang = uiLanguage();
    if (!I18N || lang === 'uz' || !S.authenticated || I18N.hasBackend(lang)) return;
    try {
      var data = await api.get('/api/i18n/catalog?lang=' + enc(lang));
      if (data && data.entries && data.language === uiLanguage()) I18N.registerBackend(data.language, data.entries);
    } catch (error) { /* the texts the service writes then stay Uzbek: nothing is invented */ }
  }
  async function setUiLanguage(value, persist) {
    if (!I18N) return;
    I18N.setLanguage(value, persist === false ? {persist: false} : undefined);
    syncLanguageControls();
    await loadBackendCatalog();
  }
  function applyLanguageSetting(code) {
    if (!I18N) return;
    if (!I18N.remembered()) {  // no choice of this browser: the organisation's default language (Settings > General) applies
      var chosen = code || (S.settings && S.settings.language);
      if (chosen && I18N.normalise(chosen) && I18N.normalise(chosen) !== uiLanguage()) { setUiLanguage(chosen, false); return; }
    }
    loadBackendCatalog();  // the texts the service writes (check titles, reasons, recommendations) come with the session
  }
  function startLanguage() {
    if (!I18N) return;
    I18N.init(document);
    syncLanguageControls();
    var toggle = el('langToggle');
    if (toggle) toggle.addEventListener('click', function () { setUiLanguage(uiLanguage() === 'ru' ? 'uz' : 'ru'); });
    document.addEventListener('change', function (event) {
      var target = event.target;
      if (target && target.id === 'language' && target.tagName === 'SELECT') setUiLanguage(target.value);
    });
    document.addEventListener('arkon:language', syncLanguageControls);
  }
  function applyThemeSetting() {
    var local = localThemeChoice();
    var chosen = SP.themeToApply(S.settings && S.settings.theme, local);
    if (!chosen) chosen = typeof host.matchMedia === 'function' && host.matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark';
    if (document.documentElement.getAttribute('data-theme') === chosen) return;
    document.documentElement.setAttribute('data-theme', chosen);
    var toggle = el('themeToggle'); if (toggle) toggle.setAttribute('aria-pressed', String(chosen === 'light'));
  }
  function localThemeNote() {
    var local = localThemeChoice();
    return local ? '<p class="runtime-muted">Bu kompyuterda shaxsiy mavzu tanlangan (' + (local === 'light' ? 'yorug‘' : 'qorong‘i') + '): u tashkilot tanlovidan ustun turadi. ' + button('Shaxsiy tanlovni olib tashlash', 'theme-reset-local', '', 'text-button') + '</p>' : '';
  }
  function resetLocalTheme() {
    try { host.localStorage.removeItem('arkon-theme'); } catch (error) { /* nothing was stored */ }
    applyThemeSetting(); preserveRender(); notify('Shaxsiy mavzu tanlovi olib tashlandi: tashkilot tanlovi qo‘llanadi.');
  }
  function applyTemplateType() {
    var template = S.reportTemplate && S.reportTemplate.template;
    if (!S.reportTypeTouched && template && reportTypes.some(function (pair) { return pair[0] === template.defaultType; })) S.reportType = template.defaultType;
  }
  function notifyEvent(key, message) { if (SP.notificationOn(S.settings, key)) notify(message); }
  function announceFinished(snapshot) {
    var id = snapshot && snapshot.auditId;
    if (!id || S.noticed['finished-' + id]) return;
    S.noticed['finished-' + id] = true;
    var names = {complete: 'yakunlandi', stopped: 'to‘xtatildi', failed: 'xatolik bilan tugadi', interrupted: 'uzildi'};
    var end = outcome(snapshot);
    notifyEvent('auditFinished', 'Audit ' + (names[end] || 'tugadi') + (snapshot.partial || end !== 'complete' ? ': natija qisman bo‘lishi mumkin.' : '.'));
    var high = (snapshot.findings || []).filter(function (f) { return hasSeverity(f.severity, severityList[0]) || hasSeverity(f.severity, severityList[1]); }).length;
    if (high) setTimeout(function () { notifyEvent('highFindings', high + ' ta kritik yoki yuqori topilma aniqlandi.'); }, 4300);
  }
  // Notices about standing conditions are shown once per session; banners and the licence/knowledge panels always show them.
  function announceStanding() {
    if (!S.authenticated || !S.license) return;
    var lines = [], state = S.license.state;
    if ((state === 'expiring' || state === 'expired') && !S.noticed['license-' + state] && SP.notificationOn(S.settings, 'licenseExpiry')) {
      S.noticed['license-' + state] = true;
      lines.push(state === 'expired' ? 'Litsenziya muddati tugagan.' : 'Litsenziya muddati tugashiga ' + S.license.daysLeft + ' kundan kam qoldi.');
    }
    var base = S.knowledge && S.knowledge.baseState;
    if (base && base.stale && !S.noticed['knowledge-stale'] && SP.notificationOn(S.settings, 'knowledgeStale')) { S.noticed['knowledge-stale'] = true; lines.push('Zaiflik bazasi eskirgan: yangi imzolangan paket o‘rnating.'); }
    if (lines.length) notify(lines.join(' '));
  }
  function generalPanels() {
    var html = '';
    if (isAdmin() || S.user && S.user.role === 'auditor') html += panels.interfacePanel({listing: S.interfaces, error: S.errors['settings-general'] && !S.interfaces ? 'Interfeyslar ro‘yxati olinmadi.' : '', admin: isAdmin()});
    if (S.reportTemplate) html += panels.templatePanel({template: S.reportTemplate.template, catalogue: S.reportTemplate, logoStored: S.reportTemplate.logoStored, admin: isAdmin()});
    return html;
  }
  async function saveInterface(form) {
    var address = String(new FormData(form).get('networkSource') || ''), choice = null;
    if (address) {
      var owner = list(S.interfaces && S.interfaces.interfaces).find(function (item) { return (item.addresses || []).some(function (entry) { return entry.address === address; }); });
      choice = {name: owner ? owner.name : '', address: address};
    }
    S.settings = await api.put('/api/settings', {networkInterface: choice});
    await loadSettingsTab('general');
    notify(choice ? 'Manba manzil saqlandi: ' + address + '. Keyingi auditlar shu manzildan chiqadi.' : 'Avtomatik marshrut tanlandi.');
  }
  function showCredentialTest(id) {
    var credential = S.vault.find(function (item) { return item.id === id; });
    if (!credential) { notify('Hisob topilmadi. Ro‘yxatni yangilang.'); return; }
    setDialog('Hisobni sinab ko‘rish', panels.credentialTestForm(credential));
  }
  async function runCredentialTest(form) {
    var fd = new FormData(form), box = el('credentialTestResult');
    if (box) box.innerHTML = banner('Ulanilmoqda. Bu bir necha soniya olishi mumkin.');
    try {
      var payload = {target: String(fd.get('testTarget') || '').trim(), confirmed: fd.has('testConfirmed')};
      if (fd.has('reauthPassword')) payload.reauthentication = {password: String(fd.get('reauthPassword') || '')};  // SEC-08: Domain Admin profiles need the operator's own password
      var result = await api.post('/api/vault/' + enc(form.dataset.id) + '/test', payload);
      if (box) box.innerHTML = panels.credentialTestResult(result);
    } catch (error) { if (box) box.innerHTML = ''; throw error; }
    finally { clearReauth(); }
  }
  async function saveReportTemplate(form) {
    await api.put('/api/report-template', SP.collectTemplate(formValues(form), S.reportTemplate));
    await loadSettingsTab('general'); notify('Hisobot shabloni saqlandi.');
  }
  async function uploadLogo(form) {
    var picker = form.querySelector('input[type="file"]'), file = picker && picker.files && picker.files[0];
    var limit = S.reportTemplate && S.reportTemplate.logo && S.reportTemplate.logo.maxBytes;
    var payload = await api.readFile(file, limit || 2 * 1024 * 1024);
    await api.put('/api/report-template/logo', payload);
    await loadSettingsTab('general'); notify('Logotip tekshirildi va saqlandi.');
  }
  async function removeLogo() { await api.remove('/api/report-template/logo'); await loadSettingsTab('general'); notify('Logotip olib tashlandi.'); }

  function retentionSections() {
    if (!isAdmin()) return '';
    if (!S.retention) return '<section class="panel">' + banner('Saqlash muddatlari xizmatdan olinmadi.', 'error') + '</section>';
    return panels.retentionPanel({periods: S.retention.periods, holds: S.retention.holds, audits: S.audits, admin: true, planHtml: S.retentionPlan ? panels.retentionPlanView(S.retentionPlan, S.retentionState) : ''});
  }
  function retentionPeriods() {
    var form = document.querySelector('form[data-real-form="retention-settings"]'), values = form ? formValues(form) : {};
    var periods = {auditDays: Number(values.retentionAuditDays), evidenceDays: Number(values.retentionEvidenceDays), logDays: Number(values.retentionLogDays)};
    Object.keys(periods).forEach(function (key) { if (!Number.isInteger(periods[key]) || periods[key] < 1 || periods[key] > 3650) throw new Error('Saqlash muddatlari 1–3650 kun oralig‘ida butun son bo‘lishi kerak.'); });
    return periods;
  }
  function paintRetentionPlan() { var box = el('retentionPlan'); if (box) box.innerHTML = S.retentionPlan ? panels.retentionPlanView(S.retentionPlan, S.retentionState) : ''; }
  async function saveRetentionSettings(form) {
    var periods = retentionPeriods();
    S.settings = await api.put('/api/settings', {retention: periods});
    S.retentionPlan = null; S.retentionState = {};
    await loadSettingsTab('backup'); notify('Saqlash muddatlari saqlandi. Hech narsa o‘chirilmadi.');
  }
  async function showRetentionPlan() {
    var periods = retentionPeriods();
    S.retentionPlan = await api.get('/api/retention/plan?auditDays=' + periods.auditDays + '&evidenceDays=' + periods.evidenceDays);
    S.retentionState = {}; paintRetentionPlan();
  }
  async function takeRetentionArchive() {
    var plan = S.retentionPlan; if (!plan) throw new Error('Avval quruq sinovni bajaring.');
    if (!SP.totalDeletable(plan)) throw new Error('Arxivga olinadigan audit yo‘q.');
    await api.download('/api/retention/archive', 'ARKON_retention_archive.json', {classes: plan.selected, auditDays: plan.periods.auditDays, evidenceDays: plan.periods.evidenceDays});
    S.retentionState.archived = true; S.retentionState.archiveSha256 = plan.archiveSha256; paintRetentionPlan();
    notify('Arxiv fayli yuklandi. Endi o‘chirishni tasdiqlashingiz mumkin.');
  }
  function updateRetentionState(form) {
    if (!form || !S.retentionPlan) return;
    var values = formValues(form), state = S.retentionState;
    state.withoutArchive = 'retentionNoArchive' in values; state.confirmWorkflow = 'retentionWorkflow' in values; state.confirmed = 'retentionConfirmed' in values;
    var box = el('retentionBlockers');
    if (box) { var missing = SP.retentionBlockers(S.retentionPlan, state); box.innerHTML = missing.map(function (item) { return '<li>' + esc(item) + '</li>'; }).join(''); box.hidden = !missing.length; }
  }
  async function applyRetention(form) {
    var plan = S.retentionPlan, state = S.retentionState;
    updateRetentionState(form);
    var missing = SP.retentionBlockers(plan, state);
    if (missing.length) throw new Error(missing.join(' '));
    var result = await api.post('/api/retention/apply', SP.retentionApplyBody(plan, state));
    S.retentionPlan = null; S.retentionState = {};
    await refreshOverview();
    if (S.selectedId && !S.audits.some(function (a) { return runId(a) === S.selectedId; })) { S.selectedId = S.latest && S.latest.auditId || null; S.snapshot = S.latest; }
    await loadSettingsTab('backup');
    notify(result.deletedCount + ' ta audit o‘chirildi' + (result.archived ? ' (arxiv olingan)' : ' (arxivsiz)') + (result.blockedByHold ? '; ' + result.blockedByHold + ' tasi yuridik ushlab turilgani uchun saqlandi' : '') + '.');
  }
  async function downloadLogArchive() {
    var periods = retentionPeriods();
    var result = await api.download('/api/retention/logs?days=' + periods.logDays, 'ARKON_log_archive.json');
    notify(result.filename + ' yuklandi. Jurnalning o‘zi o‘chirilmadi.');
  }
  async function setHold(form) {
    var values = formValues(form);
    await api.post('/api/retention/holds', {auditId: String(values.holdAudit || ''), reason: String(values.holdReason || '').trim()});
    await loadSettingsTab('backup'); notify('Audit yuridik ushlab turildi: u o‘chirilmaydi.');
  }
  async function releaseHold(form) {
    await api.post('/api/retention/holds/' + enc(form.dataset.id) + '/release', {reason: String(new FormData(form).get('holdReleaseReason') || '').trim()});
    closeDialog(); await loadSettingsTab('backup'); notify('Ushlab turish olib tashlandi.');
  }

  function settingsStandards() {
    return panels.versionsPanel({items: list(S.versions), admin: isAdmin()}) + panels.baselinesPanel(S.baselines || {});
  }
  async function showPolicyDiff(older, newer) {
    var diff = await api.get('/api/policy/diff?older=' + enc(older) + '&newer=' + enc(newer));
    setDialog('Siyosat versiyalari farqi', panels.diffView(diff) + '<div class="buttons">' + button('Yopish', 'close') + '</div>');
    var modal = el('modal'); if (modal) modal.classList.add('runtime-dialog-wide');
  }
  async function showPolicyVersion(version) {
    var record = await api.get('/api/policy/versions/' + enc(version));
    setDialog('Siyosat versiyasi ' + version, panels.versionView(record, S.versions && S.versions.sectionLabels) + '<div class="buttons">' + button('Yopish', 'close') + '</div>');
    var modal = el('modal'); if (modal) modal.classList.add('runtime-dialog-wide');
  }
  async function restorePolicy(form) {
    var saved = await api.post('/api/policy/versions/' + enc(form.dataset.version) + '/restore', {reason: String(new FormData(form).get('restoreReason') || '').trim()});
    S.policy = null; closeDialog(); await loadSettingsTab('standards'); notify('Versiya ' + form.dataset.version + ' mazmuni yangi versiya (' + saved.version + ') sifatida saqlandi.');
  }
  async function showBaseline(id, mode) {
    var results = await Promise.all([api.get('/api/policy/baselines/' + enc(id)), api.post('/api/policy/baselines/' + enc(id) + '/preview', {mode: mode})]);
    setDialog(results[0].title || 'Andoza', panels.baselinePreview(results[0], results[1], S.baselines && S.baselines.modes, isAdmin()));
    var modal = el('modal'); if (modal) modal.classList.add('runtime-dialog-wide');
  }
  async function applyBaseline(form) {
    var values = formValues(form);
    var saved = await api.post('/api/policy/baselines/' + enc(form.dataset.id) + '/apply', {mode: values.baselineMode, reason: String(values.baselineReason || '').trim() || undefined});
    S.policy = null; closeDialog(); await loadSettingsTab('standards'); notify('Andoza qo‘llandi: siyosatning yangi versiyasi ' + saved.version + '.');
  }

  function settingsRisk() {
    var html = S.riskSettings ? panels.riskPanel(S.riskSettings, categories.slice(1).map(function (c) { return c[0]; }), categories.slice(1).reduce(function (names, c) { names[c[0]] = c[1]; return names; }, {}), isAdmin()) : banner('Xavf sozlamalari xizmatdan olinmadi.', 'error');
    return html + (S.softwareLists ? panels.softwarePanel(S.softwareLists, isAdmin()) : banner('Dasturlar ro‘yxatlari xizmatdan olinmadi.', 'error'));
  }
  async function saveRiskSettings(form) {
    var values = formValues(form);
    var saved = await api.put('/api/policy/sections/riskSettings', {value: SP.collectRisk(values, categories.slice(1).map(function (c) { return c[0]; })), changeReason: String(values.riskReason || '').trim() || undefined});
    S.policy = null; await loadSettingsTab('risk'); notify('Xavf sozlamalari siyosatning yangi versiyasi (' + saved.version + ') sifatida saqlandi.');
  }
  async function putSoftware(value, message) {
    var saved = await api.put('/api/policy/sections/softwareLists', {value: value, changeReason: message});
    S.policy = null; closeDialog(); await loadSettingsTab('risk');
    notify('Dasturlar ro‘yxati saqlandi: siyosatning yangi versiyasi ' + saved.version + '.');
  }
  function softwareValue() { var value = S.softwareLists && S.softwareLists.value || {}; return {mode: value.mode || 'deny_only', entries: (value.entries || []).slice()}; }
  async function saveSoftwareMode(form) { var value = softwareValue(); value.mode = String(new FormData(form).get('softwareMode')); await putSoftware(value, 'Baholash usuli o‘zgartirildi'); }
  function syncSoftwareForm(form, kind) {
    var special = form && form.querySelector('#softwareSpecial'); if (special) special.hidden = kind !== 'special';
    var expiry = form && form.querySelector('#softwareExpires'); if (expiry) expiry.required = kind === 'special';
    var reason = form && form.querySelector('#softwareReason'); if (reason) reason.required = kind !== 'allowed';
    var owner = form && form.querySelector('#softwareOwner'); if (owner) owner.required = kind === 'special';
  }
  async function saveSoftwareEntry(form) {
    var value = softwareValue(), entry = SP.softwareEntry(formValues(form), value.entries);
    value.entries.push(entry); await putSoftware(value, 'Yozuv qo‘shildi: ' + entry.name);
  }
  function showSoftwareRemove(id) {
    var entry = softwareValue().entries.find(function (item) { return item.id === id; });
    if (!entry) { notify('Yozuv topilmadi. Ro‘yxatni yangilang.'); return; }
    setDialog('Yozuvni olib tashlash', '<p>«' + esc(entry.name) + '» yozuvi ro‘yxatdan olib tashlanadi. Bu siyosatning yangi versiyasi bo‘ladi; eski versiyani «Andozalar va versiyalar» bo‘limidan tiklash mumkin.</p><form data-real-form="software-remove"' + attr('id', id) + '>' + formError() + formButtons('Olib tashlash', true, true) + '</form>');
  }
  async function removeSoftware(form) {
    var value = softwareValue(); value.entries = value.entries.filter(function (item) { return item.id !== form.dataset.id; });
    await putSoftware(value, 'Yozuv olib tashlandi');
  }

  function settingsExceptions() {
    if (!S.exceptions) return banner('Istisnolar ro‘yxati xizmatdan olinmadi.', 'error');
    return panels.exceptionsPanel({items: list(S.exceptions), maxDays: S.exceptions.maxDays, admin: isAdmin(), canRevoke: canWrite()});
  }
  async function saveException(form) {
    var values = formValues(form), object = {checkId: String(values.exceptionCheck || '').trim(), device: String(values.exceptionDevice || '').trim()};
    if (values.exceptionPort) object.port = Number(values.exceptionPort);
    await api.post('/api/exceptions', {object: object, reason: String(values.exceptionReason || '').trim(), owner: String(values.exceptionOwner || '').trim(), expiresAt: String(values.exceptionExpires || '')});
    closeDialog(); await refreshOverview(); await loadSettingsTab('exceptions'); notify('Istisno qo‘shildi. Muddati tugagach u o‘z-o‘zidan to‘xtaydi.');
  }
  async function revokeException(form) {
    await api.post('/api/exceptions/' + enc(form.dataset.id) + '/revoke', {reason: String(new FormData(form).get('exceptionRevokeReason') || '').trim()});
    closeDialog(); await refreshOverview(); await loadSettingsTab('exceptions'); notify('Istisno bekor qilindi: topilma yana oddiy topilma sifatida hisoblanadi.');
  }
  async function searchKnowledge(form) {
    var query = String(new FormData(form).get('knowledgeQuery') || '').trim();
    S.knowledgeSearch = await api.get('/api/knowledge/search?q=' + enc(query));
    S.knowledgeSearch.query = query;
    preserveRender();
  }
  async function rollbackKnowledge() {
    var result = await api.post('/api/knowledge/rollback', {});
    closeDialog(); S.knowledgeSearch = null;
    await loadSettingsTab('knowledge');
    notify('Bilim bazasi oldingi versiyaga qaytarildi (ketma-ketlik ' + (result && result.sequence != null ? result.sequence : '—') + ').');
  }
  async function saveNuclei(form) {
    var fd = new FormData(form);
    await api.put('/api/settings', {nuclei: {enabled: fd.has('nucleiEnabled'), rateLimit: Number(fd.get('nucleiRate')), concurrency: Number(fd.get('nucleiConcurrency')), timeoutSeconds: Number(fd.get('nucleiTimeout')), requestTimeoutSeconds: Number(fd.get('nucleiRequestTimeout')), binaryPath: String(fd.get('nucleiPath') || '').trim(), binarySha256: String(fd.get('nucleiHash') || '').trim().toLowerCase()}});
    await loadSettingsTab('knowledge');
    notify('Nuclei sozlamalari saqlandi.');
  }
  async function saveSettings(form) {
    var fd = new FormData(form);
    S.settings = await api.put('/api/settings', {organization: String(fd.get('organization') || '').trim(), scope: String(fd.get('defaultScope') || '').trim(), exclude: splitScope(fd.get('defaultExclude')), ports: parsePorts(fd.get('defaultPorts')), timeoutMs: Number(fd.get('defaultTimeout')), concurrency: Number(fd.get('defaultConcurrency')), maxHosts: Number(fd.get('defaultMaxHosts')), animationEnabled: fd.has('animationEnabled'), language: String(fd.get('language') || 'uz'), theme: String(fd.get('theme') || 'system'), notifications: SP.collectGeneral(formValues(form), S.generalOptions).notifications});
    applyThemeSetting(); renderShell(); notify('Sozlamalar saqlandi.');
  }

  function showImport(type) {
    var inventoryPage = S.page === 'devices';
    var formats = inventoryPage
      ? 'Windows qo‘shnilar keshi eksport qilingan CSV faylini tanlang. Nmap XML, boshqa CSV, JSON, XLSX va IP manzillari ro‘yxati (TXT) ham qabul qilinadi.'
      : 'Nmap XML, CSV, JSON, XLSX yoki IP manzillari ro‘yxati (TXT) faylini tanlang.';
    var meta = {audit: [inventoryPage ? 'Qurilmalarni import qilish' : 'Natijani import qilish', '.xml,.csv,.json,.xlsx,.txt', formats + ' Get-ADComputer va DHCP ijaralari CSV fayllari tanib olinadi; JSON dagi «links» ro‘yxati xaritada faqat taxminiy bog‘lanish bo‘ladi. Platforma va qurilma konfiguratsiyasining JSON dalillari audit tarixida saqlanadi.'], knowledge: ['Bilim bazasini yuklash', '.arkupd,.arkkb,.zip', 'Ishonchli nashriyotning oflayn paketini tanlang. Xizmat imzo va sxemani tekshiradi.'], 'software-update': ['Dastur yangilanishini yuklash', '.arksw', 'Ishonchli nashriyotning imzolangan dastur paketini tanlang. Xizmat imzo, fayl xeshlari va versiyani tekshiradi; paket dastur qayta ishga tushganda qo‘llanadi.'], license: ['Litsenziya faylini yuklash', '.json,.arklic', 'Ushbu o‘rnatish uchun berilgan litsenziya faylini tanlang. Noto‘g‘ri yoki muddati tugagan fayl faol deb ko‘rsatilmaydi.']}[type];
    if (!meta) return;
    setDialog(meta[0], '<p>' + esc(meta[2]) + '</p><form data-real-form="file-import" data-import-type="' + esc(type) + '">' + field('Fayl', 'importFile', filePicker('importFile', meta[1]), 'Ruxsat etilgan turlar: ' + meta[1].replace(/,/g, ', ') + '.') + (type === 'audit' ? field('Manba doirasi · ixtiyoriy', 'importScope', input('importScope', '', ' maxlength="4096" placeholder="Faylda doira bo‘lmasa kiriting"')) : '') + formError() + formButtons('Tekshirib import qilish') + '</form>');
  }
  async function importFile(form) {
    var fd = new FormData(form), type = form.dataset.importType;
    var fromInventory = S.page === 'devices';
    var payload = await api.readFile(fd.get('importFile'));
    if (type === 'audit' && fd.get('importScope')) payload.scope = String(fd.get('importScope')).trim();
    var result = await api.post(type === 'audit' ? '/api/import' : '/api/' + type, payload, {timeout: 120000});
    closeDialog();
    if (type === 'audit') {
      var snapshot = prepareSnapshot(result);
      var offlineEvidence = offlineEvidenceLabel(snapshot);
      if (offlineEvidence) fromInventory = false;
      await refreshOverview();
      if (fromInventory) {
        S.query = ''; S.category = '';
        await navigate('devices');
      } else if (snapshot) {
        S.snapshot = snapshot; S.selectedId = snapshot.auditId;
        await navigate('audit');
      } else await navigate('history');
      notify(offlineEvidence ? offlineEvidence + ' dalili import qilindi.' : fromInventory ? 'Qurilmalar inventarga yuklandi.' : 'Natija import qilindi. Manba: import.');
      if (snapshot && snapshot.importSummary) showImportSummary(snapshot.importSummary, fromInventory);
    } else { await loadSettingsTab('knowledge'); renderShell(); notify(type === 'knowledge' ? 'Bilim paketi tekshirilib qabul qilindi.' : type === 'software-update' ? 'Dastur yangilanishi tekshirildi va saqlandi. U dastur qayta ishga tushirilganda qo‘llanadi.' : 'Litsenziya fayli tekshirilib qabul qilindi.'); }
  }
  function showBackup(restore) {
    if (!isAdmin()) return;
    setDialog(restore ? 'Zaxiradan tiklash' : 'Shifrlangan zaxira', '<p>' + (restore ? 'Zaxira faylini va uning parolini kiriting. Tiklash mavjud mahalliy ma’lumotlarni almashtiradi; sessiya qayta ochilishi talab qilinishi mumkin.' : 'Zaxira fayli alohida parol bilan shifrlanadi. Fayl va parolni alohida saqlang.') + '</p><form data-real-form="' + (restore ? 'restore' : 'backup') + '">' + (restore ? field('Zaxira fayli', 'backupFile', filePicker('backupFile', '.arkbak,.arkon,.json,.bak'), 'Fayl hajmi: ko‘pi bilan 128 MB.') : '') + field('Zaxira paroli', 'backupPassword', secretInput('backupPassword', ' required minlength="12" maxlength="256" autocomplete="new-password"'), restore ? 'Zaxira yaratilganda kiritilgan parol.' : 'Kamida 12 ta belgi. Parolni yo‘qotsangiz, zaxirani ochib bo‘lmaydi.') + (restore ? '<label class="runtime-check"><input type="checkbox" name="restoreConfirmed" required><span>Mavjud ma’lumotlar ushbu zaxiraga almashtirilishini tasdiqlayman.</span></label>' : field('Parolni takrorlang', 'backupConfirm', secretInput('backupConfirm', ' required minlength="12" maxlength="256" autocomplete="new-password" data-match="backupPassword"'))) + formError() + formButtons(restore ? 'Tiklashni boshlash' : 'Zaxirani yuklab olish', true, restore) + '</form>');
  }
  async function backup(form) {
    var fd = new FormData(form); if (fd.get('backupPassword') !== fd.get('backupConfirm')) throw new Error('Takrorlangan parol mos kelmadi.');
    var result = await api.download('/api/backup', 'ARKON-backup.arkbak', {password: fd.get('backupPassword')});
    form.reset(); closeDialog(); notify(result.filename + ' yuklandi.');
  }
  async function restore(form) {
    var fd = new FormData(form); if (!fd.has('restoreConfirmed')) throw new Error('Tiklash natijasini tasdiqlang.');
    var file = await api.readFile(fd.get('backupFile'), 128 * 1024 * 1024);
    await api.post('/api/restore', {password: fd.get('backupPassword'), contentBase64: file.contentBase64}, {timeout: 120000});
    form.reset(); closeDialog();
    var boot = await api.bootstrap(); applyBootstrap(boot);
    if (!S.authenticated) { await sessionExpired(); return; }
    S.snapshot = S.latest = null; S.selectedId = null;
    await refreshOverview(); await loadSettingsTab('backup'); notify('Zaxira tiklandi. Natijalar yangilandi.');
  }
  function showReportDialog(id) {
    id = id || S.selectedId || runId(S.audits[0]);
    if (!id) { navigate('reports'); return; }
    setDialog('Audit natijasini eksport qilish', '<form data-real-form="report"><input type="hidden" name="reportAudit" value="' + esc(id) + '">' + field('Hisobot turi', 'reportKind', select('reportKind', reportTypes, S.reportType, ' data-real-change="report-type"')) + field('Fayl formati', 'reportFormat', select('reportFormat', reportFormatsFor(id), templateDefaults(id).first)) + reportLanguageField() + '<div id="comparisonField"' + (S.reportType === 'comparison' ? '' : ' hidden') + '>' + field('Taqqoslanadigan audit', 'reportCompare', select('reportCompare', [['', 'Audit tanlang']].concat(S.audits.filter(function (a) { return runId(a) !== id; }).map(function (a) { return [runId(a), a.scope + ' · ' + date(a.startedAt)]; })), '')) + '</div><p class="runtime-muted">Hisobot aynan tanlangan auditga tegishli. Qamrov cheklovlari, manba va qisman natija holati saqlanadi.</p>' + defaultsButton(id) + formError() + formButtons('Faylni yuklab olish') + '</form>');
  }
  async function downloadReport(id, format, type, compareId, opts, language) {
    if (!id) throw new Error('Hisobot uchun auditni tanlang.');
    type = type || S.reportType;
    if (type === 'comparison' && (!compareId || compareId === id)) throw new Error('Taqqoslash uchun boshqa auditni tanlang.');
    var params = RP.reportParams(Object.assign({}, opts || reportOptions(), {type: type, format: format || 'pdf', compareId: compareId || '', language: language || ''}), S.reportTemplate || {});
    var result = await api.download('/api/audits/' + enc(id) + '/report?' + RP.queryString(params), 'ARKON-' + id + '.' + (format || 'pdf'));
    notify(result.filename + ' yuklandi va o‘zgarmas versiya sifatida saqlandi.');
    loadReportData(id, true);
    return result;
  }
  function defaultReportOptions() { return RP.initialOptions(S.reportTemplate && S.reportTemplate.template); }
  async function submitReport(form) {
    var fd = new FormData(form); S.reportType = fd.get('reportKind') || S.reportType;
    var inDialog = el('modal').contains(form);
    await downloadReport(fd.get('reportAudit'), fd.get('reportFormat'), S.reportType, fd.get('reportCompare'), inDialog ? defaultReportOptions() : reportOptions(), fd.get('reportLanguage'));
  }
  async function copyAction(action, node) {
    var id = node.dataset.id, audit = reportAuditId();
    if (action === 'copy-download') { var file = await api.download('/api/report-copies/' + enc(id) + '/download', 'ARKON-hisobot'); notify(file.filename + ' yuklandi.'); }
    else if (action === 'copy-package') { var pack = await api.download('/api/report-copies/' + enc(id) + '/package', 'ARKON-hisobot.zip'); notify(pack.filename + ' yuklandi: hisobot, yaxlitlik ko‘rsatmasi va o‘qish yo‘riqnomasi.'); }
    else if (action === 'copy-verify') { var result = await api.get('/api/report-copies/' + enc(id) + '/verify'); setDialog('Hisobot yaxlitligi', rpanels.verifyView(result) + '<div class="buttons">' + button('Yopish', 'close', '', 'primary') + '</div>'); return; }
    else if (action === 'copy-approve' || action === 'copy-revoke') {
      var item = list(S.reportData[audit] && S.reportData[audit].items).find(function (row) { return row.id === id; });
      if (!item) throw new Error('Hisobot versiyasi topilmadi. Ro‘yxatni yangilang.');
      setDialog(action === 'copy-approve' ? 'Hisobotni tasdiqlash' : 'Tasdiqni bekor qilish', action === 'copy-approve' ? rpanels.approveForm(item) : rpanels.revokeForm(item));
      return;
    }
    await loadReportData(audit, true);
  }
  async function submitCopyApproval(form, revoke) {
    var fd = new FormData(form), id = form.dataset.id;
    if (revoke) await api.post('/api/report-copies/' + enc(id) + '/approval/revoke', {reason: String(fd.get('revokeReason') || '').trim()});
    else await api.post('/api/report-copies/' + enc(id) + '/approve', {comment: String(fd.get('approveComment') || '').trim()});
    closeDialog(); notify(revoke ? 'Tasdiq bekor qilindi.' : 'Hisobot tasdiqlandi.');
    await loadReportData(reportAuditId(), true);
  }
  async function reportSetAction() {
    var id = reportAuditId(), job = await api.post('/api/audits/' + enc(id) + '/report-set', {});
    notify(job.state === 'ok' ? 'Hisobotlar to‘plami tayyorlandi.' : job.state === 'disabled' ? 'Avtomatik hisobot shablonda o‘chirilgan.' : 'Hisobotlar to‘plami to‘liq tayyorlanmadi: ' + (job.stateLabel || job.state) + '.');
    await loadReportData(id, true);
  }
  async function signingAction(action) {
    if (action === 'signing-generate') { S.reportSigning = await api.post('/api/report-signing', {action: 'generate'}); notify('Imzo kaliti yaratildi. Endi yangi hisobotlar imzolanadi.'); }
    else { S.reportSigning = await api.remove('/api/report-signing'); closeDialog(); notify('Imzo kaliti o‘chirildi. Yangi hisobotlar «Imzolanmagan» deb belgilanadi.'); }
    preserveRender();
  }

  function showLicense() {
    setDialog('Litsenziya holati', panels.licensePanel(S.license) + '<p>Holat mahalliy xizmatning tekshiruv natijasidir. Litsenziya faylini Sozlamalar bo‘limida yuklashingiz mumkin.</p><div class="buttons">' + button('Yopish', 'close') + (isAdmin() ? button('So‘rov fayli', 'license-request') : '') + (isAdmin() ? button('Boshqarish', 'manage-license', '', 'primary') : '') + '</div>');
  }
  function showNotifications() {
    var events = S.latest ? S.latest.events.slice(-30).reverse() : [];
    setDialog('Hodisalar', Object.keys(S.errors).map(function (key) { return banner(S.errors[key], 'error'); }).join('') + (events.length ? '<ol class="runtime-event-list">' + events.map(function (event) { return '<li><time>' + esc(duration(event.atMs)) + '</time><span>' + esc(event.message) + '</span></li>'; }).join('') + '</ol>' : '<p>Hozircha audit hodisasi yo‘q.</p>') + '<div class="buttons">' + button('Yopish', 'close') + (canWrite() ? button('Amallar jurnali', 'manage-logs') : '') + '</div>');
  }
  function showDiscovery() {
    if (!canDiscover() || discovery.busy || discovery.automatic) return;
    var scope = input('inventoryDiscoveryScope', discovery.scope, ' required maxlength="2048" autocomplete="off" spellcheck="false" aria-describedby="inventoryDiscoveryHelp" autofocus');
    setDialog('Qurilmalarni aniqlash',
      '<p>Windows shu kompyuterdan kuzatgan qurilmalar inventarga yoziladi.</p>' +
      '<form data-real-form="discover-inventory">' + field('IP doirasi', 'inventoryDiscoveryScope', scope) +
      '<p id="inventoryDiscoveryHelp" class="runtime-muted">IP, CIDR yoki IP oralig‘ini kiriting. Masalan, 192.0.2.0/24. Avtomatik yangilash bu sahifa ochiq turganda har 60 soniyada ishlaydi.</p>' +
      formError() + '<div class="buttons">' +
      '<button type="submit" value="once">Hozir aniqlash</button>' +
      '<button type="submit" value="automatic" class="primary">Avtomatik yangilashni boshlash</button></div></form>');
  }
  function stopDiscovery(clear) {
    discovery.generation += 1;
    host.clearTimeout(discovery.timer);
    discovery.timer = null;
    discovery.automatic = false;
    discovery.message = clear ? '' : 'Avtomatik yangilash to‘xtatildi.';
    discovery.error = false;
    if (clear) discovery.scope = '';
  }
  async function discoverInventory(generation) {
    function isCurrent() { return generation === discovery.generation && canDiscover(); }
    if (!isCurrent() || discovery.busy) return;
    discovery.busy = true;
    discovery.message = 'Windows qo‘shnilar jadvali o‘qilmoqda…';
    discovery.error = false;
    preserveRender();
    var result;
    try {
      result = await api.post('/api/inventory/discover', {scope: discovery.scope});
      if (!isCurrent()) return;
      if (result.saved || (result.auditId && !S.inventory.some(function (device) { return device.lastAuditId === result.auditId; }))) {
        var records = await api.get('/api/inventory');
        if (!isCurrent()) return;
        S.inventoryVersion += 1;
        S.inventory = list(records).filter(function (device) { return device.demo !== true; });
        delete S.errors.inventory;
      }
      discovery.message = result.observed
        ? result.observed + ' ta qurilma kuzatildi. ' + (result.saved ? 'Inventar yangilandi.' : 'Inventar o‘zgarmadi.')
        : 'Bu doirada kuzatilgan qurilma yo‘q.';
    } catch (error) {
      if (!isCurrent()) return;
      discovery.automatic = false;
      discovery.error = true;
      discovery.message = (result && result.saved ? 'Kuzatuv saqlandi. Inventarni yangilab ko‘ring. ' : '') + error.message;
    } finally {
      discovery.busy = false;
      if (canDiscover()) preserveRender();
      if (isCurrent() && discovery.automatic) {
        discovery.timer = host.setTimeout(function () { discoverInventory(generation); }, discoveryInterval);
      }
    }
  }
  async function startDiscovery(form, automatic) {
    if (!canDiscover() || discovery.automatic || discovery.busy) return;
    var scope = String(new FormData(form).get('inventoryDiscoveryScope') || '').trim();
    if (!scope) throw new Error('IP doirasini kiriting.');
    discovery.scope = scope;
    discovery.automatic = automatic;
    var generation = ++discovery.generation;
    closeDialog();
    var run = discoverInventory(generation);
    var focus = automatic ? el('inventoryDiscoveryButton') : el('detail').querySelector('h1');
    if (focus) focus.focus({preventScroll: true});
    await run;
  }
  // LAN-08: links an import file declared. They are the operator's statement, drawn on the map as estimates only; the rest is counted, never guessed.
  function importLinkRows(links) {
    if (!links || typeof links !== 'object') return '';
    return '<div><dt>Faylda ko‘rsatilgan bog‘lanishlar</dt><dd>' + esc(links.declared || 0) + '</dd></div><div><dt>Xaritaga qo‘yilgan bog‘lanishlar</dt><dd>' + esc(links.imported || 0) + '</dd></div>' +
      '<div><dt>Aniqlanmagan yoki takroriy bog‘lanishlar</dt><dd>' + esc((links.unresolved || 0) + (links.duplicates || 0)) + (links.truncated ? ' (ro‘yxat cheklangan)' : '') + '</dd></div>';
  }
  function showImportSummary(summary, fromInventory) {
    setDialog('Import natijasi', '<dl class="runtime-kv"><div><dt>Fayldagi qatorlar</dt><dd>' + esc(summary.totalRows || 0) + '</dd></div><div><dt>Import qilingan</dt><dd>' + esc(summary.imported || 0) + '</dd></div><div><dt>Noto‘g‘ri qatorlar</dt><dd>' + esc(summary.invalid || 0) + '</dd></div><div><dt>Takroriy qatorlar</dt><dd>' + esc(summary.duplicates || 0) + '</dd></div><div><dt>Doiradan tashqari</dt><dd>' + esc(summary.outOfScope || 0) + '</dd></div>' + (summary.kindLabel ? '<div><dt>Tanilgan fayl turi</dt><dd>' + esc(summary.kindLabel) + '</dd></div>' : '') + importLinkRows(summary.links) + '</dl>' + (list(summary.errors).length ? table(['Qator', 'Sabab'], list(summary.errors).map(function (row) { return [esc(row.row), esc(row.reason)]; })) : '<p>Barcha qabul qilingan yozuvlar import manbasi bilan saqlandi.</p>') + (summary.errorsTruncated ? banner('Xatolar ro‘yxatining dastlabki qismi ko‘rsatilgan. To‘liq manba faylini tekshiring.') : '') + '<div class="buttons">' + button(fromInventory ? 'Inventarni ko‘rish' : 'Natijani ko‘rish', 'close', '', 'primary') + '</div>');
  }
  function showHelp() {
    var zoomHelp = document.documentElement.dataset.windowFrame === 'native' ? '' :
      '<p>Tor oynada sahifani o‘qish uchun Kattalashtirish tugmasini bosing va yon tomonga suring. Umumiy ko‘rinishga qaytish uchun Ekranga sig‘dirish tugmasini bosing.</p>';
    setDialog('ARKON Desktop', '<p>Mahalliy audit ilovasi · v' + esc(S.version) + '</p><h3>Ish tartibi</h3><ol class="runtime-help-list"><li>Sozlamalarda tashkilot va zarur bo‘lsa doiraga bog‘langan hisoblarni kiriting.</li><li>Yangi audit oynasida doira, istisnolar va ruxsat muddatini belgilang.</li><li>Qurilmalar, dalillar va tekshiruv cheklovlarini audit davomida kuzating.</li><li>Topilmalar holatini boshqaring va tanlangan audit hisobotini yuklab oling.</li></ol><p>Ilova domen a’zoligini majburiy qilmaydi. Domain Admin ixtiyoriy. Mavjud protokol, ruxsat va sertifikat holati tekshiruv qamrovini belgilaydi.</p>' + zoomHelp + '<div class="buttons">' + button('Yopish', 'close') + '</div>');
  }
  async function saveJsonDocument(form) {
    var inputNode = form.querySelector('textarea'), value;
    try { value = JSON.parse(inputNode.value); } catch (error) { throw new Error('JSON sintaksisi noto‘g‘ri: ' + error.message); }
    if (!value || typeof value !== 'object') throw new Error('JSON hujjat obyekt yoki ro‘yxat bo‘lishi kerak.');
    var endpoint = form.dataset.endpoint;
    if (!['/api/policy', '/api/compliance'].includes(endpoint)) throw new Error('Hujjat manzili noto‘g‘ri.');
    var result = await api.put(endpoint, value);
    S[endpoint.endsWith('/policy') ? 'policy' : 'compliance'] = result;
    preserveRender(); notify('Hujjat tekshirilib saqlandi.');
  }

  var focusTargets = '[id], [data-focus-key], [data-real-action], h1[tabindex]';
  function focusKey(node) {
    if (node.id) return 'id:' + node.id;
    var data = node.dataset;
    if (data.focusKey) return 'key:' + data.focusKey;
    if (data.realAction) {
      var values = ['realAction', 'id', 'auditId', 'deviceId', 'page', 'tab', 'scope', 'format', 'severity', 'category', 'kind'];
      return 'action:' + JSON.stringify(values.map(function (name) { return data[name] || ''; }));
    }
    return node.matches('h1[tabindex]') ? 'heading' : '';
  }
  function captureFocus(node) {
    if (!node || node === document.body) return null;
    var selection = typeof node.selectionStart === 'number' ?
      [node.selectionStart, node.selectionEnd, node.selectionDirection] : null;
    return {node: node, key: focusKey(node), selection: selection};
  }
  function restoreFocus(focus, container) {
    if (!focus || !container) return false;
    var node = focus.node;
    if ((!node.isConnected || !container.contains(node)) && focus.key) {
      node = Array.from(container.querySelectorAll(focusTargets)).find(function (candidate) { return focus.key === focusKey(candidate); });
    }
    if (!node || !node.isConnected || node.disabled || node.closest('[hidden], [inert]')) return false;
    if (node !== document.activeElement) node.focus({preventScroll: true});
    if (focus.selection && typeof node.selectionStart === 'number') node.setSelectionRange.apply(node, focus.selection);
    return node === document.activeElement;
  }
  function focusPageHeading(reveal) {
    if (!S.authenticated || el('modal').open || el('stage').inert) return;
    var heading = el(S.page === 'home' ? 'home' : 'detail').querySelector('h1');
    if (!heading) return;
    heading.tabIndex = -1;
    heading.focus({preventScroll: true});
    var scroller = el('stageScroll');
    if (reveal && scroller && scroller.classList.contains('stage-scroll-enlarged')) {
      scroller.scrollLeft += heading.getBoundingClientRect().left - scroller.getBoundingClientRect().left - 16;
    }
  }
  function preserveInteraction(container, render) {
    var active = document.activeElement;
    var focus = container.contains(active) ? captureFocus(active) : null;
    var scrollSelector = '.table-scroll, #auditRows, #auditModules, #auditEvents';
    var layers = [container].concat(Array.from(container.querySelectorAll(scrollSelector)));
    var scrollPositions = layers.map(function (node) { return {id: node.id, top: node.scrollTop, left: node.scrollLeft}; });
    render();
    layers = [container].concat(Array.from(container.querySelectorAll(scrollSelector)));
    scrollPositions.forEach(function (position, index) {
      var node = position.id ? el(position.id) : layers[index];
      if (node) { node.scrollTop = position.top; node.scrollLeft = position.left; }
    });
    if (focus && !focus.node.isConnected && !el('modal').open && !restoreFocus(focus, container)) focusPageHeading();
  }
  function preserveRender() {
    if (composingQuery && composingQuery.isConnected) return;
    preserveInteraction(el(S.page === 'home' ? 'home' : 'detail'), renderCurrent);
  }
  async function refreshSelectedSnapshot() {
    var id = S.selectedId;
    if (!id || !S.authenticated) return;
    var snapshot = prepareSnapshot(await api.get('/api/audits/' + enc(id)));
    if (S.authenticated && S.selectedId === id) S.snapshot = snapshot;
  }
  async function refreshAction() {
    await refreshOverview();
    await refreshSelectedSnapshot();
    if (!S.authenticated) return;
    preserveRender(); notify('Natijalar yangilandi.');
  }
  async function doAction(action, node) {
    switch (action) {
      case 'close': closeDialog(); break;
      case 'use-network': useNetwork(node); break;
      case 'page': closeDialog(); await navigate(node.dataset.page); break;
      case 'direction-open': S.checkDirection = node.dataset.key || ''; S.checkFilter = ''; await navigate('compliance'); break;
      case 'direction-reload': await loadDirections(true); break;
      case 'refresh': await refreshAction(); break;
      case 'risk-filter': await navigate('findings', node.dataset.riskSeverity); break;
      case 'clear-filters': clearFilters(); break;
      case 'sort': { var current = sortState(); S.sort[S.page] = {key: node.dataset.key, dir: current.key === node.dataset.key ? -current.dir : 1}; preserveRender(); break; }
      case 'tab': {
        var group = node.closest('[data-tabs]'); if (!group) break;
        group.querySelectorAll('[data-real-action="tab"]').forEach(function (tab) { var on = tab === node; tab.setAttribute('aria-selected', String(on)); tab.tabIndex = on ? 0 : -1; });
        group.querySelectorAll('[data-tab-panel]').forEach(function (panel) { panel.hidden = panel.dataset.tabPanel !== node.dataset.tab; });
        if (node.dataset.tab === 'risk') loadDeviceRisk();
        if (node.dataset.tab === 'software') loadDeviceSoftware();
        break;
      }
      case 'topo-select': {
        topo.selected = topo.selected === node.dataset.id ? '' : node.dataset.id || ''; applyTopology(false);
        var fromTable = node.closest && node.closest('#topoLinks'), mapPanel = el('topoPanel');
        if (topo.selected && fromTable && mapPanel && mapPanel.scrollIntoView) mapPanel.scrollIntoView({block: 'start'});
        break;
      }
      case 'software-more': softwareState.limit += IPN.SOFTWARE_PAGE; updateSoftwareList(); break;
      case 'inventory-more': S.inventoryLimit = (S.inventoryLimit || 100) + 100; preserveRender(); break;
      case 'change-kind': changes.hidden[node.dataset.kind] = !changes.hidden[node.dataset.kind]; preserveRender(); break;
      case 'change-more': changes.limit += IPN.PAGE; preserveRender(); break;
      case 'change-reload': changes.key = ''; preserveRender(); break;
      case 'topo-link-kind': topo.hiddenKinds[node.dataset.kind] = !topo.hiddenKinds[node.dataset.kind]; preserveRender(); break;
      case 'topo-more': topo.linkLimit += TP.PAGE; preserveRender(); break;
      case 'topo-reload': topo.viewKey = ''; preserveRender(); break;
      case 'topo-zoom': zoomTopology(node.dataset.dir === 'in' ? 1.25 : 0.8, null, null, true); break;
      case 'topo-fit': fitTopology(true); break;
      case 'atlas-group': S.atlasGroup = node.dataset.mode; renderHome(); break;
      case 'atlas-query': await navigate('devices'); if (S.page === 'devices') { S.category = ''; S.query = node.dataset.query || ''; preserveRender(); } break;
      case 'topo-group': topo.group = node.dataset.group === 'subnet' ? 'subnet' : 'type'; preserveRender(); break;
      case 'topo-filter': topo.hidden[node.dataset.category] = !topo.hidden[node.dataset.category]; preserveRender(); break;
      case 'topo-fullscreen': {
        var topoPanel = el('topoPanel'); if (!topoPanel) break;
        if (document.fullscreenElement) document.exitFullscreen();
        else if (topoPanel.requestFullscreen) topoPanel.requestFullscreen().catch(function () { notify('To‘liq ekran rejimi bu oynada mavjud emas.'); });
        else notify('To‘liq ekran rejimi bu oynada mavjud emas.');
        break;
      }
      case 'toggle-password': {
        var secret = node.parentNode.querySelector('input'); if (!secret) break;
        var show = secret.type === 'password'; secret.type = show ? 'text' : 'password';
        node.setAttribute('aria-pressed', String(show)); node.setAttribute('aria-label', show ? 'Parolni yashirish' : 'Parolni ko‘rsatish');
        break;
      }
      case 'due-preset': { var dueField = el('workflowDue'); if (dueField) { dueField.value = localInputDate(Date.now() + Number(node.dataset.days) * 86400000).slice(0, 10); dueField.dispatchEvent(new Event('input', {bubbles: true})); } break; }
      case 'port-toggle': { var portField = el(node.dataset.target); if (portField) { portField.value = togglePortList(portField.value, node.dataset.port); syncPortChips(portField); portField.dispatchEvent(new Event('input', {bubbles: true})); } break; }
      case 'expiry-preset': { var expiryField = el('authorizationExpiry'); if (expiryField) { expiryField.value = localInputDate(Date.now() + Number(node.dataset.hours) * 3600000); text('authorizationExpiryText', expiryText(expiryField.value)); expiryField.dispatchEvent(new Event('input', {bubbles: true})); } break; }
      case 'new-audit': await openAuditDialog(); break;
      case 'view-audit': await viewAudit(node.dataset.id); break;
      case 'discovery-open': showDiscovery(); break;
      case 'discovery-stop': stopDiscovery(false); preserveRender(); break;
      case 'inventory-device': await openInventoryDevice(node.dataset.id, node); break;
      case 'earlier-device-evidence': await openEarlierDevice(node); break;
      case 'snapshot-device': openSnapshotDevice(node.dataset.id); break;
      case 'finding': await openFinding(node.dataset.id, node.dataset.auditId, node); break;
      case 'recheck-device': closeDialog(); await openAuditDialog(node.dataset.scope); break;
      case 'retest': await showRetest(node.dataset.auditId, node.dataset.wid, node); break;
      case 'risk-suggest': { var levelField = node.closest('#deviceRisk') && el('riskCriticality'); if (levelField) { levelField.value = node.dataset.level; levelField.dispatchEvent(new Event('change', {bubbles: true})); levelField.focus(); } break; }
      case 'risk-group': showGroupCriticality(node.dataset.key, node.dataset.name); break;
      case 'risk-reassess': showReassess(node.dataset.auditId); break;
      case 'risk-revoke': showRevoke(node.dataset.id, node.dataset.auditId); break;
      case 'risk-register-refresh': await loadRiskRegister(true); break;
      case 'v2-revoke': await revokeV2(node.dataset.id); break;
      case 'settings-tab': S.settingsTab = node.dataset.tab; preserveRender(); await loadSettingsTab(S.settingsTab); break;
      case 'log-more': S.logLimit += 50; preserveRender(); break;
      case 'log-verify': await verifyJournal(); break;
      case 'log-checkpoint': await saveJournalCheckpoint(); break;
      case 'diagnostics': await saveDiagnostics(); break;
      case 'log-compare': showJournalCompare(); break;
      case 'requirement-new': showRequirementForm(); break;
      case 'requirement-edit': showRequirementForm(node.dataset.id); break;
      case 'requirement-delete': setDialog('Bandni o‘chirish', '<p>«' + esc(node.dataset.id) + '» bandi mezonlar ro‘yxatidan olib tashlanadi. Avvalgi audit natijalari o‘zgarmaydi.</p><form data-real-form="delete-requirement"' + attr('id', node.dataset.id) + '>' + formError() + formButtons('Bandni o‘chirish', true, true) + '</form>'); break;
      case 'token-toggle': { var tokenField = el(node.dataset.target); if (tokenField) { tokenField.value = toggleToken(tokenField.value, node.dataset.token); syncTokenChips(tokenField); } break; }
      case 'new-credential': showCredentialForm(); break;
      case 'credential-test': showCredentialTest(node.dataset.id); break;
      case 'theme-reset-local': resetLocalTheme(); break;
      case 'report-logo-remove': await removeLogo(); break;
      case 'retention-plan': await showRetentionPlan(); break;
      case 'retention-archive': await takeRetentionArchive(); break;
      case 'retention-log-archive': await downloadLogArchive(); break;
      case 'hold-release': setDialog('Ushlab turishni olib tashlash', panels.holdReleaseForm(node.dataset.id)); break;
      case 'policy-diff': await showPolicyDiff(node.dataset.older, node.dataset.newer); break;
      case 'policy-view': await showPolicyVersion(node.dataset.version); break;
      case 'policy-restore': setDialog('Siyosat versiyasini tiklash', panels.restoreForm(node.dataset.version)); break;
      case 'baseline-open': await showBaseline(node.dataset.id, 'fill_missing'); break;
      case 'software-add': setDialog('Dasturlar ro‘yxatiga yozuv', panels.softwareForm(S.softwareLists || {})); break;
      case 'software-remove': showSoftwareRemove(node.dataset.id); break;
      case 'exception-add': setDialog('Topilma istisnosi', panels.exceptionForm(S.exceptions || {})); break;
      case 'exception-revoke': setDialog('Istisnoni bekor qilish', panels.revokeForm(node.dataset.id)); break;
      case 'delete-credential': setDialog('Saqlangan hisobni o‘chirish', '<p>«' + esc(node.dataset.name) + '» hisob ma’lumoti ombordan o‘chiriladi. Avvalgi audit natijalari saqlanadi.</p><form data-real-form="delete-credential"' + attr('id', node.dataset.id) + '>' + formError() + formButtons('Hisobni o‘chirish', true, true) + '</form>'); break;
      case 'new-user': showUserForm(); break;
      case 'edit-user': showUserEditor(node.dataset.id); break;
      case 'password': showPasswordForm(); break;
      case 'import': showImport('audit'); break;
      case 'knowledge-import': showImport('knowledge'); break;
      case 'software-import': showImport('software-update'); break;
      case 'software-discard': setDialog('Kutayotgan yangilanishni bekor qilish', '<p>Saqlangan dastur paketi o‘chiriladi va qo‘llanmaydi. Dastur o‘zgarmaydi.</p><form data-real-form="software-discard">' + formError() + formButtons('Bekor qilish', true, true) + '</form>'); break;
      case 'software-rollback': setDialog('Oldingi dastur versiyasiga qaytarish', '<p>Yangilanishdan oldingi fayllar qayta yoziladi. O‘zgarish dastur qayta ishga tushirilganda kuchga kiradi. Ma’lumotlar bazasi, kalitlar va sozlamalar o‘zgarmaydi. Audit ishlayotganda qaytarib bo‘lmaydi.</p><form data-real-form="software-rollback">' + formError() + formButtons('Qaytarish', true, true) + '</form>'); break;
      case 'knowledge-rollback': setDialog('Oldingi bazaga qaytarish', '<p>Hozirgi bilim paketi oldingi (zaxira) paket bilan almashtiriladi. Ikkala paket ham qayta tekshiriladi; nosoz bo‘lsa, hech narsa o‘zgarmaydi. Audit ishlayotganda qaytarib bo‘lmaydi.</p><form data-real-form="knowledge-rollback">' + formError() + formButtons('Qaytarish', true, true) + '</form>'); break;
      case 'license-import': showImport('license'); break;
      case 'license-request': { var request = await api.download('/api/license/request', 'ARKON-license-request.arkreq'); notify(request.filename + ' yuklandi.'); break; }
      case 'manage-license': closeDialog(); S.settingsTab = 'knowledge'; await navigate('settings'); break;
      case 'manage-logs': closeDialog(); S.settingsTab = 'backup'; await navigate('settings'); break;
      case 'backup': showBackup(false); break;
      case 'restore': showBackup(true); break;
      case 'logout': await lockSession(); break;
      case 'report-defaults': await downloadDefaults(node); break;
      case 'report-refresh': await loadReportData(reportAuditId(), true); break;
      case 'report-set': await reportSetAction(); break;
      case 'report-section-up': case 'report-section-down': {
        var movedKey = node.dataset.key, up = action === 'report-section-up';
        reportOptions().custom = RP.moveSection(RP.sectionRows(S.reportTemplate || {}, S.reportType, reportOptions().custom), movedKey, up ? -1 : 1);
        preserveRender();
        var movedNode = document.querySelector('[data-focus-key="sec-' + (up ? 'up' : 'down') + '-' + movedKey + '"]');
        if (!movedNode || movedNode.disabled) movedNode = document.querySelector('[data-focus-key="sec-' + (up ? 'down' : 'up') + '-' + movedKey + '"]');
        if (movedNode && !movedNode.disabled) movedNode.focus();
        break;
      }
      case 'report-sections-reset': reportOptions().custom = null; preserveRender(); break;
      case 'copy-download': case 'copy-package': case 'copy-verify': case 'copy-approve': case 'copy-revoke': await copyAction(action, node); break;
      case 'signing-generate': await signingAction(action); break;
      case 'signing-remove': setDialog('Imzo kalitini o‘chirish', '<p>Imzo kaliti o‘chiriladi. Yangi hisobotlar «Imzolanmagan» deb belgilanadi. Avval saqlangan hisobotlar va ularning imzolari o‘zgarmaydi, lekin ularning imzosini bu o‘rnatmada tekshirib bo‘lmaydi.</p><form data-real-form="signing-remove">' + formError() + formButtons('Kalitni o‘chirish', true, true) + '</form>'); break;
      case 'document-new': showDocumentForm(); break;
      case 'document-edit': showDocumentForm(node.dataset.id); break;
      case 'document-delete': setDialog('Hujjatni o‘chirish', '<p>«' + esc(node.dataset.id) + '» hujjati ro‘yxatdan olib tashlanadi. Unga bog‘langan bandlar hujjatsiz band bo‘lib qoladi; katalogning avvalgi versiyasi saqlanadi.</p><form data-real-form="document-delete"' + attr('id', node.dataset.id) + '>' + formError() + formButtons('O‘chirish', true, true) + '</form>'); break;
      case 'download-report': await downloadReport(node.dataset.id, node.dataset.format, 'technical', '', defaultReportOptions()); break;
    }
  }
  async function doSubmit(form, submit) {
    switch (form.dataset.realForm) {
      case 'auth': await authenticate(form); break;
      case 'audit': await startAudit(form); break;
      case 'discover-inventory': await startDiscovery(form, submit && submit.value === 'automatic'); break;
      case 'settings': await saveSettings(form); break;
      case 'credential': await saveCredential(form); break;
      case 'credential-test': await runCredentialTest(form); break;
      case 'network-interface': await saveInterface(form); break;
      case 'report-template': await saveReportTemplate(form); break;
      case 'report-logo': await uploadLogo(form); break;
      case 'retention-settings': await saveRetentionSettings(form); break;
      case 'retention-apply': await applyRetention(form); break;
      case 'hold-set': await setHold(form); break;
      case 'hold-release': await releaseHold(form); break;
      case 'policy-restore': await restorePolicy(form); break;
      case 'baseline-apply': await applyBaseline(form); break;
      case 'risk-settings': await saveRiskSettings(form); break;
      case 'software-mode': await saveSoftwareMode(form); break;
      case 'software-entry': await saveSoftwareEntry(form); break;
      case 'software-remove': await removeSoftware(form); break;
      case 'exception': await saveException(form); break;
      case 'exception-revoke': await revokeException(form); break;
      case 'delete-credential': await api.remove('/api/vault/' + enc(form.dataset.id)); closeDialog(); await loadSettingsTab('vault'); notify('Hisob ombordan o‘chirildi.'); break;
      case 'user': await saveUser(form); break;
      case 'edit-user': await editUser(form); break;
      case 'password': await changePassword(form); break;
      case 'finding': await saveFinding(form); break;
      case 'file-import': await importFile(form); break;
      case 'backup': await backup(form); break;
      case 'restore': await restore(form); break;
      case 'log-compare': await compareJournalCheckpoint(form); break;
      case 'report': await submitReport(form); break;
      case 'json-document': await saveJsonDocument(form); break;
      case 'policy': await savePolicy(form); break;
      case 'knowledge-search': await searchKnowledge(form); break;
      case 'knowledge-rollback': await rollbackKnowledge(); break;
      case 'software-discard': await api.remove('/api/software-update'); closeDialog(); await loadSettingsTab('knowledge'); notify('Kutayotgan yangilanish bekor qilindi.'); break;
      case 'software-rollback': await api.post('/api/software-update/rollback', {}); closeDialog(); await loadSettingsTab('knowledge'); notify('Oldingi versiya fayllari tiklandi. Dastur qayta ishga tushirilganda kuchga kiradi.'); break;
      case 'nuclei': await saveNuclei(form); break;
      case 'retest': await retestFinding(form); break;
      case 'risk-asset': await saveRiskAsset(form); break;
      case 'asset-profile': await saveAssetProfile(form); break;
      case 'risk-mitigation': await saveMitigation(form); break;
      case 'risk-revoke': await revokeMitigation(form); break;
      case 'risk-reassess': await submitReassess(form); break;
      case 'v2-permission': await saveV2Permission(form); break;
      case 'stale-days': await saveStaleDays(form); break;
      case 'requirement': await saveRequirement(form); break;
      case 'document': await saveDocument(form); break;
      case 'document-delete': await deleteDocument(form); break;
      case 'copy-approve': await submitCopyApproval(form, false); break;
      case 'copy-revoke': await submitCopyApproval(form, true); break;
      case 'signing-remove': await signingAction('signing-remove'); break;
      case 'delete-requirement': S.compliance = await api.put('/api/compliance', Object.assign(removeRequirement(S.compliance, form.dataset.id), {changeReason: 'Band o‘chirildi: ' + form.dataset.id})); await refreshNormVersions(); closeDialog(); preserveRender(); notify('Band o‘chirildi.'); break;
    }
  }
  function markRequired(control) {
    var label = control.id && document.querySelector('label[for="' + control.id + '"]'), mark = label && label.querySelector('.req');
    if (!label) return;
    if (control.required && !mark) label.insertAdjacentHTML('beforeend', '<span class="req" aria-hidden="true"> *</span>');
    else if (!control.required && mark) mark.remove();
  }
  // Saving the Domain Admin password in the encrypted vault is a separate opt-in: it is selectable (and sent) only while the Domain Admin box is ticked.
  function changeCredentialDomainAdmin() {
    var form = document.querySelector('form[data-real-form="credential"]');
    if (!form || !form.elements.credentialSavePassword) return;
    var admin = form.elements.credentialDomainAdmin, save = form.elements.credentialSavePassword;
    var available = !!admin && admin.checked && !admin.disabled;
    if (!available) save.checked = false;
    save.disabled = !available;
  }
  function changeCredentialKind(kind) {
    var form = el('credentialKind').form;
    form.querySelectorAll('[data-credential-fields]').forEach(function (node) {
      node.hidden = node.dataset.credentialFields !== kind;
      node.querySelectorAll('input, select, textarea').forEach(function (control) { control.disabled = node.hidden; });
    });
    if (kind !== 'ad') form.elements.credentialDomainAdmin.checked = false;
    changeCredentialDomainAdmin();
    var password = el('credentialPassword');
    password.disabled = kind === 'snmp';
    password.required = ['windows', 'ad', 'onvif', 'restconf'].indexOf(kind) !== -1;
    markRequired(password);
    password.closest('.runtime-field').hidden = password.disabled;
    el('credentialUsername').placeholder = credentialDefaults[kind][1];
    el('credentialPort').placeholder = 'Odatda ' + credentialDefaults[kind][0];
    var hasEquipmentProfile = kind === 'snmp' && !!el('credentialEquipmentProfile').value;
    el('credentialEquipmentIdentity').hidden = !hasEquipmentProfile;
    var expectedOid = el('credentialExpectedSysObjectId');
    expectedOid.disabled = !hasEquipmentProfile;
    expectedOid.required = hasEquipmentProfile;
    markRequired(expectedOid);

    var singleAddress = hasEquipmentProfile || kind === 'restconf';
    var scope = el('credentialScope'), scopeHint = scope.closest('.runtime-field').querySelector('small');
    scope.placeholder = singleAddress ? 'Masalan: 192.0.2.10' : '192.168.10.0/24 yoki aniq IP';
    scopeHint.id = 'credentialScopeHint';
    scopeHint.textContent = singleAddress ? 'Bitta raqamli IP manzil kiriting. CIDR, manzillar oralig‘i va DNS nomi qabul qilinmaydi.' : 'Hisob boshqa manzillarga qo‘llanmaydi.';
    var notes = {
      windows: 'WinRM HTTPS sertifikati tekshiriladi. Sertifikat tekshiruvini o‘chirish yoki TrustedHosts’ni o‘zgartirish sozlamasi yo‘q.',
      ssh: 'SSH host kaliti known_hosts orqali qat’iy tekshiriladi.',
      ad: 'LDAPS sertifikati va server nomi tekshiriladi; autentifikatsiya ruxsatsiz doiraga yuborilmaydi.',
      snmp: 'SNMPv3 tekshiruvi faqat mavjud modul bilan bajariladi.',
      onvif: 'ONVIF HTTPS sertifikati tekshiriladi. Faqat qo‘llab-quvvatlanadigan o‘qish so‘rovlari bajariladi.',
      restconf: 'RESTCONF HTTPS sertifikati tekshiriladi. ACL dalili qurilma modeli mos kelganda o‘qiladi.'
    };
    text('credentialTransportNote', notes[kind]);
    dropStaleErrors(form);
  }
  function bindEvents() {
    function activity(event) {
      if (!S.enabled || !S.authenticated || !event.isTrusted || Date.now() - S.lastActivitySent < 60000) return;
      S.lastActivitySent = Date.now();
      api.post('/api/activity', {}).catch(function () { /* Session expiry is handled centrally. */ });
    }
    ['pointerdown', 'keydown', 'wheel'].forEach(function (name) { document.addEventListener(name, activity, {passive: true}); });
    document.addEventListener('click', async function (event) {
      if (!S.enabled) return;
      var node = event.target.closest('[data-real-action]'); if (!node || node.disabled) return;
      event.preventDefault();
      var key = S.page + ':' + focusKey(node);
      if (pendingActions.has(key)) return;
      pendingActions.add(key); node.setAttribute('aria-busy', 'true');
      try { await doAction(node.dataset.realAction, node); } catch (error) { showError(error, !!node.closest('dialog')); }
      finally { pendingActions.delete(key); node.removeAttribute('aria-busy'); }
    });
    // The browser's own English validation bubble is replaced by an inline Uzbek message under the field.
    // The browser fires one `invalid` event per bad control in document order, so the first event is the first
    // bad field. A macrotask (not a microtask) keeps the guard up until all of them have fired.
    var focusTimer = 0;
    document.addEventListener('invalid', function (event) {
      var node = event.target;
      if (!S.enabled || !node || !node.form) return;
      event.preventDefault();
      showFieldError(node, validationText(node));
      if (focusTimer) return;
      focusTimer = setTimeout(function () {
        focusTimer = 0;
        if (!node.isConnected) return;
        // A bad value inside a collapsed group would otherwise be invisible and the form would seem to do nothing.
        for (var group = node.closest('details'); group; group = group.parentElement && group.parentElement.closest('details')) group.open = true;
        node.focus();
        if (node.scrollIntoView) node.scrollIntoView({block: 'nearest'});
      }, 0);
    }, true);
    document.addEventListener('input', function (event) {
      var node = event.target, form = node && node.form;
      if (!S.enabled || !form) return;
      form.querySelectorAll('[data-match]').forEach(function (confirm) {
        var other = form.elements[confirm.dataset.match];
        confirm.setCustomValidity(other && confirm.value && confirm.value !== other.value ? 'Parollar bir xil emas.' : '');
        if (confirm.getAttribute('aria-invalid') === 'true' && confirm.validity.valid) clearFieldError(confirm);
      });
      if (node.dataset && node.dataset.portField) syncPortChips(node);
      if (node.dataset && node.dataset.tokenField) syncTokenChips(node);
      if (node.getAttribute && node.getAttribute('aria-invalid') === 'true') { if (node.validity.valid) clearFieldError(node); else showFieldError(node, validationText(node)); }
    });
    document.addEventListener('change', function (event) {
      var node = event.target;
      if (!S.enabled || !node || !node.form || !node.validity) return;
      if (node.getAttribute('aria-invalid') === 'true' && node.validity.valid) clearFieldError(node);
      else if (node.value && node.type !== 'checkbox' && node.type !== 'file' && !node.validity.valid) showFieldError(node, validationText(node));
    });
    // The report options are a collapsible block; a re-render (moving a section, switching one off) must not fold it back.
    document.addEventListener('toggle', function (event) {
      var node = event.target;
      if (node && node.id === 'reportOptions') S.reportOptionsOpen = node.open === true;
    }, true);
    document.addEventListener('submit', async function (event) {
      var form = event.target.closest('[data-real-form]'); if (!S.enabled || !form) return;
      event.preventDefault(); if (form.dataset.busy === 'true') return;
      if (!form.reportValidity()) return;
      var errorNode = form.querySelector('.form-error'); if (errorNode) errorNode.hidden = true;
      var submit = event.submitter || form.querySelector('[type="submit"]'); form.dataset.busy = 'true';
      if (submit) { submit.disabled = true; submit.setAttribute('aria-busy', 'true'); }
      try { await doSubmit(form, submit); } catch (error) {
        if ((error.status !== 401 || form.dataset.realForm === 'auth') && errorNode && errorNode.isConnected) { errorNode.textContent = error.message || 'Amal bajarilmadi.'; errorNode.hidden = false; }
        else showError(error, true);
      } finally { form.dataset.busy = 'false'; if (submit && submit.isConnected) { submit.disabled = false; submit.removeAttribute('aria-busy'); } }
    });
    function updateQuery(node) {
      var kind = node.dataset.realInput;
      if (!S.enabled || !node.isConnected) return;
      if (kind === 'software-query') { softwareState.query = node.value.slice(0, 150); softwareState.limit = IPN.SOFTWARE_PAGE; updateSoftwareList(); return; }
      if (kind !== 'query' && kind !== 'catalog-query') return;
      var value = node.value.slice(0, 150), key = kind === 'query' ? 'query' : 'catalogQuery';
      if (S[key] === value) return;
      S[key] = value; if (key === 'catalogQuery') updateCatalogResults(); else preserveRender();
    }
    document.addEventListener('compositionstart', function (event) {
      if (event.target.dataset && event.target.dataset.realInput) composingQuery = event.target;
    });
    document.addEventListener('compositionend', function (event) {
      if (composingQuery === event.target) { composingQuery = null; updateQuery(event.target); }
    });
    document.addEventListener('input', function (event) {
      if (!event.isComposing && composingQuery !== event.target) updateQuery(event.target);
    });
    document.addEventListener('change', function (event) {
      if (!S.enabled) return;
      var node = event.target;
      switch (node.dataset.realChange) {
        case 'category': S.category = node.value; preserveRender(); break;
        case 'baseline-mode': caught(showBaseline)(node.dataset.id, node.value); break;
        case 'retention-check': updateRetentionState(node.form); break;
        case 'software-list': syncSoftwareForm(node.form, node.value); break;
        case 'column': toggleColumn(node.value, node.checked); break;
        case 'severity': S.severity = node.value; preserveRender(); break;
        case 'check-filter': S.checkFilter = node.value; preserveRender(); break;
        case 'check-direction': S.checkDirection = node.value; preserveRender(); break;
        case 'catalog-status': S.catalogStatus = node.value; updateCatalogResults(); break;
        case 'finding-status': S.findingStatus = node.value; preserveRender(); break;
        case 'report-opt': { reportOptions()[node.dataset.opt] = node.value; break; }
        case 'report-mask': { reportOptions().mask[node.dataset.key] = node.checked; break; }
        case 'report-section': { reportOptions().custom = RP.setSection(RP.sectionRows(S.reportTemplate || {}, S.reportType, reportOptions().custom), node.dataset.key, node.checked); break; }
        case 'requirement-automation': { var manualBox = el('reqManualFields'); if (manualBox) manualBox.hidden = node.value !== 'manual'; break; }
        case 'compliance-version': S.complianceChosen = node.value; caught(loadComplianceView)(true); break;
        case 'report-language': S.reportLanguage = node.value; break;
        case 'report-audit': { S.reportAuditId = node.value; preserveRender(); if (node.value) caught(loadReportData)(node.value); break; }
        case 'report-type': S.reportType = node.value; S.reportTypeTouched = true; reportOptions().custom = null; if (S.page === 'reports') { preserveRender(); break; } { var fieldNode = node.form && node.form.querySelector('#comparisonField'); if (fieldNode) fieldNode.hidden = node.value !== 'comparison'; } break;
        case 'workflow-status': if (el('riskExpiryField')) el('riskExpiryField').hidden = node.value !== 'risk_accepted'; syncWorkflowRequirements(); break;
        case 'expiry': text('authorizationExpiryText', expiryText(node.value)); break;
        case 'file-name': { var picked = node.files && node.files[0]; text(node.id + 'Name', picked ? picked.name + ' · ' + fileSize(picked.size) : 'Fayl tanlanmagan'); break; }
        case 'credential-kind': changeCredentialKind(node.value); break;
        case 'credential-domain-admin': changeCredentialDomainAdmin(); break;
        case 'credential-profile': changeCredentialKind('snmp'); break;
        case 'risk-origin': {
          var chartId = node.dataset.chart, chart = riskCharts[chartId], chartBox = chart && el(chartId);
          if (!chartBox) break;
          chart.origin = node.value; chartBox.innerHTML = riskChartInner(chartId);
          var again = el(chartId + 'Origin'); if (again) again.focus();
          break;
        }
      }
    });
    bindTopology();
    el('modal').addEventListener('cancel', function (event) {
      if (!S.enabled) return;
      event.preventDefault(); closeDialog();
    });
    host.addEventListener('arkon:sessionexpired', function () { if (S.enabled && S.authenticated) sessionExpired().catch(function (error) { showError(error); }); });
    host.addEventListener('beforeunload', function () { host.clearTimeout(S.pollTimer); stopDiscovery(true); });
  }
  function caught(fn) { return function () { try { var result = fn.apply(null, arguments); if (result && typeof result.catch === 'function') result.catch(function (error) { showError(error, !!el('modal').open); }); return result; } catch (error) { showError(error, !!el('modal').open); } }; }
  function installGlobals() {
    host.navigate = caught(function (page) { return page === 'risk' ? navigate('findings', 'Kritik') : navigate(page); });
    host.openAudit = caught(openAuditDialog);
    host.startAudit = function () { var form = document.querySelector('[data-real-form="audit"]'); if (form) form.requestSubmit(); };
    host.pauseAudit = host.togglePause = caught(function () { var snapshot = S.snapshot || S.latest; return controlAudit(outcome(snapshot) === 'paused' ? 'resume' : 'pause'); });
    host.stopAudit = caught(function () { return controlAudit('stop'); });
    host.viewAuditRun = host.showAuditDetails = caught(function (id) { return viewAudit(id || S.activeId || S.selectedId || runId(S.audits[0])); });
    host.openAuditDevice = caught(openSnapshotDevice);
    host.openAuditFinding = caught(function (id) { return openFinding(id, S.snapshot && S.snapshot.auditId); });
    host.openFinding = caught(function (id) { var finding = typeof id === 'number' ? orderedFindings(S.findings)[id] : S.findings.find(function (f) { return f.id === id; }); if (finding) return openFinding(finding.id, finding.auditId); });
    host.showDeviceGroup = caught(async function (category) {
      await navigate('devices');
      if (S.authenticated && S.page === 'devices') { S.category = category || ''; preserveRender(); }
    });
    host.setDeviceCategory = function (category) { S.category = category || ''; preserveRender(); };
    host.filterRows = function (query) { S.query = String(query || ''); preserveRender(); };
    host.showLicense = showLicense; host.showHelp = showHelp; host.showNotifications = showNotifications; host.closeModal = closeDialog;
    host.exportCurrentAudit = host.exportData = host.generateReport = caught(showReportDialog);
    host.setReportType = function (type) { S.reportType = reportTypes.some(function (pair) { return pair[0] === type; }) ? type : 'technical'; if (S.page === 'reports') renderReports(); };
    host.recheckFinding = caught(function () { return openAuditDialog(); });
    host.recheckAudit = caught(function () { return openAuditDialog(S.snapshot && S.snapshot.scope); });
    host.setDomainAdmin = function () { notify('Domain Admin hisobi Sozlamalar → Hisoblar omborida ixtiyoriy qo‘shiladi; paroli standart holda faqat xotirada turadi.'); };
    host.renderHistory = function () { if (S.page === 'history') renderHistory(); };
    host.auditStatus = function () { return runNames[outcome(S.snapshot)] || 'Audit tanlanmagan'; };
    host.toggleAuditMenu = host.toggleAudit = caught(openAuditDialog);
  }

  function schedulePoll(delay) {
    host.clearTimeout(S.pollTimer);
    if (!S.enabled || !S.authenticated) return;
    S.pollTimer = host.setTimeout(poll, delay == null ? (S.activeId ? 700 : 8000) : delay);
  }
  async function poll() {
    if (!S.authenticated || S.pollBusy) { schedulePoll(); return; }
    S.pollBusy = true;
    try {
      if (S.activeId) {
        var activeId = S.activeId;
        var snapshot = prepareSnapshot(await api.get('/api/audits/' + enc(activeId)));
        if (!S.authenticated || S.activeId !== activeId) return;
        if (!snapshot) throw new Error('Audit holatini o‘qib bo‘lmadi.');
        S.latest = snapshot;
        if (S.selectedId === snapshot.auditId) S.snapshot = snapshot;
        var previousFindings = S.findings.filter(function (f) { return f.auditId === snapshot.auditId; });
        var findingsChanged = JSON.stringify(previousFindings) !== JSON.stringify(snapshot.findings);
        if (findingsChanged) S.findings = S.findings.filter(function (f) { return f.auditId !== snapshot.auditId; }).concat(snapshot.findings);
        var index = S.audits.findIndex(function (a) { return runId(a) === snapshot.auditId; }); if (index !== -1) S.audits[index] = snapshot;
        S.connected = true;
        if (S.page === 'audit' && S.snapshot) { host.ARKONAuditView.update(S.snapshot, auditOptions(S.snapshot)); applyRole(); }
        if (S.page === 'home') renderHome();
        if (S.page === 'history' || (S.page === 'findings' && findingsChanged)) preserveRender();
        if (!isActive(snapshot)) {
          announceFinished(snapshot);
          S.activeId = null; await refreshOverview();
          delete S.directionViews[String(snapshot.auditId)];
          if (S.page === 'directions' || S.page === 'compliance') loadDirections();
          if (S.page === 'audit') { host.ARKONAuditView.update(S.snapshot, auditOptions(S.snapshot)); applyRole(); }
          else if (['home', 'history', 'devices', 'findings', 'compliance', 'topology', 'directions'].includes(S.page)) preserveRender();
        }
      } else {
        await refreshOverview();
        if (['home', 'history', 'devices', 'findings'].includes(S.page) && !el('modal').open) preserveRender();
      }
      delete S.errors.connection; renderShell();
    } catch (error) {
      if (error.status !== 401) {
        var first = !S.errors.connection; S.errors.connection = error.message; S.connected = false; renderShell();
        if (first) notify(error.message + ' Natijalar avtomatik qayta so‘raladi.');
      }
    } finally { S.pollBusy = false; schedulePoll(S.connected ? undefined : 3000); }
  }

  function clearBootMask() {
    var mask = el('arkon-boot-mask'); if (mask) mask.remove();
    var guard = el('runtimeBoot'); if (guard) guard.remove();
    document.body.classList.remove('runtime-initializing');
  }
  function detectFlexGap() {
    var test = document.createElement('div');
    test.style.cssText = 'position:absolute;left:-9999px;top:-9999px;visibility:hidden;display:flex;flex-direction:column;row-gap:1px;';
    for (var i = 0; i < 2; i += 1) { var child = document.createElement('div'); child.style.cssText = 'height:1px;min-height:1px;margin:0;padding:0;'; test.appendChild(child); }
    document.body.appendChild(test);
    document.body.classList.toggle('runtime-gap-fallback', test.offsetHeight !== 3);
    test.remove();
  }
  function bootGuard(error) {
    document.body.classList.add('runtime-initializing');
    var guard = el('runtimeBoot');
    if (!guard) { guard = document.createElement('section'); guard.id = 'runtimeBoot'; guard.className = 'runtime-boot'; document.body.appendChild(guard); }
    guard.innerHTML = '<div><span class="runtime-boot-title">ARKON Desktop</span><h1>' + (error ? 'Mahalliy xizmatga ulanib bo‘lmadi' : 'Mahalliy xizmatga ulanish') + '</h1><p>' + esc(error ? error.message : 'Sessiya va saqlangan audit holati tekshirilmoqda…') + '</p>' + (error ? '<button id="runtimeRetry" class="primary" type="button">Qayta ulanish</button>' : '<div class="runtime-loading-line" aria-label="Yuklanmoqda"></div>') + '</div>';
    if (error) { var mask = el('arkon-boot-mask'); if (mask) mask.remove(); el('runtimeRetry').onclick = initialize; }
  }
  async function initialize() {
    if (S.bootBusy || S.enabled || !/^https?:$/.test(host.location.protocol)) return;
    S.bootBusy = true;
    var required = host.ARKON_LOCAL_REQUIRED === true;
    if (required) bootGuard();
    try {
      var boot = await api.bootstrap();
      S.enabled = true; document.body.classList.add('real-runtime'); detectFlexGap(); installGlobals(); bindEvents();
      applyBootstrap(boot); renderHome();
      if (S.authenticated) {
        await refreshOverview(); renderCurrent(); el('stage').inert = false;
        clearBootMask(); schedulePoll();
      } else { clearBootMask(); showAuth(); }
    } catch (error) {
      S.bootError = error.message;
      if (required) bootGuard(error);
      else clearBootMask();
    } finally { S.bootBusy = false; }
  }
  host.ARKONDesktop = Object.freeze({
    getState: function () { return JSON.parse(JSON.stringify({enabled: S.enabled, connected: S.connected, authenticated: S.authenticated, setupRequired: S.setupRequired, user: S.user, version: S.version, page: S.page, activeId: S.activeId, selectedId: S.selectedId, snapshot: S.snapshot, latest: S.latest, audits: S.audits, inventory: S.inventory, findings: S.findings, settings: S.settings, capabilities: S.capabilities, errors: S.errors, bootError: S.bootError, lastRefresh: S.lastRefresh})); },
    refresh: caught(refreshAction),
    navigate: caught(navigate),
    viewAudit: caught(viewAudit),
    initialize: initialize
  });
  function start() { startLanguage(); initialize(); }
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', start, {once: true}); else start();
})(window);
