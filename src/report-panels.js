/* ARKON Desktop: markup and form logic of the Reports page and the normative documents (REP-01 ... REP-20).
 *
 * Pure functions: they take plain data (the answers of the local API) and the small helper set of desktop-runtime.js
 * (esc, field, input, select, ...) and return HTML text or plain objects. There is no DOM access, no network and no timer here;
 * desktop-runtime.js loads the data, binds the events and does the calls. tests/report-panels.test.mjs covers this file.
 * Written in the same plain ES5 style as the rest of the interface code. Nothing here invents a number: every figure is shown as the server returned it. */
(function (root) {
  'use strict';

  var STATE_ORDER = ['compliant', 'finding', 'not_checked', 'not_applicable'];
  var STATE_LABELS = {compliant: 'Mos', finding: 'Zid', not_checked: 'Tekshirilmagan', not_applicable: 'Tatbiq etilmaydi'};
  var STATE_BADGE = {compliant: 'complete', finding: 'paused', not_checked: 'stopped', not_applicable: 'stopped'};
  var STATE_HELP = {compliant: 'Bog‘langan barcha tekshiruvlar o‘tdi.', finding: 'Kamida bitta bog‘langan tekshiruv kamchilik topdi.',
                    not_checked: 'Natija noma’lum: tekshiruv bajarilmagan, ruxsat yo‘q, dalil to‘liq emas yoki band hech narsaga bog‘lanmagan. «Mos» deb sanalmaydi.',
                    not_applicable: 'Tashkilot bu bandni o‘ziga tegishli emas deb belgilagan.'};
  var JOB_BADGE = {running: 'running', ok: 'complete', partial: 'paused', failed: 'paused', disabled: 'stopped', none: 'stopped'};
  var PREVIEW_MARKING = '__template__';

  function arr(value) { return Array.isArray(value) ? value : []; }
  function dateTime(value) { return value ? String(value).slice(0, 16).replace('T', ' ') : '—'; }
  function dateOnly(value) { return value ? String(value).slice(0, 10) : '—'; }
  function short(hash) { return hash ? String(hash).slice(0, 12) : '—'; }
  function size(bytes) {
    if (typeof bytes !== 'number' || !isFinite(bytes)) return '—';
    return bytes >= 1048576 ? (bytes / 1048576).toFixed(1) + ' MB' : bytes >= 1024 ? Math.round(bytes / 1024) + ' KB' : bytes + ' bayt';
  }

  // ---- pure logic (no markup) -------------------------------------------------------------------------------------------

  /** The content sections of a report as the constructor shows them: ``[{key, label, on}]`` in the order they will have.
   *  Without a choice of the operator the usual set of the type comes first (on), the rest follows (off). */
  function sectionRows(catalogue, type, custom) {
    var labels = {}, all = [];
    arr(catalogue && catalogue.content).forEach(function (item) { labels[item.key] = item.label; all.push(item.key); });
    var usual = arr(catalogue && catalogue.typeSections && catalogue.typeSections[type]).filter(function (key) { return labels[key]; });
    var order, on = {};
    if (custom && Array.isArray(custom.order)) {
      order = custom.order.filter(function (key) { return labels[key]; });
      all.forEach(function (key) { if (order.indexOf(key) === -1) order.push(key); });
      order.forEach(function (key) { on[key] = !!(custom.on && custom.on[key]); });
    } else {
      order = usual.concat(all.filter(function (key) { return usual.indexOf(key) === -1; }));
      order.forEach(function (key) { on[key] = usual.indexOf(key) !== -1; });
    }
    return order.map(function (key) { return {key: key, label: labels[key], on: on[key] === true}; });
  }

  function customOf(rows) {
    var on = {};
    rows.forEach(function (row) { on[row.key] = row.on; });
    return {order: rows.map(function (row) { return row.key; }), on: on};
  }

  /** Move one section up (-1) or down (+1); a section at the edge stays. */
  function moveSection(rows, key, delta) {
    var order = rows.map(function (row) { return row.key; }), at = order.indexOf(key), to = at + delta;
    if (at === -1 || to < 0 || to >= order.length) return customOf(rows);
    var item = rows.splice(at, 1)[0];
    rows.splice(to, 0, item);
    return customOf(rows);
  }

  function setSection(rows, key, on) {
    return customOf(rows.map(function (row) { return {key: row.key, label: row.label, on: row.key === key ? on === true : row.on}; }));
  }

  /** The query of the download request from the report options kept by the page. ``sections`` is sent only when the choice differs from the usual set of the type. */
  function reportParams(opts, catalogue) {
    var type = opts.type || 'technical', params = {format: opts.format || 'pdf', type: type};
    if (opts.compareId) params.compareId = opts.compareId;
    if (opts.language) params.language = String(opts.language);  // REP-10: the language of this export; without it the template's default language applies
    var rows = sectionRows(catalogue, type, opts.custom);
    var chosen = rows.filter(function (row) { return row.on; }).map(function (row) { return row.key; });
    var usual = arr(catalogue && catalogue.typeSections && catalogue.typeSections[type]);
    if (type !== 'risk_register' && opts.custom && chosen.join(',') !== usual.join(',')) params.sections = chosen.join(',');
    if (opts.marking !== undefined && opts.marking !== PREVIEW_MARKING) { params.marking = opts.marking; params.notice = opts.notice || ''; }
    else if (opts.notice) { params.marking = (opts.templateMarking || ''); params.notice = opts.notice; }
    var mask = opts.mask || {}, masked = ['ip', 'hostname', 'username'].filter(function (key) { return mask[key] === true; });
    params.mask = masked.join(',');
    if (opts.complianceVersion) params.complianceVersion = String(opts.complianceVersion);
    return params;
  }

  function queryString(params) {
    return Object.keys(params).map(function (key) { return encodeURIComponent(key) + '=' + encodeURIComponent(params[key]); }).join('&');
  }

  function initialOptions(template) {
    var mask = template && template.masking || {};
    return {marking: PREVIEW_MARKING, notice: '', templateMarking: template && template.confidentiality && template.confidentiality.marking || '',
            mask: {ip: mask.ip === true, hostname: mask.hostname === true, username: mask.username === true}, custom: null, complianceVersion: ''};
  }

  /** Counts of the four states from a normative result (zeros when the result has no summary: the page then says the catalogue was not evaluated). */
  function stateCounts(result) {
    var by = result && result.summary && result.summary.byState;
    if (!by) return null;
    var counts = {};
    STATE_ORDER.forEach(function (key) { counts[key] = typeof by[key] === 'number' ? by[key] : 0; });
    return counts;
  }

  function percentText(value) { return typeof value === 'number' ? value + '%' : '—'; }

  // ---- markup -----------------------------------------------------------------------------------------------------------

  function create(h) {
    var esc = h.esc;
    // ``context`` names the meaning of an Uzbek word that has two (``Tasdiqlangan`` is "approved" for a report copy, "confirmed" for evidence): src/i18n.js
    function badge(kind, text, context) { return '<span class="status-badge ' + esc(kind) + '"' + (context ? ' data-i18n-ctx="' + esc(context) + '"' : '') + '>' + esc(text) + '</span>'; }
    function check(name, label, checked, extra, hint) {
      return '<label class="runtime-check"><input type="checkbox" name="' + esc(name) + '"' + (checked ? ' checked' : '') + (extra || '') + '><span>' + esc(label) + (hint ? '<small>' + esc(hint) + '</small>' : '') + '</span></label>';
    }
    function note(text) { return '<p class="runtime-muted">' + esc(text) + '</p>'; }
    function actions(list) { return '<div class="buttons">' + list.join('') + '</div>'; }

    // REP-11, 17: the options of one report ---------------------------------------------------------------------------------
    function optionsPanel(model) {
      var catalogue = model.catalogue || {}, opts = model.opts, rows = sectionRows(catalogue, model.type, opts.custom);
      var markings = [[PREVIEW_MARKING, 'Shablondagi belgi' + (opts.templateMarking ? ' («' + opts.templateMarking + '»)' : ' (belgi yo‘q)')], ['', 'Belgisiz']].concat(arr(catalogue.markings).map(function (item) { return [item, item]; }));
      var mandatory = arr(catalogue.mandatory).map(function (item) {
        return '<li class="runtime-locked">' + check('locked-' + item.key, item.label, true, ' disabled', 'Majburiy: hisobotdan olib tashlab bo‘lmaydi') + '</li>';
      }).join('');
      var content = model.type === 'risk_register'
        ? note('Xavf registri hisoboti o‘zining qat’iy tuzilishiga ega; bu turda bo‘limlarni tanlab bo‘lmaydi.')
        : '<ol class="runtime-section-list">' + rows.map(function (row, index) {
          return '<li class="runtime-section-item">' + check('section-' + row.key, row.label, row.on, ' data-real-change="report-section" data-key="' + esc(row.key) + '"') +
            '<span class="runtime-section-move">' + h.button('Yuqoriga', 'report-section-up', h.attr('key', row.key) + h.attr('focus-key', 'sec-up-' + row.key) + (index === 0 ? ' disabled' : '') + ' aria-label="' + esc(row.label + ' bo‘limini yuqoriga ko‘chirish') + '"', 'text-button') +
            h.button('Pastga', 'report-section-down', h.attr('key', row.key) + h.attr('focus-key', 'sec-down-' + row.key) + (index === rows.length - 1 ? ' disabled' : '') + ' aria-label="' + esc(row.label + ' bo‘limini pastga ko‘chirish') + '"', 'text-button') + '</span></li>';
        }).join('') + '</ol>' + (opts.custom ? actions([h.button('Bu tur uchun odatdagi tartibga qaytish', 'report-sections-reset', '', 'text-button')]) : '');
      var versions = arr(model.versions);
      var versionField = versions.length ? h.field('Normativ katalog versiyasi', 'reportComplianceVersion', h.select('reportComplianceVersion', [['', 'Audit baholangan versiya (odatda)']].concat(versions.map(function (item) { return [String(item.version), 'v' + item.version + ' · ' + dateOnly(item.savedAt || item.createdAt || item.at)]; })), String(opts.complianceVersion || ''), ' data-real-change="report-opt" data-opt="complianceVersion"'), 'Muvofiqlik qismi shu versiya bo‘yicha qayta hisoblanadi; saqlangan audit o‘zgarmaydi.') : '';
      return '<details class="runtime-details" id="reportOptions"' + (model.open ? ' open' : '') + '><summary>Qo‘shimcha sozlamalar: bo‘limlar, maxfiylik belgisi, niqoblash</summary>' +
        h.group('Bo‘limlar va tartib', '<p class="runtime-muted">Hisobotga kiradigan bo‘limlarni va ularning tartibini tanlang. Quyidagi besh bo‘lim har doim hisobotda bo‘ladi.</p><ul class="runtime-check-grid runtime-locked-list">' + mandatory + '</ul>' + content) +
        h.group('Maxfiylik belgisi', '<div class="runtime-form-grid">' + h.field('Belgi', 'reportMarking', h.select('reportMarking', markings, opts.marking, ' data-real-change="report-opt" data-opt="marking"'), 'Belgi hisobotning har bir sahifasida yoki sarlavhasida chiqadi.') +
          h.field('Izoh', 'reportNotice', h.input('reportNotice', opts.notice || '', ' maxlength="' + esc(catalogue.noticeMax || 300) + '" data-real-change="report-opt" data-opt="notice" placeholder="Masalan: Faqat ichki foydalanish uchun"')) + '</div>' + versionField) +
        h.group('Niqoblash', '<p class="runtime-muted">Tanlangan ma’lumotlar hisobotda taxallus bilan almashtiriladi (IP-001, HOST-001, USER-001). Hisob parollari va kalitlar hisobotga hech qachon kiritilmaydi.</p><div class="runtime-check-grid">' +
          arr(catalogue.masking).map(function (item) { return check('mask-' + item.key, item.label, opts.mask && opts.mask[item.key] === true, ' data-real-change="report-mask" data-key="' + esc(item.key) + '"'); }).join('') + '</div>' +
          note('Niqoblash audit maydonlari va IPv4 shakli bo‘yicha ishlaydi: erkin matn ichidagi boshqa nomlar topilmasligi mumkin. Tashqariga berishdan oldin hisobotni ko‘zdan kechiring.')) + '</details>';
    }

    // REP-01: the automatic report ------------------------------------------------------------------------------------------
    function jobPanel(job, model) {
      if (!job) return '';
      var items = arr(job.items), tone = JOB_BADGE[job.state] || 'stopped';
      var typeLabel = {}; arr(model.catalogue && model.catalogue.types).forEach(function (item) { typeLabel[item.key] = item.label; });
      var rows = items.map(function (item) {
        return [esc(typeLabel[item.type] || item.type), esc(String(item.format || '').toUpperCase()), badge(item.state === 'ok' ? 'complete' : item.state === 'skipped' ? 'stopped' : 'paused', item.state === 'ok' ? 'Tayyor' : item.state === 'skipped' ? 'O‘tkazib yuborildi' : 'Bajarilmadi'),
                item.version ? 'v' + esc(item.version) : '—', esc(item.error || '—')];
      });
      var running = job.state === 'running';
      return '<section class="panel" id="reportJob"><div class="runtime-section-head"><div><h2>Avtomatik hisobot</h2><p>Audit tugagach (yakunlangan, to‘xtatilgan yoki xatolik bilan) shablondagi hisobotlar to‘plami shu kompyuterda avtomatik tayyorlanadi va xeshi bilan saqlanadi.</p></div>' +
        '<div class="runtime-head-actions">' + badge(tone, job.stateLabel || job.state) + (model.canRun && !running ? h.button('To‘plamni qayta tayyorlash', 'report-set', '', '') : '') + h.button(h.glyph('refresh') + 'Yangilash', 'report-refresh', '', '') + '</div></div>' +
        (job.note ? h.banner(job.note, job.state === 'failed' || job.state === 'partial' ? 'warn' : '') : '') +
        (rows.length ? h.table(['Hisobot turi', 'Format', 'Holat', 'Versiya', 'Izoh'], rows, '') : '') +
        (job.state === 'none' ? note('Bu audit uchun avtomatik hisobot hali tayyorlanmagan (u audit tugaganda tayyorlanadi).') : '') +
        (job.finishedAt ? note('Tugagan vaqt: ' + dateTime(job.finishedAt) + (job.trigger === 'manual' ? ' · qo‘lda ishga tushirilgan' : '')) : '') + '</section>';
    }

    // REP-16, 20: stored copies, approval -----------------------------------------------------------------------------------
    function signatureBadge(item) {
      return item.signature === 'signed' ? badge('complete', 'Imzolangan') : badge('stopped', 'Imzolanmagan');
    }
    function approvalCell(item) {
      if (!item.approved) return badge('stopped', 'Tasdiqlanmagan', 'approval');
      var a = item.approval || {};
      return badge('complete', 'Tasdiqlangan', 'approval') + '<small class="runtime-cell-note">' + esc((a.by || '—') + ' · ' + dateTime(a.at)) + '</small>';
    }
    function copiesPanel(data, model) {
      if (!data) return '<section class="panel"><h2>Saqlangan hisobotlar</h2>' + note('Yuklanmoqda…') + '</section>';
      var items = arr(data.items), typeLabel = {};
      arr(model.catalogue && model.catalogue.types).forEach(function (item) { typeLabel[item.key] = item.label; });
      var rows = items.map(function (item) {
        var masking = item.masking || {}, masked = ['ip', 'hostname', 'username'].filter(function (key) { return masking[key]; });
        return ['<strong>' + esc(item.typeLabel || typeLabel[item.type] || item.type) + '</strong><small class="runtime-cell-note">' + esc(String(item.format || '').toUpperCase()) + ' · v' + esc(item.version) + ' · ' + esc(size(item.file && item.file.size)) + '</small>',
                esc(dateTime(item.generatedAt)) + '<small class="runtime-cell-note">' + esc(item.generatedBy || '—') + (item.trigger === 'auto' ? ' · avtomatik' : '') + '</small>',
                '<code class="mono" title="' + esc(item.file && item.file.sha256 || '') + '">' + esc(short(item.file && item.file.sha256)) + '</code>' +
                  (item.confidentiality && item.confidentiality.marking ? '<small class="runtime-cell-note">Belgi: ' + esc(item.confidentiality.marking) + '</small>' : '') + (masked.length ? '<small class="runtime-cell-note">Niqoblangan: ' + esc(masked.join(', ')) + '</small>' : ''),
                signatureBadge(item), approvalCell(item),
                '<div class="runtime-row-actions">' + h.button('Yuklab olish', 'copy-download', h.attr('id', item.id), 'text-button') + h.button('Paket (ZIP)', 'copy-package', h.attr('id', item.id), 'text-button') + h.button('Tekshirish', 'copy-verify', h.attr('id', item.id), 'text-button') +
                  (model.canApprove ? (item.approved ? h.button('Tasdiqni bekor qilish', 'copy-revoke', h.attr('id', item.id), 'text-button runtime-danger-text') : h.button('Tasdiqlash', 'copy-approve', h.attr('id', item.id), 'text-button')) : '') + '</div>'];
      });
      var storage = data.storage || {};
      return '<section class="panel" id="reportCopies"><div class="runtime-section-head"><div><h2>Saqlangan hisobotlar</h2><p>Har bir yaratilgan hisobot o‘zgarmas versiya sifatida saqlanadi. Qayta yaratish yangi versiya beradi; eskisi o‘zgarmaydi.</p></div></div>' +
        h.table(['Hisobot', 'Yaratilgan', 'SHA-256', 'Imzo', 'Tasdiq', ''], rows, 'Bu audit uchun saqlangan hisobot yo‘q. Yuqoridagi tugma bilan hisobot yarating.') +
        (storage.bytes != null ? note('Hisobotlar uchun band joy: ' + size(storage.bytes) + (storage.limitBytes ? ' / ' + size(storage.limitBytes) : '') + '. Joy tugasa yangi hisobot rad etiladi va sababi yoziladi.') : '') + '</section>';
    }

    function verifyView(result) {
      var checks = arr(result && result.checks);
      var signature = result && result.signature, label = {valid: 'Imzo to‘g‘ri', invalid: 'Imzo YAROQSIZ', not_signed: 'Imzolanmagan'}[signature] || '—';
      return '<p>' + (result && result.valid ? badge('complete', 'Yaxlitlik tasdiqlandi') : badge('paused', 'Yaxlitlik tasdiqlanmadi')) + ' ' + badge(signature === 'valid' ? 'complete' : signature === 'invalid' ? 'paused' : 'stopped', label) + '</p>' +
        '<ul class="runtime-list">' + checks.map(function (item) { return '<li>' + esc((item.name === 'signature' && signature === 'not_signed' ? 'Imzo holati: ' : item.ok ? 'O‘tdi: ' : 'O‘tmadi: ') + (item.text || item.name)) + '</li>'; }).join('') + '</ul>' +
        (signature === 'not_signed' ? note('Bu hisobot imzolanmagan: xesh faqat fayl o‘zgarmaganini ko‘rsatadi, muallifni isbotlamaydi.') : '') +
        (signature === 'valid' ? note('Imzo faqat shu ARKON o‘rnatilmasining kaliti bilan tuzilganini ko‘rsatadi; bu sertifikat emas.') : '');
    }

    function approveForm(item) {
      return '<p>«' + esc(item.typeLabel || item.type) + ' · ' + esc(String(item.format || '').toUpperCase()) + ' · v' + esc(item.version) + '» hisoboti tasdiqlanadi. Tasdiq faylning SHA-256 qiymatiga bog‘lanadi va hisobotni o‘zgartirmaydi.</p>' +
        '<form data-real-form="copy-approve"' + h.attr('id', item.id) + '>' + h.field('Izoh · ixtiyoriy', 'approveComment', h.textarea('approveComment', '', ' rows="2" maxlength="300"'), 'Ko‘pi bilan 300 belgi.') + h.formError() + h.formButtons('Tasdiqlash') + '</form>';
    }
    function revokeForm(item) {
      return '<p>Tasdiq bekor qilinadi; yozuv tarixda qoladi. Hisobot faylining o‘zi o‘zgarmaydi.</p><form data-real-form="copy-revoke"' + h.attr('id', item.id) + '>' +
        h.field('Bekor qilish sababi', 'revokeReason', h.textarea('revokeReason', '', ' rows="2" required minlength="5" maxlength="300"'), '5–300 belgi.') + h.formError() + h.formButtons('Tasdiqni bekor qilish', true, true) + '</form>';
    }

    // REP-20: approval and export history -----------------------------------------------------------------------------------
    // The channel codes the server writes into the export history; any other value is shown as unknown, never as the raw code.
    var EXPORT_CHANNELS = {direct: 'To‘g‘ridan-to‘g‘ri yuklab olish', download: 'Yuklab olish', 'package': 'Paket (ZIP)'};
    function exportChannelLabel(channel) { return typeof channel === 'string' && Object.prototype.hasOwnProperty.call(EXPORT_CHANNELS, channel) ? EXPORT_CHANNELS[channel] : 'Noma’lum yo‘l'; }
    function historyPanel(history, model) {
      if (!history) return '';
      var approvals = arr(history.approvals), exports_ = arr(history.exports), typeLabel = {};
      arr(model && model.catalogue && model.catalogue.types).forEach(function (item) { typeLabel[item.key] = item.label; });
      function copyName(item) { return (typeLabel[item.type] || item.type || '') + ' · ' + String(item.format || '').toUpperCase() + ' · v' + (item.version || '?'); }
      var approvalRows = approvals.map(function (item) {
        return [item.kind === 'revocation' ? badge('paused', 'Bekor qilingan') : badge('complete', 'Tasdiqlangan', 'approval'), esc(copyName(item)), esc(item.by || '—'), esc(dateTime(item.at)),
                esc(item.comment || item.reason || '—'), '<code class="mono">' + esc(short(item.sha256)) + '</code>'];
      });
      var exportRows = exports_.slice(0, 100).map(function (item) {
        return [esc(dateTime(item.at)), esc(item.by || '—'), esc(copyName(item)), esc(exportChannelLabel(item.channel)),
                item.approvedAtExport ? badge('complete', 'Tasdiqlangan', 'approval') : badge('stopped', 'Tasdiqlanmagan', 'approval'), '<code class="mono">' + esc(short(item.sha256)) + '</code>'];
      });
      return '<section class="panel" id="reportHistory"><div class="runtime-section-head"><div><h2>Tasdiq va eksport tarixi</h2><p>Kim qaysi versiyani qachon tasdiqlagan va hisobotlar qaysi yo‘l bilan chiqarilgan. Har bir eksport amallar jurnaliga ham yoziladi.</p></div></div>' +
        '<h3>Tasdiqlar</h3>' + h.table(['Holat', 'Hisobot', 'Kim', 'Qachon', 'Izoh', 'SHA-256'], approvalRows, 'Hali hech bir hisobot tasdiqlanmagan.') +
        '<h3>Eksportlar</h3>' + h.table(['Qachon', 'Kim', 'Hisobot', 'Yo‘l', 'Tasdiq holati', 'SHA-256'], exportRows, 'Bu auditning hisobotlari hali chiqarilmagan.') +
        (exports_.length > 100 ? note('Eng so‘nggi 100 ta eksport ko‘rsatildi; to‘liq ro‘yxat amallar jurnalida.') : '') + '</section>';
    }

    // REP-17: the optional signing key --------------------------------------------------------------------------------------
    function signingPanel(state, admin) {
      var configured = state && state.configured;
      return '<section class="panel" id="reportSigning"><div class="runtime-section-head"><div><h2>Elektron imzo kaliti</h2><p>Ixtiyoriy. Kalit sozlangan bo‘lsa, hisobotlarning yaxlitlik ko‘rsatmasi shu kompyuterdagi kalit bilan imzolanadi.</p></div>' +
        '<div class="runtime-head-actions">' + badge(configured ? 'complete' : 'stopped', configured ? 'Sozlangan' : 'Sozlanmagan') + '</div></div>' +
        (configured ? '<dl class="runtime-kv"><div><dt>Algoritm</dt><dd>' + esc(state.algorithm || '—') + '</dd></div><div><dt>Barmoq izi (SHA-256)</dt><dd class="mono">' + esc(state.fingerprint || '—') + '</dd></div><div><dt>Yaratilgan</dt><dd>' + esc(dateTime(state.createdAt)) + ' · ' + esc(state.createdBy || '—') + '</dd></div></dl>' :
          h.banner(state && state.reason || 'Imzo kaliti sozlanmagan: hisobotlar «Imzolanmagan» deb belgilanadi.')) +
        note('Imzo sertifikat emas va muallifning shaxsini tasdiqlamaydi: u faqat hisobot shu ARKON o‘rnatilmasining kaliti bilan tuzilganini ko‘rsatadi. Maxfiy kalit hech qachon ko‘rsatilmaydi va hisobotga kirmaydi.') +
        (admin ? actions(configured ? [h.button('Kalitni o‘chirish', 'signing-remove', '', 'text-button runtime-danger-text')] : [h.button('Imzo kalitini yaratish', 'signing-generate', '', 'primary')]) : (configured ? '' : note('Kalitni administrator sozlaydi.'))) + '</section>';
    }

    // REP-05, 15: the compliance of one audit, four states, coverage and compliance apart -----------------------------------
    function complianceView(result, model) {
      if (!result || !result.summary) {
        return '<section class="panel"><div class="runtime-section-head"><div><h2>Normativ hujjatlar bo‘yicha muvofiqlik</h2></div></div>' + h.banner('Bu audit normativ katalog bo‘yicha baholanmagan yoki katalogda bandlar yo‘q. Muvofiqlik foizi hisoblanmaydi; qamrov va muvofiqlik alohida ko‘rsatiladi.') + '</section>';
      }
      var counts = stateCounts(result), summary = result.summary;
      var stats = '<div class="runtime-stat-row">' + STATE_ORDER.map(function (key) { return '<div><span>' + esc(STATE_LABELS[key]) + '</span><strong>' + esc(counts[key]) + '</strong></div>'; }).join('') + '</div>';
      var split = '<dl class="runtime-kv"><div><dt>Normativ qamrov (natijasi aniq / tatbiq etiladigan bandlar)</dt><dd>' + esc(percentText(summary.coveragePercent)) + ' · ' + esc(summary.known) + ' / ' + esc(summary.applicable) + '</dd></div>' +
        '<div><dt>Muvofiqlik (mos / natijasi aniq bandlar)</dt><dd>' + esc(percentText(summary.compliancePercent)) + '</dd></div>' +
        '<div><dt>Noma’lum bandlar</dt><dd>' + esc(summary.unknown) + ' ta · «Mos» deb sanalmaydi</dd></div>' +
        '<div><dt>Avtomatik / qo‘lda baholangan</dt><dd>' + esc(summary.automatic && summary.automatic.total) + ' / ' + esc(summary.manual && summary.manual.total) + '</dd></div></dl>';
      var docRows = arr(summary.documents).map(function (item) {
        var by = item.byState || {};
        return ['<strong>' + esc(item.name || item.id) + '</strong><small class="runtime-cell-note">' + esc([item.number, item.version].filter(Boolean).join(' · ') || item.id || 'Hujjatsiz') + '</small>', esc(by.compliant || 0), esc(by.finding || 0), esc(by.not_checked || 0),
                esc(by.not_applicable || 0), esc(percentText(item.coveragePercent)), esc(percentText(item.compliancePercent))];
      });
      var reqRows = arr(result.requirements).map(function (item) {
        return ['<strong>' + esc(item.id) + '</strong><small class="runtime-cell-note">' + esc(item.title) + '</small>', esc([item.documentName || item.documentId, item.clause].filter(Boolean).join(' · ') || '—'),
                badge(STATE_BADGE[item.status] || 'stopped', item.stateLabel || STATE_LABELS[item.status] || item.status) + '<small class="runtime-cell-note">' + esc(item.origin === 'manual' ? 'Qo‘lda baho' : 'Tekshiruv natijasi bo‘yicha') + '</small>', esc(item.reason || '—')];
      });
      var versionSelect = arr(model && model.versions).length ? '<div class="runtime-toolbar">' + h.field('Katalog versiyasi', 'complianceVersion', h.select('complianceVersion', [['', 'Audit baholangan versiya']].concat(arr(model.versions).map(function (item) { return [String(item.version), 'v' + item.version + ' · ' + dateOnly(item.savedAt || item.createdAt || item.at)]; })), String(model.chosen || ''), ' data-real-change="compliance-version"'), 'Tanlangan versiya bo‘yicha qayta hisoblanadi; saqlangan natija o‘zgarmaydi.') + '</div>' : '';
      return '<section class="panel"><div class="runtime-section-head"><div><h2>Normativ hujjatlar bo‘yicha muvofiqlik</h2><p>Katalog versiyasi ' + esc(result.version || '—') + (result.sha256 ? ' · SHA-256 ' + esc(short(result.sha256)) : '') + (result.recomputed ? ' · qayta hisoblangan ko‘rinish' : '') + '</p></div></div>' + versionSelect +
        '<p class="runtime-muted">' + STATE_ORDER.map(function (key) { return '<strong>' + esc(STATE_LABELS[key]) + '</strong> — ' + esc(STATE_HELP[key]); }).join(' ') + '</p>' + stats + split +
        h.banner(result.note || 'Bu rasmiy ekspertiza yoki sertifikatlash xulosasi emas.') +
        '<h3>Hujjatlar bo‘yicha</h3>' + h.table(['Hujjat', 'Mos', 'Zid', 'Tekshirilmagan', 'Tatbiq etilmaydi', 'Qamrov', 'Muvofiqlik'], docRows, 'Katalogda normativ hujjat kiritilmagan: bandlar hujjatsiz hisoblanadi.') +
        '<h3>Bandlar</h3>' + h.table(['Band', 'Hujjat · band raqami', 'Holat', 'Sabab'], reqRows, 'Katalogda band yo‘q.') + '</section>';
    }

    // REP-13, 14: the normative document constructor ------------------------------------------------------------------------
    function documentsPanel(compliance, admin) {
      var documents = arr(compliance && compliance.documents);
      var rows = documents.map(function (item) {
        var clauses = arr(compliance.requirements).filter(function (requirement) { return (requirement.documentId || requirement.document) === item.id; }).length;
        return ['<strong>' + esc(item.name) + '</strong><small class="runtime-cell-note">' + esc(item.id) + '</small>', esc([item.number, item.version].filter(Boolean).join(' · ') || '—'), esc(item.date || '—'), esc(item.scope || '—'), esc(clauses),
                admin ? h.button('Tahrirlash', 'document-edit', h.attr('id', item.id), 'text-button') + h.button('O‘chirish', 'document-delete', h.attr('id', item.id), 'text-button runtime-danger-text') : '—'];
      });
      return '<section class="panel"><div class="runtime-section-head"><div><h2>Normativ hujjatlar</h2><p>Tashkilot amal qiladigan hujjatlar (nomi, raqami, sanasi, tahriri, amal doirasi). Bandlar shu hujjatlarga bog‘lanadi; hisobot va muvofiqlik hujjatlar kesimida chiqadi.</p></div>' +
        (admin ? '<div class="runtime-head-actions">' + h.button(h.glyph('plus') + 'Hujjat qo‘shish', 'document-new', '', 'primary') + '</div>' : '') + '</div>' +
        h.table(['Hujjat', 'Raqam · tahrir', 'Sana', 'Amal doirasi', 'Bandlar', ''], rows, 'Normativ hujjat kiritilmagan. «Hujjat qo‘shish» tugmasi bilan birinchisini kiriting.') + '</section>';
    }
    function documentForm(current) {
      current = current || {};
      return '<p>Hujjat — masalan, ichki siyosat, standart yoki me’yoriy akt. Keyin uning bandlarini kiritib, tekshiruvlarga bog‘laysiz.</p><form data-real-form="document"' + (current.id ? h.attr('editing', current.id) : '') + '>' +
        h.field('Hujjat belgisi (ID)', 'docId', h.input('docId', current.id || '', ' required maxlength="64" pattern="[A-Za-z0-9._:\\- ]{1,64}"' + (current.id ? ' readonly' : ' autofocus') + ' placeholder="Masalan: IB-SIYOSAT"'), current.id ? 'Belgini o‘zgartirib bo‘lmaydi.' : 'Lotin harflari, raqam va . _ : - belgilari.') +
        h.field('Hujjat nomi', 'docName', h.input('docName', current.name || '', ' required maxlength="300"' + (current.id ? ' autofocus' : ''))) +
        '<div class="runtime-form-grid">' + h.field('Raqami · ixtiyoriy', 'docNumber', h.input('docNumber', current.number || '', ' maxlength="100"')) +
        h.field('Sanasi · ixtiyoriy', 'docDate', h.input('docDate', current.date || '', ' type="date"')) +
        h.field('Tahriri (versiyasi) · ixtiyoriy', 'docVersion', h.input('docVersion', current.version || '', ' maxlength="60"')) +
        h.field('Chiqargan tashkilot · ixtiyoriy', 'docIssuer', h.input('docIssuer', current.issuer || '', ' maxlength="200"')) + '</div>' +
        h.field('Amal doirasi · ixtiyoriy', 'docScope', h.textarea('docScope', current.scope || '', ' rows="2" maxlength="2000"'), 'Hujjat kimga va nimaga tegishli.') + h.formError() + h.formButtons('Saqlash') + '</form>';
    }
    function collectDocument(values) {
      var result = {id: String(values.docId || '').trim(), name: String(values.docName || '').trim()};
      [['number', 'docNumber'], ['date', 'docDate'], ['version', 'docVersion'], ['issuer', 'docIssuer'], ['scope', 'docScope']].forEach(function (pair) {
        var text = String(values[pair[1]] || '').trim();
        if (text) result[pair[0]] = text;
      });
      return result;
    }
    /** The extra fields of the clause form: its document, clause number, how it is judged and when it does not apply. */
    function requirementFields(current, documents) {
      current = current || {};
      var automation = current.automation === 'manual' ? 'manual' : 'auto', manual = current.manual || {};
      var rows = [['', 'Hujjatsiz band']].concat(arr(documents).map(function (item) { return [item.id, item.name + ' (' + item.id + ')']; }));
      return '<div class="runtime-form-grid">' + h.field('Normativ hujjat · ixtiyoriy', 'reqDocument', h.select('reqDocument', rows, current.documentId || current.document || '')) +
        h.field('Hujjatdagi band raqami · ixtiyoriy', 'reqClause', h.input('reqClause', current.clause || '', ' maxlength="60" placeholder="Masalan: 4.2.1"')) + '</div>' +
        h.field('Qanday baholanadi', 'reqAutomation', h.select('reqAutomation', [['auto', 'Avtomatik: bog‘langan tekshiruvlar natijasi bo‘yicha'], ['manual', 'Qo‘lda: mutaxassis bahosi (tekshiruv bog‘lanmaydi)']], automation, ' data-real-change="requirement-automation"'),
          'Qo‘lda baho muallifi va vaqti server tomonidan yoziladi. Baho kiritilmasa band «Tekshirilmagan» bo‘lib qoladi.') +
        '<div id="reqManualFields"' + (automation === 'manual' ? '' : ' hidden') + '><div class="runtime-form-grid">' + h.field('Qo‘lda baho', 'reqManualState', h.select('reqManualState', [['', 'Baho yo‘q (tekshirilmagan)'], ['compliant', 'Mos'], ['finding', 'Zid']], manual.state || '')) +
        h.field('Baho izohi', 'reqManualNote', h.input('reqManualNote', manual.note || '', ' maxlength="1000"'), 'Baho kiritilsa izoh shart.') + '</div></div>' +
        h.field('Tatbiq etilmaslik sababi · ixtiyoriy', 'reqReason', h.input('reqReason', current.notApplicableReason || '', ' maxlength="500"'), 'Band tashkilotga tegishli bo‘lmasa, sababini yozing.');
    }
    function collectRequirementExtra(values, current) {
      var result = {automation: values.reqAutomation === 'manual' ? 'manual' : 'auto'};
      var document = String(values.reqDocument || '').trim(), clause = String(values.reqClause || '').trim(), reason = String(values.reqReason || '').trim();
      if (document) result.documentId = document;
      result.clause = clause;
      if (reason) result.notApplicableReason = reason;
      if (result.automation === 'manual') {
        var state = String(values.reqManualState || '');
        if (state) result.manual = {state: state, note: String(values.reqManualNote || '').trim()};
        result.checkIds = [];
      }
      return result;
    }
    function versionsPanel(versions, model) {
      // The list comes newest first with a summary of each version (who, when, why, hash, counts and how many changes against the one before).
      var rows = arr(versions).slice().sort(function (a, b) { return b.version - a.version; }).slice(0, 50).map(function (item) {
        var counts = item.counts || {}, changes = item.changeCount != null ? item.changeCount : arr(item.changes).length;
        var content = counts.documents != null ? esc(counts.documents + ' hujjat · ' + counts.requirements + ' band · ' + counts.mappings + ' bog‘lanish') : '—';
        var origin = item.kind === 'legacy' ? 'Versiyalash joriy etilgunga qadar kiritilgan katalog' : item.reason;
        return ['<strong>v' + esc(item.version) + '</strong>' + (item.current ? '<small class="runtime-cell-note">Amaldagi</small>' : ''), esc(dateTime(item.at || item.savedAt || item.createdAt)), esc(item.by || '—'), esc(origin || '—'),
                '<code class="mono">' + esc(short(item.sha256)) + '</code>', content + '<small class="runtime-cell-note">' + (item.previousVersion ? esc(changes + ' ta o‘zgarish (v' + item.previousVersion + ' ga nisbatan)') : 'Birinchi yozilgan versiya') + '</small>'];
      });
      return '<section class="panel"><div class="runtime-section-head"><div><h2>Katalog versiyalari</h2><p>Katalog har saqlanganda yangi o‘zgarmas versiya bo‘ladi. Audit o‘zi baholangan versiyani saqlaydi, shu sababli eski hisobot katalog tahrirlanganda o‘zgarmaydi.</p></div></div>' +
        h.table(['Versiya', 'Qachon', 'Kim', 'Sabab', 'SHA-256', 'Tarkibi'], rows, 'Katalog hali saqlanmagan.') + '</section>';
    }

    return {optionsPanel: optionsPanel, jobPanel: jobPanel, copiesPanel: copiesPanel, verifyView: verifyView, approveForm: approveForm, revokeForm: revokeForm, historyPanel: historyPanel,
            signingPanel: signingPanel, complianceView: complianceView, documentsPanel: documentsPanel, documentForm: documentForm, collectDocument: collectDocument,
            requirementFields: requirementFields, collectRequirementExtra: collectRequirementExtra, versionsPanel: versionsPanel};
  }

  root.ARKONReports = {create: create, sectionRows: sectionRows, moveSection: moveSection, setSection: setSection, reportParams: reportParams, queryString: queryString,
                       initialOptions: initialOptions, stateCounts: stateCounts, STATE_ORDER: STATE_ORDER, STATE_LABELS: STATE_LABELS, PREVIEW_MARKING: PREVIEW_MARKING};
})(typeof window !== 'undefined' ? window : globalThis);
