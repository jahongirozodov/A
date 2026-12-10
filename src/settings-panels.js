/* ARKON Desktop: markup and form logic of the Settings sections SET-01 ... SET-21.
 *
 * Pure functions: they take plain data (the answers of the local API) and the small helper set of desktop-runtime.js
 * (esc, field, input, select, ...) and return HTML text or plain objects. There is no DOM access, no network and no timer here;
 * desktop-runtime.js loads the data, binds the events and does the calls. tests/settings-panels.test.mjs covers this file.
 * Written in the same plain ES5 style as the rest of the interface code. */
(function (root) {
  'use strict';

  var credentialTestKinds = ['windows', 'ssh', 'ad'];
  var actionLabels = {add: 'Qo‘shiladi', replace: 'Almashtiriladi', keep: 'Joriysi saqlanadi', same: 'Allaqachon mos'};
  var criticalityNames = {1: 'Past', 2: 'O‘rta', 3: 'Yuqori', 4: 'Kritik'};
  var licenseTone = {valid: 'ok', expiring: 'warn', none: 'info', unverifiable: 'error', invalid: 'error', time_invalid: 'error', not_yet_valid: 'error', expired: 'error', wrong_organization: 'error', wrong_device: 'error'};

  function arr(value) { return Array.isArray(value) ? value : []; }
  function dateOnly(value) { return value ? String(value).slice(0, 10) : '—'; }
  function dateTime(value) { return value ? String(value).slice(0, 16).replace('T', ' ') : '—'; }

  // ---- pure logic (no markup) -------------------------------------------------------------------------------------------

  /** SET-01: is the small on-screen notice of this kind switched on? Anything not stated counts as on; banners never ask this. */
  function notificationOn(settings, key) {
    var chosen = settings && settings.notifications;
    return !(chosen && typeof chosen === 'object' && chosen[key] === false);
  }

  /** SET-01: ``system`` follows the computer, ``light`` and ``dark`` are the organisation's default; a choice made on this computer wins. */
  function themeToApply(organisationTheme, localChoice) {
    if (localChoice === 'light' || localChoice === 'dark') return localChoice;
    if (organisationTheme === 'light' || organisationTheme === 'dark') return organisationTheme;
    return null;
  }

  function collectGeneral(values, catalogue) {
    var notifications = {};
    arr(catalogue && catalogue.notifications).forEach(function (item) { notifications[item.key] = values['notify-' + item.key] === true || values['notify-' + item.key] === 'on'; });
    return {language: values.language || 'uz', theme: values.theme || 'system', notifications: notifications};
  }

  /** SET-17 form values to the template the API expects (the logo travels separately). */
  function collectTemplate(values, catalogue) {
    var sections = {}, formats = [];
    arr(catalogue.sections).forEach(function (item) { sections[item.key] = values['section-' + item.key] === true || values['section-' + item.key] === 'on'; });
    arr(catalogue.formats).forEach(function (item) { if (values['format-' + item.key] === true || values['format-' + item.key] === 'on') formats.push(item.key); });
    var result = {organizationName: String(values.templateOrganization || '').trim(), defaultLanguage: values.templateLanguage || 'uz', defaultType: values.templateType || 'technical',
                  defaultFormats: formats, sections: sections};
    if (!arr(catalogue.content).length) return result;
    function on(name) { return values[name] === true || values[name] === 'on'; }
    // REP-12, 17, 01, 11: requisites, confidentiality marking, default masking, the automatic report and the preferred order of the sections.
    result.requisites = {};
    arr(catalogue.requisites).forEach(function (item) { result.requisites[item.key] = String(values['requisite-' + item.key] || '').trim(); });
    result.confidentiality = {marking: String(values.templateMarking || '').trim(), notice: String(values.templateNotice || '').trim()};
    result.masking = {};
    arr(catalogue.masking).forEach(function (item) { result.masking[item.key] = on('mask-' + item.key); });
    var autoFormats = [];
    arr(catalogue.formats).forEach(function (item) { if (on('auto-format-' + item.key)) autoFormats.push(item.key); });
    result.autoReport = {enabled: on('auto-enabled'), types: arr(catalogue.types).filter(function (item) { return on('auto-type-' + item.key); }).map(function (item) { return item.key; }), formats: autoFormats};
    var ranked = [];
    arr(catalogue.content).forEach(function (item, index) {
      var position = parseInt(values['order-' + item.key], 10);
      if (position > 0) ranked.push([position, index, item.key]);
    });
    ranked.sort(function (a, b) { return a[0] - b[0] || a[1] - b[1]; });
    result.sectionOrder = ranked.map(function (row) { return row[2]; });
    return result;
  }

  /** SET-13: the form values as the ``riskSettings`` object; a blank category stays unset ("belgilanmagan"). */
  function collectRisk(values, categories) {
    var bands = {veryHigh: Number(values.riskBandVeryHigh), high: Number(values.riskBandHigh), medium: Number(values.riskBandMedium)};
    var defaults = {};
    arr(categories).forEach(function (category) {
      var level = values['riskCriticality-' + category];
      if (level !== undefined && level !== '') defaults[category] = Number(level);
    });
    return {epssStaleAfterDays: Number(values.riskStaleDays), epssBands: bands, defaultLikelihood: values.riskLikelihood, exposureSteps: Number(values.riskExposure),
            mitigationSteps: Number(values.riskMitigation), criticalityDefaults: defaults};
  }

  function slug(text) {
    var value = String(text || '').toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 40);
    return value || 'dastur';
  }

  /** SET-11: one entry from the add form. The identifier is made here (the person never types one) and stays unique within the list. */
  function softwareEntry(values, existing) {
    var kind = values.softwareList;
    var entry = {list: kind, name: String(values.softwareName || '').trim(), platform: values.softwarePlatform || 'any'};
    ['publisher', 'version', 'reason', 'owner'].forEach(function (key) {
      var text = String(values['software' + key.charAt(0).toUpperCase() + key.slice(1)] || '').trim();
      if (text) entry[key] = text;
    });
    if (kind === 'special') {
      entry.expiresAt = String(values.softwareExpires || '').trim();
      var devices = String(values.softwareDevices || '').split(/\r?\n|,/).map(function (item) { return item.trim(); }).filter(Boolean);
      if (devices.length) entry.devices = devices;
    }
    var taken = {};
    arr(existing).forEach(function (item) { taken[item.id] = true; });
    var base = kind.slice(0, 3) + '-' + slug(entry.name), id = base, number = 2;
    while (taken[id]) { id = base + '-' + number; number += 1; }
    entry.id = id;
    return entry;
  }

  /** The body of "apply the deletion" for the plan that was shown and the archive that was taken. */
  function retentionApplyBody(plan, options) {
    var body = {classes: arr(plan.selected).slice(), confirmed: options.confirmed === true, confirmWorkflow: options.confirmWorkflow === true,
                auditDays: plan.periods.auditDays, evidenceDays: plan.periods.evidenceDays};
    if (options.archived && options.archiveSha256) body.archiveSha256 = options.archiveSha256;
    else body.withoutArchive = options.withoutArchive === true;
    return body;
  }

  /** What still blocks the delete button, in words; an empty list means the confirmations are all there. */
  function retentionBlockers(plan, options) {
    var missing = [];
    if (!plan) return ['Avval «Quruq sinov»ni bajaring: nima o‘chirilishini ko‘rmasdan o‘chirib bo‘lmaydi.'];
    if (!totalDeletable(plan)) missing.push('O‘chiriladigan audit yo‘q.');
    if (!options.archived && options.withoutArchive !== true) missing.push('Arxiv faylini oling yoki «arxivsiz o‘chirish»ni tanlang.');
    if (workflowRecords(plan) && options.confirmWorkflow !== true) missing.push('Topilma jarayoni yozuvlari ham o‘chirilishini tasdiqlang.');
    if (options.confirmed !== true) missing.push('O‘chirishni tasdiqlang.');
    return missing;
  }
  function totalDeletable(plan) {
    var total = 0;
    Object.keys(plan.classes || {}).forEach(function (key) { total += plan.classes[key].deletableCount || 0; });
    return total;
  }
  function workflowRecords(plan) {
    var total = 0;
    Object.keys(plan.classes || {}).forEach(function (key) { total += plan.classes[key].needsWorkflowConfirmation || 0; });
    return total;
  }

  // ---- markup -----------------------------------------------------------------------------------------------------------

  function create(h) {
    var esc = h.esc;
    function badge(kind, text) { return '<span class="status-badge ' + esc(kind) + '">' + esc(text) + '</span>'; }
    function check(name, label, checked, hint, extra) {
      return '<label class="runtime-check"><input type="checkbox" name="' + esc(name) + '"' + (checked ? ' checked' : '') + (extra || '') + '><span>' + esc(label) + (hint ? '<small>' + esc(hint) + '</small>' : '') + '</span></label>';
    }
    function kv(rows) {
      var visible = rows.filter(function (pair) { return pair[1] != null && pair[1] !== ''; });
      return '<dl class="runtime-kv">' + visible.map(function (pair) { return '<div><dt>' + esc(pair[0]) + '</dt><dd>' + (pair[2] ? pair[1] : esc(pair[1])) + '</dd></div>'; }).join('') + '</dl>';
    }
    function actions(buttons) { return '<div class="buttons">' + buttons.join('') + '</div>'; }
    function note(text) { return '<p class="runtime-muted">' + esc(text) + '</p>'; }

    // SET-01 ---------------------------------------------------------------------------------------------------------------
    function generalPreferences(settings, options) {
      var languages = arr(options && options.languages), themes = arr(options && options.themes), kinds = arr(options && options.notifications);
      var notifications = settings && settings.notifications && typeof settings.notifications === 'object' ? settings.notifications : {};
      var languageRows = languages.filter(function (item) { return item.available; }).map(function (item) { return [item.code, item.name]; });
      var themeRows = themes.map(function (item) { return [item.code, item.name]; });
      return h.group('Til, mavzu va xabarlar',
        '<div class="runtime-form-grid">' +
        h.field('Til', 'language', h.select('language', languageRows.length ? languageRows : [['uz', 'O‘zbekcha (lotin)']], settings && settings.language || 'uz'), 'Tanlangan til darhol qo‘llanadi. Rus tilidagi matnlarni ona tilida so‘zlashuvchi hali tekshirmagan; tarjimasi yo‘q matnlar o‘zbekcha ko‘rsatiladi. «Sozlamalarni saqlash» bosilsa, shu til tashkilotning standart tili bo‘ladi.') +
        h.field('Mavzu', 'theme', h.select('theme', themeRows.length ? themeRows : [['system', 'Tizim tanlovi']], settings && settings.theme || 'system'), 'Tashkilot uchun odatdagi mavzu. Yuqori burchakdagi tugma bilan shu kompyuterda tanlangan mavzu birinchi o‘rinda turadi.') +
        '</div>' +
        '<p class="runtime-field-title" id="notifyTitle">Ekran burchagidagi qisqa xabarlar</p>' +
        '<div role="group" aria-labelledby="notifyTitle" class="runtime-check-grid">' + kinds.map(function (item) { return check('notify-' + item.key, item.label, notifications[item.key] !== false); }).join('') + '</div>',
        'Bu tanlovlar faqat ARKON oynasidagi qisqa xabarlarga tegishli. Ogohlantirish bannerlari (eskirgan baza, tugagan litsenziya, yetarli bo‘lmagan dalil) doim ko‘rinadi.');
    }

    // SET-03 ---------------------------------------------------------------------------------------------------------------
    function interfaceOptions(listing) {
      var rows = [['', 'Avtomatik (operatsion tizim marshruti)']];
      var selected = listing && listing.selected, found = false;
      arr(listing && listing.interfaces).forEach(function (item) {
        arr(item.addresses).forEach(function (address) {
          if (!address.selectable || address.loopback) return;
          var same = selected && selected.address === address.address;
          if (same) found = true;
          var state = item.state === 'down' ? ' · o‘chiq' : item.state === 'up' ? '' : ' · holati noma’lum';
          rows.push([address.address, item.name + ' · ' + address.address + (address.prefix != null ? '/' + address.prefix : '') + state + (item.virtual ? ' · virtual' : '') + (address.linkLocal ? ' · link-local' : '')]);
        });
      });
      if (selected && !found) rows.push([selected.address, (selected.name ? selected.name + ' · ' : '') + selected.address + ' · topilmadi']);
      return rows;
    }
    function interfacePanel(model) {
      var listing = model.listing, admin = model.admin;
      var body = '<section class="panel"><h2>Tarmoq interfeysi</h2><p class="runtime-muted">Audit ulanishlari qaysi manzildan chiqishi. Ro‘yxat faqat o‘qiladi: ARKON operatsion tizimning tarmoq sozlamalarini o‘zgartirmaydi.</p>';
      if (model.error) return body + h.banner(model.error, 'error') + '</section>';
      if (!listing) return body + h.banner('Interfeyslar ro‘yxati hali olinmadi.') + '</section>';
      if (listing.available === false) body += h.banner(listing.message || 'Bu kompyuterning interfeyslarini o‘qib bo‘lmadi. «Avtomatik» tanlov ishlayveradi.', 'warn');
      if (listing.selectedState && listing.selectedState.ok === false) body += h.banner(listing.selectedState.message + ' Auditlar shu holatda boshlanmaydi; boshqa interfeysni tanlang yoki «Avtomatik»ni qoldiring.', 'error');
      body += '<form data-real-form="network-interface"><fieldset' + (admin ? '' : ' disabled') + '>' +
        h.field('Manba manzil', 'networkSource', h.select('networkSource', interfaceOptions(listing), listing.selected ? listing.selected.address : ''),
                'Tanlangan manzil mavjud va yoqilgan bo‘lmasa, audit boshlanmaydi: ARKON boshqa marshrutga o‘tib ketmaydi.') + h.formError() +
        actions(['<button type="submit" class="primary">Tanlovni saqlash</button>']) + '</fieldset></form>';
      body += '<p class="runtime-muted">Tanlov faqat ARKON o‘zi ochadigan ulanishlarga qo‘llanadi (TCP/TLS, SSH, LDAPS, SNMP, ONVIF, RESTCONF). Windows WinRM/CIM ulanishini Windows PowerShell, Nuclei tekshiruvini esa alohida Nuclei dasturi o‘zi ochadi va IPv6 nishonlar ham shu tanlovsiz ishlaydi: bu har bir audit natijasida alohida yoziladi.</p>';
      if (!admin) body += h.banner('Interfeysni administrator tanlaydi.');
      var rows = [];
      arr(listing.interfaces).forEach(function (item) {
        rows.push(['<strong>' + esc(item.name) + '</strong>' + (item.virtual ? '<small class="runtime-cell-note">virtual</small>' : ''),
                   badge(item.state === 'up' ? 'complete' : item.state === 'down' ? 'stopped' : 'paused', item.state === 'up' ? 'Yoqilgan' : item.state === 'down' ? 'O‘chiq' : 'Noma’lum'),
                   arr(item.addresses).map(function (address) { return esc(address.address + (address.prefix != null ? '/' + address.prefix : '') + (address.family === 'IPv6' ? ' (IPv6)' : '')); }).join('<br>') || '—']);
      });
      return body + '<details class="runtime-details"><summary>Bu kompyuterning interfeyslari (' + rows.length + ')</summary>' + h.table(['Nomi', 'Holati', 'Manzillar'], rows, 'Interfeys topilmadi.') + '</details></section>';
    }

    // SET-08 ---------------------------------------------------------------------------------------------------------------
    function canTest(credential) { return credentialTestKinds.indexOf(credential && credential.kind) !== -1; }
    function credentialTestForm(credential) {
      var scopes = arr(credential.scopes).length ? credential.scopes.join(', ') : credential.scope || '';
      return '<p>«' + esc(credential.name || credential.username || credential.id) + '» hisobi bitta qurilmada sinab ko‘riladi. Sinov faqat o‘qiydi: hech narsa yozilmaydi, parol taxmin qilinmaydi, zaifroq usulga o‘tilmaydi va natija saqlanmaydi.</p>' +
        '<form data-real-form="credential-test"' + h.attr('id', credential.id) + '>' +
        h.field('Nishon IP manzili', 'testTarget', h.input('testTarget', '', ' required maxlength="64" autocomplete="off" inputmode="decimal" placeholder="Masalan: 192.168.10.20"'), 'Bitta aniq IP manzil. Hisobning ruxsat etilgan doirasida' + (scopes ? ' (' + scopes + ')' : '') + ' va istisnolardan tashqarida bo‘lishi kerak.') +
        check('testConfirmed', 'Shu qurilmaga o‘qish uchun ulanishga ruxsatim bor va sinovni boshlashni tasdiqlayman.', false, '', ' required') +
        (credential.domainAdmin ? h.field('Parolingiz · Domain Admin hisobi uchun kerak', 'reauthPassword', h.input('reauthPassword', '', ' type="password" required autocomplete="current-password" maxlength="1024"'),
          'Domain Admin hisobi har safar o‘zingizning parolingiz bilan tasdiqlanadi. Parol saqlanmaydi va jurnalga yozilmaydi.') : '') +
        h.formError() + '<div class="buttons"><button type="button" data-real-action="close">Yopish</button><button type="submit" class="primary">Sinab ko‘rish</button></div></form>' +
        '<div id="credentialTestResult" class="runtime-test-result" aria-live="polite"></div>';
    }
    function credentialTestResult(result) {
      var tone = result.ok ? 'complete' : result.status === 'not_attempted' ? 'paused' : 'stopped';
      var rows = [['Natija', badge(tone, result.statusLabel || result.status), true], ['Hisob', (result.credential && result.credential.name || '—') + (result.credential && result.credential.kindLabel ? ' · ' + result.credential.kindLabel : '')],
                  ['Nishon', result.target + (result.port ? ':' + result.port : '')], ['Ulanish usuli', result.method && result.method.label || (result.method && result.method.id) || null],
                  ['Hisob turi', result.accountType && result.accountType.label || null]];
      if (result.privilege) rows.push(['Huquq darajasi', (result.privilege.label || '—') + (result.privilege.text ? '. ' + result.privilege.text : '')]);
      if (result.failure) rows.push(['Sabab', result.failure.label + (result.failure.cause ? '. ' + result.failure.cause : '') + (result.failure.advice ? ' Nima qilish kerak: ' + result.failure.advice : '')]);
      else if (result.reason) rows.push(['Izoh', result.reason]);
      if (result.sourceAddress) rows.push(['Manba manzil', result.sourceAddress]);
      rows.push(['Vaqt', dateTime(result.at)]);
      var counts = result.readCounts || {}, readParts = Object.keys(counts).map(function (key) { return key + ': ' + counts[key]; });
      if (readParts.length) rows.push(['O‘qilgan tekshiruvlar', readParts.join(' · ')]);
      var affected = result.privilege && arr(result.privilege.affected);
      var more = affected && affected.length ? '<details class="runtime-details"><summary>Huquq yetmagan yoki aniqlanmagan tekshiruvlar (' + (affected.length + (result.privilege.affectedMore || 0)) + ')</summary><ul class="runtime-list">' +
        affected.map(function (row) { return '<li><strong>' + esc(row.id) + '</strong> ' + esc(row.title || '') + (row.reason ? '<small class="runtime-cell-note">' + esc(row.reason) + '</small>' : '') + '</li>'; }).join('') + '</ul></details>' : '';
      return h.banner(result.ok ? 'Ulanish o‘rnatildi. Natija quyida; u saqlanmaydi.' : result.status === 'not_attempted' ? 'Sinab ko‘rilmadi: tarmoqqa hech narsa yuborilmadi.' : 'Ulanib bo‘lmadi. Sababi quyida.', result.ok ? '' : 'warn') + kv(rows) + more + (result.note ? note(result.note) : '');
    }

    // SET-17 ---------------------------------------------------------------------------------------------------------------
    // REP-11, 12, 17, 01: the parts of the template that are not about the title page.
    function reportExtras(model, template, catalogue) {
      if (!arr(catalogue.content).length) return '';
      var requisites = template.requisites || {}, confidentiality = template.confidentiality || {}, masking = template.masking || {}, auto = template.autoReport || {};
      var markingRows = [['', 'Belgisiz']].concat(arr(catalogue.markings).map(function (item) { return [item, item]; }));
      if (confidentiality.marking && arr(catalogue.markings).indexOf(confidentiality.marking) === -1) markingRows.push([confidentiality.marking, confidentiality.marking]);
      var order = arr(template.sectionOrder);
      var mandatory = arr(catalogue.mandatory).map(function (item) { return item.label; }).join(', ');
      return h.group('Tashkilot rekvizitlari', '<div class="runtime-form-grid">' + arr(catalogue.requisites).map(function (item) {
          return h.field(item.label + ' · ixtiyoriy', 'requisite-' + item.key, h.input('requisite-' + item.key, requisites[item.key] || '', ' maxlength="' + esc(item.maxLength) + '"'));
        }).join('') + '</div>', 'Rekvizitlar hisobotning har bir formatida (PDF, Word, Excel, HTML, CSV, JSON) tashkilot nomi ostida chiqadi. Logotip rasm sifatida PDF, Word, HTML, SVG va PNG da; Excel, CSV va JSONda rasm o‘rniga nomi va SHA-256 qiymati yoziladi.') +
        h.group('Maxfiylik belgisi', '<div class="runtime-form-grid">' + h.field('Standart belgi', 'templateMarking', h.select('templateMarking', markingRows, confidentiality.marking || ''), 'Hisobotning har bir sahifasida yoki sarlavhasida chiqadi. Eksport oynasida o‘zgartirish mumkin.') +
          h.field('Izoh · ixtiyoriy', 'templateNotice', h.input('templateNotice', confidentiality.notice || '', ' maxlength="' + esc(catalogue.noticeMax || 300) + '"')) + '</div>') +
        h.group('Standart niqoblash', '<div class="runtime-check-grid">' + arr(catalogue.masking).map(function (item) { return check('mask-' + item.key, item.label, masking[item.key] === true); }).join('') + '</div>',
                'Yoqilgan bo‘lsa hisobotlarda taxallus (IP-001, HOST-001, USER-001) ko‘rinadi. Hisob parollari va kalitlar niqoblashdan qat’i nazar hisobotga kiritilmaydi.') +
        h.group('Avtomatik hisobot', check('auto-enabled', 'Audit tugagach hisobotlarni avtomatik tayyorlash', auto.enabled !== false, 'Yakunlangan, to‘xtatilgan va xatolik bilan tugagan auditdan keyin. Natija auditning hisobotlar sahifasida ko‘rinadi.') +
          '<p class="runtime-field-title" id="autoTypesTitle">Hisobot turlari</p><div role="group" aria-labelledby="autoTypesTitle" class="runtime-check-grid">' +
          arr(catalogue.types).map(function (item) { return check('auto-type-' + item.key, item.label, arr(auto.types).indexOf(item.key) !== -1); }).join('') + '</div>' +
          '<p class="runtime-field-title" id="autoFormatsTitle">Formatlar</p><div role="group" aria-labelledby="autoFormatsTitle" class="runtime-check-grid">' +
          arr(catalogue.formats).map(function (item) { return check('auto-format-' + item.key, item.label, arr(auto.formats).indexOf(item.key) !== -1); }).join('') + '</div>',
          'Format tanlanmasa, yuqoridagi standart eksport formatlari ishlatiladi.') +
        h.group('Bo‘limlar tartibi', '<p class="runtime-muted">Majburiy bo‘limlar (' + esc(mandatory) + ') hisobotdan olib tashlanmaydi va tartibga bog‘liq emas. Quyida qolgan bo‘limlar uchun tartib raqami: kichigi oldin chiqadi, bo‘sh qolsa turning odatdagi tartibi saqlanadi.</p><div class="runtime-form-grid">' +
          arr(catalogue.content).map(function (item) {
            var at = order.indexOf(item.key);
            return h.field(item.label, 'order-' + item.key, h.input('order-' + item.key, at === -1 ? '' : at + 1, ' type="number" min="1" max="' + esc(arr(catalogue.content).length) + '"'));
          }).join('') + '</div>');
    }
    function templatePanel(model) {
      var template = model.template || {}, catalogue = model.catalogue || {}, admin = model.admin, sections = template.sections || {}, formats = arr(template.defaultFormats);
      var logo = template.logo;
      var limits = catalogue.logo || {};
      var typeRows = arr(catalogue.types).map(function (item) { return [item.key, item.label]; });
      var languageRows = arr(catalogue.languages).filter(function (item) { return item.available; }).map(function (item) { return [item.code, item.name]; });
      var preview = model.logoStored && logo ? '<img class="runtime-logo-preview" src="/api/report-template/logo?v=' + encodeURIComponent(logo.sha256 || '') + '" alt="Hisobot logotipi" width="' + esc(logo.width || '') + '" height="' + esc(logo.height || '') + '">' : '<p class="runtime-muted">Logotip yuklanmagan.</p>';
      var logoBlock = h.group('Logotip', preview +
        (logo ? '<p class="runtime-muted">' + esc((logo.name || 'logo') + ' · ' + (logo.width || '?') + '×' + (logo.height || '?') + ' piksel · SHA-256 ' + String(logo.sha256 || '').slice(0, 12)) + '</p>' : '') +
        (admin ? '<form data-real-form="report-logo" class="runtime-inline-form"><fieldset>' + h.field('Yangi logotip', 'reportLogo', '<input id="reportLogo" name="reportLogo" type="file" accept=".png,.jpg,.jpeg,image/png,image/jpeg" required>', 'PNG yoki JPEG, ko‘pi bilan ' + Math.max(1, Math.round((limits.maxBytes || 0) / 1024)) + ' KB, tomonlari ' + (limits.minSide || 16) + '–' + (limits.maxSide || 3000) + ' piksel. Fayl tekshiriladi va qayta kodlanib faqat shu kompyuterda saqlanadi.') + h.formError() +
          actions(['<button type="submit" class="primary">Logotipni yuklash</button>'].concat(logo ? [h.button('Logotipni olib tashlash', 'report-logo-remove', '', 'text-button runtime-danger-text')] : [])) + '</fieldset></form>' : ''));
      var form = '<form data-real-form="report-template"><fieldset' + (admin ? '' : ' disabled') + '>' +
        h.group('Sarlavha va standartlar', '<div class="runtime-form-grid">' +
          h.field('Hisobotdagi tashkilot nomi', 'templateOrganization', h.input('templateOrganization', template.organizationName || '', ' maxlength="200" placeholder="Bo‘sh bo‘lsa, Umumiy bo‘limdagi tashkilot nomi ishlatiladi"'), 'Hisobot sarlavhasi va ostki yozuvida chiqadi.') +
          h.field('Hisobot tili', 'templateLanguage', h.select('templateLanguage', languageRows.length ? languageRows : [['uz', 'O‘zbekcha (lotin)']], template.defaultLanguage || 'uz'), 'Hisobot o‘zbekcha yoki ruscha tayyorlanadi. Tarjimasi yo‘q matnlar o‘zbekcha qoladi va hisobotdagi cheklovlarda ko‘rsatiladi.') +
          h.field('Standart hisobot turi', 'templateType', h.select('templateType', typeRows, template.defaultType || 'technical'), 'Eksport oynasida shu tur oldindan tanlanadi.') + '</div>' +
          '<p class="runtime-field-title" id="formatTitle">Standart eksport formatlari</p><div role="group" aria-labelledby="formatTitle" class="runtime-check-grid">' +
          arr(catalogue.formats).map(function (item) { return check('format-' + item.key, item.label, formats.indexOf(item.key) !== -1); }).join('') + '</div>') +
        h.group('Hisobot bo‘limlari', arr(catalogue.sections).map(function (item) { return check('section-' + item.key, item.label, sections[item.key] !== false); }).join(''),
                'O‘chirilgan jadval hisobotda ko‘rinmaydi va hisobotning «Cheklovlar» qismida nomi bilan yoziladi. ' + (catalogue.kept || '')) +
        reportExtras(model, template, catalogue) + h.formError() + actions(['<button type="submit" class="primary">Shablonni saqlash</button>']) + '</fieldset></form>';
      return '<section class="panel"><h2>Hisobot shabloni</h2><p class="runtime-muted">Hisobotlarning sarlavhasi, logotipi va standart tanlovlari. Natijalar, topilmalar va xulosa shablonga bog‘liq emas.</p>' + form + logoBlock + (!admin ? h.banner('Shablonni administrator o‘zgartiradi.') : '') + '</section>';
    }

    // SET-19 ---------------------------------------------------------------------------------------------------------------
    function blockerList(blockers) {
      return '<ul id="retentionBlockers" class="runtime-list runtime-blockers" aria-live="polite"' + (blockers.length ? '' : ' hidden') + '>' + blockers.map(function (text) { return '<li>' + esc(text) + '</li>'; }).join('') + '</ul>';
    }
    function retentionPlanView(plan, state) {
      var parts = Object.keys(plan.classes || {}).map(function (key) {
        var part = plan.classes[key];
        var first = arr(part.items).slice(0, 8).map(function (item) {
          return [esc(item.id), esc(dateOnly(item.finishedAt)), esc(item.scope || '—'), String(item.findingCount), item.workflowCount ? String(item.workflowCount) : '—',
                  item.legalHold ? badge('paused', 'Ushlab turilgan') : badge('complete', 'O‘chirilishi mumkin')];
        });
        return '<h3>' + esc(part.label) + ' · ' + esc(part.days) + ' kundan eski</h3>' +
          kv([['Muddatdan eski', String(part.olderCount)], ['O‘chiriladi', String(part.deletableCount)], ['Yuridik ushlab turilgan', String(part.blockedByHold)],
              ['Topilma jarayoni yozuvlari bilan', String(part.needsWorkflowConfirmation) + (part.workflowRecords ? ' (' + part.workflowRecords + ' yozuv)' : '')],
              ['Saqlanadi: davom etayotgan / yangi / sanasiz', part.retainedRunning + ' / ' + part.retainedRecent + ' / ' + part.retainedUndated]]) +
          (part.moreCount ? h.banner('Bir bosishda ' + part.shownCount + ' tagacha audit ko‘riladi; yana ' + part.moreCount + ' ta audit keyingi tozalashga qoladi.') : '') +
          (first.length ? h.table(['Audit', 'Yakunlangan', 'Doira', 'Topilmalar', 'Jarayon yozuvlari', 'Holat'], first, '') : '<p class="runtime-muted">Bu sinf bo‘yicha muddatdan eski yakunlangan audit yo‘q.</p>');
      }).join('');
      var logs = plan.logs ? '<h3>Amallar jurnali · ' + esc(plan.logs.days) + ' kundan eski</h3>' + kv([['Jami yozuv', String(plan.logs.eventCount)], ['Muddatdan eski', String(plan.logs.olderCount)]]) + note(plan.logs.note) : '';
      var blockers = retentionBlockers(plan, state || {});
      return h.banner('Bu quruq sinov: hech narsa o‘chirilmadi. ' + (plan.asOf ? 'Hisob vaqti: ' + dateTime(plan.asOf) + '.' : ''), '') + parts + logs +
        '<form data-real-form="retention-apply" class="runtime-retention-apply"><fieldset>' + h.group('O‘chirishni tasdiqlash',
          '<p class="runtime-muted">Avval arxiv faylini oling: u aynan shu ro‘yxatga bog‘lanadi (SHA-256: <code>' + esc(String(plan.archiveSha256 || '').slice(0, 16)) + '…</code>). Ro‘yxat o‘zgarsa, arxiv yaroqsiz bo‘ladi va qayta olinadi.</p>' +
          '<div class="buttons">' + h.button(h.glyph('download') + 'Arxiv faylini olish', 'retention-archive', '', '') + '</div>' +
          (state && state.archived ? h.banner('Arxiv olindi. O‘chirish shu arxivga bog‘lanadi.') : '') +
          check('retentionNoArchive', 'Arxivsiz o‘chirish: o‘chirilgan auditlar qaytarilmasligini tushunaman.', !!(state && state.withoutArchive), '', ' data-real-change="retention-check"' + (state && state.archived ? ' disabled' : '')) +
          (workflowRecords(plan) ? check('retentionWorkflow', 'Topilma jarayoni yozuvlari (izohlar, mas’ullar, qayta tekshiruvlar) ham o‘chirilishini tasdiqlayman.', !!(state && state.confirmWorkflow), '', ' data-real-change="retention-check"') : '') +
          check('retentionConfirmed', 'Ro‘yxatdagi muddati o‘tgan auditlar o‘chirilishini tasdiqlayman.', !!(state && state.confirmed), '', ' data-real-change="retention-check"')) +
        blockerList(blockers) + h.formError() + actions(['<button type="submit" class="primary danger">Muddati o‘tganlarni o‘chirish</button>']) + '</fieldset></form>';
    }
    function retentionPanel(model) {
      var periods = model.periods, admin = model.admin;
      // A released hold no longer protects anything: only active holds are listed with a release button and block a new hold on the same audit.
      var allHolds = arr(model.holds), holds = allHolds.filter(function (item) { return !item.releasedAt; }), released = allHolds.filter(function (item) { return !!item.releasedAt; });
      var holdRows = holds.map(function (item) {
        return ['<strong>' + esc(item.auditId) + '</strong>', esc(item.reason || '—'), esc(item.by || '—') + '<small class="runtime-cell-note">' + esc(dateOnly(item.at)) + '</small>',
                admin ? h.button('Olib tashlash', 'hold-release', h.attr('id', item.auditId), 'text-button') : '—'];
      });
      var releasedRows = released.map(function (item) {
        return ['<strong>' + esc(item.auditId) + '</strong>', esc(item.reason || '—'), esc(item.releasedBy || item.by || '—') + '<small class="runtime-cell-note">' + esc(dateOnly(item.releasedAt)) + '</small>'];
      });
      var auditOptions = arr(model.audits).filter(function (item) { return !holds.some(function (hold) { return hold.auditId === item.id; }); }).map(function (item) { return [item.id, item.id + ' · ' + (item.scope || '—') + ' · ' + dateOnly(item.finishedAt || item.startedAt)]; });
      return '<section class="panel"><div class="runtime-section-head"><div><h2>Saqlash muddatlari va tozalash</h2><p>Eski yozuvlar faqat sinov ko‘rsatilgandan, arxiv olingandan va aniq tasdiqlangandan keyin o‘chiriladi. Yuridik ushlab turilgan audit hech qachon o‘chirilmaydi.</p></div></div>' +
        '<form data-real-form="retention-settings"><fieldset' + (admin ? '' : ' disabled') + '><div class="runtime-form-grid runtime-form-grid-3">' +
        h.field('Tarmoq auditlari (kun)', 'retentionAuditDays', h.input('retentionAuditDays', periods.auditDays, ' type="number" min="1" max="3650" step="1" required'), '1–3650 kun.') +
        h.field('Import qilingan dalillar (kun)', 'retentionEvidenceDays', h.input('retentionEvidenceDays', periods.evidenceDays, ' type="number" min="1" max="3650" step="1" required'), 'Fayldan yuklangan natijalar.') +
        h.field('Amallar jurnali (kun)', 'retentionLogDays', h.input('retentionLogDays', periods.logDays, ' type="number" min="1" max="3650" step="1" required'), 'Jurnal o‘chirilmaydi: muddatdan eskisi faqat arxiv faylga olinadi.') + '</div>' + h.formError() +
        actions(['<button type="submit" class="primary">Muddatlarni saqlash</button>'].concat(admin ? [h.button('Quruq sinov: nima o‘chirilardi', 'retention-plan', '', ''), h.button(h.glyph('download') + 'Jurnal arxivi', 'retention-log-archive', '', '')] : [])) +
        '</fieldset></form>' + (!admin ? h.banner('Saqlash muddatlarini administrator boshqaradi.') : '') + '<div id="retentionPlan" class="runtime-retention-plan" aria-live="polite">' + (model.planHtml || '') + '</div></section>' +
        '<section class="panel"><div class="runtime-section-head"><div><h2>Yuridik ushlab turish</h2><p>Ushlab turilgan audit muddati o‘tsa ham o‘chirilmaydi va qo‘lda ham, avtomatik ham tozalanmaydi, to‘xtatish olib tashlanmaguncha.</p></div></div>' +
        h.table(['Audit', 'Sabab', 'Kim va qachon', ''], holdRows, 'Ushlab turilgan audit yo‘q.') +
        (releasedRows.length ? '<h3>Olib tashlangan ushlab turishlar · tarix (' + releasedRows.length + ')</h3><p class="runtime-muted">Bu auditlar endi himoyalanmagan: muddati o‘tsa, tozalashda o‘chirilishi mumkin.</p>' + h.table(['Audit', 'Sabab', 'Kim va qachon olib tashladi'], releasedRows, '') : '') +
        (admin ? '<form data-real-form="hold-set" class="runtime-inline-form"><fieldset><div class="runtime-form-grid">' + h.field('Audit', 'holdAudit', auditOptions.length ? h.select('holdAudit', auditOptions, auditOptions[0][0], ' required') : h.select('holdAudit', [['', 'Ushlab turiladigan audit yo‘q']], '', ' required disabled')) +
          h.field('Sabab', 'holdReason', h.input('holdReason', '', ' required minlength="5" maxlength="500" placeholder="Masalan: tergov yoki nazorat so‘rovi"'), '5–500 belgi.') + '</div>' + h.formError() +
          actions(['<button type="submit" class="primary"' + (auditOptions.length ? '' : ' disabled') + '>Ushlab turish</button>']) + '</fieldset></form>' : '') + '</section>';
    }

    // SET-21 ---------------------------------------------------------------------------------------------------------------
    function licensePanel(license) {
      if (!license || !license.state) return '<p class="runtime-muted">Litsenziya holati olinmadi.</p>';
      var tone = licenseTone[license.state] || 'info';
      var limits = license.limits || {}, technical = limits.technical || {}, behaviour = license.behaviour || {};
      var head = h.banner(license.label + '. ' + license.message, tone === 'error' ? 'error' : tone === 'warn' ? 'warn' : '');
      var rows = [['Holat', license.label], ['Litsenziya egasi', license.holder], ['Litsenziya ID', license.licenseId], ['Berilgan sana', license.issuedAt ? dateOnly(license.issuedAt) : null],
                  ['Amal qilish muddati', license.expiresAt ? dateOnly(license.expiresAt) + (license.daysLeft != null ? (license.daysLeft >= 0 ? ' (' + license.daysLeft + ' kun qoldi)' : ' (' + Math.abs(license.daysLeft) + ' kun oldin tugagan)') : '') : null],
                  ['Imkoniyatlar', arr(license.features).length ? license.features.join(', ') : null],
                  ['Qurilmaga bog‘langan', license.deviceBound === true ? 'Ha' : license.deviceBound === false ? 'Yo‘q: shu tashkilotning istalgan kompyuterida' : null],
                  ['Fayl SHA-256', license.sha256]];
      return head + kv(rows) +
        '<h3>Chegaralar</h3>' + kv([['IP manzillar soni', limits.ipLimit == null ? 'Litsenziya chegara qo‘ymaydi' : String(limits.ipLimit)], ['Auditlar soni', limits.auditLimit == null ? 'Litsenziya chegara qo‘ymaydi' : String(limits.auditLimit)],
                                  ['Texnik yuklama chegarasi (litsenziyaga bog‘liq emas)', technical.maxHosts ? 'Bir auditda ' + technical.maxHosts + ' manzilgacha, ' + technical.concurrency + ' parallel ulanishgacha' : null]]) +
        (limits.text ? note(limits.text) : '') +
        '<h3>Litsenziya yo‘q yoki yaroqsiz bo‘lsa</h3>' + note(behaviour.text || '') + note(license.offline || '');
    }

    // SET-09 / SET-10 ------------------------------------------------------------------------------------------------------
    function sourceText(source) {
      if (!source || !source.type) return 'Qo‘lda';
      if (source.type === 'restore') return 'Versiya ' + source.fromVersion + ' dan tiklangan';
      if (source.type === 'baseline') return 'Andoza: ' + (source.title || source.id || '') + (source.version ? ' ' + source.version : '');
      if (source.type === 'section') return 'Bo‘lim: ' + (source.sectionLabel || source.section || '');
      if (source.type === 'legacy') return 'Versiyalar yozilishidan oldin saqlangan';
      if (source.type === 'default') return 'Ichki standart (hali saqlanmagan)';
      return 'Qo‘lda';
    }
    function versionsPanel(model) {
      var items = arr(model.items), admin = model.admin;
      var rows = items.map(function (item, index) {
        var older = items[index + 1];
        return ['<strong>' + esc(item.version) + '</strong>' + (item.current ? ' ' + badge('complete', 'Joriy') : ''), item.at ? esc(dateTime(item.at)) : '<span class="runtime-muted">noma’lum</span>', esc(item.by || '—'),
                esc(item.reason || '—') + '<small class="runtime-cell-note">' + esc(sourceText(item.source)) + '</small>', esc(item.changeCount == null ? '—' : item.changeCount),
                h.button('Ko‘rish', 'policy-view', h.attr('version', item.version), 'text-button') + h.button('Farqi', 'policy-diff', h.attr('older', older ? older.version : item.version) + h.attr('newer', item.version), 'text-button') +
                  (!item.current && admin ? h.button('Tiklash', 'policy-restore', h.attr('version', item.version), 'text-button') : '')];
      });
      return '<section class="panel"><div class="runtime-section-head"><div><h2>Siyosat versiyalari</h2><p>Har saqlash yangi versiya yaratadi: muallif, sana, sabab va o‘zgarishlar yoziladi, eski versiyalar o‘chirilmaydi. Auditlar qaysi versiya bilan bajarilgani natijada yoziladi.</p></div></div>' +
        h.table(['Versiya', 'Sana', 'Muallif', 'Sabab va manba', 'O‘zgarish', ''], rows, 'Siyosat versiyalari topilmadi.') + '</section>';
    }
    // A list-type field (software entries, zones, port lists ...) is reported by the backend as the entries that were added and removed, not as two
    // whole lists: «Oldin» shows what was removed, «Keyin» what was added, one entry per line. The backend cuts each side at MAX_LISTED entries
    // and says how many there really were (addedCount / removedCount), so the page names what it does not show.
    function listCell(items, total) {
      var shown = arr(items), count = Number(total);
      if (!isFinite(count) || count < shown.length) count = shown.length;
      if (!shown.length) return count > 0 ? esc(count + ' ta yozuv (ro‘yxat qisqartirilgan)') : esc('—');
      return shown.map(function (item) { return esc(textOf(item)); }).join('<br>') +
        (count > shown.length ? '<small class="runtime-cell-note">… va yana ' + esc(count - shown.length) + ' ta yozuv (ro‘yxat qisqartirilgan)</small>' : '');
    }
    function diffView(diff) {
      var from = diff.from || {}, to = diff.to || {}, changes = arr(diff.changes);
      var rows = changes.map(function (change) {
        var path = '<code>' + esc(change.path) + '</code><small class="runtime-cell-note">' + esc(change.sectionLabel || '') + '</small>';
        if (Array.isArray(change.added) || Array.isArray(change.removed)) {
          var addedTotal = Number(change.addedCount) || arr(change.added).length, removedTotal = Number(change.removedCount) || arr(change.removed).length;
          return [path, esc('Ro‘yxat o‘zgardi') + '<small class="runtime-cell-note">Qo‘shildi: ' + esc(addedTotal) + ' · olib tashlandi: ' + esc(removedTotal) + '</small>',
                  listCell(change.removed, removedTotal), listCell(change.added, addedTotal)];
        }
        var kind = change.change === 'added' ? 'Qo‘shildi' : change.change === 'removed' ? 'Olib tashlandi' : 'O‘zgardi';
        return [path, esc(kind), esc(textOf(change.before)), esc(textOf(change.after))];
      });
      var total = Number(diff.changeCount), cut = total > changes.length;
      return '<p>Versiya <strong>' + esc(from.version) + '</strong> (' + esc(dateOnly(from.at)) + ') → <strong>' + esc(to.version) + '</strong> (' + esc(dateOnly(to.at)) + ').' + (to.reason ? ' Sabab: ' + esc(to.reason) : '') + '</p>' +
        (cut ? h.banner('Jami ' + total + ' ta o‘zgarish bor, birinchi ' + changes.length + ' tasi ko‘rsatilgan. To‘liq mazmunni «Ko‘rish» orqali o‘qing.', 'warn') : '') +
        h.table(['Maydon', 'Turi', 'Oldin', 'Keyin'], rows, from.version === to.version ? 'Bu birinchi yozuv: solishtiriladigan oldingi versiya yo‘q.' : 'Ikki versiya orasida farq yo‘q.');
    }
    // One stored version as it was: every section with its value (cut when long), nothing editable. The full text stays in the local API.
    function versionView(record, labels) {
      record = record && typeof record === 'object' ? record : {};
      var policy = record && record.policy && typeof record.policy === 'object' ? record.policy : {}, names = labels && typeof labels === 'object' ? labels : {};
      var rows = Object.keys(policy).filter(function (key) { return key !== 'version'; }).sort().map(function (key) {
        var text = textOf(policy[key]);
        return ['<strong>' + esc(names[key] || key) + '</strong><small class="runtime-cell-note"><code>' + esc(key) + '</code></small>', '<code>' + esc(text.length > 1500 ? text.slice(0, 1500) + ' … (qisqartirildi)' : text) + '</code>'];
      });
      return '<p>Versiya <strong>' + esc(record.version) + '</strong> · ' + esc(dateTime(record.at)) + ' · ' + esc(record.by || 'muallif noma’lum') + (record.reason ? ' · Sabab: ' + esc(record.reason) : '') + '</p>' +
        (record.sha256 ? '<p class="runtime-muted">SHA-256: <code>' + esc(String(record.sha256).slice(0, 16)) + '…</code> · Bu versiya o‘zgarmaydi; uni joriy qilish uchun «Tiklash» ni tanlang.</p>' : '') +
        h.table(['Bo‘lim', 'Qiymat'], rows, 'Bu versiyada mazmun yo‘q.');
    }
    function textOf(value) {
      if (value == null) return '—';
      if (typeof value === 'string') return value;
      try { return JSON.stringify(value); } catch (error) { return String(value); }
    }
    function restoreForm(version) {
      return '<p>Versiya ' + esc(version) + ' mazmuni <strong>yangi versiya</strong> sifatida saqlanadi: tarix o‘chmaydi, yangi yozuvda qaysi versiyadan tiklangani ko‘rsatiladi.</p><form data-real-form="policy-restore"' + h.attr('version', version) + '>' +
        h.field('Tiklash sababi', 'restoreReason', h.textarea('restoreReason', '', ' rows="2" required minlength="5" maxlength="500"'), '5–500 belgi. Versiyalar jadvalida ko‘rinadi.') + h.formError() +
        '<div class="buttons"><button type="button" data-real-action="close">Bekor qilish</button><button type="submit" class="primary">Yangi versiya sifatida tiklash</button></div></form>';
    }
    function baselinesPanel(model) {
      var items = arr(model.items), problems = arr(model.problems);
      var rows = items.map(function (item) {
        return ['<strong>' + esc(item.title) + '</strong><small class="runtime-cell-note">' + esc(item.summary || '') + '</small>', esc(item.platform || '—'), esc((item.version || '—') + ' · ' + dateOnly(item.date)),
                esc(item.fieldCount) + ' maydon', h.button('Ko‘rish va qo‘llash', 'baseline-open', h.attr('id', item.id), 'text-button')];
      });
      return '<section class="panel"><div class="runtime-section-head"><div><h2>Tayyor andozalar</h2><p>ARKON andozalari — boshlang‘ich nuqta. Ular CIS yoki boshqa tashkilot sertifikati emas va ularni qo‘llash tashkilotning o‘z qarori. Qo‘llash siyosatning yangi versiyasini yaratadi; avval nima o‘zgarishi ko‘rsatiladi.</p></div></div>' +
        (problems.length ? h.banner(problems.length + ' ta andoza fayli o‘qilmadi va ro‘yxatga kiritilmadi.', 'warn') : '') + h.table(['Andoza', 'Platforma', 'Versiya va sana', 'Hajmi', ''], rows, 'Andozalar topilmadi.') + '</section>';
    }
    function baselinePreview(baseline, preview, modes, admin) {
      var rows = arr(preview.rows).map(function (row) { return [(row.sectionLabel ? '<strong>' + esc(row.sectionLabel) + '</strong>' : '') + '<small class="runtime-cell-note"><code class="runtime-nowrap">' + esc(row.path) + '</code></small>', esc(textOf(row.current)), esc(textOf(row.baseline)), '<span class="runtime-nowrap">' + esc(actionLabels[row.action] || row.action || '') + '</span>', esc(row.why || '')]; });
      var counts = preview.counts || {};
      return '<p>' + esc(baseline.summary || '') + '</p>' + (baseline.notice ? h.banner(baseline.notice) : '') +
        '<form data-real-form="baseline-apply"' + h.attr('id', baseline.id) + '><fieldset' + (admin ? '' : ' disabled') + '>' +
        h.field('Qo‘llash usuli', 'baselineMode', h.select('baselineMode', arr(modes).map(function (item) { return [item.id, item.label]; }), preview.mode, ' data-real-change="baseline-mode"' + h.attr('id', baseline.id))) +
        (preview.willChange ? '<p>' + esc(Object.keys(counts).map(function (key) { return (actionLabels[key] || key) + ': ' + counts[key]; }).join(' · ')) + '</p>' : h.banner('Joriy siyosat bu andoza bilan allaqachon mos: yangi versiya yaratilmaydi.')) +
        h.table(['Maydon', 'Hozir', 'Andozada', 'Amal', 'Asos'], rows, 'O‘zgarish yo‘q.') +
        (preview.willChange ? h.field('Sabab · ixtiyoriy', 'baselineReason', h.input('baselineReason', '', ' maxlength="500"'), 'Bo‘sh bo‘lsa, andoza nomi yoziladi.') : '') + h.formError() +
        '<div class="buttons"><button type="button" data-real-action="close">Yopish</button>' + (admin && preview.willChange ? '<button type="submit" class="primary">Yangi versiya sifatida qo‘llash</button>' : '') + '</div></fieldset></form>';
    }

    // SET-13 ---------------------------------------------------------------------------------------------------------------
    function riskPanel(model, categories, categoryNames, admin) {
      var effective = model.effective || {}, bands = effective.epssBands || {}, defaults = effective.criticalityDefaults || {}, fields = {};
      arr(model.fields).forEach(function (item) { fields[item.field] = item; });
      function hint(name) { return fields[name] ? fields[name].help + ' (' + (fields[name].min != null ? fields[name].min + '–' + fields[name].max + ', ' : '') + 'standart: ' + (typeof fields[name].default === 'object' ? '—' : fields[name].default) + ')' : ''; }
      function numberField(label, name, value, spec) { return h.field(label, name, h.input(name, value, ' type="number" required min="' + spec.min + '" max="' + spec.max + '" step="' + spec.step + '"'), spec.hint); }
      var likelihoods = arr(fields.defaultLikelihood && fields.defaultLikelihood.choices).map(function (item) { return [item, item]; });
      var critRows = [['', 'belgilanmagan']].concat([1, 2, 3, 4].map(function (level) { return [String(level), criticalityNames[level]]; }));
      return '<section class="panel"><div class="runtime-section-head"><div><h2>Xavf dvigateli sozlamalari</h2><p>' + esc(model.note || '') + '</p></div></div>' +
        '<form data-real-form="risk-settings"><fieldset' + (admin ? '' : ' disabled') + '>' +
        h.group('Ehtimolni belgilash', '<div class="runtime-form-grid">' +
          numberField('EPSS eskirish muddati (kun)', 'riskStaleDays', effective.epssStaleAfterDays, {min: 1, max: 365, step: 1, hint: hint('epssStaleAfterDays')}) +
          numberField('«Juda yuqori» chegarasi (EPSS)', 'riskBandVeryHigh', bands.veryHigh, {min: 0.2, max: 0.9, step: 'any', hint: hint('epssBands.veryHigh')}) +
          numberField('«Yuqori» chegarasi (EPSS)', 'riskBandHigh', bands.high, {min: 0.05, max: 0.5, step: 'any', hint: hint('epssBands.high')}) +
          numberField('«O‘rta» chegarasi (EPSS)', 'riskBandMedium', bands.medium, {min: 0.005, max: 0.1, step: 'any', hint: hint('epssBands.medium')}) +
          h.field('KEV va EPSS yo‘q bo‘lsa ehtimol', 'riskLikelihood', h.select('riskLikelihood', likelihoods, effective.defaultLikelihood), hint('defaultLikelihood')) + '</div>') +
        h.group('Bog‘liq omillar', '<div class="runtime-form-grid">' +
          h.field('Internetga ochiq qurilma: qadam', 'riskExposure', h.select('riskExposure', [['1', '1 pog‘ona'], ['2', '2 pog‘ona']], String(effective.exposureSteps)), hint('exposureSteps')) +
          h.field('Tasdiqlangan himoya chorasi: qadam', 'riskMitigation', h.select('riskMitigation', [['0', '0 (xavfni pasaytirmaydi)'], ['1', '1 pog‘ona']], String(effective.mitigationSteps)), hint('mitigationSteps')) + '</div>') +
        h.group('Qurilma turi bo‘yicha standart muhimlik', '<div class="runtime-form-grid runtime-form-grid-3">' + arr(categories).map(function (category) {
          return h.field(categoryNames[category] || category, 'riskCriticality-' + category, h.select('riskCriticality-' + category, critRows, defaults[category] ? String(defaults[category]) : ''), '');
        }).join('') + '</div>', hint('criticalityDefaults')) +
        h.field('O‘zgartirish sababi · ixtiyoriy', 'riskReason', h.input('riskReason', '', ' maxlength="500"'), 'Siyosat versiyalari jadvalida ko‘rinadi.') + h.formError() +
        actions(['<button type="submit" class="primary">Yangi versiya sifatida saqlash</button>']) + '</fieldset></form>' + (!admin ? h.banner('Sozlamalarni administrator o‘zgartiradi.') : '') +
        '<p class="runtime-muted">Siyosat versiyasi: ' + esc(model.policyVersion) + '. Xavf formulasi o‘zgarmaydi; faqat shu raqamlar sozlanadi.</p></section>';
    }

    // SET-11 ---------------------------------------------------------------------------------------------------------------
    function softwarePanel(model, admin) {
      var value = model.value || {}, entries = arr(value.entries), summary = model.summary || {}, labels = model.listLabels || {}, now = model.now || new Date().toISOString();
      var modeRows = Object.keys(model.modeLabels || {}).map(function (key) { return [key, model.modeLabels[key]]; });
      var sections = ['prohibited', 'allowed', 'special'].map(function (kind) {
        var rows = entries.filter(function (item) { return item.list === kind; }).map(function (item) {
          var expired = kind === 'special' && item.expiresAt && String(item.expiresAt).slice(0, 10) < String(now).slice(0, 10);
          return ['<strong>' + esc(item.name) + '</strong>' + (item.publisher ? '<small class="runtime-cell-note">' + esc(item.publisher) + '</small>' : ''), esc(item.version || 'istalgan'), esc(item.platform === 'any' ? 'hammasi' : item.platform),
                  esc(item.reason || '—') + (item.owner ? '<small class="runtime-cell-note">Mas’ul: ' + esc(item.owner) + '</small>' : ''),
                  kind === 'special' ? esc(dateOnly(item.expiresAt)) + (expired ? ' ' + badge('stopped', 'Muddati tugagan') : '') + (arr(item.devices).length ? '<small class="runtime-cell-note">' + esc(item.devices.join(', ')) + '</small>' : '') : '—',
                  admin ? h.button('O‘chirish', 'software-remove', h.attr('id', item.id), 'text-button runtime-danger-text') : '—'];
        });
        return '<h3>' + esc(labels[kind] || kind) + ' (' + rows.length + ')</h3>' + h.table(['Dastur', 'Versiya', 'Platforma', 'Sabab', kind === 'special' ? 'Muddat' : '—', ''], rows, 'Yozuv yo‘q.');
      }).join('');
      return '<section class="panel"><div class="runtime-section-head"><div><h2>Dasturlar ro‘yxatlari</h2><p>Windows va Linux dasturlar inventarizatsiyasi shu ro‘yxatlar bilan solishtiriladi. Ro‘yxatga kirmagan dastur ruxsat etilgan deb hisoblanmaydi; inventarizatsiya to‘liq bo‘lmasa, natija «tekshirilmadi» bo‘ladi.</p></div>' +
        (admin ? '<div class="runtime-head-actions">' + h.button(h.glyph('plus') + 'Yozuv qo‘shish', 'software-add', '', 'primary') + '</div>' : '') + '</div>' +
        '<form data-real-form="software-mode"><fieldset' + (admin ? '' : ' disabled') + '>' + h.field('Baholash usuli', 'softwareMode', h.select('softwareMode', modeRows, value.mode || 'deny_only'), 'Taqiqlangan dastur har doim topilma. «Ruxsat etilgan ro‘yxat» usulida ro‘yxatda yo‘q dasturlar ham topilma bo‘ladi: ro‘yxat to‘liq bo‘lsagina yoqing.') + h.formError() +
        actions(['<button type="submit" class="primary">Usulni saqlash</button>']) + '</fieldset></form>' +
        (summary.text ? note(summary.text) : '') + sections + (!admin ? h.banner('Ro‘yxatlarni administrator o‘zgartiradi.') : '') + '</section>';
    }
    function softwareForm(model) {
      var labels = model.listLabels || {}, listRows = Object.keys(labels).map(function (key) { return [key, labels[key]]; });
      return '<form data-real-form="software-entry">' +
        '<div class="runtime-form-grid">' + h.field('Ro‘yxat', 'softwareList', h.select('softwareList', listRows, 'prohibited', ' data-real-change="software-list"')) +
        h.field('Platforma', 'softwarePlatform', h.select('softwarePlatform', [['any', 'Windows va Linux'], ['windows', 'Windows'], ['linux', 'Linux']], 'any')) + '</div>' +
        h.field('Dastur nomi', 'softwareName', h.input('softwareName', '', ' required maxlength="200"'), 'Nom to‘liq yozilishi kerak (katta-kichik harf farqsiz). Nomning boshlanishiga moslash uchun oxiriga bitta «*» qo‘ying, masalan «TeamViewer*».') +
        '<div class="runtime-form-grid">' + h.field('Ishlab chiqaruvchi · ixtiyoriy', 'softwarePublisher', h.input('softwarePublisher', '', ' maxlength="200"')) +
        h.field('Versiya boshlanishi · ixtiyoriy', 'softwareVersion', h.input('softwareVersion', '', ' maxlength="64"'), 'Masalan: «15» yozuvi 15.4.2 ga ham mos.') + '</div>' +
        h.field('Sabab', 'softwareReason', h.textarea('softwareReason', '', ' rows="2" maxlength="500" minlength="5"'), 'Taqiqlangan va maxsus ruxsatli yozuvlar uchun majburiy (5–500 belgi).') +
        h.field('Mas’ul', 'softwareOwner', h.input('softwareOwner', '', ' maxlength="120"'), 'Maxsus ruxsatli yozuv uchun majburiy; boshqa ro‘yxatlarda ixtiyoriy.') +
        '<div id="softwareSpecial" hidden>' + h.field('Amal qilish muddati', 'softwareExpires', h.input('softwareExpires', '', ' type="date"'), 'Muddati tugagach ruxsat o‘z-o‘zidan to‘xtaydi.') +
        h.field('Qurilmalar · ixtiyoriy', 'softwareDevices', h.textarea('softwareDevices', '', ' rows="2" maxlength="2000"'), 'Har satrda bitta IP yoki nom. Bo‘sh bo‘lsa, hamma qurilmaga.') + '</div>' +
        h.formError() + '<div class="buttons"><button type="button" data-real-action="close">Bekor qilish</button><button type="submit" class="primary">Qo‘shish</button></div></form>';
    }

    // SET-12 ---------------------------------------------------------------------------------------------------------------
    function exceptionsPanel(model) {
      var items = arr(model.items), admin = model.admin, canRevoke = model.canRevoke;
      var tone = {active: 'complete', expired: 'stopped', revoked: 'paused'};
      var rows = items.map(function (item) {
        var object = item.object || {};
        return ['<strong>' + esc(object.checkId || '—') + '</strong><small class="runtime-cell-note">' + esc((object.device || '—') + (object.port ? ' · port ' + object.port : '')) + '</small>', esc(item.reason || '—'),
                esc(item.owner || '—'), esc(dateOnly(item.expiresAt)), badge(tone[item.state] || 'paused', item.stateLabel || item.state) + (item.state === 'revoked' && item.revokeReason ? '<small class="runtime-cell-note">' + esc(item.revokeReason) + '</small>' : ''),
                esc(item.createdBy || '—') + '<small class="runtime-cell-note">' + esc(dateOnly(item.createdAt)) + '</small>',
                item.state === 'active' && canRevoke ? h.button('Bekor qilish', 'exception-revoke', h.attr('id', item.id), 'text-button runtime-danger-text') : '—'];
      });
      return '<section class="panel"><div class="runtime-section-head"><div><h2>Topilma istisnolari</h2><p>Bilib turib qabul qilingan xavf. Istisno muddatli: muddat tugagach u qo‘llanishdan to‘xtaydi va topilma oddiy topilma sifatida qaytadi. Istisno topilmani o‘chirmaydi, hisobotlarda alohida ko‘rsatiladi.</p></div>' +
        (admin ? '<div class="runtime-head-actions">' + h.button(h.glyph('plus') + 'Istisno qo‘shish', 'exception-add', '', 'primary') + '</div>' : '') + '</div>' +
        h.table(['Obyekt', 'Sabab', 'Mas’ul', 'Muddat', 'Holat', 'Kim qo‘shgan', ''], rows, 'Istisno qo‘shilmagan.') + (!admin ? h.banner('Istisnoni administrator qo‘shadi; administrator va auditor bekor qila oladi.') : '') + '</section>';
    }
    function exceptionForm(model, prefill) {
      prefill = prefill || {};
      return '<p>Istisno faqat shu aniq obyekt uchun amal qiladi va ko‘pi bilan ' + esc(model.maxDays || 730) + ' kunga beriladi.</p><form data-real-form="exception">' +
        h.field('Tekshiruv kodi', 'exceptionCheck', h.input('exceptionCheck', prefill.checkId || '', ' required maxlength="128" placeholder="Masalan: WIN-POLICY-SOFTWARE-DENIED"'), 'Topilmaning tekshiruv kodi (topilma oynasida ko‘rinadi).') +
        '<div class="runtime-form-grid">' + h.field('Qurilma', 'exceptionDevice', h.input('exceptionDevice', prefill.device || '', ' required maxlength="255" placeholder="IP, nom yoki * (hamma qurilma)"'), 'Hamma qurilma uchun «*» yozing.') +
        h.field('Port · ixtiyoriy', 'exceptionPort', h.input('exceptionPort', prefill.port || '', ' type="number" min="1" max="65535"')) + '</div>' +
        h.field('Sabab', 'exceptionReason', h.textarea('exceptionReason', '', ' rows="3" required minlength="5" maxlength="500"'), 'Nima uchun xavf qabul qilinadi (5–500 belgi).') +
        '<div class="runtime-form-grid">' + h.field('Mas’ul shaxs', 'exceptionOwner', h.input('exceptionOwner', '', ' required minlength="2" maxlength="120"')) +
        h.field('Amal qilish muddati', 'exceptionExpires', h.input('exceptionExpires', '', ' type="date" required'), 'Kelajakdagi sana.') + '</div>' + h.formError() +
        '<div class="buttons"><button type="button" data-real-action="close">Bekor qilish</button><button type="submit" class="primary">Istisno qo‘shish</button></div></form>';
    }
    function revokeForm(id) {
      return '<p>Bekor qilingach, topilma yana oddiy topilma sifatida hisoblanadi. Istisno yozuvi tarixda qoladi.</p><form data-real-form="exception-revoke"' + h.attr('id', id) + '>' +
        h.field('Bekor qilish sababi', 'exceptionRevokeReason', h.textarea('exceptionRevokeReason', '', ' rows="2" required minlength="5" maxlength="500"'), '5–500 belgi.') + h.formError() +
        '<div class="buttons"><button type="button" data-real-action="close">Yopish</button><button type="submit" class="primary danger">Istisnoni bekor qilish</button></div></form>';
    }
    function holdReleaseForm(auditId) {
      return '<p>Audit <strong>' + esc(auditId) + '</strong> yana muddati bo‘yicha tozalanadigan bo‘ladi.</p><form data-real-form="hold-release"' + h.attr('id', auditId) + '>' +
        h.field('Sabab', 'holdReleaseReason', h.textarea('holdReleaseReason', '', ' rows="2" required minlength="5" maxlength="500"'), '5–500 belgi.') + h.formError() +
        '<div class="buttons"><button type="button" data-real-action="close">Yopish</button><button type="submit" class="primary">Ushlab turishni olib tashlash</button></div></form>';
    }

    return {blockerList: blockerList, generalPreferences: generalPreferences, interfacePanel: interfacePanel, credentialTestForm: credentialTestForm, credentialTestResult: credentialTestResult, canTest: canTest,
            templatePanel: templatePanel, retentionPanel: retentionPanel, retentionPlanView: retentionPlanView, licensePanel: licensePanel, versionsPanel: versionsPanel,
            diffView: diffView, versionView: versionView, restoreForm: restoreForm, baselinesPanel: baselinesPanel, baselinePreview: baselinePreview, riskPanel: riskPanel, softwarePanel: softwarePanel,
            softwareForm: softwareForm, exceptionsPanel: exceptionsPanel, exceptionForm: exceptionForm, revokeForm: revokeForm, holdReleaseForm: holdReleaseForm};
  }

  root.ARKONSettings = {create: create, notificationOn: notificationOn, themeToApply: themeToApply, collectGeneral: collectGeneral, collectTemplate: collectTemplate, collectRisk: collectRisk,
                        softwareEntry: softwareEntry, retentionApplyBody: retentionApplyBody, retentionBlockers: retentionBlockers, totalDeletable: totalDeletable, credentialTestKinds: credentialTestKinds};
})(typeof window !== 'undefined' ? window : globalThis);
