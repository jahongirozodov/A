/* ARKON Desktop: the inventory change view (LAN-07), the inventory card parts (LAN-06) and the "show more" footer of long inventory tables (TZ 21).
 *
 * Pure functions: they take the plain answer of ``GET /api/inventory/changes`` and the small helper set of desktop-runtime.js (esc, button, attr, table, ...)
 * and return HTML text or plain objects. There is no DOM access, no network and no timer here; desktop-runtime.js loads the data and binds the events.
 * tests/inventory-panels.test.mjs covers this file. Nothing here invents a change: every row is shown as the server returned it, with its own reason. */
(function (root) {
  'use strict';

  var PAGE = 50;
  var KIND_BADGE = {new_asset: 'running', reappeared: 'running', not_observed: 'stopped', ip_changed: 'paused', mac_on_several_addresses: 'paused',
                    service_opened: 'paused', service_closed: 'is-observed', version_changed: 'is-observed'};

  function arr(value) { return Array.isArray(value) ? value : []; }
  function dateTimeUtc(value) { return value ? String(value).slice(0, 16).replace('T', ' ') : '—'; }
  function short(hash) { return hash ? String(hash).slice(0, 12) : ''; }

  /** The rows that pass the kind filter (``hidden`` maps a kind to true when its chip is off). */
  function visibleRows(view, hidden) {
    var off = hidden || {};
    return arr(view && view.rows).filter(function (row) { return row && typeof row === 'object' && !off[row.kind]; });
  }

  /** The one-line detail of a row: what differs, in the words of the evidence. Device and value texts are data: the caller escapes them. */
  function detailText(row) {
    var d = row.details || {};
    if (row.kind === 'service_opened' || row.kind === 'service_closed') return d.service || '';
    if (row.kind === 'version_changed') return (d.subject === 'os' ? 'OS' : d.subject || '') + ': ' + (d.before || '—') + ' → ' + (d.after || '—');
    if (row.kind === 'ip_changed' || row.kind === 'mac_on_several_addresses') return (d.fromIp || '—') + ' → ' + (d.toIp || '—') + ' · ' + (d.mac || '');
    return '';
  }

  /** "Show more" footer of a table cut at ``shown`` rows out of ``total``. Empty when everything is shown. */
  function more(h, shown, total, action, step) {
    if (shown >= total) return '';
    var next = Math.min(step || PAGE, total - shown);
    return '<p class="runtime-muted topo-more">' + shown + ' / ' + total + ' ko‘rsatilmoqda. ' + h.button('Yana ' + next + ' ta ko‘rsatish', action, '', 'secondary') + '</p>';
  }

  var CHAIN = {untrusted_chain: 'Zanjir ishonchli emas', hostname_mismatch: 'Sertifikatdagi nom manzilga mos emas', validity_period: 'Sertifikat muddati yaroqsiz',
               validation_failed: 'Sertifikat tekshiruvdan o‘tmadi'};
  var SOURCE_NOTE = {operator: 'operator kiritgan', evidence: 'dalildan (import yoki audit)'};

  /** One row per observed TLS certificate of a device's services. Nothing is guessed: a missing field stays empty and the chain state is the one the probe recorded. */
  function certificateRows(services) {
    var rows = [];
    arr(services).forEach(function (service) {
      var tls = service && typeof service.tls === 'object' && service.tls ? service.tls : null;
      var cert = tls && typeof tls.certificate === 'object' && tls.certificate ? tls.certificate : null;
      if (!cert) return;
      var chain = tls.verified === true ? 'Zanjir va nom tasdiqlangan' : (tls.validationError ? (CHAIN[tls.validationError] || CHAIN.validation_failed) : 'Zanjir tekshiruvi natijasi noma’lum');
      var validity = cert.expired === true ? 'Muddati tugagan' : cert.notYetValid === true ? 'Hali kuchga kirmagan' : typeof cert.daysRemaining === 'number' ? 'Yana ' + cert.daysRemaining + ' kun' : '';
      rows.push({port: String(service.port || '') + '/' + String(service.transport || 'tcp'), subject: cert.subject || '', issuer: cert.issuer || '',
                 from: String(cert.notBefore || '').slice(0, 10), to: String(cert.notAfter || '').slice(0, 10), chain: chain, validity: validity,
                 observedOnly: tls.certificateObservationOnly === true, fingerprint: cert.sha256Fingerprint || ''});
    });
    return rows;
  }

  /** The SNMP interface rows a device answered with (read-only IF-MIB), as plain objects. */
  function interfaceRows(hardware) {
    return arr(hardware && hardware.snmpInterfaces).filter(function (row) { return row && typeof row === 'object'; }).map(function (row) {
      return {name: String(row.ifName || (row.ifIndex != null ? '#' + row.ifIndex : '')), speed: typeof row.ifHighSpeedMbps === 'number' ? String(row.ifHighSpeedMbps) : '', alias: String(row.ifAlias || '')};
    });
  }

  /** The rows of the «Qurilma tasnifi» group of the device card (LAN-05): label with confidence word, the reasons, and, while the evidence-based class is still unknown,
   *  a line saying that the plain «Turi» row is the value stored on the record and not a classification. */
  function classificationRows(device) {
    var cls = device && typeof device.classification === 'object' && device.classification ? device.classification : null;
    if (!cls || !cls.label) return [];
    var level = cls.confidence && cls.confidence !== 'unknown' && cls.confidenceLabel ? ' · ' + cls.confidenceLabel : '';
    var stored = typeof device.type === 'string' && device.type && device.type !== 'Noma’lum' && device.type !== 'Boshqa';
    return [['Aniqlangan tur', cls.label + level], ['Sabab', arr(cls.reasons).join(' ')],
            ['«Turi» haqida', cls.role === 'unknown' && stored ? 'Yuqoridagi «Turi» yozuvda saqlangan qiymat; ARKON uni dalil asosidagi tasnif deb hisoblamaydi.' : ''],
            ['Hisoblash', cls.computedOnRead ? 'Ko‘rish paytida saqlangan dalildan hisoblandi; audit natijasi o‘zgarmagan.' : '']];
  }

  var SOFTWARE_STATE = {read: ['To‘liq o‘qildi', 'running'], partial: ['Qisman o‘qildi', 'paused'], not_read: ['O‘qilmadi', 'stopped'],
                        not_applicable: ['Taalluqli emas', 'is-observed'], invalid: ['Yaroqsiz dalil', 'stopped']};
  var SOFTWARE_PAGE = 100;

  /** The software rows that match the search text (name, version or publisher; case-insensitive). The list itself is never changed. */
  function softwareRows(view, query) {
    var rows = arr(view && view.items).filter(function (row) { return row && typeof row === 'object' && typeof row.name === 'string'; });
    var needle = String(query || '').trim().toLowerCase();
    if (!needle) return rows;
    return rows.filter(function (row) { return [row.name, row.version, row.publisher].some(function (value) { return typeof value === 'string' && value.toLowerCase().indexOf(needle) >= 0; }); });
  }

  function archText(value) { return value === '64' ? '64-bit' : value === '32' ? '32-bit' : '—'; }

  function create(h) {
    var esc = h.esc, button = h.button, attr = h.attr;
    // The interface shows time in the audit office's zone (DD.MM.YYYY HH:MM); without the interface's formatter the stored UTC text is cut instead.
    var dateTime = typeof h.date === 'function' ? function (value) { return value ? h.date(value) : '—'; } : dateTimeUtc;

    function provenance(entry) {
      if (!entry || !entry.value) return '<span class="runtime-muted">Kiritilmagan</span>';
      var note = SOURCE_NOTE[entry.source] || '';
      // The author and the date are data: they stay as they are in every language.
      var who = entry.source === 'operator' && (entry.by || entry.at) ? '<span translate="no">: ' + esc((entry.by || '') + (entry.by && entry.at ? ', ' : '') + (entry.at ? dateTime(entry.at) : '')) + '</span>' : '';
      return '<span translate="no">' + esc(entry.value) + '</span>' + (note ? ' <span class="runtime-muted"><span aria-hidden="true">· </span><span>' + esc(note) + '</span>' + who + '</span>' : '') +
        (entry.evidenceValue ? '<br><span class="runtime-muted">Dalildagi qiymat: <span translate="no">' + esc(entry.evidenceValue) + '</span></span>' : '');
    }

    /** "Mas’ul va joylashuv" of the inventory card: who is responsible, where the device is, and the criticality set on the device. The form is for writers only. */
    function profileGroup(profile, assetId, canWrite) {
      var p = profile && typeof profile === 'object' ? profile : null;
      if (!p) return '';
      var level = p.criticality && p.criticality.level ? esc(p.criticality.name || ('Daraja ' + p.criticality.level)) + ' <span class="runtime-muted" translate="no">· ' + esc((p.criticality.by || '') + (p.criticality.at ? ', ' + dateTime(p.criticality.at) : '')) + '</span>' :
        '<span class="runtime-muted">Qurilma darajasida belgilanmagan (guruh va qiymatni «Xavf» yorlig‘idan qarang)</span>';
      var rows = '<dl class="kv"><div><dt>Mas’ul</dt><dd>' + provenance(p.owner) + '</dd></div><div><dt>Joy</dt><dd>' + provenance(p.location) + '</dd></div><div><dt>Muhimlik</dt><dd>' + level + '</dd></div></dl>';
      var form = canWrite ? '<form data-real-form="asset-profile"' + attr('asset-id', assetId) + '><div class="runtime-form-grid">' +
        h.field('Mas’ul', 'assetOwner', h.input('assetOwner', p.owner && p.owner.source === 'operator' ? p.owner.value : '', ' maxlength="120" autocomplete="off" placeholder="F.I.Sh. yoki bo‘lim"'), 'Bo‘sh qoldirilsa, operator qiymati o‘chadi.') +
        h.field('Joy', 'assetLocation', h.input('assetLocation', p.location && p.location.source === 'operator' ? p.location.value : '', ' maxlength="120" autocomplete="off" placeholder="Xona, shkaf yoki filial"'), 'Muallif va sana avtomatik yoziladi.') +
        '</div><p class="form-error" role="alert" hidden></p><div class="buttons"><button type="submit" class="primary">Saqlash</button></div></form>' : '';
      return '<section class="kv-group" id="assetProfile"><h3>Mas’ul va joylashuv</h3>' + rows + form + '</section>';
    }

    /** The interface table of the card; an honest note when the device was not read over SNMP. */
    function interfacePanel(hardware) {
      var rows = interfaceRows(hardware);
      if (!rows.length) return '<p class="runtime-muted">Interfeys ro‘yxati o‘qilmagan: u faqat SNMP orqali o‘qilgan qurilmalar uchun mavjud. Qurilmaning manzili va MAC «Tarmoq» bo‘limida.</p>';
      return h.table(['Interfeys', 'Tezlik (Mbit/s)', 'Izoh'], rows.map(function (row) { return ['<span class="mono">' + esc(row.name) + '</span>', esc(row.speed || '—'), esc(row.alias || '—')]; }), '');
    }

    /** TLS certificates seen on the device's services. Only the public certificate was observed; no credential or application data was sent. */
    function certificatePanel(services) {
      var rows = certificateRows(services);
      if (!rows.length) return '<p class="runtime-muted">Sertifikat kuzatilmagan: TLS xizmati topilmagan yoki sertifikat o‘qilmadi.</p>';
      return h.table(['Port', 'Sertifikat', 'Amal qilish', 'Holat'], rows.map(function (row) {
        return ['<span class="mono cert-port">' + esc(row.port) + '</span>',
          '<span translate="no">' + esc(row.subject || '—') + '</span><br><span class="runtime-muted">Beruvchi:</span> <span translate="no">' + esc(row.issuer || '—') + '</span><br><span class="runtime-muted">SHA-256:</span> <span class="mono" title="SHA-256">' + esc(short(row.fingerprint)) + '</span>',
          esc(row.from + ' — ' + row.to) + (row.validity ? '<br><span class="runtime-muted">' + esc(row.validity) + '</span>' : ''),
          esc(row.chain) + (row.observedOnly ? '<br><span class="runtime-muted">Faqat kuzatildi: ulanishdan keyin hech narsa yuborilmagan.</span>' : '')];
      }), '');
    }

    function kindChips(view, hidden) {
      var counts = (view && view.counts) || {};
      return '<div class="topo-kinds" role="group" aria-label="O‘zgarish turi bo‘yicha filtr">' + arr(view && view.kinds).map(function (item) {
        var off = !!(hidden && hidden[item.kind]);
        return button(esc(item.label) + '<i>' + (counts[item.kind] || 0) + '</i>', 'change-kind', attr('kind', item.kind) + attr('focus-key', 'change-kind-' + item.kind) + ' aria-pressed="' + String(!off) + '"', 'chip');
      }).join('') + '</div>';
    }

    function evidenceCell(row) {
      var refs = arr(row.evidence);
      var from = row.fromAuditId ? '<span class="runtime-muted">' + esc(row.fromAuditId) + ' → ' + esc(row.auditId || '') + '</span>' : '<span class="runtime-muted">' + esc(row.auditId || '') + '</span>';
      return from + (refs.length && refs[0].sha256 ? '<br><span class="mono" title="SHA-256">' + esc(short(refs[0].sha256)) + '</span>' : '');
    }

    /** The detail cell: what differs; a MAC after the addresses goes on its own line so it is never cut in the middle. */
    function detailCell(row) {
      var parts = detailText(row).split(' · ');
      return esc(parts[0]) + (parts.length > 1 && parts[1] ? '<br><span class="mono">' + esc(parts.slice(1).join(' · ')) + '</span>' : '');
    }

    /** The change table of the Devices page: counts per kind, a filter, the rows with their reasons, and what the comparison does not do. */
    function changesPanel(view, options) {
      var opts = options || {};
      if (!view) return '';
      var all = arr(view.rows), rows = visibleRows(view, opts.hidden), limit = Math.max(PAGE, opts.limit || PAGE), shown = rows.slice(0, limit);
      var empty = !all.length ? (arr(view.audits).length < 2 ? 'Taqqoslash uchun kamida ikkita jonli audit kerak. Hozircha o‘zgarish ko‘rsatilmaydi.' : 'Jonli auditlar orasida o‘zgarish kuzatilmadi.') : 'Tanlangan filtrga mos o‘zgarish yo‘q.';
      var body = shown.map(function (row) {
        return ['<span class="num">' + esc(dateTime(row.at)) + '</span>', '<span class="status-badge ' + (KIND_BADGE[row.kind] || 'stopped') + '">' + esc(row.label) + '</span>',
          (row.name && row.name !== row.ip ? esc(row.name) + ' ' : '') + '<span class="mono">' + esc(row.ip || '—') + '</span>', detailCell(row), esc(row.reason || ''), evidenceCell(row)];
      });
      return '<section class="panel" id="inventoryChanges"><div class="runtime-section-head"><div><h2>Inventar o‘zgarishlari</h2>' +
        '<p>Jonli auditlar orasidagi farq. Ko‘rsatilgan narsa faqat kuzatilgan farq; sababi aytilmaydi.</p></div></div>' + kindChips(view, opts.hidden) +
        h.table(['Vaqt', 'Tur', 'Qurilma', 'Tafsilot', 'Asos', 'Dalil'], body, empty) + more(h, shown.length, rows.length, 'change-more') +
        '<ul class="runtime-muted topo-limits">' + arr(view.limits).map(function (text) { return '<li>' + esc(text) + '</li>'; }).join('') + '</ul></section>';
    }

    /** One line per read source of the software list: what was read, how far, and the reason when it was not (or not all). */
    function softwareSources(view) {
      var sources = arr(view && view.sources).filter(function (source) { return source && typeof source === 'object'; });
      if (!sources.length) return '';
      return '<ul class="topo-limits software-sources">' + sources.map(function (source) {
        var state = SOFTWARE_STATE[source.state] || SOFTWARE_STATE.invalid, proof = source.evidence && typeof source.evidence === 'object' ? source.evidence : null;
        return '<li><span class="status-badge ' + state[1] + '">' + esc(state[0]) + '</span> <b>' + esc(source.label || '') + '</b>' +
          (typeof source.rows === 'number' && source.state !== 'not_applicable' ? ' <span class="runtime-muted"><span aria-hidden="true">· </span><span>' + source.rows + ' qator o‘qildi</span></span>' : '') +
          (source.reason ? '<br><span class="runtime-muted">' + esc(source.reason) + '</span>' : '') +
          (proof && proof.sha256 ? '<br><span class="runtime-muted">Dalil: <span class="mono" translate="no">' + esc(proof.checkId || '') + '</span> · SHA-256 <span class="mono" title="SHA-256">' + esc(short(proof.sha256)) + '</span>' + (proof.observedAt ? ' · ' + esc(dateTime(proof.observedAt)) : '') + '</span>' : '') + '</li>';
      }).join('') + '</ul>';
    }

    /** The searchable table of the list with its "show more" footer. ``opts``: ``query``, ``limit``. */
    function softwareList(view, options) {
      var opts = options || {}, all = softwareRows(view, ''), rows = softwareRows(view, opts.query), limit = Math.max(SOFTWARE_PAGE, opts.limit || SOFTWARE_PAGE), shown = rows.slice(0, limit);
      var empty = !all.length ? 'Ko‘rsatish uchun dastur qatori yo‘q.' : 'Qidiruvga mos dastur topilmadi.';
      return h.table(['Nomi', 'Versiya', 'Nashriyotchi', 'Razryad', 'Manba'], shown.map(function (row) {
        var repeats = typeof row.repeats === 'number' && row.repeats > 0 ? '<br><span class="runtime-muted">Ro‘yxatda ' + (row.repeats + 1) + ' marta uchradi; bir marta ko‘rsatildi.</span>' : '';
        return ['<span translate="no">' + esc(row.name) + '</span>' + repeats, row.version ? '<span class="mono" translate="no">' + esc(row.version) + '</span>' : '<span class="runtime-muted">Noma’lum</span>',
          row.publisher ? '<span translate="no">' + esc(row.publisher) + '</span>' : '<span class="runtime-muted">Noma’lum</span>', esc(archText(row.arch)), '<span class="mono" translate="no">' + esc(row.origin || '') + '</span>'];
      }), empty) + more(h, shown.length, rows.length, 'software-more', SOFTWARE_PAGE);
    }

    /** The "Dasturlar" tab of a device: sources with their state, what the list leaves out, a search field and the table. No verdict is drawn from the list. */
    function softwarePanel(view, options) {
      var opts = options || {};
      if (!view || typeof view !== 'object' || !arr(view.sources).length) {
        return '<p class="runtime-muted">Bu qurilma uchun dasturlar ro‘yxati o‘qilmagan: Windows hisobi (WinRM) yoki Linux SSH hisobi bilan o‘qilmagan yoki qurilma shunday turdagi emas. Ro‘yxat yo‘qligi dasturlar yo‘qligini bildirmaydi.</p>' +
          '<ul class="runtime-muted topo-limits">' + arr(view && view.limits).map(function (text) { return '<li>' + esc(text) + '</li>'; }).join('') + '</ul>';
      }
      var total = typeof view.total === 'number' ? view.total : softwareRows(view, '').length, listed = softwareRows(view, '').length;
      var headline = !listed ? 'Dasturlar ro‘yxati olinmadi. Ro‘yxat yo‘qligi dasturlar yo‘qligini bildirmaydi.' : view.complete ? total + ' ta dastur to‘liq o‘qildi.' : total + ' ta dastur qatori ko‘rsatilmoqda; ro‘yxat to‘liq emas, qolgan dasturlar noma’lum.';
      var cut = view.viewLimited ? '<p class="runtime-muted">Ko‘rinish ' + listed + ' qatorgacha cheklangan; qolganlari bu yerda ko‘rsatilmaydi.</p>' : '';
      var repeated = view.repeated > 0 ? '<p class="runtime-muted">Takrorlangan qatorlar bir marta ko‘rsatilgan (jami ' + view.repeated + ' ta takror).</p>' : '';
      return '<p><b>' + esc(headline) + '</b></p>' + softwareSources(view) + cut + repeated +
        '<div class="runtime-toolbar">' + h.field('Dastur qidirish', 'softwareQuery', h.input('softwareQuery', opts.query || '', ' type="search" maxlength="150" autocomplete="off" placeholder="Nomi, versiyasi yoki nashriyotchisi" data-real-input="software-query"')) + '</div>' +
        '<div id="softwareList">' + softwareList(view, opts) + '</div>' +
        '<ul class="runtime-muted topo-limits">' + arr(view.limits).map(function (text) { return '<li>' + esc(text) + '</li>'; }).join('') + '</ul>';
    }

    return {changesPanel: changesPanel, kindChips: kindChips, softwarePanel: softwarePanel, softwareList: softwareList, profileGroup: profileGroup, interfacePanel: interfacePanel, certificatePanel: certificatePanel, more: function (shown, total, action, step) { return more(h, shown, total, action, step); }};
  }

  root.ARKONInventory = {create: create, visibleRows: visibleRows, detailText: detailText, certificateRows: certificateRows, classificationRows: classificationRows, interfaceRows: interfaceRows, softwareRows: softwareRows, SOFTWARE_PAGE: SOFTWARE_PAGE, PAGE: PAGE};
})(typeof window !== 'undefined' ? window : globalThis);
