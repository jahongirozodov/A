/* ARKON Desktop: the evidenced links, segments and zone matrix of the Topology page (TZ 6.1).
 *
 * Pure functions: they take the plain answer of ``GET /api/audits/{id}/topology`` and the small helper set of desktop-runtime.js (esc, button, attr, table, ...)
 * and return HTML text or plain objects. There is no DOM access, no network and no timer here; desktop-runtime.js loads the view, places the nodes and binds
 * the events. tests/topology-panels.test.mjs covers this file. Written in the same plain ES5 style as the rest of the interface code.
 *
 * Nothing here invents a link or a number. A link is drawn only when the server listed it with its evidence; "no link" is shown as "not known", never as
 * "not connected". The four kinds are kept apart in the line style (solid / dashed / dotted / not drawn) and in words, so colour is never the only signal. */
(function (root) {
  'use strict';

  var KINDS = ['physical', 'logical', 'estimated', 'unknown'];
  var KIND_LABELS = {physical: 'Tasdiqlangan fizik', logical: 'Mantiqiy', estimated: 'Taxminiy', unknown: 'Noma’lum'};
  var KIND_HELP = {
    physical: 'Ikkala qurilma ham bir-birini LLDP yoki CDP orqali e’lon qilgan. Xaritada qalin uzluksiz chiziq.',
    logical: 'Marshrut yoki NVR kanali asosida. Xaritada uzun uzilishli chiziq.',
    estimated: 'Faqat bir tomon e’lon qilgan yoki import fayli ko‘rsatgan: da’vo, fakt emas. Xaritada nuqtali chiziq.',
    unknown: 'Qo‘shni nomi auditdagi birorta qurilmaga aniq mos kelmadi. Xaritada chizilmaydi, faqat ro‘yxatda.'
  };
  var CERTAINTY_LABELS = {confirmed: 'tasdiqlangan', policy: 'siyosat', estimated: 'taxminiy'};
  var STATE_LABELS = {violation: 'Zid', observed_clean: 'Ochiq kuzatilmadi', not_checked: 'Tekshirilmagan', out_of_scope: 'Qamrovdan tashqari'};
  // "Not observed open" is a neutral blue, never the green of a pass: one vantage point cannot prove a direction blocked.
  var STATE_BADGE = {violation: 'paused', observed_clean: 'is-observed', not_checked: 'stopped', out_of_scope: 'stopped'};
  var PAGE = 50;

  function arr(value) { return Array.isArray(value) ? value : []; }
  function dateTimeUtc(value) { return value ? String(value).slice(0, 16).replace('T', ' ') : '—'; }
  function short(hash) { return hash ? String(hash).slice(0, 12) : ''; }
  function kindOf(link) { return KINDS.indexOf(link && link.kind) === -1 ? 'unknown' : link.kind; }

  // ---- pure logic (no markup) -------------------------------------------------------------------------------------------

  /** The nodes of a view by id: the audited devices, the unresolved neighbour texts and the audit computer. */
  function nodeIndex(view) {
    var index = {};
    arr(view && view.unresolved).forEach(function (node) { if (node && node.id) index[node.id] = node; });
    arr(view && view.nodes).forEach(function (node) { if (node && node.id) index[node.id] = node; });
    if (view && view.observer) index.observer = view.observer;
    return index;
  }

  /** A readable name of one end of a link. Device text is untrusted data: the caller escapes it. */
  function endpointName(index, id) {
    var node = index[id];
    if (!node) return String(id == null ? '' : id);
    if (node.kind === 'observer') return 'Audit kompyuteri';
    if (node.kind === 'unresolved') return node.name + ' (auditda yo‘q)';
    return node.name && node.name !== node.ip ? node.name + ' (' + node.ip + ')' : String(node.ip || node.name || id);
  }

  /** How many links of each kind the view holds (only what the server listed). */
  function kindCounts(view) {
    var counts = {physical: 0, logical: 0, estimated: 0, unknown: 0};
    arr(view && view.links).forEach(function (link) { counts[kindOf(link)] += 1; });
    return counts;
  }

  /** The links that pass the filters: kind not switched off, and both ends visible. ``visible`` is a map of device ids on the map, or null for all.
   *  The audit computer is always visible; an unresolved neighbour is visible when the device that named it is. */
  function selectLinks(view, hidden, visible) {
    var off = hidden || {};
    function shown(id, other) {
      if (id === 'observer') return true;
      if (typeof id === 'string' && id.indexOf('unresolved:') === 0) return !visible || !!visible[other];
      return !visible || !!visible[id];
    }
    return arr(view && view.links).filter(function (link) {
      return !off[kindOf(link)] && shown(link.a, link.b) && shown(link.b, link.a);
    });
  }

  /** The map group of a device when the grouping is "by subnet": the first segment the server placed it in (confirmed adapter subnet, then organization
   *  zone, then the estimated /24 prefix). A device with no segment keeps the "other addresses" group. */
  function segmentOf(view, node) {
    var ids = arr(node && node.segmentIds), segments = arr(view && view.segments);
    for (var i = 0; i < ids.length; i += 1) {
      var found = segments.filter(function (segment) { return segment.id === ids[i]; })[0];
      if (found) return found;
    }
    return null;
  }

  /** ``{deviceId: true}`` for the devices of one segment, or null for "all segments". */
  function segmentMembers(view, segmentId) {
    if (!segmentId) return null;
    var found = arr(view && view.segments).filter(function (segment) { return segment.id === segmentId; })[0];
    var members = {};
    if (found) arr(found.deviceIds).forEach(function (id) { members[id] = true; });
    return members;
  }

  /** The links one node takes part in (as either end), with the name of the other end. */
  function linksOf(view, nodeId) {
    var index = nodeIndex(view);
    return arr(view && view.links).filter(function (link) { return link.a === nodeId || link.b === nodeId; }).map(function (link) {
      var other = link.a === nodeId ? link.b : link.a;
      return {kind: kindOf(link), basis: link.basis, other: other, otherName: endpointName(index, other), link: link};
    });
  }

  /** A path between two points of the map: a curve that rises clear of the nodes between, so a link of two neighbouring nodes is not hidden behind them. */
  function curve(from, to) {
    var dx = to.x - from.x, dy = to.y - from.y, length = Math.sqrt(dx * dx + dy * dy) || 1;
    var bend = length < 300 ? 64 : Math.min(90, length * 0.2), cx = (from.x + to.x) / 2 - dy / length * bend, cy = (from.y + to.y) / 2 + dx / length * bend;
    return 'M' + from.x.toFixed(1) + ' ' + from.y.toFixed(1) + ' Q' + cx.toFixed(1) + ' ' + cy.toFixed(1) + ' ' + to.x.toFixed(1) + ' ' + to.y.toFixed(1);
  }

  /** The drawable links: ``[{id, kind, d}]``. A link is skipped when an end has no place on the map (an unresolved neighbour, a hidden device) or when
   *  the kind is ``unknown`` (it is listed, never drawn). ``positions`` maps a node id to the centre ``{x, y}`` the page gave it. */
  function linkPaths(view, hidden, visible, positions) {
    return selectLinks(view, hidden, visible).filter(function (link) {
      return kindOf(link) !== 'unknown' && positions[link.a] && positions[link.b];
    }).map(function (link) { return {id: link.id, kind: kindOf(link), a: link.a, b: link.b, d: curve(positions[link.a], positions[link.b])}; });
  }

  // ---- markup -----------------------------------------------------------------------------------------------------------

  function create(h) {
    var esc = h.esc, button = h.button, attr = h.attr;
    // The interface shows time in the audit office's zone (DD.MM.YYYY HH:MM); without the interface's formatter the stored UTC text is cut instead.
    var dateTime = typeof h.date === 'function' ? function (value) { return value ? h.date(value) : '—'; } : dateTimeUtc;
    function sorted(rows, getters) { return typeof h.sortRows === 'function' ? h.sortRows(rows, getters) : rows; }

    /** The segment filter of the toolbar: a labelled select. The certainty of each segment is said in words. */
    function segmentSelect(view, selected) {
      var segments = arr(view && view.segments).filter(function (segment) { return segment.deviceCount > 0; });
      if (!segments.length) return '';
      return '<label class="topo-segment"><span>Segment</span><select id="topoSegment" data-topo-segment><option value="">Barcha segmentlar</option>' + segments.map(function (segment) {
        return '<option value="' + esc(segment.id) + '"' + (segment.id === selected ? ' selected' : '') + '>' + esc(segment.label) + ' · ' + esc(CERTAINTY_LABELS[segment.certainty] || '') + ' · ' + segment.deviceCount + '</option>';
      }).join('') + '</select></label>';
    }

    /** The four link-kind filter chips with the counts the server listed. A chip is a toggle (``aria-pressed``). */
    function kindChips(view, hidden) {
      var counts = kindCounts(view);
      return '<div class="topo-kinds" role="group" aria-label="Bog‘lanish turi bo‘yicha filtr">' + KINDS.map(function (kind) {
        var off = !!(hidden && hidden[kind]);
        return button('<i class="lk-sample lk-' + kind + '" aria-hidden="true"></i>' + esc(KIND_LABELS[kind]) + '<i>' + counts[kind] + '</i>', 'topo-link-kind', attr('kind', kind) + attr('focus-key', 'topo-kind-' + kind) + ' aria-pressed="' + String(!off) + '"', ['chip', 'lk-chip', 'lk-' + kind].join(' '));
      }).join('') + '</div>';
    }

    function evidenceCell(link) {
      var refs = arr(link.evidence), first = refs[0];
      if (!first) return '<span class="runtime-muted">—</span>';
      var label = first.checkId ? '<span class="mono">' + esc(first.checkId) + '</span>' + (first.sha256 ? ' <span class="mono" title="SHA-256">' + esc(short(first.sha256)) + '</span>' : '') :
        first.source === 'preflight' ? 'Audit kompyuterining marshrut jadvali' : first.source === 'import' ? 'Import fayli' : '—';
      return label + (first.observedAt ? '<br><span class="runtime-muted">' + esc(dateTime(first.observedAt)) + '</span>' : '') + (refs.length > 1 ? ' <span class="runtime-muted">+' + (refs.length - 1) + '</span>' : '');
    }

    function deviceButton(index, id) {
      var node = index[id];
      var name = esc(endpointName(index, id));
      if (!node || node.kind !== 'device') return '<span>' + name + '</span>';
      return button(name, 'topo-select', attr('id', id), 'topo-link-device');
    }

    /** The table of the evidenced links. ``options`` = {hidden, visible, limit}; an honest empty text says "not known" rather than "not connected". */
    function linksPanel(view, options) {
      var opts = options || {}, index = nodeIndex(view), all = arr(view && view.links);
      var rows = selectLinks(view, opts.hidden, opts.visible);
      var getters = {
        kind: function (link) { return KINDS.indexOf(kindOf(link)); },
        a: function (link) { return endpointName(index, link.a).toLowerCase(); },
        b: function (link) { return endpointName(index, link.b).toLowerCase(); },
        basis: function (link) { return link.basisText || ''; }
      };
      rows = sorted(rows, getters);
      var limit = Math.max(PAGE, opts.limit || PAGE), shown = rows.slice(0, limit);
      var headers = [['Tur', 'kind'], ['Qurilma A', 'a'], 'Port A', ['Qurilma B', 'b'], 'Port B', ['Asos', 'basis'], 'Dalil'];
      var body = shown.map(function (link) {
        var kind = kindOf(link);
        return ['<span class="lk-badge lk-' + kind + '"><i class="lk-sample lk-' + kind + '" aria-hidden="true"></i>' + esc(KIND_LABELS[kind]) + '</span>' + (link.directed ? '<br><span class="runtime-muted">A → B</span>' : ''),
          deviceButton(index, link.a), esc(link.portA || '—'), deviceButton(index, link.b), esc(link.portB || '—'), esc(link.basisText || ''), evidenceCell(link)];
      });
      var empty = !all.length ? 'Bu auditda bog‘lanish dalili o‘qilmagan. Bog‘lanish LLDP/CDP jadvali (SNMPv3), NVR kanallari, marshrut jadvali yoki import qilingan bog‘lanishlar bo‘lsa ko‘rinadi.' :
        'Tanlangan filtrga mos bog‘lanish yo‘q.';
      var more = rows.length > shown.length ? '<p class="runtime-muted topo-more">' + shown.length + ' / ' + rows.length + ' ko‘rsatilmoqda. ' + button('Yana ' + Math.min(PAGE, rows.length - shown.length) + ' ta ko‘rsatish', 'topo-more', '', 'secondary') + '</p>' : '';
      return '<section class="panel topo-links-panel" id="topoLinks"><div class="runtime-section-head"><div><h2>Dalili bor bog‘lanishlar</h2>' +
        '<p>Faqat auditda o‘qilgan dalilga tayangan bog‘lanishlar. Ro‘yxatda yo‘q juftlik «ulanmagan» degani emas: u shunchaki ma’lum emas.</p></div></div>' +
        '<ul class="topo-kind-help">' + KINDS.map(function (kind) { return '<li><span class="lk-badge lk-' + kind + '"><i class="lk-sample lk-' + kind + '" aria-hidden="true"></i>' + esc(KIND_LABELS[kind]) + '</span> ' + esc(KIND_HELP[kind]) + '</li>'; }).join('') + '</ul>' +
        h.table(headers, body, empty) + more + limitsNote(view) + '</section>';
    }

    /** The zone matrix: the organization's forbidden directions against what this audit computer observed. "Compliant" and "blocked" are never given. */
    function matrixPanel(view) {
      var matrix = (view && view.matrix) || {}, cells = arr(matrix.cells);
      var note = [matrix.compliant, matrix.blocked].filter(function (item) { return item && item.reason; }).map(function (item) { return '<li>' + esc(item.reason) + '</li>'; }).join('');
      var body;
      if (!matrix.defined) {
        body = '<p class="runtime-muted">Tashkilot siyosatida zonalar belgilanmagan, shuning uchun zonalararo matritsa tuzilmadi. Zonalar Sozlamalardagi «Segmentatsiya zonalari» maydonida kiritiladi.</p>';
      } else if (!cells.length) {
        body = '<p class="runtime-muted">Siyosatda zonalar bor, lekin taqiqlangan yo‘nalish ko‘rsatilmagan. Matritsada ko‘rsatiladigan narsa yo‘q.</p>';
      } else {
        body = h.table(['Qayerdan', 'Qayerga', 'Port', 'Holat', 'Sabab'], cells.map(function (cell) {
          return ['<span translate="no">' + esc(cell.from) + '</span>', '<span translate="no">' + esc(cell.to) + '</span>', '<span class="mono">' + esc(cell.service) + '</span>' + (cell.serviceHint ? ' <span class="runtime-muted">' + esc(cell.serviceHint) + '</span>' : ''),
            '<span class="status-badge ' + (STATE_BADGE[cell.state] || 'stopped') + '">' + esc(STATE_LABELS[cell.state] || cell.state) + '</span>', esc(cell.reason || '')];
        }), 'Yozuv topilmadi.');
      }
      return '<section class="panel topo-matrix-panel" id="topoMatrix"><div class="runtime-section-head"><div><h2>Zonalararo matritsa (taqiqlangan portlar)</h2>' +
        '<p>Tashkilot siyosatidagi taqiqlangan yo‘nalishlar va bu audit nuqtasidan kuzatilgan natija.</p></div></div>' + body + (note ? '<ul class="runtime-muted topo-matrix-note">' + note + '</ul>' : '') + '</section>';
    }

    /** What the server says it cannot know, as the footer note of the links panel. */
    function limitsNote(view) {
      var items = arr(view && view.limits);
      return items.length ? '<ul class="runtime-muted topo-limits">' + items.map(function (text) { return '<li>' + esc(text) + '</li>'; }).join('') + '</ul>' : '';
    }

    /** The links and VLAN rows of a device (shared by the map card and the inventory card). */
    function linkRows(view, node) {
      var rows = '';
      var links = linksOf(view, node.id);
      rows += '<div class="topo-wide"><dt>Bog‘lanishlar</dt><dd>' + (links.length ? '<ul class="topo-reasons">' + links.map(function (item) {
        return '<li><span class="lk-badge lk-' + item.kind + '"><i class="lk-sample lk-' + item.kind + '" aria-hidden="true"></i>' + esc(KIND_LABELS[item.kind]) + '</span> ' + esc(item.otherName) + '</li>';
      }).join('') + '</ul>' : 'Dalili bor bog‘lanish yo‘q (ma’lum emas).') + '</dd></div>';
      if (arr(node.vlans).length) {
        rows += '<div><dt>VLAN nomlari</dt><dd>' + arr(node.vlans).slice(0, 12).map(function (vlan) { return esc(vlan.id + (vlan.name ? ' ' + vlan.name : '')); }).join(', ') + '</dd></div>';
      }
      return rows;
    }

    /** "Tarmoq joylashuvi" of the inventory card: the segment the server placed the device in (with how sure that is), its evidenced links and VLAN names. */
    function placementRows(view, node) {
      if (!node) return '';
      var segment = segmentOf(view, node), rows = '';
      rows += '<div><dt>Segment</dt><dd>' + (segment ? '<span translate="no">' + esc(segment.label) + '</span> <span class="runtime-muted"><span aria-hidden="true">· </span><span>' + esc(CERTAINTY_LABELS[segment.certainty] || '') + '</span></span>' : 'Aniqlanmagan') + '</dd></div>';
      return rows + linkRows(view, node);
    }

    /** The rows the selection card adds to its list: the classification with its confidence and reasons, then the links of the device. */
    function cardRows(view, node) {
      if (!node) return '';
      var rows = '';
      if (node.roleLabel) {
        rows += '<div><dt>Tasnif</dt><dd>' + esc(node.roleLabel) + (node.confidenceLabel && node.confidence !== 'unknown' ? ' <span class="topo-conf conf-' + esc(node.confidence) + '">' + esc(node.confidenceLabel) + '</span>' : '') + '</dd></div>';
      }
      var reasons = arr(node.reasons);
      if (reasons.length) rows += '<div><dt>Sabab</dt><dd><ul class="topo-reasons">' + reasons.map(function (reason) { return '<li>' + esc(reason) + '</li>'; }).join('') + '</ul></dd></div>';
      // The stored «Turi» above the card is a value kept on the record (an import or an operator wrote it); it is not an evidence-based class while the class is unknown.
      var stored = typeof node.type === 'string' && node.type && node.type !== 'Noma’lum' && node.type !== 'Boshqa';
      if (node.role === 'unknown' && stored) rows += '<div><dt>«Turi» haqida</dt><dd>Yuqoridagi «Turi» yozuvda saqlangan qiymat; ARKON uni dalil asosidagi tasnif deb hisoblamaydi.</dd></div>';
      rows += linkRows(view, node);
      return rows;
    }

    return {segmentSelect: segmentSelect, kindChips: kindChips, linksPanel: linksPanel, matrixPanel: matrixPanel, limitsNote: limitsNote, cardRows: cardRows, placementRows: placementRows};
  }

  root.ARKONTopology = {create: create, nodeIndex: nodeIndex, endpointName: endpointName, kindCounts: kindCounts, selectLinks: selectLinks, segmentOf: segmentOf, segmentMembers: segmentMembers,
                        linksOf: linksOf, linkPaths: linkPaths, curve: curve, KINDS: KINDS, KIND_LABELS: KIND_LABELS, PAGE: PAGE};
})(typeof window !== 'undefined' ? window : globalThis);
