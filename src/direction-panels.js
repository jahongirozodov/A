/* ARKON Desktop: the audit directions page (TZ 21.1 «Audit yo‘nalishlari»).
 *
 * Pure functions: they take the plain answer of ``GET /api/audits/{id}/directions`` and the small helper set of desktop-runtime.js (esc, button, attr, table, ...)
 * and return HTML text or plain values. There is no DOM access, no network and no timer here; desktop-runtime.js loads the view and binds the events.
 * tests/direction-panels.test.mjs covers this file, backend/tests/test_directions.py checks that the code table below is the one the server uses.
 *
 * Nothing here invents a number. Coverage (what was executed) and compliance (what has a known verdict) are shown apart exactly as the server calculated
 * them; a direction with no result is shown as "not checked", never as compliant, and an absent percentage is a dash, not 0 or 100. */
(function (root) {
  'use strict';

  /* The catalogue prefixes of every direction. The same table is in backend/arkon/directions.py; a test compares them. */
  var DIRECTION_MAP = /*DIRECTION-MAP-START*/{"ad":["AD"],"windows":["WIN"],"linux":["LNX"],"endpoint_protection":["WIN-06","WIN-07","WIN-08","WIN-09"],"camera":["CAM"],"network":["NET"],"printer_iot":["PRN","IOT"],"web":["WEB"]}/*DIRECTION-MAP-END*/;
  var CODE = /^([A-Z]+)-(\d{2,3})$/;
  var STATE_BADGE = {has_results: 'is-observed', no_results: 'stopped', imported: 'stopped'};
  var STATE_TEXT = {has_results: 'Natija bor', no_results: 'Natija yo‘q', imported: 'Import: jonli emas'};

  function arr(value) { return Array.isArray(value) ? value : []; }
  function num(value) { return typeof value === 'number' && isFinite(value) ? value : 0; }
  function percent(value) { return typeof value === 'number' && isFinite(value) ? String(value).replace(/\.0$/, '') + '%' : '—'; }

  /** The direction key of a check id, or '' for a raw read record and anything that is not a catalogue code. Mirrors ``directions._group``. */
  function directionOf(identifier) {
    if (typeof identifier !== 'string') return '';
    var match = CODE.exec(identifier);
    if (!match) return '';
    var keys = Object.keys(DIRECTION_MAP);
    for (var i = 0; i < keys.length; i += 1) if (DIRECTION_MAP[keys[i]].indexOf(identifier) !== -1) return keys[i];
    for (var j = 0; j < keys.length; j += 1) {
      if (keys[j] !== 'endpoint_protection' && DIRECTION_MAP[keys[j]].indexOf(match[1]) !== -1) return keys[j];
    }
    return '';
  }

  /** The directions of a view that have a plain object shape, in the order the server gave them. */
  function rows(view) { return arr(view && view.directions).filter(function (row) { return row && typeof row === 'object' && typeof row.key === 'string'; }); }

  /** How many executed codes out of how many catalogue codes, in words. The catalogue number is left out when the server did not give it. */
  function codesText(row) {
    var done = num(row.codesExecuted), all = row.catalogCodes;
    return typeof all === 'number' ? done + ' / ' + all : String(done);
  }

  function create(h) {
    var esc = h.esc, button = h.button, attr = h.attr;

    function nameCell(row) {
      var state = STATE_TEXT[row.state] ? row.state : 'no_results';
      return '<strong>' + esc(row.label) + '</strong> <span class="status-badge ' + STATE_BADGE[state] + '">' + esc(STATE_TEXT[state]) + '</span>' +
        '<small class="runtime-cell-note">' + esc(row.section || '') + '</small>';
    }

    function openCell(row) {
      if (!num(row.results)) return '<span class="runtime-muted">—</span>';
      return button('Natijalarni ko‘rish', 'direction-open', attr('key', row.key) + attr('focus-key', 'direction-open-' + row.key) + ' aria-label="' + esc('Natijalarni ko‘rish: ' + row.label) + '"', 'secondary');
    }

    /** The four result counts of one direction in one cell: compliant, non-compliant, observed only, not checked. Counts the server gave, nothing derived here. */
    function resultsCell(row) {
      return '<div class="runtime-results"><span>Mos <b class="num">' + num(row.compliant) + '</b></span><span>Mos emas <b class="num">' + num(row.failed) + '</b></span>' +
        '<span>Kuzatuv <b class="num">' + num(row.observed) + '</b></span><span>Tekshirilmagan <b class="num">' + num(row.notChecked) + '</b></span></div>';
    }

    function table(view) {
      var list = rows(view);
      return h.table(['Yo‘nalish', 'Qurilma', 'Natijalar', 'Qamrov', 'Muvofiqlik', 'Bajarilgan kodlar', 'Amal'], list.map(function (row) {
        return [nameCell(row), '<span class="num">' + num(row.devices) + '</span>', resultsCell(row),
          '<span class="num">' + esc(percent(row.coveragePercent)) + '</span>', '<span class="num">' + esc(percent(row.compliancePercent)) + '</span>',
          '<span class="num">' + esc(codesText(row)) + '</span>', openCell(row)];
      }), 'Yo‘nalishlar ro‘yxati bo‘sh.');
    }

    /** Why a direction is not (fully) checked: the reasons the checks recorded, and what a read of the direction needs. Only directions with something to say are listed. */
    function notes(view) {
      var items = rows(view).filter(function (row) { return row.state === 'no_results' || arr(row.reasons).length || (row.state === 'imported'); });
      if (!items.length) return '<p class="runtime-muted">Barcha yo‘nalishlar bo‘yicha natijalar bor va sabab yozilmagan.</p>';
      return '<div class="runtime-direction-notes">' + items.map(function (row) {
        var why = row.state === 'no_results' ? '<p>Bu yo‘nalish bo‘yicha natija yo‘q: u tekshirilmagan. Bu «mos» degani emas.</p>' :
          row.state === 'imported' ? '<p>Bu import qilingan natija: ARKON uni jonli tekshirmagan.</p>' : '';
        var reasons = arr(row.reasons).map(function (reason) { return '<li>' + esc(reason.text) + ' <span class="runtime-muted">(' + num(reason.count) + ' ta)</span></li>'; }).join('');
        return '<section class="kv-group"><h3>' + esc(row.label) + '</h3>' + why + (reasons ? '<p class="runtime-muted">Tekshirilmagan natijalarning eng ko‘p uchragan sabablari:</p><ul>' + reasons + '</ul>' : '') +
          (row.state === 'has_results' ? '' : '<p class="runtime-muted"><span>Kerak:</span> <span>' + esc(row.needs || '') + '</span></p>') + '</section>';
      }).join('') + '</div>';
    }

    function limits(view) {
      return '<ul class="runtime-muted topo-limits">' + arr(view && view.limits).map(function (text) { return '<li>' + esc(text) + '</li>'; }).join('') + '</ul>';
    }

    /** The whole page body for one loaded view. */
    function panel(view) {
      return '<section class="panel" id="directionsPanel"><div class="runtime-section-head"><div><h2>Yo‘nalishlar bo‘yicha natija</h2>' +
        '<p>Qamrov — bajarilgan tekshiruvlar ulushi. Muvofiqlik — faqat «mos» yoki «mos emas» aniq bo‘lganlardan hisoblanadi. Ikkalasi alohida.</p></div></div>' +
        table(view) + limits(view) + '</section>' +
        '<section class="panel" id="directionNotes"><div class="runtime-section-head"><div><h2>Nima uchun to‘liq tekshirilmadi</h2>' +
        '<p>Sabablar tekshiruvlarning o‘zi yozgan matndan olingan; yangi sabab o‘ylab topilmaydi.</p></div></div>' + notes(view) + '</section>';
    }

    /** How many check rows fall in each result group (``failed``, ``pass``, ``na``, ``other``) among the rows of the chosen direction, or among all rows when no direction is chosen.
     *  ``groupOf`` maps a row to its group; a group it does not know counts as ``other``. These are the numbers the "Result" filter of the compliance page shows, so each
     *  choice says how many rows the table beneath it would list. */
    function resultCounts(checks, direction, groupOf) {
      var counts = {all: 0, failed: 0, other: 0, pass: 0, na: 0};
      arr(checks).forEach(function (check) {
        if (!check || typeof check !== 'object' || (direction && directionOf(check.id) !== direction)) return;
        var group = groupOf(check);
        counts.all += 1;
        counts[Object.prototype.hasOwnProperty.call(counts, group) && group !== 'all' ? group : 'other'] += 1;
      });
      return counts;
    }

    /** The options of the "Direction" filter of the compliance page: only the directions that have results, with how many results each has. */
    function filterOptions(view) {
      return rows(view).filter(function (row) { return num(row.results) > 0; }).map(function (row) { return [row.key, row.label + ': ' + num(row.results) + ' ta natija']; });
    }

    return {panel: panel, table: table, notes: notes, filterOptions: filterOptions, resultCounts: resultCounts};
  }

  root.ARKONDirections = {create: create, directionOf: directionOf, rows: rows, codesText: codesText, percent: percent, DIRECTION_MAP: DIRECTION_MAP};
})(typeof window !== 'undefined' ? window : globalThis);
