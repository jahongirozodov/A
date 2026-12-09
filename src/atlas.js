/* ARKON Atlas — home dashboard renderer. Pure markup from a model; it makes no requests and
   never draws physical links: lines only tie a logical group to the inventory source. */
(function (host) {
  'use strict';

  var SEV = ['critical', 'high', 'medium', 'low', 'none'];
  var SEV_LABEL = ['Kritik', 'Yuqori', 'O‘rta', 'Past', 'Topilma yo‘q'];
  var HEAT_LIMIT = 280;

  function esc(value) {
    return String(value == null ? '' : value).replace(/[&<>"']/g, function (c) {
      return {'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'}[c];
    });
  }
  function num(value) { return Number(value) || 0; }
  function fx(value) { return (Math.round(value * 10) / 10).toString(); }
  function total(list) { return list.reduce(function (sum, n) { return sum + num(n); }, 0); }
  function worstOf(sev) { for (var i = 0; i < 4; i++) if (num(sev[i]) > 0) return i; return 4; }

  function stack(sev, className, withNone) {
    var parts = '';
    for (var i = 0; i < (withNone ? 5 : 4); i++) {
      if (num(sev[i]) > 0) parts += '<i class="sv-' + SEV[i] + '" style="flex-grow:' + num(sev[i]) + '" title="' + esc(SEV_LABEL[i] + ': ' + sev[i]) + '"></i>';
    }
    return '<span class="atlas-stack ' + (className || '') + '" aria-hidden="true">' + parts + '</span>';
  }
  function sevText(sev) {
    var parts = [];
    for (var i = 0; i < 4; i++) if (num(sev[i]) > 0) parts.push(sev[i] + ' ' + SEV_LABEL[i].toLocaleLowerCase());
    return parts.join(' · ');
  }
  function emptyBlock(title, textValue) {
    return '<div class="atlas-empty"><strong>' + esc(title) + '</strong><span>' + esc(textValue) + '</span></div>';
  }

  var QUIET_LIMIT = 320;
  function hash(text) {
    var h = 2166136261, str = String(text);
    for (var i = 0; i < str.length; i++) { h ^= str.charCodeAt(i); h = Math.imul(h, 16777619); }
    return ((h >>> 0) % 10000) / 10000;
  }
  function polar(cx, cy, r, angle) { return [cx + Math.cos(angle) * r, cy + Math.sin(angle) * r]; }

  /* Radar: each group owns a sector. A device with a worse finding sits nearer the centre.
     Position is a drawing convention only; it never means distance, cabling or routing. */
  function renderMap(model) {
    var groups = model.groups || [];
    var modes = model.groupModes ? '<div class="atlas-modes" role="group" aria-label="Guruhlash">' + model.groupModes.map(function (mode) {
      return '<button type="button" class="' + (mode[0] === model.groupMode ? 'active' : '') + '" aria-pressed="' + (mode[0] === model.groupMode) + '"' + (mode[2] || '') + '>' + esc(mode[1]) + '</button>';
    }).join('') + '</div>' : '';
    var head = '<header class="atlas-map-head"><div><p class="atlas-eyebrow">' + esc(model.eyebrow || '') + '</p><h1>Kuzatuv markazi</h1></div>' + modes + '</header>';
    if (!groups.length) {
      return head + '<div class="atlas-stage is-empty">' + emptyBlock(model.emptyTitle || 'Qurilmalar ro‘yxati hozircha bo‘sh', model.emptyText || 'Tarmoq tekshirilgach yoki fayl yuklangach qurilmalar shu yerda ko‘rinadi.') + '</div>';
    }
    var W = 1060, H = 700, cx = 530, cy = 350, R = 290;
    var weights = groups.map(function (g) { return Math.sqrt(Math.max(1, num(g.count))); }), weightSum = total(weights);
    var grandTotal = total(groups.map(function (g) { return g.count; }));
    var svg = '<defs><linearGradient id="radarSweep" x1="0" y1="0" x2="1" y2="0"><stop offset="0" class="sweep-a"/><stop offset="1" class="sweep-b"/></linearGradient></defs>';
    svg += '<circle class="radar-disc" cx="' + cx + '" cy="' + cy + '" r="' + R + '"/>';
    [0.25, 0.5, 0.75].forEach(function (k) { svg += '<circle class="radar-ring" cx="' + cx + '" cy="' + cy + '" r="' + fx(R * k) + '"/>'; });
    var sectors = '', dots = '', tags = '', boxes = [], cards = '', selected = 0, best = 5, start = -Math.PI / 2, labelled = 0;
    groups.forEach(function (group, i) {
      var span = groups.length === 1 ? Math.PI * 2 : weights[i] / weightSum * Math.PI * 2, end = start + span, mid = start + span / 2;
      var worst = worstOf(group.sev || []), count = num(group.count);
      if (worst < best) { best = worst; selected = i; }
      var p0 = polar(cx, cy, R, start), p1 = polar(cx, cy, R, end);
      var shape = groups.length === 1 ? '<circle class="radar-sector" cx="' + cx + '" cy="' + cy + '" r="' + R + '"/>' :
        '<path class="radar-sector" d="M' + cx + ' ' + cy + ' L' + fx(p0[0]) + ' ' + fx(p0[1]) + ' A' + R + ' ' + R + ' 0 ' + (span > Math.PI ? 1 : 0) + ' 1 ' + fx(p1[0]) + ' ' + fx(p1[1]) + ' Z"/>';
      if (groups.length > 1) shape += '<line class="radar-spoke" x1="' + cx + '" y1="' + cy + '" x2="' + fx(p0[0]) + '" y2="' + fx(p0[1]) + '"/>';
      var lp = polar(cx, cy, R + 18, mid), anchor = Math.abs(Math.cos(mid)) < 0.25 ? 'middle' : Math.cos(mid) > 0 ? 'start' : 'end';
      var ly = lp[1] + (Math.sin(mid) > 0.6 ? 18 : Math.sin(mid) < -0.6 ? -24 : 0);
      shape += '<text class="atlas-cluster-label" style="text-anchor:' + anchor + '" x="' + fx(lp[0]) + '" y="' + fx(ly) + '">' + esc(group.label) + '</text>' +
        '<text class="atlas-cluster-meta" style="text-anchor:' + anchor + '" x="' + fx(lp[0]) + '" y="' + fx(ly + 22) + '">' + esc(count + ' ta' + (worst < 4 ? ' · ' + sevText(group.sev) : '')) + '</text>';
      var label = group.label + ': ' + count + ' ta qurilma' + (worst < 4 ? ', ' + sevText(group.sev) : ', topilma yo‘q');
      sectors += '<g class="atlas-cluster w-' + SEV[worst] + '" tabindex="0" role="button" data-atlas-group="' + i + '" aria-label="' + esc(label) + '"' + (group.attrs || '') + '>' + shape + '</g>';
      var pad = Math.min(0.12, span * 0.12);
      (group.devices || []).forEach(function (device, k) {
        if (device.worst === 4 && grandTotal > QUIET_LIMIT) return;
        var seed = (device.name || '') + '|' + (device.ip || '') + '|' + k;
        var angle = start + pad + hash(seed) * Math.max(0.01, span - pad * 2);
        var band = [[0.3, 0.48], [0.42, 0.64], [0.56, 0.8], [0.7, 0.93], [0.3, 0.96]][device.worst];
        var radius = R * (band[0] + hash('r' + seed) * (band[1] - band[0])), pt = polar(cx, cy, radius, angle);
        var size = device.worst === 0 ? 8 : device.worst < 4 ? 6.5 : 3.4;
        if (device.worst < 4) dots += '<circle class="radar-halo sv-' + SEV[device.worst] + '" cx="' + fx(pt[0]) + '" cy="' + fx(pt[1]) + '" r="' + (size + 6) + '"/>';
        var dotLabel = [device.name, device.ip, SEV_LABEL[device.worst]].filter(Boolean).join(' · ');
        dots += '<circle class="atlas-dot sv-' + SEV[device.worst] + '" cx="' + fx(pt[0]) + '" cy="' + fx(pt[1]) + '" r="' + size + '"' + (device.worst < 4 && device.attrs ? ' tabindex="0" role="button" data-atlas-key aria-label="' + esc(dotLabel) + '"' : '') + (device.attrs || '') + '><title>' +
          esc([device.name, device.ip, SEV_LABEL[device.worst]].filter(Boolean).join(' · ')) + '</title></circle>';
        if (device.worst <= 1 && labelled < 6 && device.name) {
          labelled++;
          var right = pt[0] >= cx, text = String(device.name).slice(0, 14), tw = text.length * 9.3 + 16;
          var bx = right ? pt[0] + 13 : pt[0] - 13 - tw, by = pt[1] - 12;
          [0, -28, 28, -56, 56].some(function (shift) {
            var y = pt[1] - 12 + shift;
            var clash = boxes.some(function (b) { return bx < b[0] + b[2] + 4 && bx + tw + 4 > b[0] && y < b[1] + 28 && y + 28 > b[1]; }) ||
              (bx < cx + 52 && bx + tw > cx - 52 && y < cy + 52 && y + 24 > cy - 52);
            if (!clash) by = y;
            return !clash;
          });
          boxes.push([bx, by, tw]);
          tags += '<g class="radar-tag sv-' + SEV[device.worst] + '"><rect x="' + fx(bx) + '" y="' + fx(by) + '" width="' + fx(tw) + '" height="24"/><text x="' + fx(bx + 8) + '" y="' + fx(by + 17) + '">' + esc(text) + '</text></g>';
        }
      });
      cards += '<div class="atlas-card" data-atlas-card="' + i + '"' + (i === selected ? '' : ' hidden') + '><span class="atlas-card-eyebrow">Guruh</span><strong>' + esc(group.label) + '</strong>' +
        stack(group.sev || [], 'wide', true) + '<p>' + esc(group.summary || '') + '</p></div>';
      start = end;
    });
    svg += sectors + '<line class="radar-axis" x1="' + cx + '" y1="' + (cy - R) + '" x2="' + cx + '" y2="' + (cy + R) + '"/><line class="radar-axis" x1="' + (cx - R) + '" y1="' + cy + '" x2="' + (cx + R) + '" y2="' + cy + '"/>';
    var s0 = polar(cx, cy, R, -1.05), s1 = polar(cx, cy, R, 0);
    svg += '<g class="radar-sweep"><path d="M' + cx + ' ' + cy + ' L' + fx(s0[0]) + ' ' + fx(s0[1]) + ' A' + R + ' ' + R + ' 0 0 1 ' + fx(s1[0]) + ' ' + fx(s1[1]) + ' Z" fill="url(#radarSweep)"/><line x1="' + cx + '" y1="' + cy + '" x2="' + fx(s1[0]) + '" y2="' + fx(s1[1]) + '"/></g>';
    svg += '<circle class="radar-rim" cx="' + cx + '" cy="' + cy + '" r="' + R + '"/>' + dots;
    svg += '<g class="atlas-source"><circle cx="' + cx + '" cy="' + cy + '" r="48"/><text class="atlas-source-count" x="' + cx + '" y="' + (cy + 6) + '">' + esc(model.source.count) + '</text><text class="atlas-source-label" x="' + cx + '" y="' + (cy + 27) + '">' + esc(model.source.label) + '</text></g>' + tags;
    var coverage = model.coverage || {}, pct = coverage.percent, c = 2 * Math.PI * 22;
    var ring = '<div class="atlas-coverage"><svg viewBox="0 0 56 56" aria-hidden="true"><circle class="track" cx="28" cy="28" r="22"/>' +
      (pct ? '<circle class="value" cx="28" cy="28" r="22" transform="rotate(-90 28 28)" style="stroke-dasharray:' + fx(pct / 100 * c) + ' ' + fx(c) + '"/>' : '') +
      '</svg><div><span>Tekshirilgan qismi</span><strong>' + (pct == null ? '—' : pct + '%') + '</strong><small>' + esc(coverage.note || '') + '</small></div></div>';
    var chips = (model.chips || []).map(function (chip) { return '<span>' + esc(chip) + '</span>'; }).join('');
    var hidden = grandTotal > QUIET_LIMIT ? ' Topilmasi yo‘q qurilmalar ko‘p bo‘lgani uchun nuqta qilib chizilmadi.' : '';
    var legend = '<div class="atlas-legend"><span class="atlas-key sv-critical">Kritik</span><span class="atlas-key sv-high">Yuqori</span><span class="atlas-key sv-medium">O‘rta</span><span class="atlas-key sv-low">Past</span><span class="atlas-key sv-none">Topilma yo‘q</span>' +
      '<span class="atlas-note">Nuqta joyi shartli: xavfi yuqorisi markazga yaqin. Kabel ulanishi yoki masofani bildirmaydi.' + hidden + '</span></div>';
    return head + '<div class="atlas-stage"><svg class="atlas-svg" viewBox="0 0 ' + W + ' ' + H + '" role="group" aria-label="Qurilmalar radari">' + svg + '</svg>' +
      '<div class="atlas-under"><div class="atlas-info" aria-live="polite">' + cards + '</div><div class="atlas-chips">' + chips + '</div>' + ring + '</div></div>' + legend;
  }

  function renderKpi(model) {
    var kpi = model.kpi || {}, sev = kpi.sev || [];
    var stats = (kpi.stats || []).map(function (stat) {
      return '<button type="button" class="atlas-stat"' + (stat.attrs || '') + '><strong>' + esc(stat.value) + '</strong><span>' + esc(stat.label) + '</span>' + (stat.note ? '<small>' + esc(stat.note) + '</small>' : '') + '</button>';
    }).join('');
    return '<button type="button" class="atlas-kpi-main' + (num(sev[0]) > 0 ? ' has-critical' : '') + '"' + (kpi.attrs || '') + '><strong>' + esc(kpi.active) + '</strong><span><b>hal qilinmagan topilma</b><small>' + esc(kpi.note || '') + '</small></span></button>' +
      stack(sev, 'tall') + '<div class="atlas-stats">' + stats + '</div>';
  }

  function renderQueue(model) {
    var rows = model.queue || [];
    if (!rows.length) return emptyBlock(model.queueEmpty && model.queueEmpty[0] || 'Faol topilma yo‘q', model.queueEmpty && model.queueEmpty[1] || '');
    return rows.map(function (row) {
      return '<button type="button" class="atlas-queue-row w-' + SEV[row.sev] + '"' + (row.attrs || '') + '><span class="atlas-queue-copy"><strong title="' + esc(row.title) + '">' + esc(row.title) + '</strong><small>' + esc(row.meta || '') + '</small></span><span class="severity ' + SEV[row.sev] + '">' + esc(SEV_LABEL[row.sev]) + '</span></button>';
    }).join('');
  }

  function renderHeat(model) {
    var heat = model.heat || {}, devices = heat.devices || [];
    if (!devices.length) return emptyBlock('Qurilma yo‘q', 'Qurilma qo‘shilgach har biri shu yerda bitta katak bo‘lib ko‘rinadi.');
    var shown = devices.slice(0, HEAT_LIMIT), counts = [0, 0, 0, 0, 0];
    devices.forEach(function (d) { counts[d.worst]++; });
    var size = shown.length <= 28 ? 'l' : shown.length <= 90 ? 'm' : 's';
    var cells = shown.map(function (d) {
      var label = [d.name, d.ip, SEV_LABEL[d.worst]].filter(Boolean).join(' · ');
      return '<button type="button" class="atlas-cell sv-' + SEV[d.worst] + '" title="' + esc(label) + '" aria-label="' + esc(label) + '"' + (d.attrs || '') + '>' + (size === 'l' ? '<span>' + esc(d.short || '') + '</span>' : '') + '</button>';
    }).join('');
    var more = devices.length > shown.length ? '<p class="atlas-more">Yana ' + (devices.length - shown.length) + ' ta qurilma — eng xavflilari oldinda ko‘rsatilgan.</p>' : '';
    var legend = '<div class="atlas-legend compact">' + counts.map(function (n, i) { return '<span class="atlas-key sv-' + SEV[i] + '">' + esc(SEV_LABEL[i]) + ' <b>' + n + '</b></span>'; }).join('') + '</div>';
    return '<div class="atlas-heat size-' + size + '">' + cells + '</div>' + more + legend;
  }

  function renderSteps(model) {
    return '<ol class="atlas-steps">' + (model.steps || []).map(function (step) {
      var body = '<span class="atlas-step-mark" aria-hidden="true"></span><span class="atlas-step-copy"><strong>' + esc(step.label) + '</strong><small>' + esc(step.note || '') + '</small></span>';
      return '<li class="is-' + step.state + '">' + (step.attrs ? '<button type="button"' + step.attrs + '>' + body + '</button>' : '<div>' + body + '</div>') + '</li>';
    }).join('') + '</ol>';
  }

  function renderTodo(model) {
    var rows = model.todo || [];
    if (!rows.length) return emptyBlock('Hozircha ish yo‘q', 'Bajarilishi kerak bo‘lgan qadam qolmadi.');
    return rows.map(function (row, i) {
      return '<button type="button" class="atlas-todo-row"' + (row.attrs || '') + '><span class="atlas-todo-n">' + (i + 1) + '</span><span><strong>' + esc(row.title) + '</strong><small>' + esc(row.text || '') + '</small></span></button>';
    }).join('');
  }

  function renderTypes(model) {
    var rows = model.types || [];
    if (!rows.length) return emptyBlock('Qurilma yo‘q', 'Ro‘yxat hozircha bo‘sh.');
    var max = Math.max.apply(null, rows.map(function (r) { return num(r.count); }).concat([1]));
    return rows.map(function (row) {
      var sev = (row.sev || []).slice(0, 4), none = Math.max(0, num(row.sev && row.sev[4]));
      return '<button type="button" class="atlas-type-row"' + (row.attrs || '') + '><span class="atlas-type-name">' + esc(row.label) + '</span><span class="atlas-type-track"><span style="width:' + fx(Math.max(4, num(row.count) / max * 100)) + '%">' + stack(sev.concat([none]), '', true) + '</span></span><strong>' + esc(row.count) + '</strong><small>' + esc(row.summary || '') + '</small></button>';
    }).join('');
  }

  function renderRisky(model) {
    var rows = model.risky || [];
    if (!rows.length) return emptyBlock('Xavfli qurilma yo‘q', 'Hal qilinmagan topilmasi bor qurilma yo‘q.');
    return rows.map(function (row) {
      return '<button type="button" class="atlas-risky-row w-' + SEV[row.worst] + '"' + (row.attrs || '') + '><span class="atlas-risky-mark" aria-hidden="true"></span><span class="atlas-risky-copy"><strong>' + esc(row.name) + '</strong><small>' + esc(row.meta || '') + '</small></span>' + stack(row.sev || [], 'mini') + '<b>' + esc(row.count) + '</b></button>';
    }).join('');
  }

  function render(model) {
    return {atlasMap: renderMap(model), atlasKpi: renderKpi(model), atlasQueue: renderQueue(model), atlasHeat: renderHeat(model),
      atlasSteps: renderSteps(model), atlasTodo: renderTodo(model), atlasTypes: renderTypes(model), atlasRisky: renderRisky(model)};
  }

  function bind(root) {
    if (!root || root.__atlasBound) return;
    root.__atlasBound = true;
    function show(target) {
      var cluster = target && target.closest && target.closest('[data-atlas-group]');
      if (!cluster) return;
      var key = cluster.getAttribute('data-atlas-group');
      root.querySelectorAll('[data-atlas-card]').forEach(function (card) { card.hidden = card.getAttribute('data-atlas-card') !== key; });
      root.querySelectorAll('[data-atlas-group]').forEach(function (node) { node.classList.toggle('is-active', node === cluster); });
    }
    root.addEventListener('mouseover', function (event) { show(event.target); });
    root.addEventListener('focusin', function (event) { show(event.target); });
    root.addEventListener('keydown', function (event) {
      var cluster = event.target && event.target.closest && event.target.closest('[data-atlas-key], g[data-atlas-group]');
      if (!cluster || (event.key !== 'Enter' && event.key !== ' ')) return;
      event.preventDefault();
      cluster.dispatchEvent(new MouseEvent('click', {bubbles: true, cancelable: true}));
    });
  }

  host.ARKONAtlas = Object.freeze({render: render, bind: bind, severities: SEV, labels: SEV_LABEL});
})(typeof window !== 'undefined' ? window : globalThis);
