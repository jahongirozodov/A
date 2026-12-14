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
  // Meta line under a row title; an address is set in the mono face.
  function metaLine(meta, ip) {
    var parts = [];
    if (meta) parts.push('<span>' + esc(meta) + '</span>');
    if (ip) parts.push('<span class="mono">' + esc(ip) + '</span>');
    return parts.join(' · ') || '—';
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

  /* Decoration of the map: thin concentric rings, rim ticks and a faint sweep. Drawn the same with or without devices and never tied to data. */
  var ICONS = {
    findings: '<path d="M10.3 3.5a2 2 0 0 1 3.4 0l8.2 16A1.7 1.7 0 0 1 20.4 22H3.6a1.7 1.7 0 0 1-1.5-2.5Z"/><path d="M12 9v5m0 3v.2"/>',
    devices: '<rect x="2.5" y="3.5" width="19" height="13" rx="1.4"/><path d="M12 17v4M7 21h10"/>',
    checked: '<circle cx="12" cy="12" r="10"/><path d="m7 12 3.5 3.5L17 9"/>',
    coverage: '<circle cx="12" cy="12" r="9.5"/><circle cx="12" cy="12" r="5.5"/><circle cx="12" cy="12" r="1.5"/>',
    compliance: '<path d="M12 2.5 4 5.5v6c0 5 3.4 8.6 8 10 4.6-1.4 8-5 8-10v-6Z"/><path d="m8.5 12 2.5 2.5 4.5-5"/>'
  };
  function icon(name) { return '<svg class="ico" viewBox="0 0 24 24" aria-hidden="true">' + (ICONS[name] || '') + '</svg>'; }
  function radarDecor(cx, cy, R) {
    var out = '<defs><radialGradient id="atlasDiscFill" cx="50%" cy="50%" r="50%"><stop offset="0" class="radar-glow-in"/><stop offset="1" class="radar-glow-out"/></radialGradient>' +
      '<linearGradient id="atlasSweepFill" gradientUnits="userSpaceOnUse" x1="' + fx(cx + R * 0.7) + '" y1="' + fx(cy + R * 0.05) + '" x2="' + fx(cx + R * 0.5) + '" y2="' + fx(cy - R * 0.55) + '"><stop offset="0" class="radar-sweep-in"/><stop offset="1" class="radar-sweep-out"/></linearGradient></defs>';
    out += '<circle class="radar-disc" cx="' + cx + '" cy="' + cy + '" r="' + R + '"/>';
    for (var k = 1; k < 12; k++) if (k % 3) out += '<circle class="radar-grid" cx="' + cx + '" cy="' + cy + '" r="' + fx(R * k / 12) + '"/>';
    var ticks = '';
    for (var t = 0; t < 72; t++) {
      var angle = t / 72 * Math.PI * 2, long = t % 6 === 0, p0 = polar(cx, cy, R + 4, angle), p1 = polar(cx, cy, R + (long ? 14 : 9), angle);
      ticks += 'M' + fx(p0[0]) + ' ' + fx(p0[1]) + 'L' + fx(p1[0]) + ' ' + fx(p1[1]);
    }
    out += '<path class="radar-ticks" d="' + ticks + '"/>';
    var s0 = polar(cx, cy, R, -Math.PI / 4.5), s1 = polar(cx, cy, R, 0);
    out += '<g class="radar-sweep"><path d="M' + cx + ' ' + cy + 'L' + fx(s0[0]) + ' ' + fx(s0[1]) + 'A' + R + ' ' + R + ' 0 0 1 ' + fx(s1[0]) + ' ' + fx(s1[1]) + 'Z"/><line x1="' + cx + '" y1="' + cy + '" x2="' + fx(s1[0]) + '" y2="' + fx(s1[1]) + '"/></g>';
    return out;
  }
  /* A group's meta line ("147 ta · 2 kritik · 9 yuqori ...") is split onto a second line, then shortened, so it never leaves the drawing. */
  function wrapMeta(parts, room, size) {
    var per = Math.max(8, Math.floor(room / (size * 0.53))), lines = [''];
    parts.forEach(function (part) {
      var line = lines[lines.length - 1], next = line ? line + ' · ' + part : part;
      if (next.length <= per || !line) lines[lines.length - 1] = next;
      else lines.push(part);
    });
    if (lines.length > 2) lines = [lines[0], lines.slice(1).join(' · ')];
    return lines.map(function (line) { return line.length > per ? line.slice(0, per - 1) + '…' : line; });
  }

  /* Map: each group owns a sector. A device with a worse finding sits nearer the centre; the rings only mark those bands.
     Position is a drawing convention only; it never means distance, cabling or routing. */
  function renderMap(model) {
    var groups = model.groups || [];
    var modes = model.groupModes ? '<div class="atlas-modes" role="group" aria-label="Guruhlash">' + model.groupModes.map(function (mode) {
      return '<button type="button" class="' + (mode[0] === model.groupMode ? 'active' : '') + '" aria-pressed="' + (mode[0] === model.groupMode) + '"' + (mode[2] || '') + '>' + esc(mode[1]) + '</button>';
    }).join('') + '</div>' : '';
    var head = '<header class="atlas-map-head"><h2 id="atlasMapTitle">Qurilmalar xaritasi</h2>' + (groups.length ? modes : '') + '</header>';
    var W = 1060, H = 760, cx = 530, cy = 380, R = 290;
    if (!groups.length) {
      return head + '<div class="atlas-stage is-empty"><svg class="atlas-svg" viewBox="' + (cx - R - 20) + ' ' + (cy - R - 20) + ' ' + (2 * R + 40) + ' ' + (2 * R + 40) + '" aria-hidden="true">' + radarDecor(cx, cy, R) +
        [0.25, 0.5, 0.75].map(function (k) { return '<circle class="radar-band" cx="' + cx + '" cy="' + cy + '" r="' + fx(R * k) + '"/>'; }).join('') +
        '<circle class="radar-rim" cx="' + cx + '" cy="' + cy + '" r="' + R + '"/><g class="atlas-source"><circle cx="' + cx + '" cy="' + cy + '" r="48"/><text class="atlas-source-count" x="' + cx + '" y="' + (cy + 10) + '">0</text></g></svg>' +
        '<div class="atlas-empty"><strong>' + esc(model.emptyTitle || 'Qurilma yo‘q') + '</strong><span>' + esc(model.emptyText || 'Audit o‘tkazing yoki fayl yuklang.') + '</span>' +
        '<button type="button" class="primary sm" onclick="openAudit()">Yangi audit</button></div></div>';
    }
    var weights = groups.map(function (g) { return Math.sqrt(Math.max(1, num(g.count))); }), weightSum = total(weights);
    var grandTotal = total(groups.map(function (g) { return g.count; }));
    var svg = radarDecor(cx, cy, R);
    [0.25, 0.5, 0.75].forEach(function (k) { svg += '<circle class="radar-band" cx="' + cx + '" cy="' + cy + '" r="' + fx(R * k) + '"/>'; });
    var sectors = '', dots = '', halos = '', tags = '', boxes = [], cards = '', selected = 0, best = 5, start = -Math.PI / 2, labelled = 0;
    groups.forEach(function (group, i) {
      var span = groups.length === 1 ? Math.PI * 2 : weights[i] / weightSum * Math.PI * 2, end = start + span, mid = start + span / 2;
      var worst = worstOf(group.sev || []), count = num(group.count);
      if (worst < best) { best = worst; selected = i; }
      var p0 = polar(cx, cy, R, start), p1 = polar(cx, cy, R, end);
      var shape = groups.length === 1 ? '<circle class="radar-sector" cx="' + cx + '" cy="' + cy + '" r="' + R + '"/>' :
        '<path class="radar-sector" d="M' + cx + ' ' + cy + ' L' + fx(p0[0]) + ' ' + fx(p0[1]) + ' A' + R + ' ' + R + ' 0 ' + (span > Math.PI ? 1 : 0) + ' 1 ' + fx(p1[0]) + ' ' + fx(p1[1]) + ' Z"/>';
      if (groups.length > 1) shape += '<line class="radar-spoke" x1="' + cx + '" y1="' + cy + '" x2="' + fx(p0[0]) + '" y2="' + fx(p0[1]) + '"/>';
      var lp = polar(cx, cy, R + 26, mid), anchor = Math.abs(Math.cos(mid)) < 0.25 ? 'middle' : Math.cos(mid) > 0 ? 'start' : 'end';
      var room = anchor === 'middle' ? Math.min(lp[0], W - lp[0]) * 2 - 16 : anchor === 'start' ? W - lp[0] - 8 : lp[0] - 8;
      var meta = wrapMeta([count + ' ta'].concat(worst < 4 ? sevText(group.sev).split(' · ') : []), room, 18);
      var ly = lp[1] + (Math.sin(mid) > 0.6 ? 20 : Math.sin(mid) < -0.6 ? -26 - (meta.length - 1) * 21 : -((meta.length - 1) * 10));
      shape += '<text class="atlas-cluster-label" style="text-anchor:' + anchor + '" x="' + fx(lp[0]) + '" y="' + fx(ly) + '">' + esc(group.label) + '</text>' +
        meta.map(function (line, n) { return '<text class="atlas-cluster-meta" style="text-anchor:' + anchor + '" x="' + fx(lp[0]) + '" y="' + fx(ly + 24 + n * 21) + '">' + esc(line) + '</text>'; }).join('');
      var label = group.label + ': ' + count + ' ta qurilma' + (worst < 4 ? ', ' + sevText(group.sev) : ', topilma yo‘q');
      sectors += '<g class="atlas-cluster w-' + SEV[worst] + '" tabindex="0" role="button" data-atlas-group="' + i + '" aria-label="' + esc(label) + '"' + (group.attrs || '') + '>' + shape + '</g>';
      var pad = Math.min(0.12, span * 0.12);
      (group.devices || []).forEach(function (device, k) {
        if (device.worst === 4 && grandTotal > QUIET_LIMIT) return;
        var seed = (device.name || '') + '|' + (device.ip || '') + '|' + k;
        var angle = start + pad + hash(seed) * Math.max(0.01, span - pad * 2);
        var band = [[0.3, 0.48], [0.42, 0.64], [0.56, 0.8], [0.7, 0.93], [0.3, 0.96]][device.worst];
        var radius = R * (band[0] + hash('r' + seed) * (band[1] - band[0])), pt = polar(cx, cy, radius, angle);
        var size = device.worst === 0 ? 7.5 : device.worst < 4 ? 6 : 3.4;
        var dotLabel = [device.name, device.ip, SEV_LABEL[device.worst]].filter(Boolean).join(' · ');
        if (device.worst <= 1) halos += '<circle class="atlas-halo sv-' + SEV[device.worst] + '" cx="' + fx(pt[0]) + '" cy="' + fx(pt[1]) + '" r="' + fx(size + (device.worst ? 5 : 8)) + '"/>';
        dots += '<circle class="atlas-dot sv-' + SEV[device.worst] + '" cx="' + fx(pt[0]) + '" cy="' + fx(pt[1]) + '" r="' + size + '"' + (device.worst < 4 && device.attrs ? ' tabindex="0" role="button" data-atlas-key aria-label="' + esc(dotLabel) + '"' : '') + (device.attrs || '') + '><title>' +
          esc([device.name, device.ip, SEV_LABEL[device.worst]].filter(Boolean).join(' · ')) + '</title></circle>';
        // A name tag only where it fits: a tag that would cover another tag or the centre is left out (the dot keeps its tooltip).
        if (device.worst <= 1 && labelled < 5 && device.name) {
          var right = pt[0] >= cx, text = String(device.name).slice(0, 14), tw = text.length * 9.3 + 16;
          var bx = right ? pt[0] + 13 : pt[0] - 13 - tw, by = pt[1] - 12;
          var placed = [0, -28, 28, -56, 56].some(function (shift) {
            var y = pt[1] - 12 + shift;
            var clash = bx < 4 || bx + tw > W - 4 || y < 4 || y + 24 > H - 4 ||
              boxes.some(function (b) { return bx < b[0] + b[2] + 4 && bx + tw + 4 > b[0] && y < b[1] + 28 && y + 28 > b[1]; }) ||
              (bx < cx + 52 && bx + tw > cx - 52 && y < cy + 52 && y + 24 > cy - 52);
            if (!clash) by = y;
            return !clash;
          });
          if (!placed) return;
          labelled++;
          boxes.push([bx, by, tw]);
          tags += '<g class="radar-tag sv-' + SEV[device.worst] + '"><rect x="' + fx(bx) + '" y="' + fx(by) + '" width="' + fx(tw) + '" height="24"/><text x="' + fx(bx + 8) + '" y="' + fx(by + 17) + '">' + esc(text) + '</text></g>';
        }
      });
      cards += '<div class="atlas-card" data-atlas-card="' + i + '"' + (i === selected ? '' : ' hidden') + '><strong>' + esc(group.label) + '</strong>' +
        stack(group.sev || [], 'wide', true) + '<p>' + esc(group.summary || '') + '</p></div>';
      start = end;
    });
    svg += sectors;
    svg += '<circle class="radar-rim" cx="' + cx + '" cy="' + cy + '" r="' + R + '"/>' + halos + dots;
    svg += '<g class="atlas-source"><circle class="atlas-source-ring" cx="' + cx + '" cy="' + cy + '" r="58"/><circle cx="' + cx + '" cy="' + cy + '" r="48"/><text class="atlas-source-count" x="' + cx + '" y="' + (cy + 6) + '">' + esc(model.source.count) + '</text><text class="atlas-source-label" x="' + cx + '" y="' + (cy + 27) + '">' + esc(model.source.label) + '</text></g>' + tags;
    var chips = (model.chips || []).map(function (chip) { return '<span>' + esc(chip) + '</span>'; }).join('');
    var hidden = grandTotal > QUIET_LIMIT ? ' Topilmasizlar chizilmadi.' : '';
    var legend = '<div class="atlas-legend"><span class="atlas-key sv-critical">Kritik</span><span class="atlas-key sv-high">Yuqori</span><span class="atlas-key sv-medium">O‘rta</span><span class="atlas-key sv-low">Past</span><span class="atlas-key sv-none">Topilma yo‘q</span>' +
      '<span class="atlas-note">Markazga yaqin — xavfliroq. Joy shartli.' + hidden + '</span></div>';
    return head + '<div class="atlas-stage"><svg class="atlas-svg" viewBox="0 0 ' + W + ' ' + H + '" role="group" aria-label="Qurilmalar radari">' + svg + '</svg>' +
      '<div class="atlas-under"><div class="atlas-info" aria-live="polite">' + cards + '</div><div class="atlas-chips">' + chips + '</div></div></div>' + legend;
  }

  function renderHead(model) {
    return '<div class="atlas-title"><h1>Kuzatuv markazi</h1>' + (model.badge ? '<span class="atlas-badge">' + esc(model.badge) + '</span>' : '') + '</div>' +
      (model.eyebrow ? '<p class="atlas-eyebrow">' + esc(model.eyebrow) + '</p>' : '');
  }

  /* KPI row: one card per figure. A bar or ring is drawn only from a real current value; there are no trends. */
  function kpiCard(name, label, value, body, note, attrs, extraClass) {
    return '<button type="button" class="atlas-kpi-card kpi-' + name + (extraClass || '') + '"' + (attrs || '') + '><span class="atlas-kpi-label">' + icon(name) + '<span>' + esc(label) + '</span></span>' +
      '<strong class="atlas-kpi-value">' + esc(value) + '</strong>' + (body || '') + '<small class="atlas-kpi-note">' + esc(note || '') + '</small></button>';
  }
  function renderKpi(model) {
    var kpi = model.kpi || {}, sev = kpi.sev || [], stats = kpi.stats || [];
    var keys = '';
    if (sev.length) {
      keys = '<span class="atlas-kpi-keys">';
      for (var i = 0; i < 4; i++) keys += '<span class="atlas-key sv-' + SEV[i] + '" title="' + esc(SEV_LABEL[i]) + '"><span class="sr-only">' + esc(SEV_LABEL[i]) + ' </span><b>' + num(sev[i]) + '</b></span>';
      keys += '</span>';
    }
    var cards = kpiCard('findings', kpi.label || 'Faol topilmalar', kpi.active, stack(sev, 'tall') + keys, kpi.note, kpi.attrs, num(sev[0]) > 0 ? ' has-critical' : '');
    var names = ['devices', 'checked', 'coverage', 'compliance'];
    stats.forEach(function (stat, n) {
      var name = stat.kind || names[n] || 'devices', pct = stat.percent, body = '';
      if (name === 'coverage') {
        var c = 2 * Math.PI * 15;
        body = '<svg class="atlas-kpi-ring" viewBox="0 0 36 36" aria-hidden="true"><circle class="track" cx="18" cy="18" r="15"/>' +
          (pct ? '<circle class="value" cx="18" cy="18" r="15" transform="rotate(-90 18 18)" style="stroke-dasharray:' + fx(pct / 100 * c) + ' ' + fx(c) + '"/>' : '') + '</svg>';
      } else if (pct != null) {
        body = '<span class="atlas-kpi-bar" aria-hidden="true"><i style="width:' + fx(Math.max(0, Math.min(100, pct))) + '%"></i></span>';
      }
      cards += kpiCard(name, stat.label, stat.value, body, stat.note, stat.attrs);
    });
    return cards;
  }

  function renderQueue(model) {
    var rows = model.queue || [];
    if (!rows.length) return emptyBlock(model.queueEmpty && model.queueEmpty[0] || 'Faol topilma yo‘q', model.queueEmpty && model.queueEmpty[1] || '');
    return rows.map(function (row) {
      return '<button type="button" class="atlas-queue-row w-' + SEV[row.sev] + '"' + (row.attrs || '') + '><span class="atlas-queue-copy"><strong title="' + esc(row.title) + '">' + esc(row.title) + '</strong><small>' + metaLine(row.meta, row.ip) + '</small></span><span class="severity ' + SEV[row.sev] + '">' + esc(SEV_LABEL[row.sev]) + '</span></button>';
    }).join('');
  }

  function renderHeat(model) {
    var heat = model.heat || {}, devices = heat.devices || [];
    if (!devices.length) return emptyBlock('Qurilma yo‘q', '');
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
      return '<button type="button" class="atlas-risky-row w-' + SEV[row.worst] + '"' + (row.attrs || '') + '><span class="atlas-risky-mark" aria-hidden="true"></span><span class="atlas-risky-copy"><strong>' + esc(row.name) + '</strong><small>' + metaLine(row.meta, row.ip) + '</small></span>' + stack(row.sev || [], 'mini') + '<b>' + esc(row.count) + '</b></button>';
    }).join('');
  }

  function render(model) {
    return {atlasHead: renderHead(model), atlasMap: renderMap(model), atlasKpi: renderKpi(model), atlasQueue: renderQueue(model), atlasHeat: renderHeat(model),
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
