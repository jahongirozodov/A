/* ARKON Atlas — home dashboard renderer. Pure markup from a model; it makes no requests and
   never draws physical links: lines only tie a logical group to the inventory source. */
(function (host) {
  'use strict';

  var SEV = ['critical', 'high', 'medium', 'low', 'none'];
  var SEV_LABEL = ['Kritik', 'Yuqori', 'O‘rta', 'Past', 'Topilma yo‘q'];
  var DOT_LIMIT = 40;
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

  function layout(groups) {
    var W = 860, H = 600, cx = 430, cy = 288, n = groups.length;
    var max = Math.max.apply(null, groups.map(function (g) { return num(g.count); }).concat([1]));
    var points = groups.map(function (g, i) {
      var angle = n === 1 ? 0 : n === 2 ? (i ? 0 : Math.PI) : -Math.PI / 2 + i * 2 * Math.PI / n;
      var rx = n <= 2 ? 240 : 300, ry = n <= 2 ? 0 : 186;
      return {x: cx + Math.cos(angle) * rx, y: cy + Math.sin(angle) * ry};
    });
    var limit = 66;
    for (var i = 0; i < n; i++) {
      for (var j = i + 1; j < n; j++) {
        var d = Math.sqrt(Math.pow(points[i].x - points[j].x, 2) + Math.pow(points[i].y - points[j].y, 2));
        limit = Math.min(limit, d / 2 - 14);
      }
    }
    limit = Math.max(30, limit);
    points.forEach(function (p, i) { p.r = Math.max(28, Math.min(limit, 28 + (limit - 28) * Math.sqrt(num(groups[i].count) / max))); });
    return {W: W, H: H, cx: cx, cy: cy, points: points};
  }

  function clusterMarkup(group, p, index) {
    var count = num(group.count), devices = group.devices || [], out = '';
    var worst = worstOf(group.sev || []);
    out += '<circle class="atlas-cluster-ring" cx="' + fx(p.x) + '" cy="' + fx(p.y) + '" r="' + fx(p.r) + '"/>';
    if (devices.length && count <= DOT_LIMIT) {
      var inner = p.r - 11, dot = Math.max(2.6, Math.min(6.5, inner / Math.sqrt(count) * 0.6));
      devices.forEach(function (device, k) {
        var rad = count === 1 ? 0 : inner * Math.sqrt((k + 0.5) / count), ang = k * 2.39996;
        out += '<circle class="atlas-dot sv-' + SEV[device.worst] + '" cx="' + fx(p.x + Math.cos(ang) * rad) + '" cy="' + fx(p.y + Math.sin(ang) * rad) + '" r="' + fx(dot) + '"' + (device.attrs || '') + '><title>' +
          esc([device.name, device.ip, SEV_LABEL[device.worst]].filter(Boolean).join(' · ')) + '</title></circle>';
      });
    } else {
      var c = 2 * Math.PI * p.r, offset = 0, sum = total(group.sev || []);
      for (var i = 0; i < 5 && sum; i++) {
        var part = num(group.sev[i]); if (!part) continue;
        var length = part / sum * c;
        out += '<circle class="atlas-arc sv-' + SEV[i] + '" cx="' + fx(p.x) + '" cy="' + fx(p.y) + '" r="' + fx(p.r) + '" transform="rotate(-90 ' + fx(p.x) + ' ' + fx(p.y) + ')" style="stroke-dasharray:' + fx(Math.max(0, length - 2)) + ' ' + fx(c) + ';stroke-dashoffset:' + fx(-offset) + '"/>';
        offset += length;
      }
      out += '<text class="atlas-cluster-count" x="' + fx(p.x) + '" y="' + fx(p.y + 8) + '">' + esc(count) + '</text>';
    }
    out += '<text class="atlas-cluster-label" x="' + fx(p.x) + '" y="' + fx(p.y + p.r + 22) + '">' + esc(group.label) + '</text>';
    out += '<text class="atlas-cluster-meta" x="' + fx(p.x) + '" y="' + fx(p.y + p.r + 40) + '">' + esc(count + ' ta' + (worst < 4 ? ' · ' + sevText(group.sev) : '')) + '</text>';
    if (group.callout) out += '<text class="atlas-callout sv-' + SEV[worst] + '" x="' + fx(p.x) + '" y="' + fx(p.y - p.r - 10) + '">' + esc(group.callout) + '</text>';
    var label = group.label + ': ' + count + ' ta qurilma' + (worst < 4 ? ', ' + sevText(group.sev) : ', topilma yo‘q');
    return '<g class="atlas-cluster w-' + SEV[worst] + '" tabindex="0" role="button" data-atlas-group="' + index + '" aria-label="' + esc(label) + '"' + (group.attrs || '') + '>' + out + '</g>';
  }

  function renderMap(model) {
    var groups = model.groups || [];
    var modes = model.groupModes ? '<div class="atlas-modes" role="group" aria-label="Guruhlash">' + model.groupModes.map(function (mode) {
      return '<button type="button" class="' + (mode[0] === model.groupMode ? 'active' : '') + '" aria-pressed="' + (mode[0] === model.groupMode) + '"' + (mode[2] || '') + '>' + esc(mode[1]) + '</button>';
    }).join('') + '</div>' : '';
    var head = '<header class="atlas-map-head"><div><p class="atlas-eyebrow">' + esc(model.eyebrow || '') + '</p><h1>Qurilmalar xaritasi</h1></div>' + modes + '</header>';
    if (!groups.length) {
      return head + '<div class="atlas-stage is-empty">' + emptyBlock(model.emptyTitle || 'Qurilmalar ro‘yxati hozircha bo‘sh', model.emptyText || 'Tarmoq tekshirilgach yoki fayl yuklangach qurilmalar shu yerda guruhlanib ko‘rinadi.') + '</div>';
    }
    var L = layout(groups), svg = '', cards = '', selected = 0, best = 5;
    groups.forEach(function (group, i) {
      var p = L.points[i], dx = p.x - L.cx, dy = p.y - L.cy, d = Math.sqrt(dx * dx + dy * dy) || 1;
      svg += '<line class="atlas-link" x1="' + fx(L.cx + dx / d * 50) + '" y1="' + fx(L.cy + dy / d * 50) + '" x2="' + fx(p.x - dx / d * (p.r + 4)) + '" y2="' + fx(p.y - dy / d * (p.r + 4)) + '"/>';
      var worst = worstOf(group.sev || []);
      if (worst < best) { best = worst; selected = i; }
    });
    svg += '<g class="atlas-source"><circle cx="' + L.cx + '" cy="' + L.cy + '" r="46"/><text class="atlas-source-count" x="' + L.cx + '" y="' + (L.cy + 4) + '">' + esc(model.source.count) + '</text><text class="atlas-source-label" x="' + L.cx + '" y="' + (L.cy + 24) + '">' + esc(model.source.label) + '</text></g>';
    groups.forEach(function (group, i) {
      svg += clusterMarkup(group, L.points[i], i);
      cards += '<div class="atlas-card" data-atlas-card="' + i + '"' + (i === selected ? '' : ' hidden') + '><span class="atlas-card-eyebrow">Guruh</span><strong>' + esc(group.label) + '</strong>' +
        stack(group.sev || [], 'wide', true) + '<p>' + esc(group.summary || '') + '</p></div>';
    });
    var coverage = model.coverage || {}, pct = coverage.percent, c = 2 * Math.PI * 22;
    var ring = '<div class="atlas-coverage"><svg viewBox="0 0 56 56" aria-hidden="true"><circle class="track" cx="28" cy="28" r="22"/>' +
      (pct ? '<circle class="value" cx="28" cy="28" r="22" transform="rotate(-90 28 28)" style="stroke-dasharray:' + fx(pct / 100 * c) + ' ' + fx(c) + '"/>' : '') +
      '</svg><div><span>Tekshirilgan qismi</span><strong>' + (pct == null ? '—' : pct + '%') + '</strong><small>' + esc(coverage.note || '') + '</small></div></div>';
    var chips = (model.chips || []).map(function (chip) { return '<span>' + esc(chip) + '</span>'; }).join('');
    var legend = '<div class="atlas-legend"><span class="atlas-key sv-critical">Kritik</span><span class="atlas-key sv-high">Yuqori</span><span class="atlas-key sv-medium">O‘rta</span><span class="atlas-key sv-low">Past</span><span class="atlas-key sv-none">Topilma yo‘q</span>' +
      '<span class="atlas-note">Chiziqlar faqat guruhni ko‘rsatadi — kabel ulanishini emas.</span></div>';
    return head + '<div class="atlas-stage"><svg class="atlas-svg" viewBox="0 0 ' + L.W + ' ' + L.H + '" role="group" aria-label="Qurilmalar xaritasi">' + svg + '</svg>' +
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
      var cluster = event.target && event.target.closest && event.target.closest('g[data-atlas-group]');
      if (!cluster || (event.key !== 'Enter' && event.key !== ' ')) return;
      event.preventDefault();
      cluster.dispatchEvent(new MouseEvent('click', {bubbles: true, cancelable: true}));
    });
  }

  host.ARKONAtlas = Object.freeze({render: render, bind: bind, severities: SEV, labels: SEV_LABEL});
})(typeof window !== 'undefined' ? window : globalThis);
