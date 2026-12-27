// ==========================================================================
// مختبر التشفير — أدوات العرض المشتركة (crypto-ui)
// Cryptography Lab — shared drawing and DOM helpers
// كل محطة بتستخدم الدوال دي عشان الشكل يبقى موحّد: شبكة بايتات، أشرطة،
// صناديق، أسهم، جداول، وسجل هجوم. مفيش أي مكتبة خارجية.
// ==========================================================================
var CU = (function () {
  'use strict';
  var MONO = 'ui-monospace,SFMono-Regular,Menlo,Consolas,monospace';
  var SANS = '"Noto Kufi Arabic",system-ui,-apple-system,Segoe UI,Roboto,sans-serif';

  // ألوان الحالة: مستخدمة في كل المحطات بنفس المعنى
  var C = {
    teal: '#37d6c2', amber: '#f7b23f', violet: '#9a8cf8', red: '#ef6472',
    green: '#5bd97a', blue: '#4aa8e0', dim: '#6b7f99', muted: '#93a6c0', txt: '#eaf1fa'
  };

  function label(ctx, text, x, y, color, opts) {
    opts = opts || {};
    ctx.save();
    ctx.font = (opts.weight || '600') + ' ' + (opts.size || 11) + 'px ' + (opts.mono ? MONO : SANS);
    ctx.fillStyle = color || C.muted;
    ctx.textAlign = opts.align || 'left';
    ctx.textBaseline = opts.baseline || 'alphabetic';
    if (opts.dir) ctx.direction = opts.dir;
    ctx.fillText(text, x, y);
    ctx.restore();
  }
  // صندوق بزوايا دائرية مع تعبئة وحدود (بديل موحّد لرسم البطاقات)
  function box(ctx, x, y, w, h, fill, stroke, r) {
    ctx.beginPath();
    r = r == null ? 8 : r;
    if (ctx.roundRect) ctx.roundRect(x, y, w, h, r);
    else ctx.rect(x, y, w, h);
    if (fill) { ctx.fillStyle = fill; ctx.fill(); }
    if (stroke) { ctx.strokeStyle = stroke; ctx.lineWidth = 1.2; ctx.stroke(); }
  }
  function arrow(ctx, x1, y1, x2, y2, color, dashed) {
    ctx.save();
    ctx.strokeStyle = color || C.dim;
    ctx.lineWidth = 1.4;
    if (dashed) ctx.setLineDash([4, 4]);
    ctx.beginPath(); ctx.moveTo(x1, y1); ctx.lineTo(x2, y2); ctx.stroke();
    ctx.setLineDash([]);
    var a = Math.atan2(y2 - y1, x2 - x1), s = 6;
    ctx.beginPath();
    ctx.moveTo(x2, y2);
    ctx.lineTo(x2 - s * Math.cos(a - 0.4), y2 - s * Math.sin(a - 0.4));
    ctx.lineTo(x2 - s * Math.cos(a + 0.4), y2 - s * Math.sin(a + 0.4));
    ctx.closePath();
    ctx.fillStyle = color || C.dim; ctx.fill();
    ctx.restore();
  }
  // شبكة بايتات hex: الخلية الواحدة بايت، والبايت المتغيّر بيتلوّن.
  // بترجع مواضع الخلايا عشان المحطة ترسم فوقها لو حبت.
  function hexGrid(ctx, x, y, bytes, opts) {
    opts = opts || {};
    var cw = opts.cw || 30, ch = opts.ch || 20, cols = opts.cols || 16;
    var font = (opts.size || 10) + 'px ' + MONO;
    ctx.save();
    ctx.font = font; ctx.textAlign = 'center'; ctx.textBaseline = 'middle';
    for (var i = 0; i < bytes.length; i++) {
      var cx = x + (i % cols) * cw + cw / 2;
      var cy = y + Math.floor(i / cols) * ch + ch / 2;
      var changed = opts.changed && opts.changed.indexOf(i) >= 0;
      if (changed) { ctx.fillStyle = (opts.changeColor || C.amber) + '33'; ctx.fillRect(cx - cw / 2 + 1, cy - ch / 2 + 1, cw - 2, ch - 2); }
      else if (opts.fill) { ctx.fillStyle = opts.fill; ctx.fillRect(cx - cw / 2 + 1, cy - ch / 2 + 1, cw - 2, ch - 2); }
      var v = bytes[i] == null ? 0 : bytes[i];
      ctx.fillStyle = changed ? (opts.changeColor || C.amber) : (opts.color || C.muted);
      ctx.fillText((v < 16 ? '0' : '') + v.toString(16).toUpperCase(), cx, cy + 0.5);
    }
    ctx.restore();
  }
  // صف بتات: كل بت مربّع صغير، والمختلف بيتلوّن
  function bitRow(ctx, x, y, bytes, opts) {
    opts = opts || {};
    var s = opts.s || 12, gap = opts.gap || 2;
    ctx.save();
    for (var i = 0; i < bytes.length * 8; i++) {
      var bit = (bytes[i >> 3] >> (7 - (i & 7))) & 1;
      var cx = x + (i % (opts.perRow || bytes.length * 8)) * (s + gap);
      var cy = y + Math.floor(i / (opts.perRow || bytes.length * 8)) * (s + gap);
      var ch = opts.changed && opts.changed.indexOf(i) >= 0;
      ctx.fillStyle = ch ? C.amber : (bit ? (opts.onColor || C.teal) : 'rgba(120,150,190,0.18)');
      ctx.fillRect(cx, cy, s, s);
    }
    ctx.restore();
  }
  function bar(ctx, x, y, w, h, frac, color, track) {
    ctx.fillStyle = track || 'rgba(120,150,190,0.18)';
    ctx.fillRect(x, y, w, h);
    ctx.fillStyle = color || C.teal;
    ctx.fillRect(x, y, Math.max(0, Math.min(1, frac)) * w, h);
  }
  // شريط عنوان فوق لوحة الرسم (عنوان صغير + وصف)
  function caption(ctx, w, title, sub) {
    label(ctx, title, w - 14, 22, C.txt, { align: 'right', size: 12.5, weight: '700' });
    if (sub) label(ctx, sub, w - 14, 38, C.dim, { align: 'right', size: 10.5 });
  }

  /* ------------------------------- DOM ------------------------------- */
  // جدول بسيط: رؤوس + صفوف نصية (أو HTML آمن من المحطة نفسها)
  function table(host, headers, rows) {
    var t = document.createElement('table');
    t.className = 'ctab';
    var thead = '<thead><tr>' + headers.map(function (h) { return '<th>' + h + '</th>'; }).join('') + '</tr></thead>';
    var tbody = '<tbody>' + rows.map(function (r) {
      return '<tr>' + r.map(function (c) { return '<td>' + c + '</td>'; }).join('') + '</tr>';
    }).join('') + '</tbody>';
    t.innerHTML = thead + tbody;
    host.appendChild(t);
    return t;
  }
  // سجل أحداث (لكنولوجيا الهجوم): add() بتضيف سطرًا، clear() بتمسح
  function log(host, max) {
    var el = document.createElement('div');
    el.className = 'clog';
    host.appendChild(el);
    return {
      el: el,
      add: function (text, color) {
        var line = document.createElement('div');
        line.className = 'clog-line';
        if (color) line.style.color = color;
        line.textContent = text;
        el.appendChild(line);
        while (max && el.children.length > max) el.removeChild(el.firstChild);
        el.scrollTop = el.scrollHeight;
        return line;
      },
      clear: function () { el.innerHTML = ''; }
    };
  }
  // كتلة كود/نص ثابت (hex طويل، بايتات، JWT…)
  function pre(host, text) {
    var el = document.createElement('pre');
    el.className = 'cpre';
    el.textContent = text;
    host.appendChild(el);
    return el;
  }
  // سطر مقسّم: عنوان + قيمة (لعرض المفاتيح والأرقام الطويلة)
  function kv(host, rows) {
    var el = document.createElement('div');
    el.className = 'ckv';
    rows.forEach(function (r) {
      var d = document.createElement('div');
      d.className = 'ckv-row';
      d.innerHTML = '<span class="ckv-k">' + r[0] + '</span><span class="ckv-v">' + r[1] + '</span>';
      el.appendChild(d);
    });
    host.appendChild(el);
    return el;
  }
  // زر إجراء داخل لوحة التحكم (غير المنزلقات): للهجمات وأزرار «اكسر»
  function action(host, label, onclick, kind) {
    var d = document.createElement('div');
    d.className = 'ctl';
    var b = document.createElement('button');
    b.type = 'button';
    b.className = 'btn' + (kind ? ' btn-' + kind : '');
    b.innerHTML = label;
    b.addEventListener('click', function () { onclick(b); });
    d.appendChild(b);
    host.appendChild(d);
    return { el: b, setLabel: function (h) { b.innerHTML = h; }, disable: function (v) { b.disabled = !!v; } };
  }
  // صندوق ملاحظة داخل لوحة التحكم (شرح خطوة أو تحذير)
  function note(host, html, color) {
    var d = document.createElement('div');
    d.className = 'cnote';
    if (color) d.style.borderColor = color + '55';
    d.innerHTML = html;
    host.appendChild(d);
    return d;
  }
  return {
    C: C, MONO: MONO, SANS: SANS,
    label: label, box: box, arrow: arrow, hexGrid: hexGrid, bitRow: bitRow, bar: bar, caption: caption,
    table: table, log: log, pre: pre, kv: kv, action: action, note: note
  };
})();
