LAB.define({
  id: 'playfair', num: 5, category: 'classical',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><rect x="3.5" y="3.5" width="17" height="17" rx="2"/><path d="M3.5 9h17M3.5 15h17M9 3.5v17M15 3.5v17"/></svg>',
  title: { ar: 'بلايفير: التشفير بحرفين مش حرف', en: 'Playfair: encrypt two letters at a time' },
  subtitle: { ar: 'التشفير الكلاسيكي', en: 'Classical ciphers' },
  card: { ar: 'جدول 5×5 وقواعد صف/عمود/مستطيل. حرف واحد مشفّر لوحده بيتغير توزيعه، لكن الزوجين بيحافظوا على علاقة.', en: 'A 5×5 grid with row, column and rectangle rules. Working in pairs hides single-letter frequencies, but the pairs keep structure.' },
  fact: {
    ar: 'بلايفير بيبني جدول 5×5 من كلمة مفتاحية (I وJ في خانة واحدة)، ويقسّم النص لأزواج. لو الحرفين في نفس الصف: كل واحد بياخد اللي على يمينه. نفس العمود: اللي تحته. ولا ده ولا ده: بيكمّلوا مستطيل — كل واحد ياخد حرف من زاوية الصف التانية. الحرف المكرر في زوج بيتفصل بحرف حشو (X)، والزوج الناقص بيتكمّل بـ X. المساحة 25! ≈ 1.5×10²⁵ مفتاح، وكسرها بيحتاج تحليل أزواج مش حروف.',
    en: 'Playfair builds a 5×5 grid from a keyword (I and J share a cell) and splits the text into pairs. Same row: each letter takes the one to its right. Same column: the one below. Otherwise they complete a rectangle, each taking the letter from the other row’s corner. A doubled letter is split with a filler (X) and an odd tail is padded with X. The keyspace is about 25! ≈ 1.5×10²⁵, and breaking it means analysing pairs rather than single letters.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> غيّر الكلمة المفتاحية وشوف الجدول بيتغيّر، وحرّك «الزوج» عشان تشوف القاعدة المستخدمة لكل زوج على الجدول.',
    en: '<b>Try this:</b> change the keyword and watch the grid change, then move the “pair” slider to see which rule each pair uses on the grid.'
  },
  schematic: true,
  source: { label: 'Playfair cipher (Wikipedia)', url: 'https://en.wikipedia.org/wiki/Playfair_cipher' },

  init: function (api) {
    var st = api.stage({ ratio: 0.55 });
    var kw = 'MONARCHY';
    var text = 'INSTRUMENTS OF PEACE';
    var pick = 0;

    function buildGrid(k) {
      var seen = {}, g = [];
      var s = (k.toUpperCase() + 'ABCDEFGHIKLMNOPQRSTUVWXYZ').replace(/J/g, 'I');
      for (var i = 0; i < s.length; i++) {
        var c = s[i];
        if (!/[A-Z]/.test(c) || seen[c]) continue;
        seen[c] = 1; g.push(c);
      }
      return g.slice(0, 25);
    }
    function prep(t) {
      var s = t.toUpperCase().replace(/J/g, 'I').replace(/[^A-Z]/g, ''), out = '';
      for (var i = 0; i < s.length; i += 2) {
        var a = s[i], b = s[i + 1] || 'X';
        if (a === b) { out += a + 'X'; i--; }
        else out += a + b;
      }
      if (out.length % 2) out += 'X';
      return out;
    }
    function encPair(g, a, b) {
      var ia = g.indexOf(a), ib = g.indexOf(b);
      var ra = Math.floor(ia / 5), ca = ia % 5, rb = Math.floor(ib / 5), cb = ib % 5;
      if (ra === rb) return { x: g[ra * 5 + (ca + 1) % 5], y: g[rb * 5 + (cb + 1) % 5], rule: 'row' };
      if (ca === cb) return { x: g[((ra + 1) % 5) * 5 + ca], y: g[((rb + 1) % 5) * 5 + cb], rule: 'col' };
      return { x: g[ra * 5 + cb], y: g[rb * 5 + ca], rule: 'rect' };
    }

    var mPairs = api.metric({ label: { ar: 'عدد الأزواج', en: 'Pairs' } });
    var mRule = api.metric({ label: { ar: 'القاعدة', en: 'Rule' } });
    var mSize = api.metric({ label: { ar: 'مساحة المفاتيح', en: 'Keyspace' } });

    api.ui.text(api.panel, { label: { ar: 'الكلمة المفتاحية', en: 'Keyword' }, value: kw, maxLength: 12, oninput: function (v) { kw = v || 'A'; pick = 0; draw(); } });
    api.ui.text(api.panel, { label: { ar: 'النص', en: 'Message' }, value: text, maxLength: 24, oninput: function (v) { text = v || 'A'; pick = 0; draw(); } });
    api.ui.slider(api.panel, {
      label: { ar: 'الزوج المعروض', en: 'Pair shown' }, min: 0, max: 9, step: 1, value: 0,
      format: function (v) { return String(v + 1); }, oninput: function (v) { pick = v; draw(); }
    });

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      ctx.clearRect(0, 0, w, h);
      var bg = ctx.createLinearGradient(0, 0, 0, h);
      bg.addColorStop(0, '#050a14'); bg.addColorStop(1, '#03060c');
      ctx.fillStyle = bg; ctx.fillRect(0, 0, w, h);

      var g = buildGrid(kw), pt = prep(text);
      var pairs = [];
      for (var i = 0; i < pt.length; i += 2) pairs.push(pt.substr(i, 2));
      var idx = Math.min(pick, pairs.length - 1);
      var cur = pairs[idx] || 'XX';
      var res = encPair(g, cur[0], cur[1]);

      // الجدول 5×5
      var size = Math.min(h * 0.62, w * 0.34), cs = size / 5, gx = w - size - 24, gy = 52;
      CU.label(ctx, api.t('الجدول', 'Grid'), gx + size, gy - 10, '#93a6c0', { size: 10.5, align: 'right' });
      var hi = [g.indexOf(cur[0]), g.indexOf(cur[1])];
      for (i = 0; i < 25; i++) {
        var r = Math.floor(i / 5), c = i % 5;
        var x = gx + c * cs, y = gy + r * cs;
        var isHi = hi.indexOf(i) >= 0;
        CU.box(ctx, x + 2, y + 2, cs - 4, cs - 4, isHi ? 'rgba(247,178,63,0.18)' : 'rgba(12,20,33,0.9)',
          isHi ? 'rgba(247,178,63,0.75)' : '#1a2941', 6);
        CU.label(ctx, g[i], x + cs / 2, y + cs / 2 + 4, isHi ? '#f7b23f' : '#93a6c0', { align: 'center', size: 12, mono: true });
      }

      // الأزواج والقاعدة
      var px = 24, py = 52;
      CU.label(ctx, api.t('النص بعد التجهيز', 'Prepared text'), px, py - 10, '#93a6c0', { size: 10.5 });
      for (i = 0; i < Math.min(pairs.length, 11); i++) {
        var on = i === idx;
        CU.label(ctx, pairs[i], px + i * 34, py + 8, on ? '#f7b23f' : '#eaf1fa', { size: 11, mono: true });
        if (on) { ctx.strokeStyle = 'rgba(247,178,63,0.5)'; ctx.strokeRect(px + i * 34 - 3, py - 4, 30, 18); }
      }
      var ct = pairs.map(function (p) { return encPair(g, p[0], p[1]); }).map(function (o) { return o.x + o.y; }).join('');
      CU.label(ctx, ct.slice(0, 44), px, py + 44, '#37d6c2', { size: 11, mono: true });

      var ruleTxt = res.rule === 'row' ? api.t('نفس الصف ← يمين', 'same row → right')
        : res.rule === 'col' ? api.t('نفس العمود ← تحت', 'same column → down')
        : api.t('مستطيل ← الزاوية المقابلة', 'rectangle → opposite corner');
      CU.label(ctx, cur + ' → ' + res.x + res.y + '   (' + ruleTxt + ')', px, py + 74, '#9a8cf8', { size: 11.5 });

      // شرح قاعدة الزوج الحالي
      CU.note && 0;
      var lines = [
        api.t('القاعدة ١: نفس الصف — كل حرف ياخد اللي على يمينه (ويلف).', 'Rule 1: same row, each letter takes the one to its right (wrapping).'),
        api.t('القاعدة ٢: نفس العمود — كل حرف ياخد اللي تحته (ويلف).', 'Rule 2: same column, each letter takes the one below (wrapping).'),
        api.t('القاعدة ٣: مستطيل — كل حرف ياخد حرف من صف التاني في نفس عموده.', 'Rule 3: rectangle, each letter takes the other row’s letter in the same column.')
      ];
      for (i = 0; i < 3; i++) CU.label(ctx, lines[i], px, py + 104 + i * 16, res.rule === ['row', 'col', 'rect'][i] ? '#5bd97a' : '#6b7f99', { size: 9.8 });

      mPairs.set(String(pairs.length));
      mRule.set(ruleTxt);
      mSize.set('25!', '');
    }
    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> التشفير بحرفين بيخفي تكرار الحروف المفردة، لكن الأزواج نفسها بتتكرر وبتتحلل. الحل الحديث: خلط كامل على مستوى البلوك (AES) مش قواعد على أزواج.',
      '<b>Takeaway:</b> Encrypting in pairs hides single-letter frequency, but the pairs themselves repeat and can be analysed. The modern answer is full mixing over a block (AES), not rules over pairs.'));
    api.anim(function () { draw(); });
    draw();
  }
});
