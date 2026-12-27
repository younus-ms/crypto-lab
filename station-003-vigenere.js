LAB.define({
  id: 'vigenere', num: 3, category: 'classical',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M4 7h16M4 12h16M4 17h10"/><path d="M17 15l3 2-3 2z"/></svg>',
  title: { ar: 'ڤيجينير: مفتاح متكرر بيتكسر بالكولونات', en: 'Vigenère: a repeating key breaks into columns' },
  subtitle: { ar: 'التشفير الكلاسيكي', en: 'Classical ciphers' },
  card: { ar: 'مفتاح بيتكرر على الحروف، فكل حرف بيتزحزح بشكل مختلف. المشكلة: التكرار نفسه بيدّي طول المفتاح.', en: 'The key repeats along the letters, so each letter shifts differently. The weakness is that repetition itself reveals the key length.' },
  fact: {
    ar: 'ڤيجينير بيزحزح كل حرف بعدد من المواضع حسب حرف المفتاح المقابل، والمفتاح بيتكرر. لو المفتاح قصير، كل عمود (كل الحروف اللي اتزحزحت بنفس الحرف) بيبقى شيفرة قيصر لوحده، وتوزيع حروفه بيرجع للتوزيع الإنجليزي. معامل الارتباط (Index of Coincidence) بيقيس ده: في الإنجليزي الطبيعي ≈ 0.066، وفي نص عشوائي ≈ 0.038. بتحسبه لطول مفتاح مفترض، والطول اللي بيطلع أعلى قيمة هو الطول الصح.',
    en: 'Vigenère shifts each letter by the amount given by the matching key letter, and the key repeats. With a short key, each column (all letters shifted by the same amount) is just a Caesar cipher, and its letter distribution returns to English. The index of coincidence measures it: about 0.066 in natural English versus 0.038 in random text. Compute it per candidate key length; the length that scores highest is the real one.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> اضغط «اكتشف الطول» ثم «اكسر». بعدين غيّر المفتاح لمفتاح أطول من نص الرسالة تقريبًا وشوف الهجوم بيفشل — ده طريقك لأُحادية الاستخدام.',
    en: '<b>Try this:</b> press “Find length”, then “Break it”. Then set a key almost as long as the message and watch the attack fail, which is the road to a one-time pad.'
  },
  schematic: true,
  source: { label: 'Vigenère cipher — Kasiski and index of coincidence (Wikipedia)', url: 'https://en.wikipedia.org/wiki/Vigen%C3%A8re_cipher' },

  init: function (api) {
    var st = api.stage({ ratio: 0.5 });
    var AL = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
    var ENG = [8.17,1.49,2.78,4.25,12.70,2.23,2.02,6.09,6.97,0.15,0.77,4.03,2.41,6.75,7.51,1.93,0.10,5.99,6.33,9.06,2.76,0.98,2.36,0.15,1.97,0.07];
    var TEXT = 'THE EARLY BIRD CATCHES THE WORM BUT THE SECOND MOUSE GETS THE CHEESE AND EVERY GOOD STORY NEEDS A CLEVER TWIST NEAR THE END';
    var key = 'LEMON';
    var found = null;

    function clean(s) { return s.toUpperCase().replace(/[^A-Z]/g, ''); }
    function enc(s, k) {
      var t = clean(s), out = '', kk = clean(k) || 'A';
      for (var i = 0; i < t.length; i++) out += AL[(AL.indexOf(t[i]) + AL.indexOf(kk[i % kk.length])) % 26];
      return out;
    }
    // معامل الارتباط: احتمال إن حرفين متساويين في موضعين عشوائيين
    function ic(s) {
      var n = s.length, f = {};
      for (var i = 0; i < n; i++) f[s[i]] = (f[s[i]] || 0) + 1;
      var sum = 0;
      for (var c in f) sum += f[c] * (f[c] - 1);
      return n > 1 ? sum / (n * (n - 1)) : 0;
    }
    // مربع كاي لعمود واحد: أي إزاحة بتقرب توزيعه من الإنجليزي؟
    function bestShift(col) {
      var best = 0, bestChi = Infinity;
      for (var s = 0; s < 26; s++) {
        var chi = 0;
        for (var i = 0; i < 26; i++) {
          var idx = (i + s) % 26, obs = 0;
          for (var j = 0; j < col.length; j++) if (col[j] === AL[idx]) obs++;
          var exp = ENG[i] / 100 * col.length;
          chi += Math.pow(obs - exp, 2) / Math.max(0.5, exp);
        }
        if (chi < bestChi) { bestChi = chi; best = s; }
      }
      return best;
    }

    var mIC = api.metric({ label: { ar: 'أعلى معامل ارتباط', en: 'Best IC' }, unit: 'IC' });
    var mKey = api.metric({ label: { ar: 'المفتاح المستخرج', en: 'Recovered key' } });
    var mPct = api.metric({ label: { ar: 'حروف صح', en: 'Letters right' }, unit: '%' });

    api.ui.text(api.panel, { label: { ar: 'المفتاح', en: 'Key' }, value: key, maxLength: 12, oninput: function (v) { key = v; found = null; draw(); } });
    var icBars = [];
    CU.action(api.panel, api.t('اكتشف الطول', 'Find length'), function () {
      icBars = [];
      var ct = enc(TEXT, key);
      for (var L = 1; L <= 12; L++) {
        var cols = [], sum = 0;
        for (var c = 0; c < L; c++) { var col = ''; for (var i = c; i < ct.length; i += L) col += ct[i]; cols.push(col); sum += ic(col); }
        icBars.push({ L: L, avg: sum / L });
      }
      draw();
    });
    CU.action(api.panel, api.t('اكسر المفتاح', 'Break it'), function () {
      var ct = enc(TEXT, key);
      if (!icBars.length) { for (var L = 1; L <= 12; L++) { var sum = 0; for (var c = 0; c < L; c++) { var col = ''; for (var i = c; i < ct.length; i += L) col += ct[i]; sum += ic(col); } icBars.push({ L: L, avg: sum / L }); } }
      var best = icBars.slice().sort(function (a, b) { return b.avg - a.avg; })[0];
      var L2 = best.L, guess = '';
      for (var c2 = 0; c2 < L2; c2++) {
        var col2 = '';
        for (var i2 = c2; i2 < ct.length; i2 += L2) col2 += ct[i2];
        guess += AL[bestShift(col2)];
      }
      // فك التشفير بالمفتاح المستخرج ومقارنة النص
      var dec = '', kk = guess;
      for (i2 = 0; i2 < ct.length; i2++) dec += AL[(AL.indexOf(ct[i2]) - AL.indexOf(kk[i2 % kk.length]) + 26) % 26];
      var orig = clean(TEXT), right = 0;
      for (i2 = 0; i2 < orig.length; i2++) if (dec[i2] === orig[i2]) right++;
      found = { L: L2, key: guess, dec: dec, pct: Math.round(100 * right / orig.length), ic: best.avg };
      draw();
    }, 'danger');
    CU.note(api.panel, api.t('<b>السبب الرياضي:</b> الطول الصح هو الوحيد اللي بيخلي كل عمود نصًا إنجليزيًا حقيقيًا، فيرتفع معامل ارتباطه فوق 0.06. أي طول غلط بيخلط حروفًا بإزاحات مختلفة فيرجع عشوائيًا (~0.038).', '<b>The math:</b> only the true length makes every column real English, pushing its IC above 0.06. A wrong length mixes different shifts in one column, so it looks random (~0.038).'));

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      ctx.clearRect(0, 0, w, h);
      var bg = ctx.createLinearGradient(0, 0, 0, h);
      bg.addColorStop(0, '#050a14'); bg.addColorStop(1, '#03060c');
      ctx.fillStyle = bg; ctx.fillRect(0, 0, w, h);

      var ct = enc(TEXT, key), kk = clean(key) || 'A';
      var x0 = 20, y0 = 46, cw = Math.min(15, (w - 40) / 44);
      var rows = [
        { lab: api.t('النص', 'Plain'), s: clean(TEXT), col: '#eaf1fa' },
        { lab: api.t('المفتاح', 'Key'), s: Array.from({ length: 44 }, function (_, i) { return kk[i % kk.length]; }).join(''), col: '#9a8cf8' },
        { lab: api.t('المشفّر', 'Cipher'), s: ct, col: '#37d6c2' }
      ];
      rows.forEach(function (r, ri) {
        CU.label(ctx, r.lab, x0 - 2, y0 + ri * 22 - 6, '#6b7f99', { size: 9.5 });
        for (var i = 0; i < 44; i++) {
          CU.label(ctx, r.s[i] || ' ', x0 + i * cw, y0 + ri * 22, r.col, { size: 10, mono: true });
        }
      });

      // أعمدة معامل الارتباط لأطوال المفاتيح المفترضة
      var gy = y0 + 84, gh = h * 0.26, bw = (w - 60) / 12;
      CU.label(ctx, api.t('معامل الارتباط لكل طول مفتاح مفترض', 'Index of coincidence per candidate key length'), x0, gy - 8, '#93a6c0', { size: 10.5 });
      for (var L = 1; L <= 12; L++) {
        var rec = null;
        for (var q = 0; q < icBars.length; q++) if (icBars[q].L === L) rec = icBars[q];
        var v = rec ? rec.avg : 0;
        var isBest = found && found.L === L;
        var colr = isBest ? '#5bd97a' : (v > 0.055 ? '#37d6c2' : 'rgba(120,150,190,0.45)');
        CU.bar(ctx, x0 + (L - 1) * bw + 3, gy + gh - (v / 0.09) * gh, bw - 8, (v / 0.09) * gh, 1, colr, 'rgba(120,150,190,0.10)');
        CU.label(ctx, String(L), x0 + (L - 1) * bw + bw / 2, gy + gh + 12, '#6b7f99', { align: 'center', size: 9 });
      }
      CU.label(ctx, '0.066', w - 22, gy + gh - (0.066 / 0.09) * gh + 4, 'rgba(93,217,122,0.9)', { size: 9, align: 'right', mono: true });

      if (found) {
        CU.label(ctx, api.t('الطول: ' + found.L + '   المفتاح: ' + found.key, 'length ' + found.L + '   key ' + found.key), x0, h - 26, '#5bd97a', { size: 11.5, mono: false });
        CU.label(ctx, found.dec.slice(0, 52), x0, h - 10, '#93a6c0', { size: 10, mono: true });
      }
      mIC.set(found ? found.ic.toFixed(3) : '—');
      mKey.set(found ? found.key : '—');
      mPct.set(found ? String(found.pct) : '—', found ? '%' : '');
    }
    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> مفتاح متكرر = عدة شيفرات قيصر متجاورة، وكل واحدة تتكسر لوحدها. لما المفتاح يبقى بطول الرسالة وبيستخدم مرة واحدة (one-time pad) الكسر ده بيموت تمامًا.',
      '<b>Takeaway:</b> A repeating key is several Caesar ciphers side by side, each breakable on its own. Make the key as long as the message and use it once (a one-time pad) and this attack dies completely.'));
    api.anim(function () { draw(); });
    draw();
  }
});
