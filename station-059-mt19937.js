LAB.define({
  id: 'mt19937', num: 59, category: 'randomness',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M4 6h16M4 12h16M4 18h10"/><circle cx="18" cy="18" r="2.2"/></svg>',
  title: { ar: 'استرجاع حالة Mersenne Twister', en: 'Recovering the Mersenne Twister state' },
  subtitle: { ar: 'العشوائية والـnonce', en: 'Randomness & nonces' },
  card: { ar: '٦٢٤ رقمًا من Math.random كفاية لإعادة بناء الحالة الداخلية كلها وتوقّع كل اللي جاي.', en: '624 outputs of Math.random are enough to rebuild the whole internal state and predict everything that follows.' },
  fact: {
    ar: 'MT19937 (Matsumoto & Nishimura 1998) حالته 624 كلمة 32 بت. كل مخرج بيتولد من تحويل خطي (tempering) على كلمة من الحالة. التحويل ده قابل للعكس بالكامل، فلو جمعت 624 مخرجًا متتاليًا تقدر ترجّع كل كلمة لأصلها، وتبني الحالة، وتشغّل المولّد بنفسك — وتتوقّع كل رقم جاي، ومنه أي مفتاح أو رمز إعادة تعيين اتولّد بعده. ده اللي حصل فعليًا في ثغرات ألعاب ومكتبات كتير. الحل: مش MT، ولا أي مولّد غير تشفيري، لأي شيء أمني.',
    en: 'MT19937 (Matsumoto & Nishimura 1998) has a state of 624 32-bit words. Each output is produced by a linear tempering transform on one state word. That transform is fully invertible, so 624 consecutive outputs let you map every word back, rebuild the state, run the generator yourself, and predict every following value, including any key or reset code generated afterwards. This has happened in real game and library breaches. The fix: not MT, and no non-cryptographic generator, for anything security-related.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> «التقط ٦٢٤ مخرج» ثم «توقّع الخمسة الجايين» — وشوف التوقّع مطابق للقيمة الحقيقية.',
    en: '<b>Try this:</b> “capture 624 outputs”, then “predict the next five” and see the prediction match the real values.'
  },
  schematic: false,
  source: { label: 'Matsumoto & Nishimura, MT19937 (1998); NIST SP 800-90A Rev.1 §5 (why non-crypto PRNGs are excluded)', url: 'https://www.math.sci.hiroshima-u.ac.jp/m-mat/MT/ARTICLES/mt.pdf' },

  init: function (api) {
    var st = api.stage({ ratio: 0.5 });
    var captured = false, predicted = [], actual = [], status = '';

    var mState = api.metric({ label: { ar: 'الحالة', en: 'State' } });
    var mPred = api.metric({ label: { ar: 'التوقّع', en: 'Prediction' } });

    api.ui.button(api.panel, { label: { ar: '١) التقط ٦٢٤ مخرجًا', en: '1) capture 624 outputs' }, primary: true, onclick: function () { capture(); } });
    api.ui.button(api.panel, { label: { ar: '٢) توقّع الخمسة الجايين', en: '2) predict the next five' }, onclick: function () { predict(); } });
    api.ui.button(api.panel, { label: { ar: 'صفّر', en: 'Reset' }, onclick: function () { mt = newMT(0xC0FFEE); captured = false; predicted = []; actual = []; status = ''; draw(); } });
    CU.note(api.panel, api.t(
      '<b>التحويل (tempering) قابل للعكس:</b> كل خطوة فيه إزاحة وXOR بماسك ثابت — وكلها عمليات عكسية. عشان كده ٦٢٤ مخرج = الحالة كاملة.',
      '<b>Tempering is invertible:</b> every step is a shift and an XOR with a fixed mask, and each one reverses. That is why 624 outputs equal the whole state.'));

    // تنفيذ MT19937 الكامل (Matsumoto & Nishimura 1998)
    function newMT(seed) {
      var mt = new Uint32Array(624), i;
      mt[0] = seed >>> 0;
      // Math.imul لازم: الضرب العادي بيخرج عن دقة ٥٣ بت
      for (i = 1; i < 624; i++) mt[i] = (Math.imul(1812433253, mt[i - 1] ^ (mt[i - 1] >>> 30)) + i) >>> 0;
      return { mt: mt, idx: 624 };
    }
    function generate(g) {
      var mt = g.mt, i, y;
      for (i = 0; i < 624; i++) {
        y = ((mt[i] & 0x80000000) | (mt[(i + 1) % 624] & 0x7fffffff)) >>> 0;
        mt[i] = (mt[(i + 397) % 624] ^ (y >>> 1)) >>> 0;
        if (y % 2 !== 0) mt[i] = (mt[i] ^ 2567483615) >>> 0;
        mt[i] = mt[i] >>> 0;
      }
      g.idx = 0;
    }
    function next32(g) {
      if (g.idx >= 624) generate(g);
      var y = g.mt[g.idx++];
      y ^= y >>> 11;
      y ^= (y << 7) & 2636928640;
      y ^= (y << 15) & 4022730752;
      y ^= y >>> 18;
      return y >>> 0;
    }
    // عكس الـtempering: كل خطوة إزاحة وXOR، وبتتعكس بتكرار نفسها لحد ما تستقر
    function undoRight(y, n) {
      var x = y, k;
      for (k = 0; k < Math.ceil(32 / n); k++) x = (y ^ (x >>> n)) >>> 0;
      return x >>> 0;
    }
    function undoLeft(y, n, mask) {
      var x = y, k;
      for (k = 0; k < Math.ceil(32 / n); k++) x = (y ^ ((x << n) & mask)) >>> 0;
      return x >>> 0;
    }
    function untemper(y) {
      y = undoRight(y >>> 0, 18);
      y = undoLeft(y, 15, 0xefc60000);
      y = undoLeft(y, 7, 0x9d2c5680);
      y = undoRight(y, 11);
      return y >>> 0;
    }

    var mt = newMT(0xC0FFEE);
    var stolen = [];

    function capture() {
      stolen = [];
      for (var i = 0; i < 624; i++) stolen.push(next32(mt));
      captured = true; predicted = []; actual = []; status = api.t('اتجمعت ٦٢٤ قيمة', '624 values captured');
      draw();
    }
    function predict() {
      if (!captured) return;
      var clone = newMT(0);
      for (var i = 0; i < 624; i++) clone.mt[i] = untemper(stolen[i]);
      clone.idx = 624;
      predicted = [];
      for (var j = 0; j < 5; j++) predicted.push(next32(clone));
      actual = [];
      for (var k = 0; k < 5; k++) actual.push(next32(mt));
      status = predicted.every(function (p, i) { return p === actual[i]; })
        ? api.t('التوقّع مطابق تمامًا', 'the prediction matches exactly')
        : api.t('التوقّع فشل', 'the prediction failed');
      draw();
    }

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      ctx.clearRect(0, 0, w, h);
      var bg = ctx.createLinearGradient(0, 0, 0, h);
      bg.addColorStop(0, '#050a14'); bg.addColorStop(1, '#03060c');
      ctx.fillStyle = bg; ctx.fillRect(0, 0, w, h);

      var x = 26, y = 34;
      CU.label(ctx, api.t('حالة المولّد: ٦٢٤ كلمة × ٣٢ بت', 'generator state: 624 words × 32 bits'), x, y, '#93a6c0', { size: 10 });
      y += 12;
      var cols = 26;
      for (var i = 0; i < 624; i += 4) {
        var px = x + (i % cols) * 15, py = y + Math.floor(i / cols) * 11;
        var v = captured ? stolen[i] : mt.mt[i];
        ctx.fillStyle = captured ? 'rgba(55,214,194,0.55)' : 'rgba(107,127,153,0.35)';
        ctx.fillRect(px, py, 12, 8);
      }

      y += Math.ceil(624 / cols) * 11 + 24;
      CU.label(ctx, api.t('المقارنة', 'comparison'), x, y, '#93a6c0', { size: 10 });
      y += 10;
      for (var j = 0; j < 5; j++) {
        var col = predicted.length ? (predicted[j] === actual[j] ? '#5bd97a' : '#ef6472') : '#6b7f99';
        CU.label(ctx, (j + 1) + '.  ' + (predicted.length ? predicted[j] : '—'), x + 6, y + 18 + j * 17, col, { size: 9.5, mono: true });
        CU.label(ctx, (predicted.length ? actual[j] : '—'), x + 160, y + 18 + j * 17, '#6b7f99', { size: 9.5, mono: true });
      }
      CU.label(ctx, api.t('توقّع', 'predicted'), x + 6, y + 4, '#6b7f99', { size: 8.5 });
      CU.label(ctx, api.t('حقيقي', 'actual'), x + 160, y + 4, '#6b7f99', { size: 8.5 });
      if (status) CU.label(ctx, status, x, y + 18 + 5 * 17 + 10, predicted.length && predicted[0] === actual[0] ? '#5bd97a' : '#f7b23f', { size: 10 });

      mState.set(captured ? api.t('مسترجعة', 'recovered') : api.t('مجهولة', 'unknown'));
      mState.tone(captured ? '#ef6472' : '#6b7f99');
      mPred.set(predicted.length ? (predicted[0] === actual[0] ? api.t('مطابق', 'exact') : api.t('فشل', 'failed')) : '—');
      mPred.tone(predicted.length && predicted[0] === actual[0] ? '#ef6472' : '#6b7f99');
    }
    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> المولّد غير التشفيري مش بيسرّب بذرة بس — بيسرّب حالته. أي كود بيولّد رموز أو مفاتيح بـMath.random مكشوف بالكامل.',
      '<b>Takeaway:</b> a non-cryptographic generator does not just leak a seed, it leaks its state. Any code generating tokens or keys with Math.random is fully exposed.'));
    api.anim(function () { draw(); });
    draw();
  }
});
