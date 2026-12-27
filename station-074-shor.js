LAB.define({
  id: 'shor', num: 74, category: 'publickey',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><circle cx="12" cy="12" r="7"/><path d="M12 5v14M5 12h14"/></svg>',
  title: { ar: 'شور: التحليل بقى إيجاد دورة', en: 'Shor: factoring becomes period finding' },
  subtitle: { ar: 'ما بعد الكم', en: 'Post-quantum' },
  card: { ar: 'مش محتاج تقسم الرقم بالقوة. دوّر على دورة المتتالية a^k mod N، وبعدها قسمة واحدة (gcd) بتطلع العاملين.', en: 'You do not need to divide by force. Find the period of a^k mod N, and one gcd pulls out both factors.' },
  fact: {
    ar: 'خوارزمية شور بتحوّل التحليل لمشكلة دورية: خد ساس a مش من مضاعفات N، وابنِ المتتالية a^0, a^1, a^2 … mod N. المتتالية بتتكرر بدورة r (أصغر r بحيث a^r ≡ 1). الكمبيوتر الكمي بيلاقي r بتحويل فورييه الكمي في حدود log N خطوة، وإحنا هنا بنلاقيه بالبحث لأن الأرقام صغيرة — التبسيط ده مكتوب في المحطة وفي SOURCES.md. لو r زوجي وa^(r/2) ≢ −1 (mod N)، يبقى gcd(a^(r/2) − 1, N) وgcd(a^(r/2) + 1, N) هما العاملين. ده اللي بيكسر RSA: مفتاح 2048 بت محتاج تقريبًا 4096 كيوبت منطقي، وفيه تجارب 2001 و2012 و2019 حَلّت 15 و21 و35 على أجهزة كم صغيرة.',
    en: 'Shor turns factoring into a period problem: take a base a that shares no factor with N and build a^0, a^1, a^2 … mod N. The sequence repeats with period r (the smallest r where a^r ≡ 1). A quantum computer finds r with a quantum Fourier transform in about log N steps; here we find it by search because the numbers are tiny — that reduction is stated in the station and in SOURCES.md. If r is even and a^(r/2) ≢ −1 (mod N), then gcd(a^(r/2) − 1, N) and gcd(a^(r/2) + 1, N) are the two factors. This is what breaks RSA: a 2048-bit key needs roughly 4096 logical qubits, and experiments in 2001, 2012 and 2019 factored 15, 21 and 35 on small machines.'
  },
  tryThis: { ar: '<b>جرّب:</b> اختار رقم وساس، وشوف المتتالية بتتكرر. الدورة r هي كل الشغل. بعدين شوف الـgcd بيطلّع العاملين. جرّب الحالة الفاشلة عشان تشوف إن الخوارزمية بتحتاج إعادة محاولة بساس تاني.', en: '<b>Try this:</b> pick a number and a base and watch the sequence repeat. The period r is the whole job. Then watch the gcd pull out the factors. Try the failing case to see that the algorithm needs a retry with another base.' },
  schematic: false,
  source: { label: 'Shor (1994), FOCS; Vandersypen et al. (2001) factoring 15', url: 'https://arxiv.org/abs/quant-ph/9508027' },

  init: function (api) {
    var st = api.stage({ ratio: 0.36 });
    var CASES = [
      { N: 15, a: 2 }, { N: 21, a: 2 }, { N: 35, a: 2 },
      { N: 33, a: 5 }, { N: 91, a: 3 }, { N: 143, a: 2 }, { N: 15, a: 14 }
    ];
    var ci = 0;
    var mN = api.metric({ label: { ar: 'الرقم N', en: 'N' } });
    var mR = api.metric({ label: { ar: 'الدورة r', en: 'Period r' } });
    var mF = api.metric({ label: { ar: 'العاملان', en: 'Factors' } });

    // القاسم المشترك الأكبر — قلب خطوة استخراج العامل
    function gcd(a, b) { while (b) { var t = a % b; a = b; b = t; } return a; }
    // أس معياري بأعداد صحيحة (كل الأرقام هنا صغيرة فمفيش فقد دقة)
    function powmod(b, e, m) { var r = 1; b = b % m; while (e > 0) { if (e & 1) r = (r * b) % m; b = (b * b) % m; e = Math.floor(e / 2); } return r; }
    // المتتالية لحد أول 1 بعد الأس صفر — آخر عنصر هو a^r
    function powers(N, a) { var out = [1 % N], v = 1 % N; for (var k = 1; k < 64; k++) { v = (v * a) % N; out.push(v); if (v === 1) break; } return out; }

    function analyse(c) {
      var seq = powers(c.N, c.a), r = seq.length - 1;
      var res = { N: c.N, a: c.a, r: r, seq: seq, ok: false, p: 0, q: 0, why: '', half: 0 };
      if (r % 2 !== 0) { res.why = 'odd'; return res; }
      var half = powmod(c.a, r / 2, c.N);
      res.half = half;
      if (half === c.N - 1) { res.why = 'minus1'; return res; }
      res.p = gcd(half - 1, c.N); res.q = gcd(half + 1, c.N);
      res.ok = res.p > 1 && res.q > 1 && res.p * res.q === c.N;
      if (!res.ok) res.why = 'trivial';
      return res;
    }

    api.ui.segmented(api.panel, {
      label: { ar: 'الرقم والساس', en: 'Number and base' }, value: '0',
      options: CASES.map(function (c, i) { return { value: String(i), label: { ar: c.N + ' / a=' + c.a, en: c.N + ' / a=' + c.a } }; }),
      onchange: function (v) { ci = parseInt(v, 10); draw(); }
    });
    CU.note(api.panel, api.t(
      '<b>اللي الكمبيوتر الكمي بيعمله:</b> إيجاد r. الباقي حساب عادي على الآلة العادية. عشان كده شور خطير: التكلفة الكمية poly(log N) مش exp.',
      '<b>What the quantum machine does:</b> find r. Everything else is ordinary arithmetic on a classical machine. That is why Shor matters: the quantum cost is poly(log N), not exp.'));

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      ctx.clearRect(0, 0, w, h);
      var bg = ctx.createLinearGradient(0, 0, 0, h);
      bg.addColorStop(0, '#0b1020'); bg.addColorStop(1, '#0a0e18');
      ctx.fillStyle = bg; ctx.fillRect(0, 0, w, h);
      var c = CASES[ci], r = analyse(c);
      var x = 26, y = 34;
      CU.label(ctx, 'N = ' + c.N + '   ·   a = ' + c.a + '   ·   gcd(a, N) = ' + gcd(c.a, c.N), x, y, '#93a6c0', { size: 11 });
      y += 24;
      CU.label(ctx, api.t('المتتالية a^k mod N — الخلية المتلوّنة هي الدورة:', 'the sequence a^k mod N — the coloured cells are one period:'), x, y, '#e7eefc', { size: 11 });
      y += 18;
      var n = Math.min(r.seq.length, 15), bw = Math.min(34, (w - 2 * x) / Math.max(n, 1) - 4);
      for (var k = 0; k < n; k++) {
        var bx = x + k * (bw + 4), inPer = k < r.r;
        ctx.fillStyle = inPer ? 'rgba(55,214,194,0.16)' : 'rgba(147,166,192,0.08)';
        ctx.strokeStyle = inPer ? '#37d6c2' : 'rgba(147,166,192,0.32)';
        ctx.lineWidth = 1;
        ctx.beginPath(); ctx.rect(bx, y, bw, 30); ctx.fill(); ctx.stroke();
        ctx.textAlign = 'center'; ctx.textBaseline = 'middle';
        ctx.fillStyle = inPer ? '#e7eefc' : '#8ea0bb';
        ctx.font = '600 11px ui-monospace, monospace';
        ctx.fillText(String(r.seq[k]), bx + bw / 2, y + 15);
        ctx.font = '9px ui-monospace, monospace';
        ctx.fillStyle = '#5d708c';
        ctx.fillText('k=' + k, bx + bw / 2, y + 42);
      }
      y += 64;
      if (r.ok) {
        CU.label(ctx, 'a^(r/2) mod N = ' + c.a + '^' + (r.r / 2) + ' mod ' + c.N + ' = ' + r.half, x, y, '#f7b23f', { size: 11 });
        y += 20;
        CU.label(ctx, 'gcd(' + (r.half - 1) + ', ' + c.N + ') = ' + r.p + '    ·    gcd(' + (r.half + 1) + ', ' + c.N + ') = ' + r.q, x, y, '#37d6c2', { size: 11 });
        y += 22;
        CU.label(ctx, api.t('✓ ' + r.p + ' × ' + r.q + ' = ' + c.N + '   (اتحلّ بلا قسمة تجريبية)', '✓ ' + r.p + ' × ' + r.q + ' = ' + c.N + '   (solved with no trial division)'), x, y, '#5bd97a', { size: 12 });
      } else if (r.why === 'minus1') {
        CU.label(ctx, api.t('a^(r/2) ≡ −1 (mod N) → الـgcd بيطلع 1 وN. الخوارزمية بتعيد بساس تاني.', 'a^(r/2) ≡ −1 (mod N) → the gcd gives 1 and N. The algorithm retries with another base.'), x, y, '#ef6472', { size: 11 });
      } else {
        CU.label(ctx, api.t('r فردي → مفيش a^(r/2) صحيح. برضه إعادة محاولة بساس تاني.', 'r is odd → no integer a^(r/2). Again, retry with another base.'), x, y, '#ef6472', { size: 11 });
      }
      mN.set(String(c.N));
      mR.set(String(r.r));
      mF.set(r.ok ? r.p + ' × ' + r.q : api.t('فشل', 'failed'));
    }

    api.setTakeaway(api.t(
      'التحليل = إيجاد دورة. الكمبيوتر الكمي بيحسب r، والكلاسيكي بيعمل gcd. عشان كده RSA محتاج بديل: ML-KEM وML-DSA (محطات 76 و77) مبنيين على مسائل مش فيها دورة سهلة.',
      'Factoring = finding a period. The quantum machine computes r, the classical one takes the gcd. That is why RSA needs a replacement: ML-KEM and ML-DSA (stations 76 and 77) rest on problems without an easy period.'));
    draw();
    api.anim(function () { draw(); });
  }
});
