LAB.define({
  id: 'grover', num: 75, category: 'publickey',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M4 18l4-8 4 5 4-11 4 14"/></svg>',
  title: { ar: 'جروفر: البحث في √N بدل N', en: 'Grover: search in √N instead of N' },
  subtitle: { ar: 'ما بعد الكم', en: 'Post-quantum' },
  card: { ar: 'علامة واحدة في فضاء N. جروفر بيكبّر سعتها بميل متكرر لحد ما تقرب من ١ — في √N خطوة.', en: 'One marked item in a space of N. Grover rotates the amplitude toward it, reaching near 1 in about √N steps.' },
  fact: {
    ar: 'جروفر بيشتغل على السعات نفسها: الخطوة = «أوراكل» بيقلب إشارة العنصر المطلوب، وبعدها «انتشار» بيقلب كل سعة حول المتوسط. المحصلة دوران بزاوية θ حيث sin θ = 1/√N، فأحسن عدد خطوات ≈ (π/4)√N. مفتاح 128 بت: كلاسيكي 2^128 محاولة، كمي 2^64 — يعني نص الطول الأمني، وعشان كده التوصية إن المفاتيح المتماثلة تتضاعف (AES-256). المحطة دي بتحسب السعات بأرقام حقيقية فعلية على فضاء 8–64 عنصر، من غير ضوضاء ولا تشابك — تبسيط مكتوب في SOURCES.md.',
    en: 'Grover works on the amplitudes themselves: one step is an oracle that flips the sign of the marked item, then a diffusion that reflects every amplitude about the mean. The result is a rotation by θ where sin θ = 1/√N, so the best step count is about (π/4)√N. A 128-bit key: 2^128 tries classically, 2^64 quantum — half the security level, which is why symmetric keys get doubled (AES-256). This station evolves real amplitudes over 8–64 items, with no noise and no entanglement — a reduction stated in SOURCES.md.'
  },
  tryThis: { ar: '<b>جرّب:</b> زوّد n وشوف عدد الخطوات المطلوب بيكبر ببطء (√N). بعدين كمّل خطوة زيادة بعد الأمثل وشوف الاحتمال بينزل تاني — جروفر بيدور، مش بيزوّد على طول.', en: '<b>Try this:</b> raise n and watch the needed steps grow slowly (√N). Then take one step past the optimum and watch the probability fall again: Grover rotates, it does not just keep rising.' },
  schematic: false,
  source: { label: 'Grover (1996); Bennett–Bernstein–Brassard–Vazirani (1997) on √N lower bound', url: 'https://arxiv.org/abs/quant-ph/9605043' },

  init: function (api) {
    var st = api.stage({ ratio: 0.52 });
    var n = 5, N = 1 << n, target = 11, iters = 0, hist = [];
    var amp = new Float64Array(N);
    var mN = api.metric({ label: { ar: 'حجم الفضاء N', en: 'Space size N' } });
    var mI = api.metric({ label: { ar: 'الخطوات', en: 'Steps' } });
    var mP = api.metric({ label: { ar: 'احتمال الهدف', en: 'P(target)' } });
    var mC = api.metric({ label: { ar: 'كلاسيكي (متوقع)', en: 'Classical (expected)' } });

    // الحالة الابتدائية: كل السعات متساوية = 1/√N
    function reset() {
      var i;
      for (i = 0; i < N; i++) amp[i] = 1 / Math.sqrt(N);
      iters = 0; hist = [amp[target] * amp[target]];
      draw();
    }
    function prob() { return amp[target] * amp[target]; }
    // خطوة جروفر: أوراكل (قلب إشارة الهدف) + انتشار حول المتوسط
    function step() {
      var i, mean = 0;
      amp[target] = -amp[target];
      for (i = 0; i < N; i++) mean += amp[i];
      mean /= N;
      for (i = 0; i < N; i++) amp[i] = 2 * mean - amp[i];
      iters++;
      hist.push(prob());
      draw();
    }
    // أحسن عدد خطوات ≈ (π/4)√N ناقص نص
    function optimal() { return Math.max(1, Math.round(Math.PI / 4 * Math.sqrt(N) - 0.5)); }

    api.ui.segmented(api.panel, {
      label: { ar: 'عدد البتات n', en: 'Bits n' }, value: '5',
      options: [3, 4, 5, 6].map(function (v) { return { value: String(v), label: { ar: v + ' بت', en: v + ' bits' } }; }),
      onchange: function (v) { n = parseInt(v, 10); N = 1 << n; target = Math.min(target, N - 1); amp = new Float64Array(N); reset(); }
    });
    api.ui.segmented(api.panel, {
      label: { ar: 'العنصر المطلوب', en: 'Marked item' }, value: String(target),
      options: [0, 1, 2, 3].map(function (i) { return { value: String(i), label: { ar: '#' + i, en: '#' + i } }; }),
      onchange: function (v) { target = Math.min(parseInt(v, 10), N - 1); reset(); }
    });
    api.ui.button(api.panel, { label: { ar: 'خطوة واحدة', en: 'One step' }, primary: true, onclick: step });
    api.ui.button(api.panel, { label: { ar: 'لحد الأمثل', en: 'Run to optimal' }, onclick: function () { var k = optimal(); while (iters < k) step(); } });
    api.ui.button(api.panel, { label: { ar: 'صفّر', en: 'Reset' }, onclick: reset });

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      ctx.clearRect(0, 0, w, h);
      var bg = ctx.createLinearGradient(0, 0, 0, h);
      bg.addColorStop(0, '#0b1020'); bg.addColorStop(1, '#0a0e18');
      ctx.fillStyle = bg; ctx.fillRect(0, 0, w, h);
      var x = 26, y = 34;
      CU.label(ctx, 'n = ' + n + '   ·   N = ' + N + '   ·   ' + api.t('الهدف #', 'target #') + target + '   ·   ' + api.t('أمثل خطوات = ', 'optimal steps = ') + optimal(), x, y, '#93a6c0', { size: 11 });
      y += 20;
      var barTop = y, barH = Math.min(110, h * 0.34), mid = barTop + barH / 2;
      var maxA = 0, i;
      for (i = 0; i < N; i++) maxA = Math.max(maxA, Math.abs(amp[i]));
      var bw = Math.min(26, (w - 2 * x) / N - 3);
      for (i = 0; i < N; i++) {
        var bx = x + i * (bw + 3), hgt = (amp[i] / maxA) * (barH / 2 - 4);
        ctx.fillStyle = i === target ? '#f7b23f' : (amp[i] >= 0 ? 'rgba(55,214,194,0.7)' : 'rgba(239,100,114,0.7)');
        ctx.fillRect(bx, hgt >= 0 ? mid - hgt : mid, bw, Math.abs(hgt));
      }
      ctx.strokeStyle = 'rgba(147,166,192,0.35)'; ctx.lineWidth = 1;
      ctx.beginPath(); ctx.moveTo(x, mid); ctx.lineTo(x + N * (bw + 3), mid); ctx.stroke();
      ctx.textAlign = 'center'; ctx.textBaseline = 'top';
      CU.label(ctx, api.t('السعات (الهدف بالبرتقالي)', 'amplitudes (target in orange)'), x, barTop + barH + 4, '#5d708c', { size: 9 });
      CU.label(ctx, api.t('الهدف ' + (prob() * 100).toFixed(1) + '% · والباقي متوزّع على ' + (N - 1) + ' عنصر', 'target ' + (prob() * 100).toFixed(1) + '% · the rest spread over ' + (N - 1) + ' items'), x + 190, barTop + barH + 4, '#8ea0bb', { size: 9 });

      // منحنى احتمال الهدف مع عدد الخطوات
      var cy0 = barTop + barH + 34, ch = h - cy0 - 44;
      if (ch > 40) {
        var cw = w - 2 * x - 40, kMax = Math.max(optimal() + 2, hist.length - 1);
        ctx.strokeStyle = 'rgba(147,166,192,0.25)';
        ctx.beginPath(); ctx.moveTo(x, cy0 + ch); ctx.lineTo(x + cw, cy0 + ch); ctx.stroke();
        ctx.beginPath(); ctx.moveTo(x, cy0); ctx.lineTo(x, cy0 + ch); ctx.stroke();
        var optX = x + (optimal() / kMax) * cw;
        ctx.strokeStyle = 'rgba(247,178,63,0.4)';
        ctx.setLineDash([3, 3]);
        ctx.beginPath(); ctx.moveTo(optX, cy0); ctx.lineTo(optX, cy0 + ch); ctx.stroke();
        ctx.setLineDash([]);
        CU.label(ctx, api.t('الأمثل', 'optimal'), optX + 3, cy0 + 2, '#f7b23f', { size: 9 });
        ctx.strokeStyle = '#37d6c2'; ctx.lineWidth = 1.6; ctx.beginPath();
        for (var k = 0; k < hist.length; k++) {
          var px = x + (k / kMax) * cw, py = cy0 + ch - hist[k] * ch;
          if (k === 0) ctx.moveTo(px, py); else ctx.lineTo(px, py);
        }
        ctx.stroke();
        ctx.fillStyle = '#37d6c2';
        for (k = 0; k < hist.length; k++) {
          var qx = x + (k / kMax) * cw, qy = cy0 + ch - hist[k] * ch;
          ctx.beginPath(); ctx.arc(qx, qy, 2.4, 0, Math.PI * 2); ctx.fill();
        }
        CU.label(ctx, api.t('احتمال الهدف ٠→١', 'P(target) 0→1'), x + 4, cy0 + 2, '#5d708c', { size: 9 });
      }
      mN.set(String(N));
      mI.set(iters + ' / ' + optimal());
      mP.set((prob() * 100).toFixed(1) + '%');
      mC.set((N / 2) + api.t(' محاولة', ' tries'));
    }

    api.setTakeaway(api.t(
      'جروفر بياخد الجذر التربيعي: 2^64 بدل 2^128. مش بيكسر AES-256 لكن بيخلّي 128 بت ضعيف، وعشان كده المعيار بيفضّل 256. والفرق بين الكم والكلاسيكي هنا كمّي مش نوعي.',
      'Grover takes the square root: 2^64 instead of 2^128. It does not break AES-256, but it makes 128-bit keys weak, which is why the standard prefers 256. The gap between quantum and classical here is quantitative, not qualitative.'));
    reset();
    // نبدأ من حالة بعد الخطوات المثلى عشان القراءة تشوف التكبير، و«صفّر» بيرجّع للبداية المتساوية
    (function () { var k = optimal(); while (iters < k) step(); })();
    api.anim(function () { draw(); });
  }
});
