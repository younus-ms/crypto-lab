LAB.define({
  id: 'constant-time', num: 64, category: 'defenses',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M4 12h4l2-5 3 10 2-5h5"/></svg>',
  title: { ar: 'المقارنة ثابتة الزمن', en: 'Constant-time comparison' },
  subtitle: { ar: 'الدفاعات', en: 'Defenses' },
  card: { ar: 'نفس الهجوم على مقارنة بتمشي على كل البايتات: الزمن ثابت، والاستنتاج بيطلع عشوائي.', en: 'The same attack against a comparison that walks every byte: time stays flat and the inference comes out random.' },
  fact: {
    ar: 'المقارنة الثابتة: بدل ما تخرج عند أول اختلاف، بتجمع الفروق في متغيّر واحد: diff |= a[i] ^ b[i]، وبعد اللفة كلها بترجع diff === 0. الزمن ما بيعتمدش على مكان الاختلاف ولا على وجوده. شرطها عدد لفات ثابت — عشان كده الطول بيتحقق الأول، والدالة من المكتبة زي crypto.timingSafeEqual أو CR.ctEqual، مش ==. ونفس المبدأ على مستوى أعمق: خوارزميات بتتفادى الفروع المعتمدة على بيانات سرية.',
    en: 'A constant-time comparison does not exit at the first difference: it accumulates differences (diff |= a[i] ^ b[i]) and returns diff === 0 after the whole loop. The time depends neither on where a difference is nor on whether one exists. Its precondition is a fixed iteration count, so length is checked first, and it uses a library function such as crypto.timingSafeEqual or CR.ctEqual, never ==. The same principle goes deeper: algorithms that avoid branches on secret data.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> «هاجم» في الوضع الضعيف — الرمز بيتكشف. بدّل لـ«ثابتة الزمن» وكرر — الاستنتاج بيطلع غلط، والزمن ثابت.',
    en: '<b>Try this:</b> attack in the weak mode and the token falls out. Switch to constant-time and repeat: the inference is wrong and the timing is flat.'
  },
  schematic: false,
  source: { label: 'Bernstein, Cache-timing attacks on AES (2005); Node.js crypto.timingSafeEqual', url: 'https://nodejs.org/api/crypto.html#cryptotimingsafeequala-b' },

  init: function (api) {
    var st = api.stage({ ratio: 0.46 });
    var SECRET = [0x9c, 0x4f, 0x21, 0xe7, 0x38, 0x5a];
    var constant = true, recovered = [], ties = 0, opsProfile = null;

    var mMode = api.metric({ label: { ar: 'الوضع', en: 'Mode' } });
    var mGuess = api.metric({ label: { ar: 'الاستنتاج', en: 'Inference' } });
    var mTies = api.metric({ label: { ar: 'احتمالات متساوية', en: 'Candidates tied' } });

    // الشغل مُنمذَج بعدد العمليات — تبسيط معلن في نص المحطة
    function leakyOps(guess) {
      var ops = 0;
      for (var i = 0; i < SECRET.length; i++) { ops++; if (guess[i] !== SECRET[i]) return ops; }
      return ops;
    }
    function ctOps(guess) {
      var ops = 0, diff = 0;
      for (var i = 0; i < SECRET.length; i++) { ops++; diff |= (guess[i] ^ SECRET[i]); }
      return ops;
    }

    api.ui.toggle(api.panel, {
      label: { ar: 'المقارنة', en: 'Comparison' }, value: true,
      onLabel: { ar: 'ثابتة الزمن', en: 'constant-time' }, offLabel: { ar: 'بتخرج بدري', en: 'early exit' },
      onchange: function (v) { constant = v; recovered = []; opsProfile = null; ties = 0; draw(); }
    });
    api.ui.button(api.panel, { label: { ar: 'هاجم', en: 'Attack' }, primary: true, onclick: function () { attack(); } });
    CU.note(api.panel, api.t(
      '<b>شرط أساسي:</b> الثبات على عدد لفات ثابت. لو الطول متغيّر، تحقق من الطول الأول (بيسرّب الطول، مش المحتوى) أو احشي لطول ثابت.',
      '<b>A precondition:</b> a fixed iteration count. If the length varies, check length first (that leaks the length, not the content) or pad to a fixed length.'));

    function attack() {
      recovered = [];
      var prefix = [], tiesTotal = 0, profile = [];
      for (var pos = 0; pos < SECRET.length; pos++) {
        var counts = {}, best = 0, bestOps = -1;
        for (var cand = 0; cand < 256; cand++) {
          var ops = constant ? ctOps(prefix.concat([cand])) : leakyOps(prefix.concat([cand]));
          counts[ops] = (counts[ops] || 0) + 1;
          if (ops > bestOps) { bestOps = ops; best = cand; }
        }
        var tieCount = counts[bestOps] || 0;
        tiesTotal += tieCount;
        profile.push({ best: bestOps, tie: tieCount });
        prefix.push(best);
        recovered.push(best);
      }
      ties = tiesTotal;
      opsProfile = profile;
      draw();
    }

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      ctx.clearRect(0, 0, w, h);
      var bg = ctx.createLinearGradient(0, 0, 0, h);
      bg.addColorStop(0, '#050a14'); bg.addColorStop(1, '#03060c');
      ctx.fillStyle = bg; ctx.fillRect(0, 0, w, h);

      var x = 26, y = 34;
      CU.label(ctx, api.t('الرمز الحقيقي', 'the real token'), x, y, '#93a6c0', { size: 10 });
      CU.hexGrid(ctx, x, y + 10, SECRET, { cw: 28, ch: 18, cols: 6, size: 9, color: '#6b7f99' });

      y += 50;
      CU.label(ctx, api.t('استنتاج المهاجم', 'the attacker inference'), x, y, '#93a6c0', { size: 10 });
      if (recovered.length) {
        var ok = recovered.every(function (b, i) { return b === SECRET[i]; });
        CU.hexGrid(ctx, x, y + 10, recovered, { cw: 28, ch: 18, cols: 6, size: 9, color: ok ? '#ef6472' : '#5bd97a' });
        CU.label(ctx, ok ? api.t('اتكشف بالكامل — المقارنة ضعيفة', 'fully recovered: the comparison is weak')
          : api.t('غلط — كل الاحتمالات عملت نفس الشغل', 'wrong: every candidate did the same work'),
          x, y + 42, ok ? '#ef6472' : '#5bd97a', { size: 10 });
      } else {
        CU.label(ctx, api.t('لسه', 'not yet'), x + 6, y + 18, '#6b7f99', { size: 9.5 });
      }

      y += 70;
      if (opsProfile) {
        CU.label(ctx, api.t('كام احتمال عمل نفس الشغل الأعلى، لكل بايت', 'how many candidates tied for the most work, per byte'), x, y, '#93a6c0', { size: 10 });
        y += 14;
        opsProfile.forEach(function (pp, i) {
          var col = pp.tie === 1 ? '#ef6472' : '#5bd97a';
          CU.label(ctx, api.t('بايت ' + (i + 1) + ': ' + pp.tie + ' احتمال، شغل ' + pp.best,
            'byte ' + (i + 1) + ': ' + pp.tie + ' tied, work ' + pp.best), x + 6, y + i * 17, col, { size: 9.5 });
        });
        y += 6 * 17 + 10;
      }
      CU.label(ctx, api.t('القاعدة: مفيش فرع بيعتمد على بيانات سرية — ولا مقارنة بتخرج بدري',
        'the rule: no branch on secret data, and no comparison that exits early'), x, y, '#f7b23f', { size: 10 });

      mMode.set(constant ? api.t('ثابت', 'constant') : api.t('ضعيف', 'weak'));
      mMode.tone(constant ? '#5bd97a' : '#ef6472');
      var hit = recovered.length > 0 && recovered.every(function (b, i) { return b === SECRET[i]; });
      mGuess.set(recovered.length ? (hit ? api.t('اتكشف', 'recovered') : api.t('فشل', 'failed')) : '-');
      mGuess.tone(hit ? '#ef6472' : '#5bd97a');
      mTies.set(recovered.length ? String(ties) : '-');
      mTies.tone(constant ? '#5bd97a' : '#ef6472');
    }
    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> الثبات الزمني مش تحسين أداء — شرط أمني. المقارنة على بيانات سرية بتمشي على كل البايتات، والطول بيتحقق قبلها.',
      '<b>Takeaway:</b> constant time is not a performance tweak, it is a security requirement. Comparisons over secret data walk every byte, and length is checked first.'));
    api.anim(function () { draw(); });
    attack();
  }
});
