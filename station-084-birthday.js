LAB.define({
  id: 'birthday', num: 84, category: 'hashing',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M4 20V10M10 20V6M16 20v-8M22 20V4"/></svg>',
  title: { ar: 'حدّ عيد الميلاد: التصادم بنص الطول', en: 'The birthday bound: collisions at half the length' },
  subtitle: { ar: 'التجزئة وكلمات السر', en: 'Hashing & passwords' },
  card: { ar: 'هاش بـn بت بيتصادم بعد 2^(n/2) قيمة تقريبًا، مش 2^n. عشان كده 128 بت مش كفاية للتصادم.', en: 'An n-bit hash collides after about 2^(n/2) values, not 2^n. That is why 128 bits is not enough for collision resistance.' },
  fact: {
    ar: 'لو عندك n بت خرج، عدد النواتج 2^n، لكن أول تصادم بيظهر بعد ~1.18·2^(n/2) قيمة (احتمال ٥٠٪). السبب إن عدد الأزواج بين k قيمة هو k(k−1)/2، والاحتمال بيقرب ١ لما k ≈ √(2^n). النتيجة العملية: SHA-256 (256 بت) مقاومته للتصادم 128 بت، وSHA-1 (160 بت) بقى 80 بت واتكسر فعليًا (SHAttered 2017). المحطة دي بتحسب هاش حقيقي مقتطع لـ16/20/24 بت وتقيس أول تصادم على تجارب متعددة وتقارنه بالنظرية.',
    en: 'With n output bits there are 2^n results, yet the first collision shows up after about 1.18·2^(n/2) values (a 50% chance). The reason is that k values give k(k−1)/2 pairs, and the probability approaches 1 when k ≈ √(2^n). The practical result: SHA-256 (256 bits) gives 128-bit collision resistance, while SHA-1 (160 bits) fell to 80 bits and was broken in practice (SHAttered, 2017). This station computes real hashes truncated to 16/20/24 bits, measures the first collision across several trials and compares it with the theory.'
  },
  tryThis: { ar: '<b>جرّب:</b> زوّد البتات من ١٦ لـ٢٤ وشوف عدد القيم المطلوب بيتضاعف ×٤ كل ٢ بت (مش ×٢). ده معنى «نص الطول».', en: '<b>Try this:</b> raise the bits from 16 to 24 and watch the needed count multiply by four for every two bits (not by two). That is what "half the length" means.' },
  schematic: false,
  source: { label: 'Birthday problem; NIST SP 800-107 (hash security strengths); SHAttered (2017)', url: 'https://csrc.nist.gov/pubs/sp/800/107/r1/final' },

  init: function (api) {
    var st = api.stage({ ratio: 0.34 });
    var bits = 16, trials = 12, result = null;

    var mBits = api.metric({ label: { ar: 'بتات الخرج', en: 'Output bits' } });
    var mMeas = api.metric({ label: { ar: 'متوسط القياس', en: 'Measured avg' } });
    var mTheory = api.metric({ label: { ar: 'النظرية', en: 'Theory' } });

    // أول تصادم في هاش حقيقي مقتطع لـbits بت
    function firstCollision(b, salt) {
      var seen = {}, k = 0;
      for (;;) {
        k++;
        var h = CR.sha256(CR.utf8('trial' + salt + ':' + k));
        var v = 0, i;
        for (i = 0; i < 4; i++) v = (v << 8) | h[i];
        v = v >>> (32 - b);
        if (seen[v]) return k;
        seen[v] = 1;
        if (k > 4000000) return k;
      }
    }
    function run() {
      var total = 0, i;
      for (i = 0; i < trials; i++) total += firstCollision(bits, i * 7919 + bits);
      var avg = total / trials;
      result = { avg: avg, theory: Math.sqrt(Math.PI / 2 * Math.pow(2, bits)) };
      draw();
    }

    api.ui.segmented(api.panel, {
      label: { ar: 'بتات الخرج', en: 'Output bits' }, value: '16',
      options: [12, 16, 20, 24].map(function (b) { return { value: String(b), label: { ar: b + ' بت', en: b + ' bits' } }; }),
      onchange: function (v) { bits = parseInt(v, 10); run(); }
    });
    api.ui.button(api.panel, { label: { ar: 'أعد القياس', en: 'Measure again' }, primary: true, onclick: run });
    CU.note(api.panel, api.t(
      '<b>الفرق المهم:</b> مقاومة التصادم نص الطول، ومقاومة ما قبل الصورة بطول المفتاح. اختيار الطول بيعتمد على الهجوم اللي بتخاف منه.',
      '<b>The key difference:</b> collision resistance is half the length, preimage resistance is the full length. The length you pick depends on the attack you fear.'));

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      ctx.clearRect(0, 0, w, h);
      var bg = ctx.createLinearGradient(0, 0, 0, h);
      bg.addColorStop(0, '#0b1020'); bg.addColorStop(1, '#0a0e18');
      ctx.fillStyle = bg; ctx.fillRect(0, 0, w, h);
      var x = 26, y = 34;
      CU.label(ctx, api.t('هاش SHA-256 حقيقي، مقتطع لـ', 'real SHA-256 truncated to ') + bits + api.t(' بت · ', ' bits · ') + trials + api.t(' تجربة', ' trials'), x, y, '#93a6c0', { size: 10 });
      y += 26;
      if (result) {
        var maxV = Math.max(result.avg, result.theory);
        var barW = Math.min(420, w - 2 * x - 160);
        CU.label(ctx, api.t('القياس', 'measured'), x, y, '#5d708c', { size: 10 });
        ctx.fillStyle = '#37d6c2';
        ctx.fillRect(x + 90, y - 9, (result.avg / maxV) * barW, 12);
        CU.label(ctx, Math.round(result.avg).toLocaleString('en-US') + api.t(' قيمة', ' values'), x + 98 + (result.avg / maxV) * barW, y, '#e7eefc', { size: 11 });
        y += 24;
        CU.label(ctx, api.t('النظرية', 'theory'), x, y, '#5d708c', { size: 10 });
        ctx.fillStyle = '#9a8cf8';
        ctx.fillRect(x + 90, y - 9, (result.theory / maxV) * barW, 12);
        CU.label(ctx, Math.round(result.theory).toLocaleString('en-US') + api.t(' قيمة', ' values'), x + 98 + (result.theory / maxV) * barW, y, '#e7eefc', { size: 11 });
        y += 26;
        CU.label(ctx, api.t('الفرق عن 2^', 'versus 2^') + bits + ': ' + Math.round(Math.pow(2, bits) / result.avg) + api.t(' مرة أرخص', ' times cheaper'), x, y, '#f7b23f', { size: 11 });
        y += 20;
        CU.label(ctx, '2^' + (bits / 2) + ' = ' + Math.round(Math.pow(2, bits / 2)).toLocaleString('en-US') + api.t(' ← نص الطول', ' ← half the length'), x, y, '#8ea0bb', { size: 10 });
        mMeas.set(Math.round(result.avg).toLocaleString('en-US'));
        mTheory.set(Math.round(result.theory).toLocaleString('en-US'));
      }
      mBits.set(String(bits));
    }

    api.setTakeaway(api.t(
      'التصادم رخيص: نص الطول. عشان كده 128 بت مش مقبول للتصادم، وSHA-1 (160 بت) سقط عند 80 بت. SHA-256 بيدي 128 بت تصادم، وSHA-512 بيدي 256.',
      'Collisions are cheap: half the length. That is why 128 bits is not acceptable for collision resistance and SHA-1 (160 bits) fell at 80. SHA-256 gives 128-bit collision strength and SHA-512 gives 256.'));
    draw();
    setTimeout(run, 40);
    api.anim(function () { draw(); });
  }
});
