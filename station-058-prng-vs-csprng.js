LAB.define({
  id: 'prng-vs-csprng', num: 58, category: 'randomness',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M3 12c2-4 4 4 6 0s4 4 6 0 4 4 6 0"/><circle cx="6" cy="6" r="1.2"/><circle cx="18" cy="18" r="1.2"/></svg>',
  title: { ar: 'عشوائي ولا شبه عشوائي؟', en: 'Random, or pseudo-random?' },
  subtitle: { ar: 'العشوائية والـnonce', en: 'Randomness & nonces' },
  card: { ar: 'مولّد شبه عشوائي بيبدو عشوائي وهو حتمي تمامًا. لو عرفت حالته، عرفت كل مخرجاته.', en: 'A pseudo-random generator looks random and is fully deterministic. Learn its state and you know all its output.' },
  fact: {
    ar: 'المولّدات الحتمية (LCG، Mersenne Twister، Math.random) بتنتج تتابع من حالة داخلية بمعادلة ثابتة. مفيدة للمحاكاة، وممنوعة في التشفير: تلات مخرجات كفاية لاسترجاع معاملات LCG، و624 مخرجًا لاسترجاع حالة MT19937 (المحطة الجاية). المولّد التشفيري مبني على SHA-256 أو AES بعدّاد: مخرجاته ما بتكشفش الحالة.',
    en: 'Deterministic generators (LCG, Mersenne Twister, Math.random) produce a stream from an internal state through a fixed equation. Fine for simulation and games, completely unfit for cryptography: two consecutive outputs are enough to recover an LCG state, and 624 outputs recover the whole MT19937 state (next station). A cryptographic generator (CSPRNG) is built on a cryptographic primitive, SHA-256 or AES in counter mode: its output does not reveal the state, and the state is seeded from a real entropy source (getrandom).'
  },
  tryThis: {
    ar: '<b>جرّب:</b> غيّر البذرة حرف وشوف الاتنين بيتغيّروا. بعدين رجّع نفس البذرة: الاتنين حتميين — الفرق إن واحد منهم بس بيقاوم الاسترجاع.',
    en: '<b>Try this:</b> change one character of the seed and both change. Then restore the same seed: both are deterministic. The difference is that only one of them resists state recovery.'
  },
  schematic: false,
  source: { label: 'NIST SP 800-90A Rev.1 (DRBG); RFC 4086 (randomness requirements)', url: 'https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-90Ar1.pdf' },

  init: function (api) {
    var st = api.stage({ ratio: 0.42 });
    var seed = 'seed-2026';

    var mPrng = api.metric({ label: { ar: 'LCG قابل للاسترجاع', en: 'LCG recoverable' } });
    var mCs = api.metric({ label: { ar: 'CSPRNG', en: 'CSPRNG' } });

    api.ui.text(api.panel, { label: { ar: 'البذرة', en: 'Seed' }, value: seed, maxLength: 24, oninput: function (v) { seed = v; draw(); } });
    CU.note(api.panel, api.t(
      '<b>الفرق العملي:</b> LCG معادلته x ← (a·x + c) mod m. تلات مخرجات متتالية بيدّوك a وc وm بحل معادلتين. CSPRNG مفيش فيه معادلة خطية تت حل — مخرجاته نتيجة SHA-256 على الحالة، والحالة بتتحدّث بعد كل بلوك.',
      '<b>The practical difference:</b> an LCG is x ← (a·x + c) mod m. Two consecutive outputs give you a, c and m by solving two equations. A CSPRNG has no linear equation to solve: its output is SHA-256 over the state, and the state moves on after every block.'));

    // مولد LCG بسيط: نفس فكرة rand() القديمة في C
    function lcgStream(seedInt, n) {
      var a = 1664525, c = 1013904223, m = 4294967296, x = seedInt >>> 0, out = [];
      for (var i = 0; i < n; i++) { x = (a * x + c) % m; out.push(x); }
      return out;
    }
    // مولّد تشفيري: SHA-256 في وضع العدّاد على (بذرة، عدّاد)
    function csprngStream(seedBytes, n) {
      var out = [], ctr = 0;
      while (out.length < n * 4) {
        var blk = CR.sha256(seedBytes.concat([ctr & 255, (ctr >> 8) & 255, (ctr >> 16) & 255, (ctr >> 24) & 255]));
        out = out.concat(blk);
        ctr++;
      }
      return out;
    }
    function seedIntOf(s) {
      var b = CR.sha256(CR.utf8(s));
      return ((b[0] << 24) | (b[1] << 16) | (b[2] << 8) | b[3]) >>> 0;
    }

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      ctx.clearRect(0, 0, w, h);
      var bg = ctx.createLinearGradient(0, 0, 0, h);
      bg.addColorStop(0, '#050a14'); bg.addColorStop(1, '#03060c');
      ctx.fillStyle = bg; ctx.fillRect(0, 0, w, h);

      var si = seedIntOf(seed);
      var lcg = lcgStream(si, 6);
      var cs = csprngStream(CR.utf8(seed), 6);

      // استرجاع معاملات LCG من تلات مخرجات: a = (x2−x1)·(x1−x0)⁻¹ mod 2³²، c = x1 − a·x0
      var M = 4294967296n;
      var X0 = BigInt(lcg[0]), X1 = BigInt(lcg[1]), X2 = BigInt(lcg[2]);
      var d1 = ((X1 - X0) % M + M) % M;
      var d2 = ((X2 - X1) % M + M) % M;
      var a = 0n, c = 0n, recovered = false, guess = 0;
      if (d1 % 2n === 1n) {
        // معكوس ضربي mod 2³²: تكرار هينسل (المقياس قوة ٢، فمفيش نظرية أويلر)
        var inv = d1;
        for (var it = 0; it < 6; it++) inv = ((inv * ((2n - (d1 * inv) % M + M) % M)) % M + M) % M;
        a = ((d2 * inv) % M + M) % M;
        c = ((X1 - a * X0) % M + M) % M;
        guess = Number((a * X2 + c) % M);
        recovered = guess === lcg[3];
      }

      var x = 26, y = 34;
      CU.label(ctx, api.t('١) مخرج LCG (خمس قيم، بالنظام العشري)', '1) LCG output (five values, decimal)'), x, y, '#93a6c0', { size: 10 });
      y += 8;
      lcg.slice(0, 5).forEach(function (v, i) {
        CU.label(ctx, String(v), x + 6, y + 20 + i * 17, '#f7b23f', { size: 9.5, mono: true });
      });

      y += 20 + 5 * 17 + 14;
      CU.label(ctx, api.t('من قيمتين: الفرق بينهم بيكشف المعامل — والحالة الجاية محسوبة',
        'from two values: their difference exposes the multiplier, and the next state is computed'), x, y, '#93a6c0', { size: 10 });
      CU.label(ctx, '\u202Aa = ' + a + ', c = ' + c + '\u202C', x + 6, y + 20, '#ef6472', { size: 9.5, mono: true });
      CU.label(ctx, api.t('القيمة الرابعة متوقّعة: ' + guess + ' — والحقيقية: ' + lcg[3],
        'fourth value predicted: ' + guess + ' — actual: ' + lcg[3]), x + 6, y + 38, recovered ? '#ef6472' : '#f7b23f', { size: 9.5 });

      y += 62;
      CU.label(ctx, api.t('٢) مخرج CSPRNG (SHA-256 بعدّاد)', '2) CSPRNG output (SHA-256 in counter mode)'), x, y, '#93a6c0', { size: 10 });
      CU.hexGrid(ctx, x, y + 10, cs.slice(0, 20), { cw: 24, ch: 16, cols: 10, size: 8.5, color: '#37d6c2' });
      CU.label(ctx, api.t('مفيش معادلة تت حل — الحالة مش ظاهرة في المخرج',
        'no equation to solve: the state is not visible in the output'), x, y + 52, '#6b7f99', { size: 9.5 });

      mPrng.set(api.t('أيوه', 'yes'));
      mPrng.tone('#ef6472');
      mCs.set(api.t('لأ', 'no'));
      mCs.tone('#5bd97a');
    }

    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> «بيبان عشوائي» مش «عشوائي». أي حاجة بتتحوّل لمفتاح أو nonce لازم تيجي من مولّد تشفيري متغذّي من مصدر عشوائية حقيقي.',
      '<b>Takeaway:</b> “looks random” is not “random”. Anything that becomes a key or a nonce must come from a cryptographic generator seeded by a real entropy source.'));
    api.anim(function () { draw(); });
    draw();
  }
});
