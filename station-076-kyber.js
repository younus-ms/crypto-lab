LAB.define({
  id: 'kyber', num: 76, category: 'publickey',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M4 6h16M4 12h16M4 18h16"/><circle cx="9" cy="6" r="1.6"/><circle cx="15" cy="12" r="1.6"/><circle cx="7" cy="18" r="1.6"/></svg>',
  title: { ar: 'Kyber (ML-KEM): ضوضاء صغيرة بتكسر الجبر الخطي', en: 'Kyber (ML-KEM): small noise breaks linear algebra' },
  subtitle: { ar: 'ما بعد الكم', en: 'Post-quantum' },
  card: { ar: 'معادلة خطية معيارية بتتحل في لحظة… إلا لو زوّدت خطأ صغير. الضوضاء الصغيرة دي هي كل الأمان.', en: 'A linear equation mod q solves in an instant … unless a small error is added. That tiny noise is the whole security.' },
  fact: {
    ar: 'LWE: A مصفوفة عامة، s سرّية صغيرة، e خطأ صغير، والعام هو (A, b = A·s + e mod q). من غير e، s بتطلع بحذف جاوس عادي. مع e، كل معادلة بتبقى «شبه صحيحة»، وكل حل خطي بيطلع غلط، وأصعب حاجة إنك تفرّق بين b وb عشوائي. Kyber بيبني مفتاح جلسة من ده: s سرّ، وb عام، والضجيج بيتشال بالتقريب (reconciliation) مش بالحل. المعايير الحقيقية في ML-KEM-768: n=256، q=3329، رتبة وحدة 3، وضجيج من توزيع CBD. هنا n=4 وq=97 وe من {−1,0,1} — تصغير معلن في المحطة وفي SOURCES.md، والحساب نفسه حقيقي.',
    en: 'LWE: A is a public matrix, s a small secret, e a small error, and the public key is (A, b = A·s + e mod q). Without e, s falls out of ordinary Gaussian elimination. With e every equation is only "almost" right, every linear solve returns garbage, and the hard part is telling b from a random vector. Kyber builds a session key from exactly this: s is the secret, b is the public key, and the noise is removed by rounding (reconciliation), not by solving. Real ML-KEM-768 uses n=256, q=3329, module rank 3 and CBD noise. Here n=4, q=97 and e from {−1,0,1} — a reduction stated in the station and in SOURCES.md, with the arithmetic itself real.'
  },
  tryThis: { ar: '<b>جرّب:</b> شيل الضوضاء → الحل الخطي بيرجّع s كامل. رجّع الضوضاء → نفس الحل بيرجّع أرقام غلط. الفرق بين الحالتين هو الأمان كله. وبذرة جديدة = مصفوفة جديدة.', en: '<b>Try this:</b> turn the noise off and the linear solve returns s exactly. Turn it back on and the same solve returns garbage. The difference between the two is the entire security. A new seed gives a new matrix.' },
  schematic: false,
  source: { label: 'Regev (2005) LWE; FIPS 203 (ML-KEM)', url: 'https://csrc.nist.gov/pubs/fips/203/final' },

  init: function (api) {
    var st = api.stage({ ratio: 0.38 });
    var Q = 97, N = 4, seed = 11, noiseOn = true, cur = null, solved = null;

    var mHit = api.metric({ label: { ar: 'مطابقة s', en: 's recovered' } });
    var mSpace = api.metric({ label: { ar: 'فضاء البحث', en: 'Search space' } });
    var mNoise = api.metric({ label: { ar: 'الضوضاء', en: 'Noise' } });

    // مولّد أرقام ثابت (xorshift) عشان نفس البذرة تعطي نفس المصفوفة كل مرة
    function mkRand(s) { var x = (s >>> 0) || 1; return function () { x ^= x << 13; x >>>= 0; x ^= x >>> 17; x ^= x << 5; x >>>= 0; return x / 4294967296; }; }
    // بناء المفتاح: A عامة، s وe صغيران، b = A·s + e mod q
    function build(sd, noise) {
      var r = mkRand(sd), A = [], s = [], e = [], b = [], i, j;
      for (i = 0; i < N; i++) { A.push([]); for (j = 0; j < N; j++) A[i].push(Math.floor(r() * Q)); }
      for (i = 0; i < N; i++) { s.push(Math.floor(r() * 3) - 1); e.push(noise ? Math.floor(r() * 3) - 1 : 0); }
      for (i = 0; i < N; i++) { var acc = e[i]; for (j = 0; j < N; j++) acc += A[i][j] * s[j]; b.push(((acc % Q) + Q) % Q); }
      return { A: A, s: s, e: e, b: b };
    }
    // مقلوب معياري: q أولي فالمقلوب موجود لكل ما ليس صفرًا
    function inv(a) { a = ((a % Q) + Q) % Q; for (var x = 1; x < Q; x++) if ((a * x) % Q === 1) return x; return 0; }
    // حذف جاوس معياري — الحل الخطي اللي بيكسر أي مسألة بلا ضوضاء
    function solve(A, b) {
      var n = A.length, M = A.map(function (row, i) { return row.concat([b[i]]); }), i, j, k;
      for (i = 0; i < n; i++) {
        var p = -1;
        for (j = i; j < n; j++) if ((((M[j][i] % Q) + Q) % Q) !== 0) { p = j; break; }
        if (p < 0) return null;
        var t = M[i]; M[i] = M[p]; M[p] = t;
        var iv = inv(M[i][i]);
        for (j = i; j <= n; j++) M[i][j] = (((M[i][j] * iv) % Q) + Q) % Q;
        for (k = 0; k < n; k++) {
          if (k === i) continue;
          var f = (((M[k][i] % Q) + Q) % Q);
          if (!f) continue;
          for (j = i; j <= n; j++) M[k][j] = (((M[k][j] - f * M[i][j]) % Q) + Q) % Q;
        }
      }
      return M.map(function (row) { return ((row[n] % Q) + Q) % Q; });
    }

    function refresh() {
      // نلف على بذور لحد ما A تطلع قابلة للقلب (المصفوفة العشوائية نادرًا بتطلع شاذة)
      for (var tries = 0; tries < 50; tries++) {
        cur = build(seed + tries * 977, noiseOn);
        solved = solve(cur.A, cur.b);
        if (solved) { seed = seed + tries * 977; break; }
      }
      draw();
    }

    api.ui.toggle(api.panel, {
      label: { ar: 'ضوضاء e', en: 'Noise e' }, value: true,
      onLabel: { ar: 'موجودة', en: 'on' }, offLabel: { ar: 'صفر', en: 'zero' },
      onchange: function (v) { noiseOn = v; refresh(); }
    });
    api.ui.button(api.panel, { label: { ar: 'بذرة جديدة', en: 'New seed' }, primary: true, onclick: function () { seed = (seed * 7919 + 13) % 100000; refresh(); } });
    CU.note(api.panel, api.t(
      '<b>ليه ده صعب؟</b> كل معادلة بتتحقق تقريبًا، فمفيش معادلة واحدة تكشف s. حل المسألة أو التمييز بينها وبين العشوائي هو افتراض الأمان في ML-KEM.',
      '<b>Why is it hard?</b> Every equation holds almost exactly, so no single equation gives s away. Solving the system, or telling it apart from random, is the security assumption behind ML-KEM.'));

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      ctx.clearRect(0, 0, w, h);
      var bg = ctx.createLinearGradient(0, 0, 0, h);
      bg.addColorStop(0, '#0b1020'); bg.addColorStop(1, '#0a0e18');
      ctx.fillStyle = bg; ctx.fillRect(0, 0, w, h);
      var x = 26, y = 34, i, j;
      CU.label(ctx, api.t('المفتاح العام: b = A·s + e (mod ' + Q + ')', 'public key: b = A·s + e (mod ' + Q + ')'), x, y, '#93a6c0', { size: 11 });
      y += 22;
      CU.label(ctx, 'A =', x, y + 12, '#5d708c', { size: 10 });
      for (i = 0; i < N; i++) for (j = 0; j < N; j++) {
        CU.label(ctx, String(cur.A[i][j]), x + 44 + j * 34, y + i * 17, '#cfd9ea', { size: 11 });
      }
      var vx = x + Math.max(180, w * 0.34);
      function vec(label, vals, yy, col) {
        CU.label(ctx, label, vx, yy, '#5d708c', { size: 10 });
        CU.label(ctx, '[' + vals.join(', ') + ']', vx + 66, yy, col, { size: 11 });
      }
      vec('s =', cur.s, y + 2, '#f7b23f');
      vec('e =', cur.e, y + 19, '#ef6472');
      vec('b =', cur.b, y + 36, '#37d6c2');
      var yy = y + N * 17 + 16;
      CU.label(ctx, api.t('الحل الخطي ŝ = A⁻¹·b:', 'the linear solve ŝ = A⁻¹·b:'), x, yy, '#93a6c0', { size: 11 });
      yy += 20;
      var matches = 0, norm = cur.s.map(function (v) { return ((v % Q) + Q) % Q; });
      if (solved) { for (i = 0; i < N; i++) if (solved[i] === norm[i]) matches++; }
      CU.label(ctx, 'ŝ = [' + (solved ? solved.join(', ') : '—') + ']', x, yy, solved && matches === N ? '#5bd97a' : '#ef6472', { size: 12 });
      yy += 24;
      if (matches === N) {
        CU.label(ctx, api.t('✓ ' + matches + '/' + N + ' — الضوضاء صفر، فالجبر الخطي حلّها بالكامل.', '✓ ' + matches + '/' + N + ' — noise is zero, so linear algebra solved it completely.'), x, yy, '#5bd97a', { size: 11 });
      } else {
        CU.label(ctx, api.t('✗ ' + matches + '/' + N + ' بس — الضوضاء خلّت كل معادلة «شبه» صحيحة، والحل الخطي طلع غلط.', '✗ only ' + matches + '/' + N + ' — the noise makes every equation only "almost" right, and the linear solve is wrong.'), x, yy, '#ef6472', { size: 11 });
      }
      yy += 20;
      CU.label(ctx, api.t('البحث الشامل عن s: 3^' + N + ' = ' + Math.pow(3, N) + ' احتمال · في ML-KEM الحقيقي 3^256', 'exhaustive search for s: 3^' + N + ' = ' + Math.pow(3, N) + ' candidates · in real ML-KEM 3^256'), x, yy, '#8ea0bb', { size: 10 });
      mHit.set(matches + '/' + N);
      mSpace.set('3^' + N + ' = ' + Math.pow(3, N));
      mNoise.set(noiseOn ? api.t('موجودة', 'on') : api.t('صفر', 'zero'));
    }

    api.setTakeaway(api.t(
      'الأمان مش في تعقيد الحساب، في الضوضاء. عشان كده ML-KEM مش بيتكسر بحذف جاوس ولا بكمبيوتر كمي: شور محتاج بنية دورية، وLWE مفيهاش.',
      'The security is not in the arithmetic, it is in the noise. That is why ML-KEM falls to neither Gaussian elimination nor a quantum computer: Shor needs periodic structure, and LWE has none.'));
    refresh();
    api.anim(function () { draw(); });
  }
});
