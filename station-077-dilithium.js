LAB.define({
  id: 'dilithium', num: 77, category: 'publickey',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M4 17l5-10 5 6 6-9"/><path d="M3 21h18"/></svg>',
  title: { ar: 'Dilithium (ML-DSA): توقيع على شبكة', en: 'Dilithium (ML-DSA): a signature on a lattice' },
  subtitle: { ar: 'ما بعد الكم', en: 'Post-quantum' },
  card: { ar: 'مفتاح عام t = A·s1 + s2، وتوقيع (c, z) بحيث z صغير والبتات العالية متطابقة. مفيش تحليل، فيه شبكة.', en: 'Public key t = A·s1 + s2 and a signature (c, z) where z is small and the high bits line up. No factoring, just a lattice.' },
  fact: {
    ar: 'Dilithium بيبني توقيعًا من نفس عائلة LWE بس بشكل SIS: المفتاح العام t = A·s1 + s2 بحيث s1 وs2 صغيران. التوقيع: الموقّع بيختار y صغير، بيحسب w = A·y، وبيستخرج منه تحديًا c = H(HighBits(w) ‖ الرسالة)، وبعدين z = y + c·s1. المدقق بيحسب A·z − c·t = A·y − c·s2، ويستخرج HighBits، ويقارن الهاش. الفرق الصغير c·s2 بيختفي لأننا بناخد البتات العالية بس، ولو قرب من حد بين البتات الموقّع بيرفض ويعيد (rejection sampling). المعايير الحقيقية في ML-DSA-65: n=256، q=8380417، k=6، l=5، والتحقق بـ norm. هنا n=4، q=97، D=24 — تصغير معلن في المحطة وفي SOURCES.md، وضرب كثيرات الحدود حقيقي (negacyclic في Z_q[x]/(x⁴+1)). وبسبب التصغير فضاء التحدي 3⁴=81 بس، فتزوير عشوائي بينجح بعد ~100 محاولة؛ في المعيار الحقيقي الفضاء مئات البتات.',
    en: 'Dilithium builds a signature from the LWE family in SIS form: public key t = A·s1 + s2 with small s1 and s2. To sign, the signer picks a small y, computes w = A·y, derives a challenge c = H(HighBits(w) ‖ message), then z = y + c·s1. The verifier computes A·z − c·t = A·y − c·s2, extracts HighBits and compares the hash. The small difference c·s2 disappears because only the high bits are used; when w sits near a boundary the signer rejects and retries (rejection sampling). Real ML-DSA-65 uses n=256, q=8380417, k=6, l=5 and a norm check. Here n=4, q=97, D=24 — a reduction stated in the station and in SOURCES.md, with real polynomial multiplication (negacyclic in Z_q[x]/(x⁴+1)). Because of the reduction the challenge space is only 3⁴=81, so random forgery succeeds after about 100 tries; the real standard has hundreds of bits there.'
  },
  tryThis: { ar: '<b>جرّب:</b> وقّع وتحقق. بعدين عدّل الرسالة: التحدي بيتغير والتحقق يفشل. بعدين جرّب التزوير العشوائي وشوفه بينجح هنا — لأن n=4 بس. ده درس المعايير: الأمان في الحجم مش في الشكل.', en: '<b>Try this:</b> sign and verify. Then edit the message: the challenge changes and verification fails. Then run the random forgery and watch it succeed here, because n is only 4. That is the lesson about parameters: security lives in the sizes, not the shape.' },
  schematic: false,
  source: { label: 'CRYSTALS-Dilithium; FIPS 204 (ML-DSA)', url: 'https://csrc.nist.gov/pubs/fips/204/final' },

  init: function (api) {
    var st = api.stage({ ratio: 0.36 });
    var Q = 97, N = 4, D = 24, ZB = 6;
    var base = 'transfer 100 to bob', msg = base, sig = null, att = 0, forgeInfo = null;

    var mAtt = api.metric({ label: { ar: 'محاولات التوقيع', en: 'Sign attempts' } });
    var mNorm = api.metric({ label: { ar: '‖z‖∞', en: '‖z‖∞' } });
    var mVerdict = api.metric({ label: { ar: 'التحقق', en: 'Verify' } });

    function mkRand(s) { var x = (s >>> 0) || 1; return function () { x ^= x << 13; x >>>= 0; x ^= x >>> 17; x ^= x << 5; x >>>= 0; return x / 4294967296; }; }
    function red(x) { return ((x % Q) + Q) % Q; }
    // ضرب كثيرات حدود في Z_q[x]/(x⁴+1): الحد اللي بيعدّي الدرجة الرابعة بيتطرح (negacyclic)
    function mm(a, b) {
      var r = [0, 0, 0, 0], i, j;
      for (i = 0; i < N; i++) for (j = 0; j < N; j++) {
        var k = i + j, v = a[i] * b[j];
        if (k < N) r[k] += v; else r[k - N] -= v;
      }
      return r.map(red);
    }
    function pa(a, b) { return a.map(function (x, i) { return red(x + b[i]); }); }
    function ps(a, b) { return a.map(function (x, i) { return red(x - b[i]); }); }
    function mv(M, v) {
      return M.map(function (row) {
        var acc = [0, 0, 0, 0];
        for (var j = 0; j < N; j++) acc = pa(acc, mm(row[j], v[j]));
        return acc;
      });
    }
    function cen(x) { return x > Q / 2 ? x - Q : x; }
    function high(p) { return p.map(function (x) { return Math.floor(x / D); }); }
    function hvec(v) { return v.map(high); }
    function smallPoly(sd, lo, hi) { var r = mkRand(sd), o = []; for (var i = 0; i < N; i++) o.push(Math.floor(r() * (hi - lo + 1)) + lo); return o.map(red); }
    function mat(sd) { var r = mkRand(sd), A = [], i, j, k; for (i = 0; i < N; i++) { A.push([]); for (j = 0; j < N; j++) { var p = []; for (k = 0; k < N; k++) p.push(Math.floor(r() * Q)); A[i].push(p); } } return A; }
    // التحدي: هاش على البتات العالية والرسالة، محوّل لمعاملات في {−1,0,1}
    function challenge(hb, m) {
      var h = CR.sha256(CR.utf8(JSON.stringify(hb) + '|' + m)), c = [];
      for (var i = 0; i < N; i++) c.push(red((h[i] % 3) - 1));
      return c;
    }
    function zmax(z) { var m = 0, i, k; for (i = 0; i < N; i++) for (k = 0; k < N; k++) m = Math.max(m, Math.abs(cen(z[i][k]))); return m; }

    var A = mat(4242);
    var s1 = [smallPoly(11, -1, 1), smallPoly(12, -1, 1), smallPoly(13, -1, 1), smallPoly(14, -1, 1)];
    var s2 = [smallPoly(21, -1, 1), smallPoly(22, -1, 1), smallPoly(23, -1, 1), smallPoly(24, -1, 1)];
    var t = mv(A, s1).map(function (p, i) { return pa(p, s2[i]); });

    // التوقيع مع إعادة المحاولة: لازم البتات العالية تفضل زي ما هي بعد إضافة c·s2
    function sign(m) {
      for (var a = 1; a < 3000; a++) {
        var y = [smallPoly(9000 + a * 7, -2, 2), smallPoly(9001 + a * 7, -2, 2), smallPoly(9002 + a * 7, -2, 2), smallPoly(9003 + a * 7, -2, 2)];
        var w = mv(A, y), hb = hvec(w), c = challenge(hb, m), i;
        var w2 = [];
        for (i = 0; i < N; i++) w2.push(ps(w[i], mm(c, s2[i])));
        if (JSON.stringify(hvec(w2)) !== JSON.stringify(hb)) continue;
        var z = [];
        for (i = 0; i < N; i++) z.push(pa(y[i], mm(c, s1[i])));
        if (zmax(z) > ZB) continue;
        return { c: c, z: z, hb: hb, att: a };
      }
      return null;
    }
    // التحقق: A·z − c·t ثم البتات العالية ثم نفس الهاش
    function verify(s, m) {
      var az = mv(A, s.z), w2 = [], i;
      for (i = 0; i < N; i++) w2.push(ps(az[i], mm(s.c, t[i])));
      var hb2 = hvec(w2), c2 = challenge(hb2, m);
      var okC = c2.every(function (v, i2) { return v === s.c[i2]; });
      var okZ = zmax(s.z) <= ZB;
      return { ok: okC && okZ, okC: okC, okZ: okZ, hb2: hb2, c2: c2 };
    }

    function resign() { var r = sign(msg); sig = r; att = r ? r.att : 0; draw(); }

    api.ui.button(api.panel, { label: { ar: 'وقّع من جديد', en: 'Sign again' }, primary: true, onclick: resign });
    api.ui.button(api.panel, { label: { ar: 'عدّل الرسالة', en: 'Edit the message' }, onclick: function () { msg = msg === base ? 'transfer 999 to bob' : base; draw(); } });
    api.ui.button(api.panel, { label: { ar: 'حاول تزوير (٥٠٠ محاولة)', en: 'Try to forge (500 tries)' }, onclick: function () {
      var found = 0, tries = 0, i, k;
      for (i = 0; i < 500; i++) {
        var r = mkRand(555 + i * 13), z = [], c = [];
        for (k = 0; k < N; k++) { var p = []; for (var j = 0; j < N; j++) p.push(red(Math.floor(r() * 5) - 2)); z.push(p); }
        for (k = 0; k < N; k++) c.push(red(Math.floor(r() * 3) - 1));
        tries = i + 1;
        if (verify({ c: c, z: z }, msg).ok) { found = i + 1; break; }
      }
      forgeInfo = { found: found, tries: tries };
      draw();
    } });
    CU.note(api.panel, api.t(
      '<b>ملاحظة المعايير:</b> نفس الكود بـ n=4 قابل للتزوير، وبـ n=256 وq=8380417 التزوير مستحيل عمليًا. الشكل واحد، الحجم هو اللي بيحمي.',
      '<b>A note on parameters:</b> this same code at n=4 is forgeable; at n=256 and q=8380417 forgery is impractical. The shape is identical, the sizes are what protect you.'));

    function line(ctx, txt, x, y, col, size) { CU.label(ctx, txt, x, y, col || '#cfd9ea', { size: size || 11 }); }
    function fmtP(p) { return '[' + p.map(cen).join(', ') + ']'; }

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      ctx.clearRect(0, 0, w, h);
      var bg = ctx.createLinearGradient(0, 0, 0, h);
      bg.addColorStop(0, '#0b1020'); bg.addColorStop(1, '#0a0e18');
      ctx.fillStyle = bg; ctx.fillRect(0, 0, w, h);
      var x = 26, y = 32, i;
      line(ctx, api.t('الرسالة', 'message') + ': "' + msg + '"', x, y, msg === base ? '#93a6c0' : '#f7b23f'); y += 22;
      line(ctx, 't = A*s1 + s2  (mod 97)    t[0] = ' + fmtP(t[0]), x, y, '#8ea0bb', 10); y += 17;
      line(ctx, 's1[0] = ' + fmtP(s1[0]) + '    s2[0] = ' + fmtP(s2[0]), x, y, '#5d708c', 10); y += 24;
      if (!sig) {
        line(ctx, api.t('اضغط «وقّع من جديد»', 'press "Sign again"'), x, y, '#ef6472');
      } else {
        line(ctx, api.t('— التوقيع', '— sign'), x, y, '#93a6c0', 10); y += 17;
        line(ctx, 'w = A*y ,  HighBits(w) = ' + JSON.stringify(sig.hb[0]) + ' ,  c = H(HighBits(w) || msg) = ' + fmtP(sig.c), x + 14, y, '#cfd9ea', 10); y += 17;
        line(ctx, 'z = y + c*s1 = ' + fmtP(sig.z[0]) + ' ,  max|z| = ' + zmax(sig.z), x + 14, y, '#37d6c2', 10); y += 22;
        var v = verify(sig, msg);
        var same = JSON.stringify(v.hb2) === JSON.stringify(sig.hb);
        line(ctx, api.t('— التحقق', '— verify'), x, y, '#93a6c0', 10); y += 17;
        line(ctx, "w' = A*z - c*t = A*y - c*s2 ,  HighBits(w') = " + JSON.stringify(v.hb2[0]) + (same ? '   OK' : '   DIFF'), x + 14, y, same ? '#5bd97a' : '#ef6472', 10); y += 17;
        line(ctx, (v.ok ? api.t('✓ توقيع صالح', '✓ signature valid') : api.t('✗ توقيع مرفوض', '✗ signature rejected')) + '    ' + api.t('محاولات', 'attempts') + ': ' + att + '    max|z|: ' + zmax(sig.z), x + 14, y, v.ok ? '#5bd97a' : '#ef6472', 11); y += 22;
        mVerdict.set(v.ok ? api.t('صالح', 'valid') : api.t('مرفوض', 'rejected'));
        mAtt.set(String(att));
        mNorm.set(String(zmax(sig.z)));
      }
      if (forgeInfo) {
        line(ctx, forgeInfo.found
          ? api.t('تزوير عشوائي: نجح بعد ' + forgeInfo.found + ' محاولة — فضاء التحدي 3⁴ = 81 بس. بـ n=256 ده مستحيل.', 'random forgery: succeeded after ' + forgeInfo.found + ' tries — the challenge space is only 3^4 = 81. At n=256 that is out of reach.')
          : api.t('تزوير عشوائي: ' + forgeInfo.tries + ' محاولة من غير نجاح. جرّب تاني.', 'random forgery: ' + forgeInfo.tries + ' tries without a hit. Run it again.'),
          x, y, forgeInfo.found ? '#f7b23f' : '#8ea0bb', 10);
      }
    }

    api.setTakeaway(api.t(
      'توقيع الشبكة = «عندي z صغير يخلّي البتات العالية تطابق الهاش». إيجاد z من غير s1 هو مسألة SIS، ومفيش خوارزمية كمومية معروفة بتحلها أسرع من الكلاسيكي.',
      'A lattice signature says: "I hold a small z that makes the high bits match the hash." Finding z without s1 is the SIS problem, and no known quantum algorithm solves it faster than classical ones.'));
    resign();
    api.anim(function () { draw(); });
  }
});
