LAB.define({
  id: 'hill', num: 6, category: 'classical',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><rect x="4" y="4" width="6" height="6" rx="1"/><rect x="14" y="4" width="6" height="6" rx="1"/><rect x="4" y="14" width="6" height="6" rx="1"/><rect x="14" y="14" width="6" height="6" rx="1"/></svg>',
  title: { ar: 'هيل: تشفير بالضرب في مصفوفة', en: 'Hill cipher: encryption as matrix multiplication' },
  subtitle: { ar: 'التشفير الكلاسيكي', en: 'Classical ciphers' },
  card: { ar: 'المفتاح مصفوفة 2×2، والنص متجهات. لو المصفوفة قابلة للعكس، الفك ممكن — ولو لأ، الرسالة بتضيع.', en: 'The key is a 2×2 matrix and the text is vectors. If the matrix is invertible mod 26 decryption works; if not, the message is lost.' },
  fact: {
    ar: 'هيل (1929) أول تشفير بيستخدم الجبر الخطي: كل زوج حروف متجه [x, y]، والمفتاح مصفوفة M، والمشفّر = M·[x,y] mod 26. الفك بيحتاج معكوس المصفوفة mod 26، والشرط إن محدد المصفوفة (det) ما يشاركش 26 في أي عامل — يعني gcd(det, 26) = 1. لو المحدد زوجي أو من مضاعفات 13، المصفوفة مش قابلة للعكس، ومعلومات الرسالة بتضيع فعليًا (تحويل غير قابل للعكس). ده أول مثال على فكرة إن التشفير عملية رياضية قابلة للعكس.',
    en: 'Hill (1929) was the first cipher built on linear algebra: each letter pair is a vector [x, y], the key is a matrix M, and the ciphertext is M·[x,y] mod 26. Decryption needs the matrix inverse mod 26, which exists only when the determinant shares no factor with 26, i.e. gcd(det, 26) = 1. An even determinant or a multiple of 13 makes the map non-invertible and information is genuinely lost. It is the first clear example of encryption as an invertible mathematical operation.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> غيّر عناصر المصفوفة حتى يصبح المحدد زوجيًا — شوف التحذير الأحمر: المفتاح ده مش صالح لأن مفيش فك.',
    en: '<b>Try this:</b> change the matrix entries until the determinant becomes even: a red warning appears because that key has no inverse and cannot decrypt.'
  },
  schematic: true,
  source: { label: 'Hill cipher (Wikipedia)', url: 'https://en.wikipedia.org/wiki/Hill_cipher' },

  init: function (api) {
    var st = api.stage({ ratio: 0.52 });
    var AL = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
    var M = [3, 3, 2, 5];           // المفتاح الافتراضي: [[3,3],[2,5]] ومحدده 9
    var text = 'HELLO WORLD';

    function det(m) { return ((m[0] * m[3] - m[1] * m[2]) % 26 + 26) % 26; }
    function gcd(a, b) { while (b) { var t = a % b; a = b; b = t; } return a; }
    function inv(a) { for (var i = 1; i < 26; i++) if ((a * i) % 26 === 1) return i; return -1; }
    function encPair(a, b, m) {
      var x = AL.indexOf(a), y = AL.indexOf(b);
      return AL[((m[0] * x + m[1] * y) % 26 + 26) % 26] + AL[((m[2] * x + m[3] * y) % 26 + 26) % 26];
    }

    var mDet = api.metric({ label: { ar: 'المحدد mod 26', en: 'Determinant mod 26' } });
    var mInv = api.metric({ label: { ar: 'قابل للعكس؟', en: 'Invertible?' } });
    var mKeys = api.metric({ label: { ar: 'مفاتيح صالحة', en: 'Valid keys' } });

    ['a', 'b', 'c', 'd'].forEach(function (nm, i) {
      api.ui.slider(api.panel, {
        label: { ar: 'العنصر ' + nm.toUpperCase(), en: 'Entry ' + nm.toUpperCase() }, min: 0, max: 25, step: 1, value: M[i],
        format: function (v) { return String(v); }, oninput: function (v) { M[i] = v; draw(); }
      });
    });
    api.ui.text(api.panel, { label: { ar: 'النص', en: 'Message' }, value: text, maxLength: 20, oninput: function (v) { text = v || 'A'; draw(); } });

    // عدد المصفوفات 2×2 القابلة للعكس mod 26 (حساب مباشر، مش جدول محفوظ)
    var valid = 0;
    for (var a = 0; a < 26; a++) for (var b = 0; b < 26; b++) for (var c = 0; c < 26; c++) for (var d = 0; d < 26; d++) {
      var dt = ((a * d - b * c) % 26 + 26) % 26;
      if (dt !== 0 && gcd(dt, 26) === 1) valid++;
    }

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      ctx.clearRect(0, 0, w, h);
      var bg = ctx.createLinearGradient(0, 0, 0, h);
      bg.addColorStop(0, '#050a14'); bg.addColorStop(1, '#03060c');
      ctx.fillStyle = bg; ctx.fillRect(0, 0, w, h);

      var dt = det(M), ok = dt !== 0 && gcd(dt, 26) === 1;
      var pt = text.toUpperCase().replace(/[^A-Z]/g, '');
      if (pt.length % 2) pt += 'X';           // الأزواج لازم تكون كاملة
      pt = (pt + 'XX').slice(0, 12);
      var ct = '';
      for (var i = 0; i < pt.length; i += 2) ct += encPair(pt[i], pt[i + 1] || 'X', M);

      var x0 = 24, y0 = 58;
      CU.label(ctx, api.t('المصفوفة (المفتاح)', 'Matrix (the key)'), x0, y0 - 16, '#93a6c0', { size: 10.5 });
      for (i = 0; i < 4; i++) {
        var r = Math.floor(i / 2), c = i % 2;
        CU.box(ctx, x0 + c * 52, y0 + r * 52, 46, 46, 'rgba(154,140,248,0.10)', 'rgba(154,140,248,0.45)', 8);
        CU.label(ctx, String(M[i]), x0 + c * 52 + 23, y0 + r * 52 + 30, '#9a8cf8', { align: 'center', size: 16, mono: true });
      }
      CU.label(ctx, 'det = ' + dt, x0, y0 + 122, ok ? '#5bd97a' : '#ef6472', { size: 11.5, mono: true });
      CU.label(ctx, ok ? api.t('gcd(det,26)=1 → فيها معكوس', 'gcd(det,26)=1 → invertible') : api.t('مفيش معكوس → الرسالة بتضيع', 'no inverse → message lost'),
        x0, y0 + 140, ok ? '#5bd97a' : '#ef6472', { size: 10.5 });

      // تحويل كل زوج: متجه → متجه
      var px = w * 0.42, py = 62;
      CU.label(ctx, api.t('كل زوج: M · [x,y]', 'Each pair: M · [x,y]'), px, py - 16, '#93a6c0', { size: 10.5 });
      for (i = 0; i + 1 < Math.min(pt.length, 12); i += 2) {
        var row = i / 2;
        var x = AL.indexOf(pt[i]), y = AL.indexOf(pt[i + 1]);
        var o1 = ((M[0] * x + M[1] * y) % 26 + 26) % 26, o2 = ((M[2] * x + M[3] * y) % 26 + 26) % 26;
        CU.label(ctx, '[' + pt[i] + pt[i + 1] + '] (' + x + ',' + y + ') → (' + o1 + ',' + o2 + ') → ' + AL[o1] + AL[o2],
          px, py + row * 20, '#eaf1fa', { size: 10.5, mono: true });
      }
      CU.label(ctx, api.t('المشفّر: ', 'Ciphertext: ') + ct, px, h - 24, '#37d6c2', { size: 12, mono: true });

      mDet.set(String(dt));
      mInv.set(ok ? api.t('نعم', 'yes') : api.t('لأ', 'no'));
      mInv.tone(ok ? '#5bd97a' : '#ef6472');
      mKeys.set(String(valid));
    }
    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> التشفير لازم يكون تحويلًا قابلًا للعكس على كل المدخلات. المصفوفة اللي محددها بيشارك 26 في عامل بتفقد معلومات فعليًا — نفس الدرس اللي بيتكرر في التشفير الحديث: التصميم لازم يضمن الانعكاس.',
      '<b>Takeaway:</b> Encryption must be an invertible transformation for every input. A matrix whose determinant shares a factor with 26 genuinely destroys information, the same lesson modern designs enforce by construction.'));
    api.anim(function () { draw(); });
    draw();
  }
});
