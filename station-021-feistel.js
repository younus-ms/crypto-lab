LAB.define({
  id: 'feistel', num: 21, category: 'symmetric',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M4 7h7v10H4zM13 7h7v10h-7z"/><path d="M11 12h2"/></svg>',
  title: { ar: 'شبكة فيستل: نفس الدالة للتشفير والفك', en: 'A Feistel network: one function, both directions' },
  subtitle: { ar: 'التشفير المتماثل', en: 'Symmetric & AES' },
  card: { ar: 'نصف البلوك بيعدّي على دالة، والناتج بيت XOR مع النص التاني، وبعدين بيتبدلوا. عشان كده الفك بنفس الدالة.', en: 'Half the block goes through a function, the result XORs the other half, and the halves swap. That is why decryption reuses the same function.' },
  fact: {
    ar: 'في شبكة فيستل: النصف الأيسر L والنصف الأيمن R. كل جولة: (L, R) ← (R, L ⊕ F(R, K)). الدالة F مش لازم تكون قابلة للعكس أصلًا — وده جوهر التصميم: DES استخدم 16 جولة، وكل جولة فيها P-box وS-boxes. الفك: نفس الخطوات بترتيب المفاتيح معاكس، لأن XOR عكسه نفسه. ميزة التصميم إن كل التشفير والفك بيستخدموا نفس الدائرة (نفس العتاد). AES خد مسار مختلف (شبكة تبديل-تعويض) عشان يبقى أسرع في البرمجيات.',
    en: 'In a Feistel network the block splits into L and R. Each round does (L, R) ← (R, L ⊕ F(R, K)). The round function F does not need to be invertible, and that is the whole point: DES used 16 rounds, each with a P-box and S-boxes. Decryption runs the same steps with the round keys in reverse, because XOR is its own inverse. The design lets encryption and decryption share one circuit. AES took a different route (a substitution-permutation network) to be faster in software.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> حرّك عدد الجولات من 1 لـ 16 وشوف النص بيرجع كامل عند 16 بالترتيب المعاكس. ثم شوف شكل التوزيع بعد كل جولة.',
    en: '<b>Try this:</b> move the round count from 1 to 16 and watch the text come back only when the keys are applied in reverse order, then watch how the halves mix each round.'
  },
  schematic: true,
  source: { label: 'Feistel network — DES design (FIPS 46-3)', url: 'https://csrc.nist.gov/pubs/fips/46-3/final' },

  init: function (api) {
    var st = api.stage({ ratio: 0.52 });
    var L = 0x1234, R = 0x5678;
    var rounds = 16;
    // دالة جولة تعليمية: خلط بسيط غير خطي — مش DES الحقيقي (المحطة بتشرح البنية)
    function F(r, k) { var x = (r ^ k) >>> 0; x = ((x * 2654435761) >>> 0); return ((x ^ (x >>> 13)) & 0xffff); }
    var keys = [];
    for (var i = 0; i < 16; i++) keys.push((0x9e37 + i * 0x4f1b) & 0xffff);

    var mR = api.metric({ label: { ar: 'الجولات', en: 'Rounds' } });
    var mBack = api.metric({ label: { ar: 'الفك رجّع النص؟', en: 'Round trip?' } });
    var mDiff = api.metric({ label: { ar: 'بتات متغيّرة', en: 'Bits changed' }, unit: '/ 32' });

    api.ui.slider(api.panel, {
      label: { ar: 'عدد الجولات', en: 'Rounds' }, min: 1, max: 16, step: 1, value: rounds,
      format: function (v) { return String(v); }, oninput: function (v) { rounds = v; draw(); }
    });
    api.ui.text(api.panel, { label: { ar: 'النصف الأيسر (hex)', en: 'Left half (hex)' }, value: '1234', maxLength: 4, oninput: function (v) { var n = parseInt(v || '0', 16); if (!isNaN(n)) { L = n & 0xffff; draw(); } } });
    CU.note(api.panel, api.t('<b>مهم:</b> الدالة F هنا تعليمية (خلط حسابي بسيط) عشان تشوف البنية. DES الحقيقي بيستخدم 8 جداول S-box وتبديلات — لكن مبدأ الجولة واحد.', '<b>Note:</b> the F function here is a teaching one (simple arithmetic mixing) so the structure is visible. Real DES uses eight S-boxes and permutations, but the round structure is the same.'));

    function enc(l, r, n) {
      for (var i = 0; i < n; i++) { var t = l ^ F(r, keys[i]); l = r; r = t; }
      return [l, r];
    }
    function dec(l, r, n) {
      for (var i = n - 1; i >= 0; i--) { var t = l ^ F(r, keys[i]); l = r; r = t; }
      return [l, r];
    }
    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      ctx.clearRect(0, 0, w, h);
      var bg = ctx.createLinearGradient(0, 0, 0, h);
      bg.addColorStop(0, '#050a14'); bg.addColorStop(1, '#03060c');
      ctx.fillStyle = bg; ctx.fillRect(0, 0, w, h);

      var out = enc(L, R, rounds);
      var back = dec(out[0], out[1], rounds);
      var okTrip = back[0] === L && back[1] === R;

      var x0 = 30, y0 = 56, rh = Math.min(20, (h - 110) / (rounds + 1));
      CU.label(ctx, api.t('الجولة', 'round') + '   L        R', x0, y0 - 12, '#6b7f99', { size: 9.5, mono: true });
      var l = L, r = R;
      for (var i = 0; i < rounds; i++) {
        var y = y0 + i * rh;
        var t = l ^ F(r, keys[i]);
        CU.label(ctx, String(i + 1).padStart(2, ' '), x0, y + 12, '#6b7f99', { size: 9, mono: true });
        CU.label(ctx, l.toString(16).toUpperCase().padStart(4, '0'), x0 + 34, y + 12, '#37d6c2', { size: 9.5, mono: true });
        CU.label(ctx, r.toString(16).toUpperCase().padStart(4, '0'), x0 + 92, y + 12, '#9a8cf8', { size: 9.5, mono: true });
        if (i < rounds - 1) CU.arrow(ctx, x0 + 30, y + 14, x0 + 30, y + rh + 2, 'rgba(120,160,200,0.25)');
        l = r; r = t;
      }
      var yEnd = y0 + rounds * rh + 16;
      CU.label(ctx, api.t('الخرج: ', 'output: ') + out[0].toString(16).toUpperCase().padStart(4, '0') + ' ' + out[1].toString(16).toUpperCase().padStart(4, '0'), x0, yEnd, '#5bd97a', { size: 11, mono: true });
      CU.label(ctx, api.t('الفك بنفس الدالة: ', 'decrypt with the same function: ') + back[0].toString(16).toUpperCase().padStart(4, '0') + ' ' + back[1].toString(16).toUpperCase().padStart(4, '0'),
        x0, yEnd + 18, okTrip ? '#5bd97a' : '#ef6472', { size: 11, mono: true });

      var diff = 0, o2 = enc(L ^ 1, R, rounds);
      for (var b = 0; b < 32; b++) { var x = (out[0] ^ o2[0]) | ((out[1] ^ o2[1]) << 16); if ((x >>> b) & 1) diff++; }
      mR.set(String(rounds));
      mBack.set(okTrip ? api.t('نعم', 'yes') : api.t('لأ', 'no'));
      mBack.tone(okTrip ? '#5bd97a' : '#ef6472');
      mDiff.set(String(diff));
    }
    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> فيستل بيبني تشفيرًا قويًا من دالة مش لازم تكون قابلة للعكس، وبيخلي التشفير والفك نفس الدائرة. الدرس: التصميم الجيد بيقلل التعقيد المطلوب في التنفيذ.',
      '<b>Takeaway:</b> Feistel builds a strong cipher from a function that need not be invertible, and makes encryption and decryption one circuit. The lesson: good design reduces what the implementation has to get right.'));
    api.anim(function () { draw(); });
    draw();
  }
});
