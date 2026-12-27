LAB.define({
  id: 'password-record', num: 57, category: 'hashing',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><rect x="4" y="3" width="16" height="18" rx="2"/><path d="M8 8h8M8 12h8M8 16h4"/></svg>',
  title: { ar: 'سجل كلمة السر: تخزين، تحقّق، وترقية', en: 'The password record: store, verify, upgrade' },
  subtitle: { ar: 'التجزئة وكلمات السر', en: 'Hashing & passwords' },
  card: { ar: 'الخوارزمية والمعاملات لازم يتخزّنوا مع الهاش — عشان تعرف بعد سنين إن السجل ده ضعيف وترقّيه.', en: 'The algorithm and its parameters must be stored with the hash, so years later you can tell the record is weak and upgrade it.' },
  fact: {
    ar: 'السجل الكامل: الخوارزمية، المعاملات، المِلح، والهاش — مثال: scrypt$16384$8$1$salt$hash. لما حد يسجّل دخول، بيتحسب الهاش بنفس المعاملات المخزّنة ويقارن بمقارنة ثابتة الزمن (ctEqual) عشان فرق التوقيت ما يسرّبش بايت بايت. ولو السياسة اتغيّرت لمعاملات أعلى، بيتحسب هاش جديد وقت الدخول الناجح ويتكتب مكان القديم. اللي مش بيتخزّن أبدًا: كلمة السر نفسها.',
    en: 'The full record: algorithm, parameters, salt, hash, for example scrypt$16384$8$1$salt$hash. When someone signs in, the hash is recomputed with the stored parameters and compared in constant time (ctEqual) so a timing difference does not leak the hash byte by byte. If the policy has moved on (higher parameters), the new hash is computed on a successful sign-in and written over the old one without the user noticing. What is never stored: the password itself.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> اكتب كلمة السر الغلط — مرفوض. اكتب الصح — مقبول، وشوف «إعادة تجزئة» بتشتغل لأن السجل بمعاملات قديمة.',
    en: '<b>Try this:</b> type the wrong password and it is refused. Type the right one and it is accepted; watch “rehash” fire because the record carries old parameters.'
  },
  schematic: false,
  source: { label: 'OWASP Password Storage Cheat Sheet; RFC 7914; NIST SP 800-63B', url: 'https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html' },

  init: function (api) {
    var st = api.stage({ ratio: 0.4 });
    var REAL = 'correct horse battery';
    var record = { alg: 'scrypt', N: 64, r: 8, p: 1, salt: 'a1b2c3d4e5f60718', hash: null, verified: null, rehashed: false, ms: 0 };
    var POLICY = { N: 256, r: 8, p: 1 };
    var typed = '';

    function hashWith(pw, salt, N, r, p) {
      var t0 = performance.now();
      var dk = CR.scryptDemo(CR.utf8(pw), CR.utf8(salt), N, r, p, 32).dk;
      return { dk: dk, ms: performance.now() - t0 };
    }
    record.hash = hashWith(REAL, record.salt, record.N, record.r, record.p).dk;

    var mVerdict = api.metric({ label: { ar: 'النتيجة', en: 'Verdict' } });
    var mTime = api.metric({ label: { ar: 'زمن التحقق', en: 'Verify time' } });
    var mPolicy = api.metric({ label: { ar: 'السياسة الحالية', en: 'Current policy' } });

    api.ui.text(api.panel, { label: { ar: 'كلمة السر المُدخلة', en: 'Password entered' }, value: '', placeholder: 'correct horse battery', maxLength: 32, oninput: function (v) { typed = v; } });
    api.ui.button(api.panel, { label: { ar: 'تسجيل الدخول', en: 'Sign in' }, primary: true, onclick: function () { signIn(); } });
    api.ui.button(api.panel, { label: { ar: 'صفّر السجل', en: 'Reset record' }, onclick: function () { record.rehashed = false; record.verified = null; draw(); } });
    CU.note(api.panel, api.t(
      '<b>ملاحظة:</b> هنا scrypt بمعاملات صغيرة عشان الشاشة تفضل سريعة. المعاملات الحقيقية 2¹⁷ بتخلّي التحقق ~١٠٠ مللي ثانية — وده مقصود: المستخدم بيستنى مرة، والمهاجم بيستنى لكل تخمين.',
      '<b>Note:</b> scrypt here uses small parameters so the screen stays fast. Real parameters of 2¹⁷ make verification about 100 ms, on purpose: the user waits once, the attacker waits per guess.'));

    function signIn() {
      var res = hashWith(typed, record.salt, record.N, record.r, record.p);
      var ok = CR.ctEqual(res.dk, record.hash);
      record.verified = ok;
      record.ms = res.ms;
      if (ok && (record.N < POLICY.N || record.r < POLICY.r || record.p < POLICY.p)) {
        var up = hashWith(typed, record.salt, POLICY.N, POLICY.r, POLICY.p);
        record.N = POLICY.N; record.r = POLICY.r; record.p = POLICY.p;
        record.hash = up.dk; record.rehashed = true;
      }
      draw();
    }

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      ctx.clearRect(0, 0, w, h);
      var bg = ctx.createLinearGradient(0, 0, 0, h);
      bg.addColorStop(0, '#050a14'); bg.addColorStop(1, '#03060c');
      ctx.fillStyle = bg; ctx.fillRect(0, 0, w, h);

      var x0 = 26, y = 32;
      CU.label(ctx, api.t('السجل في قاعدة البيانات', 'the record in the database'), x0, y, '#93a6c0', { size: 10 });
      y += 14;
      CU.box(ctx, x0, y, Math.min(440, w - 60), 72, '#0d1524', '#1c2740', 7);
      CU.label(ctx, record.alg + '$' + record.N + '$' + record.r + '$' + record.p + '$' + record.salt, x0 + 12, y + 20, '#a78bfa', { size: 9.5, mono: true });
      CU.label(ctx, '\u202A' + CR.hex(record.hash) + '\u202C', x0 + 12, y + 42, '#5bd97a', { size: 9.5, mono: true });
      CU.label(ctx, api.t('كلمة السر نفسها مش هنا', 'the password itself is not here'), x0 + 12, y + 60, '#6b7f99', { size: 8.5 });

      y += 92;
      var verdictCol = record.verified === null ? '#6b7f99' : (record.verified ? '#5bd97a' : '#ef6472');
      var verdictTxt = record.verified === null
        ? api.t('لسه مفيش محاولة', 'no attempt yet')
        : (record.verified ? api.t('✓ مقبولة', '✓ accepted') : api.t('✗ مرفوضة', '✗ refused'));
      CU.box(ctx, x0, y, Math.min(440, w - 60), 30, verdictCol + '18', verdictCol + '55', 7);
      CU.label(ctx, verdictTxt, x0 + 14, y + 20, verdictCol, { size: 11 });

      y += 46;
      if (record.rehashed) {
        CU.label(ctx, api.t('↻ اتعملت إعادة تجزئة بالسياسة الجديدة (N=' + record.N + ') وقت الدخول الناجح',
          '↻ rehashed to the new policy (N=' + record.N + ') on the successful sign-in'), x0, y, '#f7b23f', { size: 10 });
        y += 20;
      }
      CU.label(ctx, api.t('المقارنة ثابتة الزمن: بتقارن كل البايتات مهما حصل، عشان التوقيت ما يسرّبش',
        'the comparison is constant-time: every byte is compared regardless, so timing leaks nothing'), x0, y, '#6b7f99', { size: 9.5 });
      y += 18;
      CU.label(ctx, api.t('المعاملات المخزّنة: N=' + record.N + '، r=' + record.r + '، p=' + record.p + ' — والذاكرة ' + (128 * record.r * record.N / 1024).toFixed(0) + ' كيلوبايت',
        'stored parameters: N=' + record.N + ', r=' + record.r + ', p=' + record.p + ' — memory ' + (128 * record.r * record.N / 1024).toFixed(0) + ' KB'), x0, y, '#93a6c0', { size: 10 });

      mVerdict.set(record.verified === null ? '—' : (record.verified ? api.t('مقبولة', 'accepted') : api.t('مرفوضة', 'refused')));
      mVerdict.tone(verdictCol);
      mTime.set(record.ms ? record.ms.toFixed(0) + ' ms' : '—');
      mTime.tone('#37d6c2');
      mPolicy.set('N=' + POLICY.N);
      mPolicy.tone('#a78bfa');
    }
    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> سجل كلمة السر بيتحوّل مع الزمن: الخوارزمية والمعاملات جزء من البيانات، والترقية بتحصل وقت الدخول من غير ما المستخدم يحس.',
      '<b>Takeaway:</b> a password record ages: the algorithm and parameters are part of the data, and upgrading happens at sign-in without the user noticing.'));
    api.anim(function () { draw(); });
    draw();
  }
});
