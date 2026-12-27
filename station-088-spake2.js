LAB.define({
  id: 'spake2', num: 88, category: 'protocols',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><circle cx="6" cy="12" r="3"/><circle cx="18" cy="12" r="3"/><path d="M9 12h6"/><path d="M12 6v3M12 15v3"/></svg>',
  title: { ar: 'SPAKE2: كلمة سر بتتفق على مفتاح من غير ما تتبعت', en: 'SPAKE2: a password agrees on a key without being sent' },
  subtitle: { ar: 'البروتوكولات', en: 'Protocols' },
  card: { ar: 'الطرفان بيخفوا كلمة السر جوّه رسالة كل واحد، والسرّ المشترك بيطلع واحد. المتنصّت السلبي مش قادر يجرّب كلمة سر أوفلاين.', en: 'Each side hides the password inside its message and both land on the same secret. A passive eavesdropper gets no offline password guess.' },
  fact: {
    ar: 'التبادل بكلمة سر عادي (PAKE) بيحل مشكلة قديمة: لو بعت هاش كلمة السر، أي واحد سمعه يجرّب أوفلاين على راحته. SPAKE2 (عبدالله وآخرون 2015) بيستخدم عنصرين ثابتين M وN في زمرة: العميل بيبعت X = g^x·M^w، والسيرفر Y = g^y·N^w. العميل بيحسب (Y·N^−w)^x = g^(xy)، والسيرفر (X·M^−w)^y = g^(xy) — نفس السرّ. اللي مش عارف w مش قادر يشيل M^w وN^w، فمش قادر يحسب g^(xy). القيد الحقيقي: مهاجم نشط بيقدر يجرّب كلمة سر واحدة لكل جلسة، مش قاموس كامل أوفلاين. المحطة دي بتنفّذها في زمرة حقيقية p=2q+1 (q=1073741789، g=4) — تصغير معلن، والرياضيات نفسها.',
    en: 'A password-authenticated key exchange (PAKE) solves an old problem: send a password hash and anyone who hears it can grind offline at leisure. SPAKE2 (Abdalla et al., 2015) uses two fixed group elements M and N: the client sends X = g^x·M^w and the server sends Y = g^y·N^w. The client computes (Y·N^−w)^x = g^(xy) and the server computes (X·M^−w)^y = g^(xy) — the same secret. Someone who does not know w cannot strip M^w and N^w, so cannot reach g^(xy). The real limitation: an active attacker can test exactly one password per session, not a whole dictionary offline. This station runs it in a real group p=2q+1 (q=1073741789, g=4) — a stated reduction, with the same arithmetic.'
  },
  tryThis: { ar: '<b>جرّب:</b> غيّر كلمة سر المهاجم وشوف السرّ المشترك مش بيتطابق. بعدين حط الكلمة الصح: المهاجم النشط بيعرف إن تخمينه صح — بس ده تخمين واحد لكل جلسة.', en: '<b>Try this:</b> change the attacker\'s password guess and the shared secret stops matching. Then set the right password: an active attacker learns that one guess was correct — one per session, no offline dictionary.' },
  schematic: false,
  source: { label: 'Abdalla, Haase, Hesse, SPAKE2 (2015); RFC 9382 (SPAKE2)', url: 'https://www.rfc-editor.org/rfc/rfc9382' },

  init: function (api) {
    var st = api.stage({ ratio: 0.48 });
    var P = 2147483579n, Q = 1073741789n, G = 4n;
    var M = null, N = null;
    var PWS = ['hunter2', 'letmein', 'correct-horse'];
    var pw = 0, guess = 1, sess = null;

    var mMatch = api.metric({ label: { ar: 'تطابق السرّ', en: 'Secrets match' } });
    var mAtt = api.metric({ label: { ar: 'تخمين المهاجم', en: 'Attacker guess' } });

    function powm(b, e, m) { var r = 1n; b %= m; while (e > 0n) { if (e & 1n) r = (r * b) % m; b = (b * b) % m; e >>= 1n; } return r; }
    function modq(x) { return ((x % Q) + Q) % Q; }
    function scalar(s) { return modq(CR.bytesToBig(CR.sha256(CR.utf8('spake2|' + s)))); }
    function rnd() { var a = new Uint8Array(8); (self.crypto || window.crypto).getRandomValues(a); var v = 0n; for (var i = 0; i < 8; i++) v = (v << 8n) | BigInt(a[i]); return modq(v); }
    M = powm(G, scalar('M-fixed'), P); N = powm(G, scalar('N-fixed'), P);

    function run() {
      var w = scalar(PWS[pw]), x = rnd() || 1n, y = rnd() || 1n;
      var X = (powm(G, x, P) * powm(M, w, P)) % P;              // العميل بيخفي كلمة السر في رسالته
      var Y = (powm(G, y, P) * powm(N, w, P)) % P;              // والسيرفر كذلك
      var Kc = powm((Y * powm(N, (Q - w) % Q, P)) % P, x, P);   // العميل بيشيل الغطا ويكمّل
      var Ks = powm((X * powm(M, (Q - w) % Q, P)) % P, y, P);   // والسيرفر بيوصل لنفس النقطة
      // مهاجم سلبي: عنده X وY بس، ويجرّب كلمة سر من عنده
      var wg = scalar(PWS[guess]);
      var Katt = powm((Y * powm(N, (Q - wg) % Q, P)) % P, x, P);
      sess = { X: X, Y: Y, Kc: Kc, Ks: Ks, Katt: Katt, ok: Kc === Ks, guessOk: Katt === Kc };
      draw();
    }

    api.ui.segmented(api.panel, {
      label: { ar: 'كلمة السر المشتركة', en: 'Shared password' }, value: '0',
      options: PWS.map(function (p, i) { return { value: String(i), label: { ar: p, en: p } }; }),
      onchange: function (v) { pw = parseInt(v, 10); run(); }
    });
    api.ui.segmented(api.panel, {
      label: { ar: 'تخمين المهاجم', en: 'Attacker guess' }, value: '1',
      options: PWS.map(function (p, i) { return { value: String(i), label: { ar: p, en: p } }; }),
      onchange: function (v) { guess = parseInt(v, 10); run(); }
    });
    api.ui.button(api.panel, { label: { ar: 'جلسة جديدة', en: 'New session' }, primary: true, onclick: run });
    CU.note(api.panel, api.t(
      '<b>اللي بيتحمّل:</b> كلمة السر مش بتتبعت ولا هاشها. الغلط في كلمة السر بيظهر كسرّ مختلف، مش كرسالة خطأ — وده اللي بيمنع القاموس الأوفلاين.',
      '<b>What this buys:</b> neither the password nor its hash is sent. A wrong password shows up as a different secret rather than an error message, which is what blocks the offline dictionary.'));

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      ctx.clearRect(0, 0, w, h);
      var bg = ctx.createLinearGradient(0, 0, 0, h);
      bg.addColorStop(0, '#0b1020'); bg.addColorStop(1, '#0a0e18');
      ctx.fillStyle = bg; ctx.fillRect(0, 0, w, h);
      var x = 26, y = 32;
      CU.label(ctx, 'p = 2q+1 ,  q = 1073741789 ,  g = 4 ,  M = g^m ,  N = g^n', x, y, '#93a6c0', { size: 10 }); y += 22;
      CU.label(ctx, api.t('كلمة السر: ', 'password: ') + PWS[pw], x, y, '#f7b23f', { size: 11 }); y += 20;
      CU.label(ctx, 'X = g^x·M^w = ' + sess.X.toString(16).slice(0, 20) + '…', x, y, '#37d6c2', { size: 10 }); y += 18;
      CU.label(ctx, 'Y = g^y·N^w = ' + sess.Y.toString(16).slice(0, 20) + '…', x, y, '#37d6c2', { size: 10 }); y += 22;
      CU.label(ctx, api.t('سرّ العميل  g^(xy) = ', 'client secret g^(xy) = ') + sess.Kc.toString(16).slice(0, 20) + '…', x, y, '#9a8cf8', { size: 10 }); y += 18;
      CU.label(ctx, api.t('سرّ السيرفر g^(xy) = ', 'server secret g^(xy) = ') + sess.Ks.toString(16).slice(0, 20) + '…', x, y, '#9a8cf8', { size: 10 }); y += 22;
      CU.label(ctx, sess.ok ? api.t('✓ نفس السرّ: الجلسة اتفقت', '✓ same secret: the session agrees') : api.t('✗ سرّان مختلفان', '✗ the secrets differ'), x, y, sess.ok ? '#5bd97a' : '#ef6472', { size: 11 }); y += 22;
      CU.label(ctx, api.t('المهاجم جرّب «', 'attacker tried "') + PWS[guess] + '": ' + (sess.guessOk ? api.t('تخمينه صح', 'the guess is right') : api.t('سرّ مختلف', 'a different secret')), x, y, sess.guessOk ? '#f7b23f' : '#8ea0bb', { size: 10 });
      mMatch.set(sess.ok ? api.t('متطابق', 'match') : api.t('مختلف', 'differ'));
      mAtt.set(sess.guessOk ? api.t('صح', 'hit') : api.t('فشل', 'miss'));
    }

    api.setTakeaway(api.t(
      'PAKE بيحوّل كلمة السر الضعيفة لحاجة مفيدة: اتفاق مفتاح من غير قاموس أوفلاين. الثمن إن كل جلسة بتسمح بتخمين واحد، ومحاولات فاشلة لازم تتحسب وتتحدّ.',
      'A PAKE turns a weak password into something useful: a key agreement with no offline dictionary. The price is one guess per session, and failed attempts must be counted and limited.'));
    run();
    api.anim(function () { draw(); });
  }
});
