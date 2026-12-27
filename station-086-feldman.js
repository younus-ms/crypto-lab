LAB.define({
  id: 'feldman', num: 86, category: 'protocols',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><circle cx="6" cy="6" r="2"/><circle cx="6" cy="18" r="2"/><circle cx="18" cy="12" r="2"/><path d="M8 7l8 4M8 17l8-4"/></svg>',
  title: { ar: 'تقسيم سرّ يمكن التحقق منه: الشريك الغشّاش بينكشف', en: 'Verifiable secret sharing: a cheating share shows itself' },
  subtitle: { ar: 'البروتوكولات', en: 'Protocols' },
  card: { ar: 'شامير بيقسّم السرّ، لكنه مايضمنش إن الشريك رجّع شريكه الصح. فيلدمان بيضيف تعهدات على المعاملات، فأي شريك يتحقق بنفسه.', en: 'Shamir splits the secret but does not prove a partner returned the right share. Feldman adds commitments to the coefficients, so every holder verifies for itself.' },
  fact: {
    ar: 'في تقسيم شامير (محطة 44) الموزّع بيبني كثيرة حدود f من الدرجة t−1، والسرّ f(0)، وكل شريك بياخد f(x). المشكلة: الشريك مش عارف لو الموزّع بعته قيمة غلط، ولا لو شريك تاني رجّع قيمة مغيّرة وقت التجميع. فيلدمان (1987) بيحل ده بتعهدات: الموزّع بينشر C_j = g^{a_j} mod p لكل معامل. أي شريك يتحقق من نصيبه بـg^{f(x)} = ∏ C_j^{x^j} mod p. لو الشرط اتحقق، النصيب صحيح من غير ما حد يشوف المعاملات. المحطة دي بتنفّذها في حقل أولي حقيقي (p = 2q+1 مع q = 1073741789، تصغير معلن في المحطة وفي SOURCES.md) مع 3 من 5 وتلاعب في نصيب واحد.',
    en: 'In Shamir sharing (station 44) the dealer builds a degree t−1 polynomial f, the secret is f(0), and each holder gets f(x). The problem: a holder cannot tell whether the dealer sent a wrong value, nor whether another holder returns a tampered value at reconstruction. Feldman (1987) fixes this with commitments: the dealer publishes C_j = g^{a_j} mod p for every coefficient. Any holder checks its share with g^{f(x)} = ∏ C_j^{x^j} mod p. If that holds, the share is genuine without anyone learning the coefficients. This station runs it in a real prime field (p = 2q+1 with q = 1073741789, a reduction stated here and in SOURCES.md) with 3-of-5 and a tampered share.'
  },
  tryThis: { ar: '<b>جرّب:</b> غيّر نصيب شريك واحد وشوف التحقق بيسقط عنده هو بس، والباقي بيفضلوا سليمين. ده الفرق عن شامير: الغش بيبان قبل ما تجمّع.', en: '<b>Try this:</b> tamper with one holder\'s share and watch verification fail for that holder alone while the rest stay valid. That is the difference from plain Shamir: cheating shows before you reconstruct.' },
  schematic: false,
  source: { label: 'Feldman (1987) "A practical scheme for non-interactive verifiable secret sharing"; Shamir (1979)', url: 'https://www.cs.umd.edu/~gasarch/TOPICS/secretsharing/feldmanVSS.pdf' },

  init: function (api) {
    var st = api.stage({ ratio: 0.46 });
    // p = 2q+1 عدد أولي آمن، وg=4 عنصره من الرتبة q. كل حساب كثيرات الحدود في mod q،
    // والتعهدات في mod p — ده البناء الصح لفيلدمان (المحطة بتشرحه).
    var Q = 1073741789n, P = 2147483579n, G = 4n;
    var t = 3, nShares = 5;
    var coeffs = [], shares = [], commits = [], tampered = -1;

    var mOk = api.metric({ label: { ar: 'أنصبة سليمة', en: 'Valid shares' } });
    var mState = api.metric({ label: { ar: 'الحالة', en: 'State' } });

    function powm(b, e, m) { var r = 1n; b %= m; while (e > 0n) { if (e & 1n) r = (r * b) % m; b = (b * b) % m; e >>= 1n; } return r; }
    function modq(x) { return ((x % Q) + Q) % Q; }
    function rnd() { var a = new Uint8Array(8); (self.crypto || window.crypto).getRandomValues(a); var v = 0n; for (var i = 0; i < 8; i++) v = (v << 8n) | BigInt(a[i]); return v % Q; }

    // الموزّع: كثيرة حدود درجة t−1، السرّ = المعامل الحر
    function deal() {
      coeffs = []; shares = []; commits = []; tampered = -1;
      for (var j = 0; j < t; j++) coeffs.push(rnd());
      for (j = 0; j < t; j++) commits.push(powm(G, coeffs[j], P));
      for (var x = 1; x <= nShares; x++) {
        var y = 0n, xb = BigInt(x);
        for (j = t - 1; j >= 0; j--) y = modq(y * xb + coeffs[j]);
        shares.push({ x: xb, y: y });
      }
      draw();
    }
    // التحقق: g^y لازم يساوي حاصل ضرب التعهدات مرفوعة لقوة x^j
    function verifyShare(s) {
      var lhs = powm(G, s.y, P), rhs = 1n, xp = 1n;
      for (var j = 0; j < commits.length; j++) {
        rhs = (rhs * powm(commits[j], xp, P)) % P;
        xp = modq(xp * s.x);
      }
      return lhs === rhs;
    }
    function tamper() {
      var i = Math.floor(Math.random() * shares.length);
      shares[i] = { x: shares[i].x, y: modq(shares[i].y + 7n) };
      tampered = i;
      draw();
    }

    api.ui.button(api.panel, { label: { ar: 'توزيع جديد', en: 'New deal' }, primary: true, onclick: deal });
    api.ui.button(api.panel, { label: { ar: 'شريك غشّاش يغيّر نصيبه', en: 'A holder tampers with its share' }, onclick: tamper });
    CU.note(api.panel, api.t(
      '<b>اللي بيتحقق:</b> كل شريك عنده التعهدات العامة بس، ويقدر يتأكد من نصيبه ونصيب غيره. المعاملات نفسها تفضل سرّية.',
      '<b>What is checked:</b> each holder has only the public commitments and can validate its own share and anyone else\'s. The coefficients stay secret.'));

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      ctx.clearRect(0, 0, w, h);
      var bg = ctx.createLinearGradient(0, 0, 0, h);
      bg.addColorStop(0, '#0b1020'); bg.addColorStop(1, '#0a0e18');
      ctx.fillStyle = bg; ctx.fillRect(0, 0, w, h);
      var x = 26, y = 32, i;
      CU.label(ctx, 'p = 2q+1 ,  q = 1073741789 ,  g = 4 ,  ' + t + '-of-' + nShares + api.t(' · تعهدات المعاملات:', ' · coefficient commitments:'), x, y, '#93a6c0', { size: 10 });
      y += 20;
      for (i = 0; i < commits.length; i++) {
        CU.label(ctx, 'C' + i + ' = g^a' + i + ' = ' + commits[i].toString(16).slice(0, 18) + '…', x + 12 + i * 210, y, '#9a8cf8', { size: 9 });
      }
      y += 24;
      var ok = 0;
      for (i = 0; i < shares.length; i++) {
        var good = verifyShare(shares[i]);
        if (good) ok++;
        var yy = y + i * 22;
        CU.label(ctx, api.t('شريك ', 'holder ') + (i + 1) + '   x=' + shares[i].x + '   y=' + shares[i].y.toString(16).slice(0, 14) + '…', x, yy, good ? '#cfd9ea' : '#ef6472', { size: 10 });
        CU.label(ctx, good ? api.t('✓ سليم', '✓ valid') : api.t('✗ مرفوض — النصيب اتغيّر', '✗ rejected — the share was changed'), x + 330, yy, good ? '#5bd97a' : '#ef6472', { size: 10 });
      }
      y += shares.length * 22 + 10;
      CU.label(ctx, ok === shares.length
        ? api.t('✓ كل الأنصبة متحققة: التجميع آمن.', '✓ every share verified: reconstruction is safe.')
        : api.t('✗ ' + (shares.length - ok) + ' نصيب مرفوض: التجميع بيفشل قبل ما يبدأ.', '✗ ' + (shares.length - ok) + ' share rejected: reconstruction fails before it starts.'),
        x, y, ok === shares.length ? '#5bd97a' : '#ef6472', { size: 11 });
      mOk.set(ok + '/' + shares.length);
      mState.set(ok === shares.length ? api.t('سليم', 'intact') : api.t('فيه غش', 'tampering'));
    }

    api.setTakeaway(api.t(
      'شامير بيقسّم، فيلدمان بيضمن. التعهدات بتحوّل الثقة في الموزّع لفحص رياضي، وده اللي بيخلي التقسيم صالح للاستخدام في المفاتيح الحقيقية.',
      'Shamir splits, Feldman guarantees. Commitments turn trust in the dealer into arithmetic anyone can check, which is what makes sharing usable for real keys.'));
    deal();
    api.anim(function () { draw(); });
  }
});
