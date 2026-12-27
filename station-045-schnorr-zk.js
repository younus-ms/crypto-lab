LAB.define({
  id: 'schnorr-zk', num: 45, category: 'protocols',
  icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><circle cx="12" cy="12" r="8"/><path d="M8 12l3 3 5-6"/></svg>',
  title: { ar: 'إثبات إنك تعرف السرّ بدون ما تقوله', en: 'Proving you know a secret without saying it' },
  subtitle: { ar: 'البروتوكولات', en: 'Protocols & systems' },
  card: { ar: 'ثلاث رسائل: التزام، تحدي، رد. المتحقق بيتأكد إنك تعرف x، وما شافش x ولا مرة.', en: 'Three messages: commitment, challenge, response. The verifier becomes sure you know x, and never sees x.' },
  fact: {
    ar: 'بروتوكول شنور: المثبت عنده x والمفتاح العام y = g^x. (١) بيختار k عشوائي ويبعت الالتزام r = g^k. (٢) المتحقق بيبعت تحدي c عشوائي. (٣) المثبت بيرد s = k + c·x mod q. المتحقق بيتأكد من g^s = r·y^c. الرد s رقم عشوائي بالنسبة لأي حد ما يعرفش x، فهو ما بيسرّبش المفتاح. ولو التحدي c اتحدد بعد ما المثبت بعت r، ما يقدرش يغش — وده اللي بيمنع التزوير. Fiat–Shamir بيحوّل البروتوكول لغير تفاعلي: c = H(y, r)، فالتحقق بيبقى توقيعًا — وده أساس Schnorr signatures وEdDSA.',
    en: 'The Schnorr protocol: the prover holds x and the public key y = g^x. (1) Pick a random k and send the commitment r = g^k. (2) The verifier sends a random challenge c. (3) The prover answers s = k + c·x mod q. The verifier checks g^s = r·y^c. To anyone without x the response s looks random, so it leaks nothing about the key. And because c is fixed only after r is sent, the prover cannot cheat, which is what blocks forgery. Fiat–Shamir makes it non-interactive: c = H(y, r), which turns the proof into a signature, the basis of Schnorr signatures and EdDSA.'
  },
  tryThis: {
    ar: '<b>جرّب:</b> شوف الجولة: r، ثم c، ثم s. تحقق إن الطرفين متساويين. بعدين شوف محاولة التزوير: التحدي اللي بيتحسب من r بيختلف عن اللي المهاجم افترضه، فبتفشل.',
    en: '<b>Try this:</b> watch the round: r, then c, then s, and see both sides match. Then look at the forgery attempt: the challenge computed from r differs from the one the attacker assumed, so it fails.'
  },
  schematic: false,
  source: { label: 'Schnorr (1991); Fiat–Shamir (1986); RFC 8235', url: 'https://www.rfc-editor.org/rfc/rfc8235' },

  init: function (api) {
    var st = api.stage({ ratio: 0.46 });
    var p = CR.MODP2048;
    var x = CR.bytesToBig(CR.rand(16));
    var proof = CR.schnorrProve(x, 128);

    var mProof = api.metric({ label: { ar: 'الإثبات', en: 'Proof' } });
    var mForge = api.metric({ label: { ar: 'محاولة التزوير', en: 'Forgery attempt' } });
    var mLeak = api.metric({ label: { ar: 'x ظهر في الرسائل؟', en: 'Did x appear?' } });

    function hx(n) { return n.toString(16).slice(0, 20) + '…'; }
    api.ui.button(api.panel, { label: { ar: 'جولة جديدة', en: 'New round' }, onclick: function () { proof = CR.schnorrProve(x, 128); draw(); } });
    CU.note(api.panel, api.t(
      '<b>ليه ده «صفر معرفة»؟</b> لأن المتحقق يقدر يطلّع الثلاثة أرقام دي بنفسه لو عنده c قبل r — فمش بيعرف إنك عندك x فعلًا، إلا إن التحدي كان عشوائي وجاي بعد r. الفرق بين «الدليل» و«التمثيل» هو الترتيب.',
      '<b>Why zero knowledge?</b> Because the verifier could produce these three numbers alone if c were known before r. So the transcript proves nothing on its own: what makes it a proof is that c was random and came after r. Order is the difference between a proof and a rehearsal.'));

    function draw() {
      var ctx = st.ctx, w = st.w, h = st.h;
      ctx.clearRect(0, 0, w, h);
      var bg = ctx.createLinearGradient(0, 0, 0, h);
      bg.addColorStop(0, '#050a14'); bg.addColorStop(1, '#03060c');
      ctx.fillStyle = bg; ctx.fillRect(0, 0, w, h);

      var x0 = 26, y = 34;
      function line(label, val, color) {
        CU.label(ctx, label, x0, y, '#93a6c0', { size: 10 });
        CU.label(ctx, '\u202A' + val + '\u202C', x0 + 190, y, color, { size: 10, mono: true });
        y += 22;
      }
      line(api.t('المفتاح العام y = g^x', 'public key y = g^x'), hx(proof.y), '#37d6c2');
      line(api.t('١) الالتزام r = g^k', '1) commitment r = g^k'), hx(proof.r), '#f7b23f');
      line(api.t('٢) التحدي c = H(y, r)', '2) challenge c = H(y, r)'), hx(proof.c), '#f7b23f');
      line(api.t('٣) الرد s = k + c·x mod q', '3) response s = k + c·x mod q'), hx(proof.s), '#f7b23f');

      // التحقق: g^s مقابل r·y^c
      var lhs = CR.modPow(CR.MODP_G, proof.s, p);
      var rhs = (proof.r * CR.modPow(proof.y, proof.c, p)) % p;
      var ok = lhs === rhs;
      CU.label(ctx, api.t('g^s', 'g^s'), x0, y + 4, '#93a6c0', { size: 10 });
      CU.label(ctx, '\u202A' + hx(lhs) + '\u202C', x0 + 190, y + 4, ok ? '#5bd97a' : '#ef6472', { size: 10, mono: true });
      CU.label(ctx, api.t('r · y^c', 'r · y^c'), x0, y + 24, '#93a6c0', { size: 10 });
      CU.label(ctx, '\u202A' + hx(rhs) + '\u202C', x0 + 190, y + 24, ok ? '#5bd97a' : '#ef6472', { size: 10, mono: true });
      CU.label(ctx, ok ? api.t('متساويان — الإثبات صحيح، وx ما اتحسبش', 'equal: the proof holds, and x was never computed') : api.t('مختلفان', 'different'), x0, y + 46, ok ? '#5bd97a' : '#ef6472', { size: 10.5 });

      // محاولة تزوير: المهاجم يفترض التحدي قبل ما يبعت الالتزام
      var sFake = CR.bytesToBig(CR.rand(16));
      var cFake = CR.bytesToBig(CR.rand(16));
      var rFake = (CR.modPow(CR.MODP_G, sFake, p) * CR.modInv(CR.modPow(proof.y, cFake, p), p)) % p;
      var forgeOK = CR.schnorrVerify(proof.y, rFake, cFake, sFake);
      CU.label(ctx, api.t('محاولة تزوير: اختر s وc قبل الالتزام', 'forgery attempt: choose s and c before the commitment'), x0, y + 78, '#f7b23f', { size: 10 });
      CU.label(ctx, '\u202A' + 'r′ = g^s · y^−c  →  ' + hx(rFake) + '\u202C', x0, y + 98, '#93a6c0', { size: 10, mono: true });
      CU.label(ctx, '\u202A' + 'H(y, r′) = ' + hx(CR.bytesToBig(CR.sha256(CR.concat(CR.bigToBytes(proof.y), CR.bigToBytes(rFake))))) + '  ≠ c\u202C', x0, y + 118, '#ef6472', { size: 10, mono: true });
      CU.label(ctx, forgeOK ? api.t('نجح التزوير — مشكلة', 'forgery worked: a problem') : api.t('فشل: التحدي المحسوب مش اللي اختاره', 'failed: the computed challenge is not the one chosen'), x0, y + 140, forgeOK ? '#ef6472' : '#5bd97a', { size: 10.5 });

      mProof.set(ok ? api.t('صحيح', 'valid') : api.t('مرفوض', 'rejected'));
      mProof.tone(ok ? '#5bd97a' : '#ef6472');
      mForge.set(forgeOK ? api.t('نجح', 'worked') : api.t('فشل', 'failed'));
      mForge.tone(forgeOK ? '#ef6472' : '#5bd97a');
      mLeak.set(api.t('لا', 'no'));
      mLeak.tone('#5bd97a');
    }
    api.setTakeaway(api.t(
      '<b>الخلاصة:</b> تقدر تثبت معرفة سرّ من غير ما تكشفه. الترتيب (التزام ← تحدي ← رد) هو اللي بيمنع الغش، وFiat–Shamir بيحوّله لتوقيع.',
      '<b>Takeaway:</b> you can prove you know a secret without revealing it. The ordering (commit, then challenge, then response) is what blocks cheating, and Fiat–Shamir turns it into a signature.'));
    api.anim(function () { draw(); });
    draw();
  }
});
